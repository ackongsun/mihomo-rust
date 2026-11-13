//! Local, bounded, read-only GeoIP databases using the MaxMind ecosystem reader.
//!
//! Initialization validates metadata/layout, not every record. Decoding errors
//! remain errors at lookup; no network download, memory mapping or background
//! work is performed. Go's GeoIP2, sing-geoip and Meta-geoip0 schemas are supported.

/// Bounded local Go GeoSite.dat catalogs.
pub mod geosite;

use std::fmt;
use std::fs::File;
use std::io::{self, Read};
use std::net::IpAddr;
use std::path::Path;

use maxminddb::Reader;
use serde::de::{self, SeqAccess, Visitor};
use serde::{Deserialize, Deserializer};

/// Hard input budget, including search tree, records and metadata.
pub const MAX_DATABASE_BYTES: usize = 64 * 1024 * 1024;
const MAX_META_TAGS: usize = 256;
const READ_CHUNK: usize = 16 * 1024;

#[derive(Clone, Copy)]
enum Schema {
    Country,
    Sing,
    Meta,
}

pub struct CountryMatcher {
    reader: Reader<Vec<u8>>,
    schema: Schema,
}

impl fmt::Debug for CountryMatcher {
    fn fmt(&self, output: &mut fmt::Formatter<'_>) -> fmt::Result {
        output
            .debug_struct("CountryMatcher")
            .finish_non_exhaustive()
    }
}

impl CountryMatcher {
    /// Load a caller-selected local file. File size is checked without using
    /// its declared size as an allocation request; reads remain bounded if the
    /// file changes after inspection. Errors retain their IO kind, never paths.
    pub fn load(path: impl AsRef<Path>) -> io::Result<Self> {
        let file =
            File::open(path).map_err(|error| file_error(error, "cannot open GeoIP database"))?;
        let metadata = file
            .metadata()
            .map_err(|error| file_error(error, "cannot inspect GeoIP database"))?;
        if metadata.len() > MAX_DATABASE_BYTES as u64 {
            return Err(too_large());
        }
        Self::from_bytes(read_limited(file, MAX_DATABASE_BYTES)?)
    }

    /// Own the database bytes. Only metadata/layout are checked here; an
    /// invalid record is reported by matches(), rather than silently a miss.
    pub fn from_bytes(bytes: Vec<u8>) -> io::Result<Self> {
        if bytes.len() > MAX_DATABASE_BYTES {
            return Err(too_large());
        }
        // The borrowed reader keeps this constant-size separator check from
        // requiring a second copy of the entire file. Each metadata decode
        // has its own work/byte budget; IPv4-start discovery is at most 96 steps.
        let schema = {
            let reader = Reader::from_source(bytes.as_slice()).map_err(|_| invalid_database())?;
            let metadata = reader.metadata();
            if metadata.database_type.is_empty() {
                return Err(invalid_database());
            }
            let separator = (metadata.node_count as usize)
                .checked_mul(usize::from(metadata.record_size) / 4)
                .ok_or_else(invalid_database)?;
            let end = separator.checked_add(16).ok_or_else(invalid_database)?;
            if bytes.get(separator..end) != Some(&[0; 16][..]) {
                return Err(invalid_database());
            }
            match metadata.database_type.as_str() {
                "sing-geoip" => Schema::Sing,
                "Meta-geoip0" => Schema::Meta,
                // Go treats all other database types as GeoIP2 country maps,
                // including Country, City and compatible third-party files.
                _ => Schema::Country,
            }
        };
        let reader = Reader::from_source(bytes).map_err(|_| invalid_database())?;
        Ok(Self { reader, schema })
    }

    /// Compare the rule's tag with this IP's database entry. The rules layer
    /// lowercases tags, as Go does: only GeoIP2 country.iso_code is lowercased
    /// here. Meta/sing labels retain their stored case and may be arbitrary
    /// strings. registered_country is deliberately not a fallback.
    pub fn matches(&self, address: IpAddr, country: &str) -> io::Result<bool> {
        if country.is_empty() {
            return Ok(false);
        }
        let address = address.to_canonical();
        if address.is_ipv6() && self.reader.metadata().ip_version == 4 {
            return Ok(false);
        }
        let result = self.reader.lookup(address).map_err(|_| invalid_record())?;
        match self.schema {
            Schema::Country => {
                let record = result
                    .decode::<CountryRecord<'_>>()
                    .map_err(|_| invalid_record())?;
                let code =
                    record.and_then(|record| record.country.and_then(|entry| entry.iso_code));
                Ok(code.is_some_and(|code| {
                    !code.is_empty()
                        && code
                            .chars()
                            .flat_map(char::to_lowercase)
                            .eq(country.chars())
                }))
            }
            Schema::Sing => Ok(result
                .decode::<&str>()
                .map_err(|_| invalid_record())?
                .is_some_and(|code| !code.is_empty() && code == country)),
            Schema::Meta => Ok(result
                .decode::<MetaTags<'_>>()
                .map_err(|_| invalid_record())?
                .is_some_and(|record| record.tags[..record.length].contains(&country))),
        }
    }
}

#[derive(Deserialize)]
struct CountryRecord<'a> {
    #[serde(default, borrow)]
    country: Option<Country<'a>>,
}

#[derive(Deserialize)]
struct Country<'a> {
    #[serde(default, borrow)]
    iso_code: Option<&'a str>,
}

// A fixed stack array borrows tag text directly from the MMDB. An untrusted
// array length never reserves a Vec/String, and every element is validated
// even if an earlier label matches. The 256-label resource limit is explicit.
struct MetaTags<'a> {
    tags: [&'a str; MAX_META_TAGS],
    length: usize,
}

impl<'de> Deserialize<'de> for MetaTags<'de> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct TagsVisitor;
        impl<'de> Visitor<'de> for TagsVisitor {
            type Value = MetaTags<'de>;
            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("a GeoIP tag or at most 256 string tags")
            }
            fn visit_borrowed_str<E: de::Error>(self, value: &'de str) -> Result<Self::Value, E> {
                let mut tags = [""; MAX_META_TAGS];
                tags[0] = value;
                Ok(MetaTags { tags, length: 1 })
            }
            fn visit_seq<A: SeqAccess<'de>>(
                self,
                mut sequence: A,
            ) -> Result<Self::Value, A::Error> {
                if sequence
                    .size_hint()
                    .is_some_and(|size| size > MAX_META_TAGS)
                {
                    return Err(de::Error::custom("GeoIP tag count exceeds its bound"));
                }
                let mut tags = [""; MAX_META_TAGS];
                let mut length = 0;
                while let Some(tag) = sequence.next_element::<&str>()? {
                    if length == MAX_META_TAGS {
                        return Err(de::Error::custom("GeoIP tag count exceeds its bound"));
                    }
                    tags[length] = tag;
                    length += 1;
                }
                Ok(MetaTags { tags, length })
            }
        }
        deserializer.deserialize_any(TagsVisitor)
    }
}

fn read_limited(mut source: impl Read, limit: usize) -> io::Result<Vec<u8>> {
    let maximum = limit + 1;
    let mut bytes = Vec::new();
    let mut chunk = [0; READ_CHUNK];
    loop {
        let available = chunk.len().min(maximum - bytes.len());
        let count = match source.read(&mut chunk[..available]) {
            Ok(0) => return Ok(bytes),
            Ok(count) => count,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(file_error(error, "cannot read GeoIP database")),
        };
        let required = bytes.len() + count;
        if required > limit {
            return Err(too_large());
        }
        if required > bytes.capacity() {
            // Clamp geometric growth, rather than letting Vec double beyond
            // the maximum when a growing file reaches the final extra byte.
            let capacity = bytes
                .capacity()
                .max(READ_CHUNK)
                .saturating_mul(2)
                .min(maximum);
            bytes
                .try_reserve_exact(capacity.max(required) - bytes.len())
                .map_err(|_| {
                    io::Error::new(io::ErrorKind::OutOfMemory, "cannot allocate GeoIP database")
                })?;
        }
        bytes.extend_from_slice(&chunk[..count]);
    }
}

fn file_error(error: io::Error, message: &'static str) -> io::Error {
    io::Error::new(error.kind(), message)
}
fn too_large() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "GeoIP database exceeds 64 MiB")
}
fn invalid_database() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "invalid GeoIP database")
}
fn invalid_record() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "invalid GeoIP database record")
}

#[cfg(test)]
mod tests;
