//! Local Go GeoSite.dat reader and bounded default-succinct-compatible matchers.
//!
//! Only requested selectors are retained. Regexes use the common Go/Rust
//! syntax subset documented by the validator; unsupported syntax is an error.
use std::collections::BTreeMap;
use std::fmt;
use std::fs::File;
use std::io::{self, Read};
use std::mem::size_of;
use std::path::Path;

use prost::encoding::{decode_key, decode_varint, skip_field, DecodeContext, WireType};
use prost::Message;
use regexp::BoundedRegex;

mod regexp;
#[cfg(test)]
mod tests;

const MAX_SELECTORS: usize = 64;
const MAX_SELECTOR_BYTES: usize = 1024;
const MAX_LABEL_BYTES: usize = 256;
const MAX_ATTRIBUTES: usize = 16;
const MAX_DOMAIN_BYTES: usize = 8192;
const MAX_PATTERN_BYTES: usize = 4096;
const MAX_RECORDS: usize = 262_144;
const MAX_STRING_BYTES: usize = 8 * 1024 * 1024;
const MAX_RETAINED_BYTES: usize = 32 * 1024 * 1024;
const MAX_PLAIN_PER_SELECTOR: usize = 1024;
const MAX_REGEXES: usize = 64;
const REGEX_NFA_BYTES: usize = 256 * 1024;
const REGEX_CACHE_BYTES: usize = 64 * 1024;
const REGEX_RETAINED_BYTES: usize = REGEX_NFA_BYTES + REGEX_CACHE_BYTES + 16 * 1024;

/// An immutable catalog keyed by the exact selectors supplied at initialization.
pub struct GeoSiteCatalog {
    selectors: BTreeMap<String, Selection>,
    memory: usize,
}
impl fmt::Debug for GeoSiteCatalog {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("GeoSiteCatalog")
            .finish_non_exhaustive()
    }
}
struct Selection {
    category: String,
    attributes: Vec<String>,
    negate: bool,
    found: bool,
    matcher: Matcher,
}
#[derive(Default)]
struct Matcher {
    full: Vec<String>,
    suffix: Vec<String>,
    wildcard: Vec<String>,
    plain: Vec<String>,
    regex: Vec<BoundedRegex>,
}
#[derive(Default)]
struct Budget {
    memory: usize,
    strings: usize,
    records: usize,
    regexes: usize,
}
impl Budget {
    fn retain(&mut self, memory: usize, strings: usize) -> io::Result<()> {
        self.memory = self.memory.checked_add(memory).ok_or_else(limit)?;
        self.strings = self.strings.checked_add(strings).ok_or_else(limit)?;
        if self.memory > MAX_RETAINED_BYTES || self.strings > MAX_STRING_BYTES {
            return Err(limit());
        }
        Ok(())
    }
}

/// Check selector syntax and resource limits without accessing a database.
pub fn validate_selector(selector: &str) -> io::Result<()> {
    parse_selector(selector).map(|_| ())
}
fn parse_selector(raw: &str) -> io::Result<Selection> {
    if raw.len() > MAX_SELECTOR_BYTES {
        return Err(limit());
    }
    let (negate, text) = raw.strip_prefix('!').map_or((false, raw), |s| (true, s));
    let mut parts = text.split('@');
    let category = lower(parts.next().unwrap_or_default().trim());
    if category.is_empty() || category.len() > MAX_LABEL_BYTES {
        return Err(invalid_selector());
    }
    let mut attributes = Vec::new();
    for part in parts {
        let attribute = lower(part.trim());
        if attribute.is_empty() {
            continue;
        }
        if attribute.len() > MAX_LABEL_BYTES || attributes.len() == MAX_ATTRIBUTES {
            return Err(limit());
        }
        attributes.push(attribute);
    }
    Ok(Selection {
        category,
        attributes,
        negate,
        found: false,
        matcher: Matcher::default(),
    })
}

impl GeoSiteCatalog {
    pub fn load(path: impl AsRef<Path>, selectors: &[String]) -> io::Result<Self> {
        // Validate selectors before doing any file IO, including the empty case.
        let catalog = Self::prepare(selectors)?;
        if selectors.is_empty() {
            return Ok(catalog);
        }
        let mut file =
            File::open(path).map_err(|e| file_error(e, "cannot open GeoSite database"))?;
        if file
            .metadata()
            .map_err(|e| file_error(e, "cannot inspect GeoSite database"))?
            .len()
            > super::MAX_DATABASE_BYTES as u64
        {
            return Err(limit());
        }
        let mut bytes = Vec::new();
        let mut chunk = [0; 16 * 1024];
        loop {
            let available = chunk.len().min(super::MAX_DATABASE_BYTES + 1 - bytes.len());
            let count = match file.read(&mut chunk[..available]) {
                Ok(0) => break,
                Ok(count) => count,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(file_error(e, "cannot read GeoSite database")),
            };
            if bytes.len() + count > super::MAX_DATABASE_BYTES {
                return Err(limit());
            }
            if bytes.len() + count > bytes.capacity() {
                let capacity = bytes
                    .capacity()
                    .max(chunk.len())
                    .saturating_mul(2)
                    .min(super::MAX_DATABASE_BYTES);
                bytes
                    .try_reserve_exact(capacity - bytes.len())
                    .map_err(|_| limit())?;
            }
            bytes.extend_from_slice(&chunk[..count]);
        }
        catalog.decode(&bytes)
    }

    pub fn from_bytes(bytes: &[u8], selectors: &[String]) -> io::Result<Self> {
        let catalog = Self::prepare(selectors)?;
        if selectors.is_empty() {
            return Ok(catalog);
        }
        catalog.decode(bytes)
    }

    fn prepare(selectors: &[String]) -> io::Result<Self> {
        if selectors.len() > MAX_SELECTORS {
            return Err(limit());
        }
        let mut entries = BTreeMap::new();
        let mut memory = 0;
        for raw in selectors {
            if !entries.contains_key(raw) {
                let selection = parse_selector(raw)?;
                // B-tree nodes, String/Vec headers and spare capacities are
                // conservatively charged, not just the source text bytes.
                memory += 2048
                    + raw.len() * 2
                    + selection.category.len() * 2
                    + selection
                        .attributes
                        .iter()
                        .map(|s| 64 + s.len() * 2)
                        .sum::<usize>();
                entries.insert(raw.clone(), selection);
            }
        }
        Ok(Self {
            selectors: entries,
            memory,
        })
    }

    fn decode(mut self, mut bytes: &[u8]) -> io::Result<Self> {
        if bytes.len() > super::MAX_DATABASE_BYTES {
            return Err(limit());
        }
        let mut budget = Budget {
            memory: self.memory,
            ..Budget::default()
        };
        while !bytes.is_empty() {
            let (tag, wire) = key(&mut bytes)?;
            if tag == 1 {
                let site = delimited(&mut bytes, wire)?;
                self.site(site, &mut budget)?;
            } else {
                skip(&mut bytes, tag, wire)?;
            }
        }
        if self.selectors.values().any(|selection| !selection.found) {
            return Err(error("GeoSite category is missing"));
        }
        for selection in self.selectors.values_mut() {
            selection.matcher.full.sort_unstable();
            selection.matcher.full.dedup();
            selection.matcher.suffix.sort_unstable();
            selection.matcher.suffix.dedup();
        }
        self.memory = budget.memory;
        Ok(self)
    }

    fn site(&mut self, site: &[u8], budget: &mut Budget) -> io::Result<()> {
        // First pass borrows framing only: country_code may follow domain.
        let mut cursor = site;
        let mut name = "";
        while !cursor.is_empty() {
            let (tag, wire) = key(&mut cursor)?;
            if tag == 1 {
                let text = delimited(&mut cursor, wire)?;
                if text.len() > MAX_LABEL_BYTES {
                    return Err(limit());
                }
                name = std::str::from_utf8(text).map_err(|_| invalid())?;
            } else if tag == 2 {
                delimited(&mut cursor, wire)?;
            } else {
                skip(&mut cursor, tag, wire)?;
            }
        }
        if !self
            .selectors
            .values()
            .any(|s| !s.found && equal_fold(name, &s.category))
        {
            return Ok(());
        }
        cursor = site;
        while !cursor.is_empty() {
            let (tag, wire) = key(&mut cursor)?;
            if tag != 2 {
                skip(&mut cursor, tag, wire)?;
                continue;
            }
            let record = delimited(&mut cursor, wire)?;
            preflight_domain(record)?;
            let record = Domain::decode(record).map_err(|_| invalid())?;
            if !(0..=3).contains(&record.kind) {
                return Err(error("unsupported GeoSite domain type"));
            }
            for selection in self
                .selectors
                .values_mut()
                .filter(|s| !s.found && equal_fold(name, &s.category))
            {
                if selection.attributes.iter().all(|requested| {
                    record
                        .attributes
                        .iter()
                        .any(|attr| equal_fold(&attr.key, requested))
                }) {
                    selection.matcher.add(&record, budget)?;
                }
            }
        }
        for selection in self
            .selectors
            .values_mut()
            .filter(|s| equal_fold(name, &s.category))
        {
            selection.found = true;
        }
        Ok(())
    }

    pub fn matches(&self, selector: &str, host: &str) -> io::Result<bool> {
        let selection = self
            .selectors
            .get(selector)
            .ok_or_else(|| error("GeoSite selector was not compiled"))?;
        if host.is_empty() {
            return Ok(false);
        }
        Ok(selection.matcher.matches(host) != selection.negate)
    }

    /// Conservative retained-memory accounting, including vector capacity,
    /// indexes, allocation overhead and explicit regex NFA/cache allowances.
    pub fn memory_bytes(&self) -> usize {
        self.memory
    }
}

impl Matcher {
    fn add(&mut self, record: &Domain, budget: &mut Budget) -> io::Result<()> {
        if budget.records == MAX_RECORDS {
            return Err(limit());
        }
        budget.records += 1;
        // Vec geometric spare capacity is covered by doubling element charges.
        budget.retain(
            128 + 2 * size_of::<String>() + record.value.len() * 2,
            record.value.len(),
        )?;
        match record.kind {
            0 => {
                if self.plain.len() == MAX_PLAIN_PER_SELECTOR {
                    return Err(limit());
                }
                self.plain.push(record.value.clone());
            }
            1 => {
                if budget.regexes == MAX_REGEXES {
                    return Err(limit());
                }
                budget.regexes += 1;
                budget.retain(REGEX_RETAINED_BYTES, 0)?;
                self.regex.push(regexp::compile(&record.value)?);
            }
            2 | 3 => {
                let pattern = if record.kind == 2 {
                    format!("+.{}", record.value)
                } else {
                    record.value.clone()
                };
                validate_domain(&pattern)?;
                let pattern = lower(&pattern);
                if let Some(suffix) = pattern.strip_prefix("+.") {
                    if suffix.contains('*') {
                        self.wildcard.push(pattern);
                    } else {
                        self.full.push(suffix.to_owned());
                        self.suffix.push(suffix.to_owned());
                        budget.retain(
                            128 + 2 * size_of::<String>() + suffix.len() * 2,
                            suffix.len(),
                        )?;
                    }
                } else if pattern.starts_with('.') || pattern.contains('*') {
                    self.wildcard.push(pattern);
                } else {
                    self.full.push(pattern);
                }
            }
            _ => return Err(error("unsupported GeoSite domain type")),
        }
        Ok(())
    }
    fn matches(&self, host: &str) -> bool {
        if self.plain.iter().any(|pattern| host.contains(pattern))
            || self.regex.iter().any(|pattern| pattern.is_match(host))
        {
            return true;
        }
        if self.full.is_empty() && self.suffix.is_empty() && self.wildcard.is_empty() {
            return false;
        }
        if self
            .full
            .binary_search_by(|s| compare_lower_host(s, host))
            .is_ok()
        {
            return true;
        }
        for (position, _) in host.match_indices('.') {
            // DomainSet only evaluates its terminal '+' marker while there
            // is input left. A bare leading separator is insufficient.
            if position > 0
                && self
                    .suffix
                    .binary_search_by(|s| compare_lower_host(s, &host[position + 1..]))
                    .is_ok()
            {
                return true;
            }
        }
        self.wildcard
            .iter()
            .any(|pattern| wildcard_match(pattern, host))
    }
}

fn validate_domain(pattern: &str) -> io::Result<()> {
    if pattern.is_empty()
        || pattern.ends_with('.')
        || pattern.starts_with(char::is_whitespace)
        || pattern.ends_with(char::is_whitespace)
    {
        return Err(invalid());
    }
    let mut parts = pattern.split('.');
    let first = parts.next().unwrap_or_default();
    let multiple = pattern.contains('.');
    for (index, part) in std::iter::once(first).chain(parts).enumerate() {
        if part.len() > MAX_LABEL_BYTES
            || (part.is_empty() && (index != 0 || !multiple))
            || (part.contains('+') && !(part == "+" && index == 0 && multiple))
            || (part.contains('*') && part != "*")
        {
            return Err(invalid());
        }
    }
    Ok(())
}
fn wildcard_match(pattern: &str, host: &str) -> bool {
    let (pattern, suffix, apex) = if let Some(rest) = pattern.strip_prefix("+.") {
        (rest, true, true)
    } else if let Some(rest) = pattern.strip_prefix('.') {
        (rest, true, false)
    } else {
        (pattern, false, false)
    };
    let mut host_parts = host.rsplit('.');
    for expected in pattern.rsplit('.') {
        let Some(actual) = host_parts.next() else {
            return false;
        };
        if expected == "*" {
            // '*' is also evaluated inside the input loop, so the leftmost
            // empty label cannot match it. Interior empty labels may match.
            if actual.is_empty() && host_parts.clone().next().is_none() {
                return false;
            }
        } else if !compare_lower_host(expected, actual).is_eq() {
            return false;
        }
    }
    match host_parts.next() {
        None => !suffix || apex,
        Some(label) => suffix && (!label.is_empty() || host_parts.next().is_some()),
    }
}

// Go strings.ToLower applies one scalar mapping (not expanding case mappings).
fn simple_lower(character: char) -> char {
    character.to_lowercase().next().unwrap_or(character)
}
fn lower(text: &str) -> String {
    text.chars().map(simple_lower).collect()
}
// UTF-8 lexical order equals scalar order. Compare already-normalized stored
// patterns with the host's lazy simple-lower iterator, without allocating a
// normalized host on each DNS query or routing lookup.
fn compare_lower_host(pattern: &str, host: &str) -> std::cmp::Ordering {
    pattern.chars().cmp(host.chars().map(simple_lower))
}
fn equal_fold(left: &str, right: &str) -> bool {
    use regex_syntax::hir::{ClassUnicode, ClassUnicodeRange};
    let mut right = right.chars();
    for left in left.chars() {
        let Some(right) = right.next() else {
            return false;
        };
        if left == right
            || (left.is_ascii() && right.is_ascii() && left.eq_ignore_ascii_case(&right))
        {
            continue;
        }
        // Reuse the ecosystem's Unicode simple-fold table, including cycles
        // such as sigma and micro sign, without expanding multi-scalar folds.
        let mut folded = ClassUnicode::new([ClassUnicodeRange::new(left, left)]);
        if folded.try_case_fold_simple().is_err()
            || !folded
                .ranges()
                .iter()
                .any(|range| range.start() <= right && right <= range.end())
        {
            return false;
        }
    }
    right.next().is_none()
}

fn preflight_domain(mut bytes: &[u8]) -> io::Result<()> {
    if bytes.len() > MAX_DOMAIN_BYTES {
        return Err(limit());
    }
    let mut attributes = 0;
    while !bytes.is_empty() {
        let (tag, wire) = key(&mut bytes)?;
        match tag {
            2 => {
                if delimited(&mut bytes, wire)?.len() > MAX_PATTERN_BYTES {
                    return Err(limit());
                }
            }
            3 => {
                attributes += 1;
                if attributes > MAX_ATTRIBUTES {
                    return Err(limit());
                }
                let mut attr = delimited(&mut bytes, wire)?;
                if attr.len() > MAX_SELECTOR_BYTES {
                    return Err(limit());
                }
                while !attr.is_empty() {
                    let (tag, wire) = key(&mut attr)?;
                    if tag == 1 {
                        if delimited(&mut attr, wire)?.len() > MAX_LABEL_BYTES {
                            return Err(limit());
                        }
                    } else {
                        skip(&mut attr, tag, wire)?;
                    }
                }
            }
            _ => skip(&mut bytes, tag, wire)?,
        }
    }
    Ok(())
}
fn key(bytes: &mut &[u8]) -> io::Result<(u32, WireType)> {
    decode_key(bytes).map_err(|_| invalid())
}
fn delimited<'a>(bytes: &mut &'a [u8], wire: WireType) -> io::Result<&'a [u8]> {
    if wire != WireType::LengthDelimited {
        return Err(invalid());
    }
    let length = decode_varint(bytes).map_err(|_| invalid())?;
    if length > bytes.len() as u64 {
        return Err(invalid());
    }
    let (field, rest) = bytes.split_at(length as usize);
    *bytes = rest;
    Ok(field)
}
fn skip(bytes: &mut &[u8], tag: u32, wire: WireType) -> io::Result<()> {
    skip_field(wire, tag, bytes, DecodeContext::default()).map_err(|_| invalid())
}
fn error(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}
fn invalid() -> io::Error {
    error("invalid GeoSite database")
}
fn invalid_selector() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, "invalid GeoSite selector")
}
fn limit() -> io::Error {
    error("GeoSite resource limit exceeded")
}
fn file_error(source: io::Error, message: &'static str) -> io::Error {
    io::Error::new(source.kind(), message)
}

#[derive(Clone, PartialEq, Message)]
struct Domain {
    #[prost(int32, tag = "1")]
    kind: i32,
    #[prost(string, tag = "2")]
    value: String,
    #[prost(message, repeated, tag = "3")]
    attributes: Vec<Attribute>,
}
#[derive(Clone, PartialEq, Message)]
struct Attribute {
    #[prost(string, tag = "1")]
    key: String,
    #[prost(oneof = "attribute::Value", tags = "2, 3")]
    value: Option<attribute::Value>,
}
mod attribute {
    #[derive(Clone, PartialEq, prost::Oneof)]
    pub enum Value {
        #[prost(bool, tag = "2")]
        Bool(bool),
        #[prost(int64, tag = "3")]
        Int(i64),
    }
}
