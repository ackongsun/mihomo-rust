//! A bounded IPv4 Fake-IP pool shared by the DNS service and proxy routing.
//!
//! Persistence is an explicit synchronous snapshot operation. Its caller owns
//! scheduling and serializes flushes; allocating or looking up names performs
//! no filesystem work and starts no tasks or threads.

use std::collections::HashMap;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::net::{IpAddr, Ipv4Addr};
use std::num::NonZeroUsize;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};

use ipnet::Ipv4Net;
use lru::LruCache;

const MAX_ENTRIES: usize = 1000;
const MAX_HOST_BYTES: usize = 253;
const MAX_CACHE_BYTES: usize = 512 * 1024;
const MAGIC: &[u8; 8] = b"MHFAKEIP";
const VERSION: u8 = 1;

struct State {
    by_host: LruCache<Arc<str>, Ipv4Addr>,
    by_ip: HashMap<Ipv4Addr, Arc<str>>,
    cursor: u32,
    generation: u64,
    dirty: bool,
}

impl State {
    fn changed(&mut self) {
        self.generation = self.generation.wrapping_add(1);
        self.dirty = true;
    }
}

/// At most 1000 bidirectional mappings, also bounded by the IPv4 range size.
/// Domain bytes are shared by both indices; every host is at most 253 bytes.
pub struct FakeIpPool {
    range: Ipv4Net,
    first: u32,
    last: u32,
    state: Mutex<State>,
}

impl FakeIpPool {
    /// Follow Go's address order: reserve network..network+3 and the last
    /// address, allocate from network+4, and wrap before the last address.
    pub fn new(range: Ipv4Net) -> io::Result<Self> {
        let range = range.trunc();
        let first = u32::from(range.network())
            .checked_add(4)
            .ok_or_else(invalid_range)?;
        let last = u32::from(range.broadcast());
        if first >= last {
            return Err(invalid_range());
        }
        let capacity = NonZeroUsize::new((last - first).min(MAX_ENTRIES as u32) as usize)
            .ok_or_else(invalid_range)?;
        Ok(Self {
            range,
            first,
            last,
            state: Mutex::new(State {
                by_host: LruCache::new(capacity),
                by_ip: HashMap::with_capacity(capacity.get()),
                cursor: first - 1,
                generation: 1,
                // An initial flush verifies persistence before listeners start,
                // even for a newly created or unchanged restored pool.
                dirty: true,
            }),
        })
    }

    /// Restore a versioned snapshot. A missing file starts an empty pool;
    /// malformed, oversized, incompatible and unreadable files remain errors.
    pub fn load(range: Ipv4Net, path: impl AsRef<Path>) -> io::Result<Self> {
        let pool = Self::new(range)?;
        let file = match File::open(path) {
            Ok(file) => file,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(pool),
            Err(error) => return Err(read_error(error)),
        };
        if file.metadata().map_err(read_error)?.len() > MAX_CACHE_BYTES as u64 {
            return Err(invalid_cache());
        }
        let mut bytes = Vec::new();
        file.take(MAX_CACHE_BYTES as u64 + 1)
            .read_to_end(&mut bytes)
            .map_err(read_error)?;
        if bytes.len() > MAX_CACHE_BYTES {
            return Err(invalid_cache());
        }
        pool.restore(&bytes)?;
        Ok(pool)
    }

    /// Allocate or refresh one canonical domain. No address is immediately
    /// reused when the capacity LRU evicts it; reuse follows the range cursor.
    pub fn allocate(&self, host: &str) -> io::Result<Ipv4Addr> {
        let host = normalized_host(host).ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidInput, "invalid Fake-IP hostname")
        })?;
        let mut state = self.state();
        if let Some(address) = state.by_host.get(host.as_str()).copied() {
            state.changed();
            return Ok(address);
        }
        let next = state.cursor + 1;
        let next = if next >= self.last { self.first } else { next };
        let address = Ipv4Addr::from(next);
        // Wrapping may replace a still-hot mapping. Both directions change
        // under the same lock, so a lookup cannot observe an obsolete alias.
        if let Some(previous) = state.by_ip.remove(&address) {
            state.by_host.pop(previous.as_ref());
        }
        let host: Arc<str> = host.into();
        if let Some((_, evicted)) = state.by_host.push(host.clone(), address) {
            state.by_ip.remove(&evicted);
        }
        state.by_ip.insert(address, host);
        state.cursor = next;
        state.changed();
        Ok(address)
    }

    /// Look up and refresh the same LRU used by forward allocation. The owned
    /// string handle remains valid if the mapping is subsequently evicted.
    pub fn reverse(&self, address: IpAddr) -> Option<Arc<str>> {
        let address = address.to_canonical();
        let IpAddr::V4(address) = address else {
            return None;
        };
        let mut state = self.state();
        let host = state.by_ip.get(&address)?.clone();
        state.by_host.promote(host.as_ref());
        state.changed();
        Some(host)
    }

    /// The entire configured CIDR is reserved, including gateway, first
    /// reserved slots and final address. Routing must reject a missing reverse
    /// mapping anywhere in this range, even when DIRECT mode is selected.
    pub fn contains_range(&self, address: IpAddr) -> bool {
        match address.to_canonical() {
            IpAddr::V4(address) => self.range.contains(&address),
            IpAddr::V6(_) => false,
        }
    }

    /// Test mapping existence without refreshing its recency.
    pub fn exists(&self, address: IpAddr) -> bool {
        match address.to_canonical() {
            IpAddr::V4(address) => self.state().by_ip.contains_key(&address),
            IpAddr::V6(_) => false,
        }
    }

    pub fn is_dirty(&self) -> bool {
        self.state().dirty
    }

    pub fn generation(&self) -> u64 {
        self.state().generation
    }

    /// The normalized address range shared by both lookup indices and cursor.
    pub fn range(&self) -> Ipv4Net {
        self.range
    }

    /// Save one bounded snapshot with same-directory atomic replacement.
    /// Flush calls must be serialized by the owning writer; allocations and
    /// lookups can continue during IO. A failed save leaves the pool dirty.
    /// Files are mode 0600 on Unix and synchronized before replacement.
    ///
    /// Version 1, all integers big endian: magic "MHFAKEIP" (8 bytes), version
    /// (u8), prefix length (u8), masked network (4), allocation cursor (4), entry
    /// count (u16), then MRU-to-LRU entries of IPv4 (4), hostname length (u16),
    /// and canonical hostname bytes. Extra bytes and duplicate entries fail.
    pub fn flush(&self, path: impl AsRef<Path>) -> io::Result<()> {
        let (generation, cursor, entries) = {
            let state = self.state();
            let entries: Vec<_> = state
                .by_host
                .iter()
                .map(|(host, address)| (host.clone(), *address))
                .collect();
            (state.generation, state.cursor, entries)
        };
        let mut bytes = Vec::with_capacity(20 + entries.len() * 32);
        bytes.extend_from_slice(MAGIC);
        bytes.extend_from_slice(&[VERSION, self.range.prefix_len()]);
        bytes.extend_from_slice(&self.range.network().octets());
        bytes.extend_from_slice(&cursor.to_be_bytes());
        bytes.extend_from_slice(&(entries.len() as u16).to_be_bytes());
        for (host, address) in entries {
            bytes.extend_from_slice(&address.octets());
            bytes.extend_from_slice(&(host.len() as u16).to_be_bytes());
            bytes.extend_from_slice(host.as_bytes());
        }
        // Entry and hostname limits imply a smaller bound; keep the format's
        // file limit explicit so future format changes cannot remove it.
        if bytes.len() > MAX_CACHE_BYTES {
            return Err(save_error(invalid_cache()));
        }
        atomic_replace(path.as_ref(), &bytes).map_err(save_error)?;
        self.mark_saved(generation);
        Ok(())
    }

    fn state(&self) -> MutexGuard<'_, State> {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn mark_saved(&self, generation: u64) {
        let mut state = self.state();
        if state.generation == generation {
            state.dirty = false;
        }
    }

    fn restore(&self, bytes: &[u8]) -> io::Result<()> {
        let mut input = Input(bytes);
        if input.take(8)? != MAGIC || input.byte()? != VERSION {
            return Err(invalid_cache());
        }
        let prefix = input.byte()?;
        let network = input.address()?;
        if prefix != self.range.prefix_len() || network != self.range.network() {
            return Err(invalid_cache());
        }
        let cursor = u32::from(input.address()?);
        let count = usize::from(input.short()?);
        let capacity = self.state().by_host.cap();
        if cursor < self.first - 1
            || cursor >= self.last
            || (count != 0 && cursor == self.first - 1)
            || count > capacity.get()
        {
            return Err(invalid_cache());
        }
        let mut hosts = HashMap::with_capacity(count);
        let mut addresses = HashMap::with_capacity(count);
        let mut entries = Vec::with_capacity(count);
        for _ in 0..count {
            let address = input.address()?;
            if u32::from(address) < self.first || u32::from(address) >= self.last {
                return Err(invalid_cache());
            }
            let length = usize::from(input.short()?);
            if length > MAX_HOST_BYTES {
                return Err(invalid_cache());
            }
            let host = std::str::from_utf8(input.take(length)?).map_err(|_| invalid_cache())?;
            let canonical = normalized_host(host).ok_or_else(invalid_cache)?;
            if canonical != host
                || hosts.insert(canonical.clone(), ()).is_some()
                || addresses.insert(address, ()).is_some()
            {
                return Err(invalid_cache());
            }
            entries.push((Arc::<str>::from(canonical), address));
        }
        if !input.0.is_empty() {
            return Err(invalid_cache());
        }
        let mut state = self.state();
        state.cursor = cursor;
        // Insertion promotes each entry; replay backwards to retain the saved
        // MRU-to-LRU order. The pool is unpublished until restore succeeds.
        for (host, address) in entries.into_iter().rev() {
            state.by_host.put(host.clone(), address);
            state.by_ip.insert(address, host);
        }
        Ok(())
    }
}

fn normalized_host(host: &str) -> Option<String> {
    let host = host.strip_suffix('.').unwrap_or(host);
    if host.is_empty() || host.len() > MAX_HOST_BYTES || !host.is_ascii() {
        return None;
    }
    if host.split('.').any(|label| {
        label.is_empty()
            || label.len() > 63
            || !label
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
    }) {
        return None;
    }
    Some(host.to_ascii_lowercase())
}

struct Input<'a>(&'a [u8]);

impl<'a> Input<'a> {
    fn take(&mut self, count: usize) -> io::Result<&'a [u8]> {
        let (value, remaining) = self.0.split_at_checked(count).ok_or_else(invalid_cache)?;
        self.0 = remaining;
        Ok(value)
    }

    fn byte(&mut self) -> io::Result<u8> {
        Ok(self.take(1)?[0])
    }

    fn short(&mut self) -> io::Result<u16> {
        let bytes = self.take(2)?;
        Ok(u16::from_be_bytes([bytes[0], bytes[1]]))
    }

    fn address(&mut self) -> io::Result<Ipv4Addr> {
        let bytes = self.take(4)?;
        Ok(Ipv4Addr::new(bytes[0], bytes[1], bytes[2], bytes[3]))
    }
}

fn atomic_replace(path: &Path, bytes: &[u8]) -> io::Result<()> {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let parent = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let mut temporary: Option<(PathBuf, File)> = None;
    for _ in 0..16 {
        let name = format!(
            ".mihomo-fake-ip-{}-{}.tmp",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        );
        let temporary_path = parent.join(name);
        let mut options = OpenOptions::new();
        options.create_new(true).write(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        match options.open(&temporary_path) {
            Ok(file) => {
                temporary = Some((temporary_path, file));
                break;
            }
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(error) => return Err(error),
        }
    }
    let (temporary_path, mut file) = temporary.ok_or_else(|| {
        io::Error::new(io::ErrorKind::AlreadyExists, "cannot create Fake-IP cache")
    })?;
    let result = (|| {
        file.write_all(bytes)?;
        file.sync_all()?;
        drop(file);
        fs::rename(&temporary_path, path)?;
        #[cfg(unix)]
        File::open(parent)?.sync_all()?;
        Ok(())
    })();
    // On failure, remove only the file this invocation created. After a
    // successful rename its temporary name no longer exists.
    let _ = fs::remove_file(temporary_path);
    result
}

fn invalid_range() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, "invalid Fake-IP range")
}

fn invalid_cache() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "invalid Fake-IP cache")
}

fn read_error(error: io::Error) -> io::Error {
    io::Error::new(error.kind(), "cannot read Fake-IP cache")
}

fn save_error(error: io::Error) -> io::Error {
    io::Error::new(error.kind(), "cannot save Fake-IP cache")
}

#[cfg(test)]
#[path = "fakeip_tests.rs"]
mod tests;
