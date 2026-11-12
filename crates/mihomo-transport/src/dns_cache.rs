//! Role-owned LRU DNS messages with a runtime-wide retained-storage budget.

use std::fmt;
use std::io;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use hickory_resolver::proto::op::{Message, ResponseCode};
use hickory_resolver::proto::rr::{Record, RecordType};
use lru::LruCache;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tokio::time::Instant;

use crate::dns_exchange::{decode_message, MAX_DNS_MESSAGE_BYTES};

pub(crate) const MAX_CACHE_BYTES: usize = 8 * 1024 * 1024;
const MAX_ENTRIES: usize = 65536;
const BASE_BYTES: usize = 1024;
// Conservative node, Arc headers, allocator/alignment and LRU link allowance.
const ENTRY_BYTES: usize = 256;
const INDEX_BUCKET_BYTES: usize = 64;

pub struct DnsCacheBudget {
    bytes: Arc<Semaphore>,
}
impl Default for DnsCacheBudget {
    fn default() -> Self {
        Self::new()
    }
}
impl DnsCacheBudget {
    pub fn new() -> Self {
        Self {
            bytes: Arc::new(Semaphore::new(MAX_CACHE_BYTES)),
        }
    }
    fn reserve(&self, bytes: usize) -> Option<OwnedSemaphorePermit> {
        self.bytes
            .clone()
            .try_acquire_many_owned(u32::try_from(bytes).ok()?)
            .ok()
    }
    #[cfg(test)]
    fn available(&self) -> usize {
        self.bytes.available_permits()
    }
}

#[derive(Clone)]
pub struct DnsCacheOptions {
    pub capacity: usize,
    pub budget: Arc<DnsCacheBudget>,
}

#[derive(Clone, PartialEq, Eq, Hash)]
pub(crate) struct CacheKey {
    generation: u64,
    query: Arc<[u8]>,
}
impl fmt::Debug for CacheKey {
    fn fmt(&self, output: &mut fmt::Formatter<'_>) -> fmt::Result {
        output
            .debug_struct("CacheKey")
            .field("generation", &self.generation)
            .field("bytes", &self.query.len())
            .finish_non_exhaustive()
    }
}
impl CacheKey {
    pub(crate) fn new(request: &Message, generation: u64) -> io::Result<Option<Self>> {
        if request.signature.is_some()
            || !request.answers.is_empty()
            || !request.authorities.is_empty()
            || !request.additionals.is_empty()
            || request.queries.first().is_some_and(|query| {
                query.query_type() == RecordType::TXT
                    && query.name().to_ascii().starts_with("_acme-challenge.")
            })
        {
            return Ok(None);
        }
        let mut query = request.to_vec().map_err(|_| invalid())?;
        if query.len() < 12 || query.len() > MAX_DNS_MESSAGE_BYTES {
            return Err(invalid());
        }
        query[..2].fill(0);
        Ok(Some(Self {
            generation,
            query: query.into(),
        }))
    }
}

struct Stored {
    key: CacheKey,
    wire: Box<[u8]>,
    expires: Instant,
    _permit: OwnedSemaphorePermit,
}
struct Entry {
    value: Arc<Stored>,
    refreshing: bool,
}
struct Inner {
    entries: LruCache<CacheKey, Entry>,
    index_bytes: usize,
    index_permit: Option<OwnedSemaphorePermit>,
    closed: bool,
}
pub(crate) struct DnsCache {
    capacity: usize,
    budget: Arc<DnsCacheBudget>,
    _base: OwnedSemaphorePermit,
    inner: Mutex<Inner>,
}
pub(crate) struct CacheHit {
    pub message: Message,
    pub stale: bool,
    pub refresh: Option<RefreshGuard>,
}
pub(crate) struct RefreshGuard {
    cache: Arc<DnsCache>,
    value: Arc<Stored>,
}
impl Drop for RefreshGuard {
    fn drop(&mut self) {
        let mut inner = self
            .cache
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(entry) = inner.entries.peek_mut(&self.value.key) {
            if Arc::ptr_eq(&entry.value, &self.value) {
                entry.refreshing = false;
            }
        }
    }
}
impl DnsCache {
    pub(crate) fn new(capacity: usize, budget: Arc<DnsCacheBudget>) -> io::Result<Arc<Self>> {
        if capacity == 0 || capacity > MAX_ENTRIES {
            return Err(invalid());
        }
        let base = budget.reserve(BASE_BYTES).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::WouldBlock,
                "DNS cache storage budget exhausted",
            )
        })?;
        Ok(Arc::new(Self {
            capacity,
            budget,
            _base: base,
            inner: Mutex::new(Inner {
                // Allocate on demand. A configured count never preallocates a map.
                entries: LruCache::unbounded(),
                index_bytes: 0,
                index_permit: None,
                closed: false,
            }),
        }))
    }

    pub(crate) fn lookup(self: &Arc<Self>, key: &CacheKey, request: &Message) -> Option<CacheHit> {
        let now = Instant::now();
        let (stored, stale, refresh) = {
            let mut inner = self
                .inner
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if inner.closed {
                return None;
            }
            let entry = inner.entries.get_mut(key)?;
            let stale = now >= entry.value.expires;
            let refresh = if stale && !entry.refreshing {
                entry.refreshing = true;
                Some(RefreshGuard {
                    cache: self.clone(),
                    value: entry.value.clone(),
                })
            } else {
                None
            };
            (entry.value.clone(), stale, refresh)
        };
        let mut message = decode_message(&stored.wire).ok()?;
        let remaining = stored
            .expires
            .saturating_duration_since(now)
            .as_secs()
            .min(u32::MAX as u64) as u32;
        for section in [
            &mut message.answers,
            &mut message.authorities,
            &mut message.additionals,
        ] {
            age_section(section, remaining, stale);
        }
        message.metadata.id = request.id;
        message.queries = request.queries.clone();
        Some(CacheHit {
            message,
            stale,
            refresh,
        })
    }

    pub(crate) fn insert(&self, key: CacheKey, response: &Message) {
        if !matches!(
            response.response_code,
            ResponseCode::NoError | ResponseCode::NXDomain
        ) || response.signature.is_some()
            || response.truncation
        {
            return;
        }
        let ttl = response
            .answers
            .iter()
            .chain(&response.authorities)
            .chain(&response.additionals)
            .map(|record| record.ttl)
            .min()
            .unwrap_or(0);
        if ttl == 0 {
            return;
        }
        let Some(expires) = Instant::now().checked_add(Duration::from_secs(u64::from(ttl))) else {
            return;
        };
        let mut response = response.clone();
        response.edns = None;
        let Ok(wire) = response.to_vec() else {
            return;
        };
        if wire.len() > MAX_DNS_MESSAGE_BYTES {
            return;
        }
        let bytes = ENTRY_BYTES + key.query.len() + wire.len();
        let mut inner = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if inner.closed {
            return;
        }
        loop {
            let new_len = inner.entries.len() + usize::from(!inner.entries.contains(&key));
            let index_bytes =
                (new_len.min(self.capacity).max(1) * 2).next_power_of_two() * INDEX_BUCKET_BYTES;
            if index_bytes <= inner.index_bytes {
                break;
            }
            // Charge the high-water map allocation until clear/drop, even after
            // eviction. Bucket slack and rehash sizing are conservatively bounded.
            if let Some(permit) = self.budget.reserve(index_bytes - inner.index_bytes) {
                match &mut inner.index_permit {
                    Some(current) => current.merge(permit),
                    None => inner.index_permit = Some(permit),
                }
                inner.index_bytes = index_bytes;
                break;
            }
            // Replacing an old key can fit the existing map even when growing
            // it cannot. Byte pressure must not permanently freeze out new keys.
            if inner.entries.pop_lru().is_none() {
                return;
            }
        }
        if !inner.entries.contains(&key) && inner.entries.len() == self.capacity {
            inner.entries.pop_lru();
        }
        let permit = loop {
            if let Some(permit) = self.budget.reserve(bytes) {
                break permit;
            }
            if inner.entries.pop_lru().is_none() {
                return;
            }
        };
        inner.entries.put(
            key.clone(),
            Entry {
                value: Arc::new(Stored {
                    key,
                    wire: wire.into_boxed_slice(),
                    expires,
                    _permit: permit,
                }),
                refreshing: false,
            },
        );
    }

    pub(crate) fn clear(&self) {
        let mut inner = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        inner.closed = true;
        inner.entries = LruCache::unbounded();
        inner.index_permit = None;
        inner.index_bytes = 0;
    }
}

fn age_section(records: &mut [Record], remaining: u32, stale: bool) {
    let minimum = records.iter().map(|record| record.ttl).min().unwrap_or(0);
    let delta = minimum.saturating_sub(remaining);
    for record in records {
        record.ttl = if stale {
            1
        } else {
            record.ttl.saturating_sub(delta).max(1).min(record.ttl)
        };
    }
}
fn invalid() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidInput,
        "DNS cache configuration or query exceeds its bounds",
    )
}

#[cfg(test)]
#[path = "dns_cache_tests.rs"]
mod tests;
