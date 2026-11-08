//! Bounded, non-persistent real-IP names learned from client-facing DNS answers.
use std::net::IpAddr;
use std::num::NonZeroUsize;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use hickory_resolver::proto::op::Message;
use hickory_resolver::proto::rr::{DNSClass, RecordType};
use lru::LruCache;
use tokio::time::Instant;

const MAX_ENTRIES: usize = 4096;
const MAX_HOST_BYTES: usize = 253;

struct Entry {
    host: Arc<str>,
    expires: Instant,
}

pub(crate) struct RedirHostCache {
    entries: Mutex<LruCache<IpAddr, Entry>>,
}

impl RedirHostCache {
    pub(crate) fn new() -> Self {
        Self {
            entries: Mutex::new(LruCache::new(
                NonZeroUsize::new(MAX_ENTRIES).expect("positive mapping capacity"),
            )),
        }
    }

    /// Map answer-section addresses to the original question, including CNAME
    /// aliases. Hosts responses bypass Go's upstream global-unicast filter;
    /// their existing ten-second TTL is retained. This never observes internal
    /// address-resolver/bootstrap queries.
    pub(crate) fn observe(&self, request: &Message, response: &Message, hosts: bool) {
        let [query] = request.queries.as_slice() else {
            return;
        };
        if query.query_class() != DNSClass::IN
            || !matches!(
                query.query_type(),
                RecordType::A | RecordType::AAAA | RecordType::CNAME
            )
        {
            return;
        }
        let presentation = query.name().to_ascii();
        let host = presentation.trim_end_matches('.');
        if host.is_empty()
            || host.len() > MAX_HOST_BYTES
            || !host.is_ascii()
            || host.bytes().any(|byte| byte.is_ascii_control())
        {
            return;
        }
        let host: Arc<str> = Arc::from(host);
        let now = Instant::now();
        let mut entries = self
            .entries
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        for answer in &response.answers {
            let Some(ip) = answer.data.ip_addr() else {
                continue;
            };
            if !hosts && !global_unicast(ip) {
                continue;
            }
            entries.put(
                ip.to_canonical(),
                Entry {
                    host: host.clone(),
                    // Honor record TTL for freshness; lookup touches LRU only.
                    expires: now + Duration::from_secs(u64::from(answer.ttl.max(1))),
                },
            );
        }
    }

    pub(crate) fn get(&self, ip: IpAddr) -> Option<String> {
        let ip = ip.to_canonical();
        let mut entries = self
            .entries
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        match entries.get(&ip) {
            Some(entry) if entry.expires > Instant::now() => Some(entry.host.to_string()),
            Some(_) => {
                entries.pop(&ip);
                None
            }
            None => None,
        }
    }
}

// Match netip.IsGlobalUnicast rather than Rust's narrower global-address test:
// private, documentation and benchmark unicast addresses remain eligible.
fn global_unicast(ip: IpAddr) -> bool {
    let ip = ip.to_canonical();
    !ip.is_unspecified()
        && !ip.is_loopback()
        && !ip.is_multicast()
        && match ip {
            IpAddr::V4(ip) => !ip.is_link_local() && !ip.is_broadcast(),
            IpAddr::V6(ip) => !ip.is_unicast_link_local(),
        }
}

#[cfg(test)]
mod tests {
    include!("redir_host_tests.rs");
}
