//! Pin a runtime only for an admitted flow or DNS request, not for its listener.
use std::io;
use std::sync::Arc;

use mihomo_core::{RuntimeGenerations, RuntimeSnapshot};
use mihomo_dns::{DnsRuntime, DnsRuntimeSource};

#[derive(Clone)]
pub(crate) enum SnapshotSource {
    Fixed(Arc<RuntimeSnapshot>),
    Generations(RuntimeGenerations),
}

impl From<Arc<RuntimeSnapshot>> for SnapshotSource {
    fn from(snapshot: Arc<RuntimeSnapshot>) -> Self {
        Self::Fixed(snapshot)
    }
}

impl From<RuntimeGenerations> for SnapshotSource {
    fn from(generations: RuntimeGenerations) -> Self {
        Self::Generations(generations)
    }
}

impl SnapshotSource {
    pub(crate) fn pin(&self) -> io::Result<Arc<RuntimeSnapshot>> {
        match self {
            Self::Fixed(snapshot) => Ok(snapshot.clone()),
            Self::Generations(generations) => Ok(generations.pin()?.snapshot().clone()),
        }
    }
}

pub(crate) struct DnsLease {
    runtime: Arc<DnsRuntime>,
    // The raw DNS runtime's dialer is weak. Retain the snapshot explicitly
    // through response IO so retirement cannot close an in-flight resolver.
    _snapshot: Arc<RuntimeSnapshot>,
}

impl AsRef<DnsRuntime> for DnsLease {
    fn as_ref(&self) -> &DnsRuntime {
        &self.runtime
    }
}

impl DnsRuntimeSource for SnapshotSource {
    type Lease = DnsLease;

    fn pin(&self) -> io::Result<Self::Lease> {
        let snapshot = SnapshotSource::pin(self)?;
        let runtime = snapshot.dns_runtime()?.cloned().ok_or_else(|| {
            io::Error::new(io::ErrorKind::NotConnected, "DNS runtime is unavailable")
        })?;
        Ok(DnsLease {
            runtime,
            _snapshot: snapshot,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use mihomo_config::parse_config_str;

    #[tokio::test]
    async fn dns_request_lease_retains_old_snapshot_but_the_listener_does_not() {
        let config = parse_config_str("profile: {store-selected: false}\ndns: {enable: true, enhanced-mode: fake-ip, use-hosts: false, use-system-hosts: false, nameserver: ['127.0.0.1:9']}").unwrap();
        let generations = RuntimeGenerations::from_config(&config).unwrap();
        let old = generations.pin().unwrap();
        old.snapshot()
            .initialize_dns_with_router(std::path::Path::new("."))
            .unwrap();
        let weak = Arc::downgrade(old.snapshot());
        let source = SnapshotSource::from(generations.clone());
        let lease = DnsRuntimeSource::pin(&source).unwrap();
        let candidate = generations.compile_candidate(&config).unwrap();
        candidate
            .snapshot()
            .initialize_dns_with_router_from(old.snapshot(), std::path::Path::new("."))
            .unwrap();
        drop(generations.try_commit(&old, candidate).unwrap());
        drop(old);
        assert!(weak.upgrade().is_some());
        lease.as_ref().shutdown().await;
        drop(lease);
        assert!(weak.upgrade().is_none());
        generations
            .pin()
            .unwrap()
            .snapshot()
            .shutdown_resolver()
            .await;
    }

    #[test]
    fn missing_dns_rejects_the_request_without_retaining_or_replacing_a_snapshot() {
        let config = parse_config_str("profile: {store-selected: false}").unwrap();
        let generations = RuntimeGenerations::from_config(&config).unwrap();
        let current = generations.pin().unwrap();
        let count = Arc::strong_count(current.snapshot());
        let source = SnapshotSource::from(generations);
        assert_eq!(
            DnsRuntimeSource::pin(&source).err().unwrap().kind(),
            io::ErrorKind::NotConnected
        );
        assert_eq!(Arc::strong_count(current.snapshot()), count);
    }
}
