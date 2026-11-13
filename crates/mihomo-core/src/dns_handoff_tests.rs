use super::*;
use crate::RuntimeGenerations;
use mihomo_common::Network;
use mihomo_config::{parse_config_str, Config};

fn config(mode: Option<&str>, range: &str, rules: &str) -> Config {
    let dns = match mode {
        Some(mode) => format!("dns: {{enable: true, enhanced-mode: {mode}, fake-ip-range: '{range}', nameserver: ['127.0.0.1:9'], use-hosts: false, use-system-hosts: false}}"),
        None => "dns: {enable: false}".into(),
    };
    parse_config_str(&format!(
        "{dns}\nprofile: {{store-fake-ip: false, store-selected: false}}\nrules: {rules}"
    ))
    .unwrap()
}

fn fake_config(rules: &str) -> Config {
    config(Some("fake-ip"), "198.18.0.0/24", rules)
}

#[tokio::test]
async fn candidate_keeps_live_fake_destinations_and_post_prepare_allocations_across_publication() {
    let runtime = RuntimeGenerations::from_config(&fake_config("['MATCH,DIRECT']")).unwrap();
    let previous = runtime.pin().unwrap();
    previous
        .snapshot()
        .initialize_dns_with_router(Path::new("."))
        .unwrap();
    let old_dns = previous.snapshot().dns_runtime().unwrap().unwrap();
    let old_pool = old_dns.pool().unwrap();
    let first = old_pool.allocate("retained.test").unwrap();
    let candidate = runtime
        .compile_candidate(&fake_config(
            "['DOMAIN,retained.test,REJECT', 'MATCH,DIRECT']",
        ))
        .unwrap();
    candidate
        .snapshot()
        .initialize_dns_with_router_from(previous.snapshot(), Path::new("."))
        .unwrap();
    let new_dns = candidate.snapshot().dns_runtime().unwrap().unwrap();
    assert!(Arc::ptr_eq(old_pool, new_dns.pool().unwrap()));
    let late = old_pool.allocate("late.test").unwrap();
    drop(runtime.try_commit(&previous, candidate.clone()).unwrap());
    let next = new_dns.pool().unwrap().allocate("next.test").unwrap();
    assert_eq!(
        previous
            .snapshot()
            .initialize_dns_with_router_from(candidate.snapshot(), Path::new("."))
            .unwrap_err()
            .kind(),
        io::ErrorKind::InvalidInput
    );
    assert_ne!(first, late);
    assert_ne!(late, next);
    for network in [Network::Tcp, Network::Udp] {
        let flow = FlowMetadata::new(network, Destination::Ip(first.into()), 443);
        assert_eq!(
            previous
                .snapshot()
                .resolve_route(&flow, None, None)
                .unwrap(),
            Some("DIRECT")
        );
        assert_eq!(
            candidate
                .snapshot()
                .resolve_route(&flow, None, None)
                .unwrap(),
            Some("REJECT")
        );
    }
    assert_eq!(
        new_dns.pool().unwrap().reverse(late.into()).as_deref(),
        Some("late.test")
    );
    assert_eq!(old_pool.reverse(next.into()).as_deref(), Some("next.test"));
    previous.snapshot().shutdown_resolver().await;
    assert_eq!(
        new_dns.pool().unwrap().allocate("retained.test").unwrap(),
        first
    );
    candidate.snapshot().shutdown_resolver().await;
}

#[tokio::test]
async fn incompatible_candidate_dns_cannot_discard_the_live_pool_even_when_dns_is_disabled() {
    let runtime = RuntimeGenerations::from_config(&fake_config("['MATCH,DIRECT']")).unwrap();
    let previous = runtime.pin().unwrap();
    previous
        .snapshot()
        .initialize_dns_with_router(Path::new("."))
        .unwrap();
    let pool = previous
        .snapshot()
        .dns_runtime()
        .unwrap()
        .unwrap()
        .pool()
        .unwrap();
    let address = pool.allocate("preserved.test").unwrap();
    for config in [
        config(None, "198.18.0.0/24", "['MATCH,DIRECT']"),
        config(Some("redir-host"), "198.18.0.0/24", "['MATCH,DIRECT']"),
        config(Some("fake-ip"), "198.19.0.0/24", "['MATCH,DIRECT']"),
    ] {
        let candidate = runtime.compile_candidate(&config).unwrap();
        assert_eq!(
            candidate
                .snapshot()
                .initialize_dns_with_router_from(previous.snapshot(), Path::new("."))
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidInput
        );
        assert!(candidate.snapshot().dns.get().is_none());
        assert!(Arc::ptr_eq(&runtime.pin().unwrap(), &previous));
        assert_eq!(
            pool.reverse(address.into()).as_deref(),
            Some("preserved.test")
        );
    }
    previous.snapshot().shutdown_resolver().await;
}

#[tokio::test]
async fn uninitialized_previous_dns_is_an_error_and_does_not_poison_candidate_preparation() {
    let config = fake_config("['MATCH,DIRECT']");
    let runtime = RuntimeGenerations::from_config(&config).unwrap();
    let previous = runtime.pin().unwrap();
    let candidate = runtime.compile_candidate(&config).unwrap();
    assert_eq!(
        candidate
            .snapshot()
            .initialize_dns_with_router_from(previous.snapshot(), Path::new("."))
            .unwrap_err()
            .kind(),
        io::ErrorKind::NotConnected
    );
    assert!(candidate.snapshot().dns.get().is_none());
    previous
        .snapshot()
        .initialize_dns_with_router(Path::new("."))
        .unwrap();
    candidate
        .snapshot()
        .initialize_dns_with_router_from(previous.snapshot(), Path::new("."))
        .unwrap();
    previous.snapshot().shutdown_resolver().await;
    candidate.snapshot().shutdown_resolver().await;
}

#[tokio::test]
async fn handoff_is_idempotent_but_never_adopts_an_already_independent_candidate_pool() {
    let config = fake_config("['MATCH,DIRECT']");
    let runtime = RuntimeGenerations::from_config(&config).unwrap();
    let previous = runtime.pin().unwrap();
    previous
        .snapshot()
        .initialize_dns_with_router(Path::new("."))
        .unwrap();
    let good = runtime.compile_candidate(&config).unwrap();
    for _ in 0..2 {
        good.snapshot()
            .initialize_dns_with_router_from(previous.snapshot(), Path::new("."))
            .unwrap();
    }
    let separate = runtime.compile_candidate(&config).unwrap();
    separate
        .snapshot()
        .initialize_dns_with_router(Path::new("."))
        .unwrap();
    assert_eq!(
        separate
            .snapshot()
            .initialize_dns_with_router_from(previous.snapshot(), Path::new("."))
            .unwrap_err()
            .kind(),
        io::ErrorKind::AlreadyExists
    );
    assert!(!Arc::ptr_eq(
        separate
            .snapshot()
            .dns_runtime()
            .unwrap()
            .unwrap()
            .pool()
            .unwrap(),
        previous
            .snapshot()
            .dns_runtime()
            .unwrap()
            .unwrap()
            .pool()
            .unwrap()
    ));
    good.snapshot().shutdown_resolver().await;
    separate.snapshot().shutdown_resolver().await;
    previous.snapshot().shutdown_resolver().await;
}

#[tokio::test]
async fn handoff_rejects_active_or_foreign_snapshots_and_allows_enabling_a_new_pool() {
    let disabled = config(None, "198.18.0.0/24", "['MATCH,DIRECT']");
    let runtime = RuntimeGenerations::from_config(&disabled).unwrap();
    let previous = runtime.pin().unwrap();
    assert_eq!(
        previous
            .snapshot()
            .initialize_dns_with_router_from(previous.snapshot(), Path::new("."))
            .unwrap_err()
            .kind(),
        io::ErrorKind::InvalidInput
    );
    let foreign = RuntimeGenerations::from_config(&disabled).unwrap();
    let candidate = runtime
        .compile_candidate(&fake_config("['MATCH,DIRECT']"))
        .unwrap();
    assert_eq!(
        candidate
            .snapshot()
            .initialize_dns_with_router_from(foreign.pin().unwrap().snapshot(), Path::new("."))
            .unwrap_err()
            .kind(),
        io::ErrorKind::InvalidInput
    );
    assert!(candidate.snapshot().dns.get().is_none());
    let unrelated = Arc::new(
        RuntimeSnapshot::from_config_with_connections(
            &fake_config("['MATCH,DIRECT']"),
            runtime.connections().clone(),
        )
        .unwrap(),
    );
    unrelated
        .initialize_dns_with_router(Path::new("."))
        .unwrap();
    assert_eq!(
        candidate
            .snapshot()
            .initialize_dns_with_router_from(&unrelated, Path::new("."))
            .unwrap_err()
            .kind(),
        io::ErrorKind::InvalidInput
    );
    assert!(candidate.snapshot().dns.get().is_none());
    candidate
        .snapshot()
        .initialize_dns_with_router_from(previous.snapshot(), Path::new("."))
        .unwrap();
    assert!(candidate
        .snapshot()
        .dns_runtime()
        .unwrap()
        .unwrap()
        .pool()
        .is_some());
    candidate.snapshot().shutdown_resolver().await;
    unrelated.shutdown_resolver().await;
}

#[tokio::test]
async fn a_related_unpublished_or_retired_predecessor_cannot_replace_the_current_live_pool() {
    let config = fake_config("['MATCH,DIRECT']");
    let runtime = RuntimeGenerations::from_config(&config).unwrap();
    let previous = runtime.pin().unwrap();
    previous
        .snapshot()
        .initialize_dns_with_router(Path::new("."))
        .unwrap();
    let pool = previous
        .snapshot()
        .dns_runtime()
        .unwrap()
        .unwrap()
        .pool()
        .unwrap();
    let address = pool.allocate("current-only.test").unwrap();
    let unpublished = runtime.compile_candidate(&config).unwrap();
    unpublished
        .snapshot()
        .initialize_dns_with_router(Path::new("."))
        .unwrap();
    let candidate = runtime.compile_candidate(&config).unwrap();
    assert_eq!(
        candidate
            .snapshot()
            .initialize_dns_with_router_from(unpublished.snapshot(), Path::new("."))
            .unwrap_err()
            .kind(),
        io::ErrorKind::InvalidInput
    );
    assert!(candidate.snapshot().dns.get().is_none());
    candidate
        .snapshot()
        .initialize_dns_with_router_from(previous.snapshot(), Path::new("."))
        .unwrap();
    drop(runtime.try_commit(&previous, candidate.clone()).unwrap());
    let late = runtime.compile_candidate(&config).unwrap();
    assert_eq!(
        late.snapshot()
            .initialize_dns_with_router_from(previous.snapshot(), Path::new("."))
            .unwrap_err()
            .kind(),
        io::ErrorKind::InvalidInput
    );
    assert!(late.snapshot().dns.get().is_none());
    assert_eq!(
        candidate
            .snapshot()
            .dns_runtime()
            .unwrap()
            .unwrap()
            .pool()
            .unwrap()
            .reverse(address.into())
            .as_deref(),
        Some("current-only.test")
    );
    unpublished.snapshot().shutdown_resolver().await;
    previous.snapshot().shutdown_resolver().await;
    candidate.snapshot().shutdown_resolver().await;
}
