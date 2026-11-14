use super::*;
use std::sync::atomic::{AtomicUsize, Ordering};

fn snapshot(skip: Option<bool>) -> RuntimeSnapshot {
    let yaml = skip.map_or_else(|| "rules: ['MATCH,DIRECT']".into(), |skip| format!(
        "proxies: [{{name: synthetic, type: http, server: 127.0.0.1, port: 9, tls: true, skip-cert-verify: {skip}}}]\nrules: ['MATCH,DIRECT']"
    ));
    RuntimeSnapshot::from_config(&mihomo_config::parse_config_str(&yaml).unwrap()).unwrap()
}
fn client() -> TlsClient {
    TlsClient::from_system(false).unwrap()
}

#[test]
fn verified_proxy_factory_primes_the_same_owner_used_by_external_https_roles() {
    let state = snapshot(Some(false));
    let calls = AtomicUsize::new(0);
    state
        .initialize_tls_with(|verified| {
            assert!(verified);
            calls.fetch_add(1, Ordering::SeqCst);
            Ok(client())
        })
        .unwrap();
    state
        .verified_tls()
        .get_or_init(|| panic!("verified proxy already prepared trust"))
        .unwrap();
    state
        .initialize_tls_with(|_| panic!("core outcome is cached"))
        .unwrap();
    assert_eq!(calls.load(Ordering::SeqCst), 1);
}

#[test]
fn an_external_verified_owner_can_prime_core_without_loading_native_roots_again() {
    let state = snapshot(Some(false));
    state.verified_tls().get_or_init(|| Ok(client())).unwrap();
    state
        .initialize_tls_with(|_| panic!("external owner already prepared trust"))
        .unwrap();
    assert!(state.tls.get().unwrap().is_ok());
}

#[test]
fn skip_only_or_plain_core_does_not_initialize_or_borrow_the_verified_owner() {
    for skip in [None, Some(true)] {
        let state = snapshot(skip);
        let core_calls = AtomicUsize::new(0);
        state
            .initialize_tls_with(|verified| {
                assert!(!verified);
                core_calls.fetch_add(1, Ordering::SeqCst);
                Ok(client())
            })
            .unwrap();
        assert_eq!(
            core_calls.load(Ordering::SeqCst),
            usize::from(skip.is_some())
        );
        let verified_calls = AtomicUsize::new(0);
        state
            .verified_tls()
            .get_or_init(|| {
                verified_calls.fetch_add(1, Ordering::SeqCst);
                Ok(client())
            })
            .unwrap();
        assert_eq!(verified_calls.load(Ordering::SeqCst), 1);
        state
            .initialize_tls_with(|_| panic!("core policy must not be replaced"))
            .unwrap();
        assert_eq!(state.tls.get().is_some(), skip.is_some());
    }
}

#[test]
fn core_failure_remains_sticky_while_verified_service_loading_can_retry() {
    let state = snapshot(Some(false));
    let first = state
        .initialize_tls_with(|_| {
            Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "private-root-sentinel",
            ))
        })
        .unwrap_err();
    assert_eq!(first.kind(), io::ErrorKind::PermissionDenied);
    state.verified_tls().get_or_init(|| Ok(client())).unwrap();
    let error = state
        .initialize_tls_with(|_| panic!("core failure must remain cached"))
        .unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
    assert!(!format!("{error:?} {error}").contains("private-root-sentinel"));
}

#[test]
fn verified_owners_are_per_snapshot_and_cannot_keep_a_snapshot_alive() {
    let first = Arc::new(snapshot(None));
    let second = snapshot(None);
    assert!(!Arc::ptr_eq(first.verified_tls(), second.verified_tls()));
    let owner = first.verified_tls().clone();
    let weak = Arc::downgrade(&first);
    drop(first);
    assert!(weak.upgrade().is_none());
    owner.get_or_init(|| Ok(client())).unwrap();
}
