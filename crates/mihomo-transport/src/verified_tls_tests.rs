use super::*;
use std::sync::atomic::{AtomicUsize, Ordering};

fn empty() -> TlsClient {
    TlsClient::from_roots(RootCertStore::empty()).unwrap()
}

fn same_profiles(a: &TlsClient, b: &TlsClient) {
    for (left, right) in [
        (&a.verified, &b.verified),
        (&a.insecure, &b.insecure),
        (&a.http1_verified, &b.http1_verified),
        (&a.http1_insecure, &b.http1_insecure),
        (&a.http_verified, &b.http_verified),
        (&a.vision_verified, &b.vision_verified),
        (&a.vision_insecure, &b.vision_insecure),
    ] {
        assert!(Arc::ptr_eq(left, right));
    }
}

#[test]
fn verified_source_caches_success_without_replacing_any_tls_profile() {
    let source = VerifiedTls::default();
    let first = source.get_or_init(|| Ok(empty())).unwrap();
    let second = source
        .get_or_init(|| panic!("cached success must not reload trust"))
        .unwrap();
    same_profiles(&first, &second);
    assert!(!Arc::ptr_eq(&first.verified, &first.insecure));
    assert!(first.verified.alpn_protocols.is_empty());
    assert_eq!(first.http1_verified.alpn_protocols, [b"http/1.1".to_vec()]);
    assert_eq!(
        first.http_verified.alpn_protocols,
        [b"h2".to_vec(), b"http/1.1".to_vec()]
    );
}

#[test]
fn concurrent_verified_source_callers_initialize_one_successful_client() {
    let source = VerifiedTls::default();
    let calls = AtomicUsize::new(0);
    let gate = std::sync::Barrier::new(8);
    let clients = std::thread::scope(|scope| {
        let jobs: Vec<_> = (0..8)
            .map(|_| {
                scope.spawn(|| {
                    gate.wait();
                    source
                        .get_or_init(|| {
                            calls.fetch_add(1, Ordering::SeqCst);
                            Ok(empty())
                        })
                        .unwrap()
                })
            })
            .collect();
        jobs.into_iter()
            .map(|job| job.join().unwrap())
            .collect::<Vec<_>>()
    });
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    for client in &clients[1..] {
        same_profiles(&clients[0], client);
    }
}

#[test]
fn verified_source_returns_failures_without_formatting_or_caching_them() {
    struct Unformattable;
    impl fmt::Debug for Unformattable {
        fn fmt(&self, _: &mut fmt::Formatter<'_>) -> fmt::Result {
            panic!("untrusted Debug");
        }
    }
    impl fmt::Display for Unformattable {
        fn fmt(&self, _: &mut fmt::Formatter<'_>) -> fmt::Result {
            panic!("untrusted Display");
        }
    }
    impl std::error::Error for Unformattable {}
    let source = VerifiedTls::default();
    let calls = AtomicUsize::new(0);
    let error = source
        .get_or_init(|| {
            calls.fetch_add(1, Ordering::SeqCst);
            Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                Unformattable,
            ))
        })
        .err()
        .unwrap();
    assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
    assert!(error.get_ref().unwrap().is::<Unformattable>());
    let client = source
        .get_or_init(|| {
            calls.fetch_add(1, Ordering::SeqCst);
            Ok(empty())
        })
        .unwrap();
    same_profiles(
        &client,
        &source
            .get_or_init(|| panic!("success is retained"))
            .unwrap(),
    );
    assert_eq!(calls.load(Ordering::SeqCst), 2);
}

#[test]
fn independent_verified_sources_do_not_share_trust_configuration() {
    let first = VerifiedTls::default().get_or_init(|| Ok(empty())).unwrap();
    let second = VerifiedTls::default().get_or_init(|| Ok(empty())).unwrap();
    assert!(!Arc::ptr_eq(&first.verified, &second.verified));
    assert!(!Arc::ptr_eq(&first.http1_verified, &second.http1_verified));
}
