use super::*;

use std::cell::Cell;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use hickory_resolver::proto::op::{Message, Query};
use hickory_resolver::proto::rr::{Name, RecordType};
use mihomo_config::parse_config_str;
use mihomo_transport::TlsClient;

struct Directory(PathBuf);

impl Directory {
    fn new() -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let path = std::env::temp_dir().join(format!(
            "mihomo-generation-tls-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir(&path).unwrap();
        Self(path)
    }
}

impl Drop for Directory {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn config(encrypted_dns: bool) -> Config {
    let endpoint = if encrypted_dns {
        "tls://127.0.0.1:9"
    } else {
        "127.0.0.1:9"
    };
    parse_config_str(&format!(
        "profile: {{store-selected: false, store-fake-ip: true}}\ndns: {{enable: true, enhanced-mode: fake-ip, nameserver: ['{endpoint}'], fake-ip-filter: [], use-hosts: false, use-system-hosts: false}}\nproxies: [{{name: insecure, type: socks5, server: 127.0.0.1, port: 9, tls: true, skip-cert-verify: true}}]\nrules: ['MATCH,DIRECT']"
    ))
    .unwrap()
}

fn seed_tls_failure(snapshot: &RuntimeSnapshot, calls: &Cell<usize>) {
    let error = snapshot
        .initialize_tls_with(|verified| {
            assert!(verified, "encrypted DNS requires verified trust");
            calls.set(calls.get() + 1);
            Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "private-native-root-failure",
            ))
        })
        .unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::InvalidData);
    assert_eq!(error.to_string(), "cannot initialize runtime TLS client");
}

fn assert_failure(error: &anyhow::Error, stage: Stage, kind: io::ErrorKind) {
    assert_eq!(error.downcast_ref::<Stage>(), Some(&stage));
    let source = error
        .chain()
        .find_map(|cause| cause.downcast_ref::<io::Error>())
        .expect("IO failure kind is retained");
    assert_eq!(source.kind(), kind);
    assert!(!error.to_string().contains("private-native-root-failure"));
    assert!(!format!("{error:?}").contains("private-native-root-failure"));
}

fn assert_dns_uninitialized(snapshot: &RuntimeSnapshot) {
    assert_eq!(
        snapshot
            .dns_runtime()
            .err()
            .expect("failed preparation must not initialize DNS")
            .kind(),
        io::ErrorKind::NotConnected
    );
}

#[tokio::test]
async fn shared_tls_failure_precedes_fake_ip_cache_io() {
    let directory = Directory::new();
    let config = config(true);
    let snapshot = Arc::new(RuntimeSnapshot::from_config(&config).unwrap());
    let calls = Cell::new(0);
    seed_tls_failure(&snapshot, &calls);
    let cache = directory.0.join("fake-ip-cache");
    let saved = b"malformed-existing-cache-must-not-be-read-or-replaced";
    std::fs::write(&cache, saved).unwrap();

    let error = GenerationResources::prepare(&config, &directory.0, snapshot.clone(), None)
        .await
        .err()
        .expect("required TLS failure must reject preparation");
    assert_failure(&error, Stage::Tls, io::ErrorKind::InvalidData);
    assert_eq!(calls.get(), 1);
    assert_dns_uninitialized(&snapshot);
    assert_eq!(std::fs::read(&cache).unwrap(), saved);
}

#[tokio::test]
async fn candidate_tls_failure_preserves_live_pool_cache_and_current_generation() {
    let directory = Directory::new();
    let old_config = config(false);
    let generations = RuntimeGenerations::from_config(&old_config).unwrap();
    let old = generations.pin().unwrap();
    let old_calls = Cell::new(0);
    old.snapshot()
        .initialize_tls_with(|verified| {
            assert!(
                !verified,
                "the old generation has only skip-verification proxy TLS"
            );
            old_calls.set(old_calls.get() + 1);
            TlsClient::from_roots(rustls::RootCertStore::empty())
        })
        .unwrap();
    let resources =
        GenerationResources::prepare(&old_config, &directory.0, old.snapshot().clone(), None)
            .await
            .unwrap();
    let dns = old.snapshot().dns_runtime().unwrap().unwrap();
    let pool = dns.pool().unwrap();
    let retained = pool.allocate("retained.tls.synthetic.test").unwrap();
    let generation = pool.generation();
    assert!(pool.is_dirty());
    let cache = directory.0.join("fake-ip-cache");
    let saved = std::fs::read(&cache).unwrap();

    let next_config = config(true);
    let candidate = generations.compile_candidate(&next_config).unwrap();
    let candidate_calls = Cell::new(0);
    seed_tls_failure(candidate.snapshot(), &candidate_calls);
    let error = GenerationResources::prepare(
        &next_config,
        &directory.0,
        candidate.snapshot().clone(),
        Some(old.snapshot()),
    )
    .await
    .err()
    .expect("candidate TLS failure must preserve the active generation");
    assert_failure(&error, Stage::Tls, io::ErrorKind::InvalidData);
    assert!(Arc::ptr_eq(&generations.pin().unwrap(), &old));
    assert_dns_uninitialized(candidate.snapshot());
    assert_eq!(old_calls.get(), 1);
    assert_eq!(candidate_calls.get(), 1);
    assert_eq!(pool.generation(), generation);
    assert!(pool.is_dirty());
    assert_eq!(std::fs::read(&cache).unwrap(), saved);
    assert_eq!(
        pool.reverse(retained.into()).as_deref(),
        Some("retained.tls.synthetic.test")
    );
    let mut question = Message::query();
    question.add_query(Query::query(
        Name::from_ascii("old-remains-live.tls.synthetic.test.").unwrap(),
        RecordType::A,
    ));
    let answer = dns.answer(question).await.unwrap();
    assert_eq!(answer.answers.len(), 1);
    resources.start(None).await.unwrap().finish().await.unwrap();
}

#[tokio::test]
async fn resource_preflight_keeps_geoip_and_geosite_failures_before_tls() {
    for (stage, geosite) in [(Stage::GeoIp, false), (Stage::GeoSite, true)] {
        let directory = Directory::new();
        let mut config = config(true);
        if geosite {
            config.dns.fake_ip_filter = vec!["geosite:missing".into()];
        } else {
            config.rules.insert(0, "GEOIP,CN,DIRECT".into());
        }
        let snapshot = Arc::new(RuntimeSnapshot::from_config(&config).unwrap());
        let calls = Cell::new(0);
        seed_tls_failure(&snapshot, &calls);
        let error = GenerationResources::prepare(&config, &directory.0, snapshot.clone(), None)
            .await
            .err()
            .expect("missing required geodata must reject preparation");
        assert_failure(&error, stage, io::ErrorKind::NotFound);
        assert_eq!(calls.get(), 1);
        assert_dns_uninitialized(&snapshot);
        assert!(!directory.0.join("fake-ip-cache").exists());
    }
}

#[tokio::test]
async fn pre_cancelled_tls_preparation_does_not_initialize_its_owner() {
    for closed in [false, true] {
        let directory = Directory::new();
        let config = config(true);
        let snapshot = Arc::new(RuntimeSnapshot::from_config(&config).unwrap());
        let (stop, stopped) = watch::channel(!closed);
        let keep_sender = (!closed).then_some(stop);
        let error = GenerationResources::prepare_until(
            &config,
            &directory.0,
            snapshot.clone(),
            None,
            stopped,
        )
        .await
        .err()
        .expect("pre-cancelled preparation cannot create resources");
        assert!(crate::preparation::is_cancelled(&error));
        assert_dns_uninitialized(&snapshot);
        assert_eq!(std::fs::read_dir(&directory.0).unwrap().count(), 0);

        // A factory invoked now must win the still-empty OnceLock. If prepare
        // initialized TLS before observing cancellation, this counter stays zero.
        let calls = Cell::new(0);
        for _ in 0..2 {
            snapshot
                .initialize_tls_with(|verified| {
                    assert!(verified);
                    calls.set(calls.get() + 1);
                    TlsClient::from_roots(rustls::RootCertStore::empty())
                })
                .unwrap();
        }
        assert_eq!(calls.get(), 1);
        drop(keep_sender);
    }
}
