//! Provider downloads share verified trust without owning their snapshot.
use super::*;

use std::sync::{
    atomic::{AtomicUsize, Ordering},
    Arc,
};
use std::{fs, path::PathBuf};

use mihomo_common::{Destination, FlowMetadata, Network};
use mihomo_config::parse_config_str;
use rcgen::{BasicConstraints, CertificateParams, CertifiedIssuer, IsCa, KeyPair, KeyUsagePurpose};
use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::{RootCertStore, ServerConfig};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::task::JoinSet;
use tokio_rustls::TlsAcceptor;

struct Directory(PathBuf);

impl Directory {
    fn new() -> Self {
        Self(
            nix::unistd::mkdtemp(&std::env::temp_dir().join("mihomo-provider-shared-tls-XXXXXX"))
                .unwrap(),
        )
    }
}

impl Drop for Directory {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

async fn bounded<T>(future: impl std::future::Future<Output = T>) -> T {
    tokio::time::timeout(Duration::from_secs(5), future)
        .await
        .expect("shared provider TLS fixture deadline")
}

fn snapshot() -> Arc<RuntimeSnapshot> {
    let snapshot = Arc::new(
        RuntimeSnapshot::from_config(&parse_config_str("rules: ['MATCH,DIRECT']").unwrap())
            .unwrap(),
    );
    snapshot.initialize_resolver().unwrap();
    snapshot
}

fn plan(url: &str) -> RuleProviderConfig {
    let plan: RuleProviderConfig =
        serde_yaml::from_str(&format!("type: http\nbehavior: domain\nurl: {url:?}")).unwrap();
    plan.validate().unwrap();
    plan
}

async fn head<S: AsyncRead + Unpin>(stream: &mut S) -> Vec<u8> {
    let mut bytes = Vec::new();
    while !bytes.ends_with(b"\r\n\r\n") {
        bytes.push(stream.read_u8().await.unwrap());
        assert!(bytes.len() <= 8192);
    }
    bytes
}

fn content(result: FetchResult) -> Vec<u8> {
    match result {
        FetchResult::Content { bytes, etag } => {
            assert!(etag.is_none());
            bytes
        }
        FetchResult::NotModified => panic!("expected complete provider bytes"),
    }
}

fn tls() -> (TlsAcceptor, TlsClient) {
    let mut params = CertificateParams::new(Vec::<String>::new()).unwrap();
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    params.key_usages = vec![
        KeyUsagePurpose::KeyCertSign,
        KeyUsagePurpose::DigitalSignature,
    ];
    let issuer = CertifiedIssuer::self_signed(params, KeyPair::generate().unwrap()).unwrap();
    let key = KeyPair::generate().unwrap();
    let certificate = CertificateParams::new(vec!["127.0.0.1".into()])
        .unwrap()
        .signed_by(&key, &issuer)
        .unwrap();
    let mut config =
        ServerConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
            .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![certificate.der().clone(), issuer.der().clone()],
                PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der())),
            )
            .unwrap();
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    let mut roots = RootCertStore::empty();
    roots.add(issuer.der().clone()).unwrap();
    (
        TlsAcceptor::from(Arc::new(config)),
        TlsClient::from_roots(roots).unwrap(),
    )
}

async fn serve_https(listener: TcpListener, acceptor: TlsAcceptor, outcomes: Vec<bool>) {
    for success in outcomes {
        let (stream, _) = listener.accept().await.unwrap();
        let handshake = acceptor.accept(stream).await;
        if !success {
            assert!(handshake.is_err(), "untrusted handshake must fail");
            continue;
        }
        let mut stream = handshake.unwrap();
        assert!(head(&mut stream)
            .await
            .starts_with(b"GET /rules HTTP/1.1\r\n"));
        stream
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
            .await
            .unwrap();
        stream.flush().await.unwrap();
        let _ = stream.shutdown().await;
    }
}

async fn finish(jobs: &mut JoinSet<()>) {
    while let Some(result) = jobs.join_next().await {
        result.unwrap();
    }
}

#[tokio::test]
async fn multiple_snapshot_fetchers_use_the_same_explicit_verified_ca() {
    bounded(async {
        let (acceptor, trusted) = tls();
        let state = snapshot();
        let calls = AtomicUsize::new(0);
        state
            .verified_tls()
            .get_or_init(|| {
                calls.fetch_add(1, Ordering::SeqCst);
                Ok(trusted)
            })
            .unwrap();
        let first = Fetcher::for_snapshot(&state, true).unwrap();
        let second = Fetcher::for_snapshot(&state, true).unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let request = plan(&format!("https://{}/rules", listener.local_addr().unwrap()));
        let mut jobs = JoinSet::new();
        jobs.spawn(serve_https(listener, acceptor, vec![true, true]));
        for fetcher in [&first, &second] {
            assert_eq!(
                content(fetcher.fetch(&state, &request, None, false).await.unwrap()),
                b"ok"
            );
        }
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        state
            .verified_tls()
            .get_or_init(|| panic!("successful shared trust must not be replaced"))
            .unwrap();
        finish(&mut jobs).await;
        state.shutdown_resolver().await;
    })
    .await;
}

#[tokio::test]
async fn http_only_fetcher_leaves_verified_trust_lazy_and_observes_later_initialization() {
    bounded(async {
        let state = snapshot();
        let first = Fetcher::for_snapshot(&state, false).unwrap();
        let second = Fetcher::for_snapshot(&state, false).unwrap();
        let plain = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let request = plan(&format!("http://{}/rules", plain.local_addr().unwrap()));
        let mut jobs = JoinSet::new();
        jobs.spawn(async move {
            let (mut stream, _) = plain.accept().await.unwrap();
            assert!(head(&mut stream)
                .await
                .starts_with(b"GET /rules HTTP/1.1\r\n"));
            stream
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                .await
                .unwrap();
        });
        assert_eq!(
            content(first.fetch(&state, &request, None, false).await.unwrap()),
            b"ok"
        );
        let (acceptor, trusted) = tls();
        let calls = AtomicUsize::new(0);
        state
            .verified_tls()
            .get_or_init(|| {
                calls.fetch_add(1, Ordering::SeqCst);
                Ok(trusted)
            })
            .unwrap();
        assert_eq!(calls.load(Ordering::SeqCst), 1, "HTTP must not prime trust");
        let secure = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let request = plan(&format!("https://{}/rules", secure.local_addr().unwrap()));
        jobs.spawn(serve_https(secure, acceptor, vec![true]));
        assert_eq!(
            content(second.fetch(&state, &request, None, false).await.unwrap()),
            b"ok"
        );
        finish(&mut jobs).await;
        state.shutdown_resolver().await;
    })
    .await;
}

#[tokio::test]
async fn http_redirect_uses_verified_trust_shared_after_fetcher_construction() {
    bounded(async {
        let state = snapshot();
        let fetcher = Fetcher::for_snapshot(&state, false).unwrap();
        let (acceptor, trusted) = tls();
        let secure = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target = secure.local_addr().unwrap();
        let plain = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let request = plan(&format!("http://{}/start", plain.local_addr().unwrap()));
        let source = state.verified_tls().clone();
        let calls = Arc::new(AtomicUsize::new(0));
        let initialized = calls.clone();
        let mut jobs = JoinSet::new();
        jobs.spawn(serve_https(secure, acceptor, vec![true]));
        jobs.spawn(async move {
            let (mut stream, _) = plain.accept().await.unwrap();
            assert!(head(&mut stream).await.starts_with(b"GET /start HTTP/1.1\r\n"));
            source
                .get_or_init(|| {
                    initialized.fetch_add(1, Ordering::SeqCst);
                    Ok(trusted)
                })
                .unwrap();
            stream
                .write_all(
                    format!("HTTP/1.1 302 Found\r\nLocation: https://{target}/rules\r\nContent-Length: 0\r\n\r\n")
                        .as_bytes(),
                )
                .await
                .unwrap();
        });
        assert_eq!(
            content(fetcher.fetch(&state, &request, None, false).await.unwrap()),
            b"ok"
        );
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        finish(&mut jobs).await;
        state.shutdown_resolver().await;
    })
    .await;
}

#[tokio::test]
async fn fresh_snapshot_keeps_its_own_trust_and_fetcher_does_not_pin_the_snapshot() {
    bounded(async {
        let first = snapshot();
        let fresh = snapshot();
        assert!(!Arc::ptr_eq(first.verified_tls(), fresh.verified_tls()));
        let (acceptor, trusted) = tls();
        first.verified_tls().get_or_init(|| Ok(trusted)).unwrap();
        fresh
            .verified_tls()
            .get_or_init(|| TlsClient::from_roots(RootCertStore::empty()))
            .unwrap();
        let trusted = Fetcher::for_snapshot(&first, true).unwrap();
        let untrusted = Fetcher::for_snapshot(&fresh, true).unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let request = plan(&format!("https://{}/rules", listener.local_addr().unwrap()));
        let mut jobs = JoinSet::new();
        jobs.spawn(serve_https(listener, acceptor, vec![true, false]));
        assert_eq!(
            content(trusted.fetch(&first, &request, None, false).await.unwrap()),
            b"ok"
        );
        let error = untrusted
            .fetch(&fresh, &request, None, false)
            .await
            .err()
            .unwrap();
        assert_eq!(error.to_string(), "resource TLS verification failed");
        finish(&mut jobs).await;
        first.shutdown_resolver().await;
        fresh.shutdown_resolver().await;
        let old = Arc::downgrade(&first);
        let new = Arc::downgrade(&fresh);
        drop(first);
        drop(fresh);
        assert!(old.upgrade().is_none());
        assert!(new.upgrade().is_none());
        drop((trusted, untrusted));
    })
    .await;
}

#[tokio::test]
async fn required_https_provider_preparation_publishes_rules_with_shared_snapshot_trust() {
    bounded(async {
        let directory = Directory::new();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let config = parse_config_str(&format!(
            "profile: {{store-selected: false, store-fake-ip: false}}\nrule-providers: {{p: {{type: http, behavior: domain, format: text, interval: 0, path: rules.txt, url: 'https://{address}/rules'}}}}\nrules: ['RULE-SET,p,REJECT', 'MATCH,DIRECT']"
        ))
        .unwrap();
        let state = Arc::new(RuntimeSnapshot::from_config(&config).unwrap());
        state.initialize_resolver().unwrap();
        let (acceptor, trusted) = tls();
        state.verified_tls().get_or_init(|| Ok(trusted)).unwrap();
        let mut jobs = JoinSet::new();
        jobs.spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let mut stream = acceptor.accept(stream).await.unwrap();
            assert_eq!(stream.get_ref().1.alpn_protocol(), Some(&b"http/1.1"[..]));
            assert!(head(&mut stream).await.starts_with(b"GET /rules HTTP/1.1\r\n"));
            stream
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 18\r\n\r\nshared-rules.test\n")
                .await
                .unwrap();
            stream.flush().await.unwrap();
            let _ = stream.shutdown().await;
        });
        let (_stop, stopped) = tokio::sync::watch::channel(false);
        let prepared = crate::rule_providers::Prepared::prepare_until(
            state.clone(),
            &directory.0,
            &directory.0.join("core.log"),
            stopped,
        )
        .await
        .unwrap()
        .unwrap();
        assert!(state.rule_provider_reader().pin().is_ready());
        assert_eq!(state.rule_provider_infos()[0].rule_count, 1);
        let matched = FlowMetadata::new(
            Network::Tcp,
            Destination::Domain("shared-rules.test".into()),
            443,
        );
        let missed = FlowMetadata::new(
            Network::Tcp,
            Destination::Domain("other.test".into()),
            443,
        );
        assert_eq!(state.resolve_route(&matched, None, None).unwrap(), Some("REJECT"));
        assert_eq!(state.resolve_route(&missed, None, None).unwrap(), Some("DIRECT"));
        assert_eq!(fs::read(directory.0.join("rules.txt")).unwrap(), b"shared-rules.test\n");
        finish(&mut jobs).await;
        drop(prepared);
        state.shutdown_resolver().await;
    })
    .await;
}

#[tokio::test]
async fn https_group_scheduler_uses_shared_snapshot_trust_for_its_head_probe() {
    bounded(async {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let config = parse_config_str(&format!(
            "proxy-groups: [{{name: auto, type: url-test, proxies: [REJECT, DIRECT], url: 'https://{address}/health', interval: 300}}]\nrules: ['MATCH,auto']"
        ))
        .unwrap();
        let state = Arc::new(RuntimeSnapshot::from_config(&config).unwrap());
        state.initialize_resolver().unwrap();
        let (acceptor, trusted) = tls();
        state.verified_tls().get_or_init(|| Ok(trusted)).unwrap();
        let prepared = crate::group_health::Prepared::new(state.clone()).unwrap();
        assert!(state.group_probe_stale("auto"));
        assert!(state.group_last_probe_age("auto").is_none());
        let probes = Arc::new(AtomicUsize::new(0));
        let observed = probes.clone();
        let mut jobs = JoinSet::new();
        jobs.spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let mut stream = acceptor.accept(stream).await.unwrap();
            assert_eq!(stream.get_ref().1.alpn_protocol(), Some(&b"http/1.1"[..]));
            assert!(head(&mut stream).await.starts_with(b"HEAD /health HTTP/1.1\r\n"));
            observed.fetch_add(1, Ordering::SeqCst);
            stream
                .write_all(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n")
                .await
                .unwrap();
            stream.flush().await.unwrap();
            let _ = stream.shutdown().await;
        });
        let (stop, stopped) = tokio::sync::watch::channel(false);
        jobs.spawn(async move { prepared.serve(stopped).await.unwrap() });
        while state.group_probe_stale("auto")
            || state.proxy_info("auto").unwrap().now != Some("DIRECT")
        {
            tokio::task::yield_now().await;
        }
        assert!(state.group_last_probe_age("auto").is_some());
        assert_eq!(probes.load(Ordering::SeqCst), 1);
        stop.send(true).unwrap();
        finish(&mut jobs).await;
        state.shutdown_resolver().await;
    })
    .await;
}
