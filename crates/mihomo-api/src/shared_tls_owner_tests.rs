//! Health consumers share prepared verified trust without relaxing peer checks.
use super::*;

use mihomo_config::parse_config_str;
use rustls::{pki_types::PrivatePkcs8KeyDer, RootCertStore};
use tokio::{net::TcpListener, task::JoinHandle, time::timeout};
use tokio_rustls::TlsAcceptor;

const WAIT: Duration = Duration::from_secs(5);

fn material(identity: &str, trusted: bool) -> (TlsAcceptor, TlsClient) {
    let generated = rcgen::generate_simple_self_signed(vec![identity.to_owned()]).unwrap();
    let certificate = generated.cert.der().clone();
    let mut roots = RootCertStore::empty();
    if trusted {
        roots.add(certificate.clone()).unwrap();
    }
    let mut server = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_no_client_auth()
    .with_single_cert(
        vec![certificate],
        PrivatePkcs8KeyDer::from(generated.signing_key.serialize_der()).into(),
    )
    .unwrap();
    server.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    (
        TlsAcceptor::from(Arc::new(server)),
        TlsClient::from_roots(roots).unwrap(),
    )
}

fn prepared_snapshot(port: u16, trusted: TlsClient) -> Arc<RuntimeSnapshot> {
    // This node declares verified proxy TLS demand but is never selected. Both
    // health paths explicitly choose DIRECT, bypassing the ordinary REJECT rule.
    let config = parse_config_str(&format!(
        "proxies: [{{name: trust-demand, type: trojan, server: 127.0.0.1, port: {port}, password: synthetic-trust-demand}}]\nrules: ['MATCH,REJECT']"
    ))
    .unwrap();
    let snapshot = Arc::new(RuntimeSnapshot::from_config(&config).unwrap());
    let mut initialized = false;
    snapshot
        .initialize_tls_with(|verified| {
            assert!(verified);
            initialized = true;
            Ok(trusted)
        })
        .unwrap();
    assert!(
        initialized,
        "the custom trust source must actually be installed"
    );
    snapshot.initialize_resolver().unwrap();
    snapshot
}

fn head_backend(listener: TcpListener, acceptor: TlsAcceptor) -> JoinHandle<bool> {
    tokio::spawn(async move {
        let (socket, _) = listener.accept().await.unwrap();
        let Ok(mut stream) = acceptor.accept(socket).await else {
            return false;
        };
        assert_eq!(
            stream.get_ref().1.alpn_protocol(),
            Some(b"http/1.1".as_slice())
        );
        let mut header = [0; 4096];
        let mut used = 0;
        while !header[..used].windows(4).any(|part| part == b"\r\n\r\n") {
            assert!(used < header.len(), "owned HEAD request exceeded its bound");
            let read = stream.read(&mut header[used..]).await.unwrap();
            assert_ne!(read, 0, "owned HEAD request ended before its header");
            used += read;
        }
        assert!(header[..used].starts_with(b"HEAD /shared-trust HTTP/1.1\r\n"));
        stream
            .write_all(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n")
            .await
            .unwrap();
        stream.flush().await.unwrap();
        true
    })
}

#[tokio::test]
async fn automatic_health_probe_reuses_the_snapshots_prepared_verified_trust() {
    timeout(WAIT, async {
        let (acceptor, trusted) = material("127.0.0.1", true);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let snapshot = prepared_snapshot(address.port(), trusted);
        let backend = head_backend(listener, acceptor);
        let probe = HealthProbe::new(snapshot.clone(), true).unwrap();
        let url = HealthProbeUrl::parse(&format!("https://{address}/shared-trust")).unwrap();
        let result = probe
            .check("DIRECT", &url, Instant::now() + Duration::from_secs(2))
            .await;
        let served = backend.await.unwrap();
        snapshot.shutdown_resolver().await;
        assert!(result.is_ok(), "prepared trust was not shared: {result:?}");
        assert!(served);
    })
    .await
    .expect("owned shared-trust probe deadline");
}

#[tokio::test]
async fn controller_health_state_reuses_the_snapshots_prepared_verified_trust() {
    timeout(WAIT, async {
        let (acceptor, trusted) = material("127.0.0.1", true);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let snapshot = prepared_snapshot(address.port(), trusted);
        let backend = head_backend(listener, acceptor);
        let state = HealthState::new(snapshot.clone()).unwrap();
        let url = HealthUrl::parse(&format!("https://{address}/shared-trust")).unwrap();
        let result = state
            .probe(
                "DIRECT",
                &url,
                &Expected::parse("204").unwrap(),
                Instant::now() + Duration::from_secs(2),
            )
            .await;
        let served = backend.await.unwrap();
        snapshot.shutdown_resolver().await;
        assert!(matches!(result, ProbeResult::Success(_)), "{result:?}");
        assert!(served);
        let mut view = json!({});
        state.overlay_proxy("DIRECT", &mut view);
        assert_eq!(view["alive"], true);
        assert_eq!(view["extra"][&url.key]["alive"], true);
    })
    .await
    .expect("owned shared-trust controller deadline");
}

#[tokio::test]
async fn shared_verified_trust_still_rejects_wrong_names_and_untrusted_peers() {
    timeout(WAIT, async {
        for (identity, trusted) in [("wrong.synthetic.test", true), ("127.0.0.1", false)] {
            let (acceptor, roots) = material(identity, trusted);
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let address = listener.local_addr().unwrap();
            let snapshot = prepared_snapshot(address.port(), roots);
            let backend = head_backend(listener, acceptor);
            let probe = HealthProbe::new(snapshot.clone(), true).unwrap();
            let url = HealthProbeUrl::parse(&format!("https://{address}/shared-trust")).unwrap();
            let result = probe
                .check("DIRECT", &url, Instant::now() + Duration::from_secs(2))
                .await;
            let served = backend.await.unwrap();
            snapshot.shutdown_resolver().await;
            assert!(
                result.is_err(),
                "{identity}/{trusted} unexpectedly verified"
            );
            assert!(!served);
        }
    })
    .await
    .expect("owned shared-trust rejection deadline");
}
