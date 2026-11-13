use super::*;
use rcgen::{
    BasicConstraints, CertificateParams, CertifiedIssuer, ExtendedKeyUsagePurpose, IsCa, KeyPair,
    KeyUsagePurpose,
};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::CertifiedKey;
use rustls::{ProtocolVersion, ServerConfig, SupportedProtocolVersion};
use std::io::Write as _;
use std::net::SocketAddr;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::oneshot;
use tokio::task::JoinHandle;
use tokio_rustls::TlsAcceptor;

const WAIT: Duration = Duration::from_secs(3);

struct Material {
    root: CertificateDer<'static>,
    leaf: CertificateDer<'static>,
    key: PrivateKeyDer<'static>,
}

impl Material {
    fn new(names: &[&str], expired: bool) -> Self {
        let mut ca = CertificateParams::new(Vec::<String>::new()).unwrap();
        ca.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        ca.key_usages = vec![
            KeyUsagePurpose::KeyCertSign,
            KeyUsagePurpose::DigitalSignature,
        ];
        let issuer = CertifiedIssuer::self_signed(ca, KeyPair::generate().unwrap()).unwrap();
        let mut params = CertificateParams::new(
            names
                .iter()
                .map(|name| (*name).to_string())
                .collect::<Vec<_>>(),
        )
        .unwrap();
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        if expired {
            params.not_before = rcgen::date_time_ymd(2000, 1, 1);
            params.not_after = rcgen::date_time_ymd(2001, 1, 1);
        }
        let key = KeyPair::generate().unwrap();
        let leaf = params.signed_by(&key, &issuer).unwrap();
        Self {
            root: issuer.der().clone(),
            leaf: leaf.der().clone(),
            key: PrivatePkcs8KeyDer::from(key.serialize_der()).into(),
        }
    }

    fn roots(&self) -> rustls::RootCertStore {
        let mut roots = rustls::RootCertStore::empty();
        roots.add(self.root.clone()).unwrap();
        roots
    }

    fn server(
        &self,
        version: &'static SupportedProtocolVersion,
        mismatch: bool,
    ) -> Arc<ServerConfig> {
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let builder = ServerConfig::builder_with_provider(provider.clone())
            .with_protocol_versions(&[version])
            .unwrap()
            .with_no_client_auth();
        let config = if mismatch {
            // A custom resolver can expose a valid certificate while signing
            // CertificateVerify with an unrelated key. Skip-verification must
            // still reject this handshake in both protocol versions.
            let wrong = PrivateKeyDer::from(PrivatePkcs8KeyDer::from(
                KeyPair::generate().unwrap().serialize_der(),
            ));
            let signing = provider.key_provider.load_private_key(wrong).unwrap();
            let certified = Arc::new(CertifiedKey::new(vec![self.leaf.clone()], signing));
            builder.with_cert_resolver(Arc::new(MismatchedKey(certified)))
        } else {
            builder
                .with_single_cert(vec![self.leaf.clone()], self.key.clone_key())
                .unwrap()
        };
        Arc::new(config)
    }
}

#[derive(Debug)]
struct MismatchedKey(Arc<CertifiedKey>);

impl ResolvesServerCert for MismatchedKey {
    fn resolve(&self, _client_hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        Some(self.0.clone())
    }
}

struct Metadata {
    server_name: Option<String>,
    version: ProtocolVersion,
    alpn: Option<Vec<u8>>,
}

struct Server {
    address: SocketAddr,
    metadata: Option<oneshot::Receiver<Metadata>>,
    task: Option<JoinHandle<io::Result<()>>>,
}

impl Server {
    async fn start(config: Arc<ServerConfig>) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let (sent, metadata) = oneshot::channel();
        let task = tokio::spawn(async move {
            let (socket, _) = listener.accept().await?;
            let mut stream = TlsAcceptor::from(config).accept(socket).await?;
            let state = stream.get_ref().1;
            let _ = sent.send(Metadata {
                server_name: state.server_name().map(str::to_owned),
                version: state.protocol_version().unwrap(),
                alpn: state.alpn_protocol().map(<[u8]>::to_vec),
            });
            let mut body = Vec::new();
            (&mut stream).take(131073).read_to_end(&mut body).await?;
            assert!(body.len() <= 131072);
            stream.write_all(&body).await?;
            stream.shutdown().await
        });
        Self {
            address,
            metadata: Some(metadata),
            task: Some(task),
        }
    }

    async fn metadata(&mut self) -> Metadata {
        tokio::time::timeout(WAIT, self.metadata.take().unwrap())
            .await
            .unwrap()
            .unwrap()
    }

    async fn finish(&mut self) -> io::Result<()> {
        tokio::time::timeout(WAIT, self.task.take().unwrap())
            .await
            .expect("TLS server must release its connection")
            .unwrap()
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        if let Some(task) = &self.task {
            task.abort();
        }
    }
}

#[tokio::test]
async fn vision_tls_profile_requires_tls13_and_preserves_verification_policy() {
    let material = Material::new(&["proxy.test"], false);
    let client = TlsClient::from_roots(material.roots()).unwrap();
    for skip in [false, true] {
        let mut server = Server::start(material.server(&rustls::version::TLS13, false)).await;
        let socket = TcpStream::connect(server.address).await.unwrap();
        let mut stream = client
            .connect_vision(socket, "proxy.test", skip)
            .await
            .unwrap();
        assert_eq!(stream.protocol_version(), Some(ProtocolVersion::TLSv1_3));
        assert_eq!(server.metadata().await.alpn, None);
        stream
            .write_all(b"verified-record-transport")
            .await
            .unwrap();
        stream.shutdown().await.unwrap();
        let mut echoed = Vec::new();
        stream.read_to_end(&mut echoed).await.unwrap();
        assert_eq!(echoed, b"verified-record-transport");
        server.finish().await.unwrap();
    }
    for skip in [false, true] {
        let mut server = Server::start(material.server(&rustls::version::TLS12, false)).await;
        let socket = TcpStream::connect(server.address).await.unwrap();
        assert!(client
            .connect_vision(socket, "proxy.test", skip)
            .await
            .is_err());
        assert!(server.finish().await.is_err());
    }
    for config in [&client.vision_verified, &client.vision_insecure] {
        assert!(config.alpn_protocols.is_empty());
        assert!(!config.enable_early_data);
        assert!(config.cert_decompressors.is_empty());
        assert!(config.cert_compressors.is_empty());
        assert!(config.reality_callback.is_none());
        assert!(config.client_hello_callback.is_none());
        assert_eq!(Arc::strong_count(config), 1);
    }
}

#[tokio::test]
async fn vision_record_transport_rejects_bad_identity_roots_and_forged_handshake() {
    let material = Material::new(&["proxy.test"], false);
    for (trusted, name, skip, mismatch, success) in [
        (true, "wrong.test", false, false, false),
        (false, "proxy.test", false, false, false),
        (false, "wrong.test", true, true, false),
        (false, "wrong.test", true, false, true),
    ] {
        let client = TlsClient::from_roots(if trusted {
            material.roots()
        } else {
            RootCertStore::empty()
        })
        .unwrap();
        let mut server = Server::start(material.server(&rustls::version::TLS13, mismatch)).await;
        let socket = TcpStream::connect(server.address).await.unwrap();
        let result = client.connect_vision(socket, name, skip).await;
        assert_eq!(result.is_ok(), success);
        if let Ok(mut stream) = result {
            stream.shutdown().await.unwrap();
            stream.read_to_end(&mut Vec::new()).await.unwrap();
            server.finish().await.unwrap();
        } else {
            assert!(server.finish().await.is_err());
        }
    }
}

#[tokio::test]
async fn http1_tls_profile_negotiates_http1_without_changing_ordinary_tls() {
    let material = Material::new(&["proxy.test"], false);
    let client = TlsClient::from_roots(material.roots()).unwrap();
    for version in [&rustls::version::TLS12, &rustls::version::TLS13] {
        for skip in [false, true] {
            let mut config = material.server(version, false);
            Arc::get_mut(&mut config).unwrap().alpn_protocols =
                vec![b"h2".to_vec(), b"http/1.1".to_vec()];
            let mut server = Server::start(config).await;
            let socket = TcpStream::connect(server.address).await.unwrap();
            let mut stream = client
                .connect_http1(socket, "proxy.test", skip)
                .await
                .unwrap();
            assert_eq!(
                server.metadata().await.alpn.as_deref(),
                Some(b"http/1.1".as_slice())
            );
            stream.write_all(b"http1-proxy-data").await.unwrap();
            stream.shutdown().await.unwrap();
            let mut echoed = Vec::new();
            stream.read_to_end(&mut echoed).await.unwrap();
            assert_eq!(echoed, b"http1-proxy-data");
            server.finish().await.unwrap();
        }
    }
    assert!(client.verified.alpn_protocols.is_empty());
    assert!(client.insecure.alpn_protocols.is_empty());
    for config in [&client.http1_verified, &client.http1_insecure] {
        assert_eq!(config.alpn_protocols, [b"http/1.1".to_vec()]);
        assert!(!config.enable_early_data);
        assert!(config.cert_decompressors.is_empty());
        assert!(config.cert_compressors.is_empty());
        assert!(config.reality_callback.is_none());
        assert!(config.client_hello_callback.is_none());
        assert_eq!(Arc::strong_count(config), 1);
    }
}

#[tokio::test]
async fn verified_tls12_and_tls13_keep_sni_ip_identity_and_half_close() {
    let material = Material::new(&["proxy.test", "127.0.0.1"], false);
    let client = TlsClient::from_roots(material.roots()).unwrap();
    for (version, expected) in [
        (&rustls::version::TLS12, ProtocolVersion::TLSv1_2),
        (&rustls::version::TLS13, ProtocolVersion::TLSv1_3),
    ] {
        for name in ["proxy.test", "127.0.0.1"] {
            let mut server = Server::start(material.server(version, false)).await;
            let socket = TcpStream::connect(server.address).await.unwrap();
            let local = socket.local_addr().unwrap();
            let mut stream = tokio::time::timeout(WAIT, client.connect(socket, name, false))
                .await
                .unwrap()
                .unwrap();
            assert_eq!(stream.local_addr().unwrap(), local);
            assert_eq!(stream.peer_addr().unwrap(), server.address);
            assert!(
                format!("{stream:?}").len() < 100,
                "Debug must not expose TLS internals"
            );
            let metadata = server.metadata().await;
            assert_eq!(metadata.version, expected);
            assert_eq!(
                metadata.server_name.as_deref(),
                if name == "proxy.test" {
                    Some(name)
                } else {
                    None
                }
            );
            let payload = vec![0x5a; 65537];
            stream.write_all(&payload).await.unwrap();
            stream.shutdown().await.unwrap();
            let mut response = Vec::new();
            tokio::time::timeout(WAIT, stream.read_to_end(&mut response))
                .await
                .unwrap()
                .unwrap();
            assert_eq!(response, payload);
            server.finish().await.unwrap();
        }
    }
    assert_eq!(Arc::strong_count(&client.verified), 1);
}

#[tokio::test]
async fn verification_rejects_unknown_roots_wrong_dns_ip_and_expiration() {
    for case in ["unknown-root", "wrong-name", "wrong-ip", "expired"] {
        let material = Material::new(&["proxy.test"], case == "expired");
        let roots = if case == "unknown-root" {
            rustls::RootCertStore::empty()
        } else {
            material.roots()
        };
        let client = TlsClient::from_roots(roots).unwrap();
        let mut server = Server::start(material.server(&rustls::version::TLS13, false)).await;
        let socket = TcpStream::connect(server.address).await.unwrap();
        let name = match case {
            "wrong-name" => "different.test",
            "wrong-ip" => "127.0.0.1",
            _ => "proxy.test",
        };
        assert!(
            tokio::time::timeout(WAIT, client.connect(socket, name, false))
                .await
                .unwrap()
                .is_err(),
            "verification accepted {case}"
        );
        assert!(server.finish().await.is_err());
        assert_eq!(Arc::strong_count(&client.verified), 1);
    }
}

#[tokio::test]
async fn skip_verification_allows_untrusted_expired_wrong_name_but_not_forged_signatures() {
    let material = Material::new(&["proxy.test"], true);
    let client = TlsClient::from_roots(rustls::RootCertStore::empty()).unwrap();
    for version in [&rustls::version::TLS12, &rustls::version::TLS13] {
        let mut server = Server::start(material.server(version, false)).await;
        let socket = TcpStream::connect(server.address).await.unwrap();
        let mut stream = tokio::time::timeout(WAIT, client.connect(socket, "different.test", true))
            .await
            .unwrap()
            .unwrap();
        stream.write_all(b"still encrypted").await.unwrap();
        stream.shutdown().await.unwrap();
        let mut response = Vec::new();
        stream.read_to_end(&mut response).await.unwrap();
        assert_eq!(response, b"still encrypted");
        drop(stream);
        server.finish().await.unwrap();

        let mut forged = Server::start(material.server(version, true)).await;
        let socket = TcpStream::connect(forged.address).await.unwrap();
        assert!(
            tokio::time::timeout(WAIT, client.connect(socket, "different.test", true))
                .await
                .unwrap()
                .is_err(),
            "skip-verify must still verify CertificateVerify signatures"
        );
        assert!(forged.finish().await.is_err());
    }
    assert_eq!(Arc::strong_count(&client.insecure), 1);
}

#[tokio::test]
async fn tls_write_buffer_is_limited_before_application_writes() {
    let material = Material::new(&["proxy.test"], false);
    let client = TlsClient::from_roots(material.roots()).unwrap();
    let mut server = Server::start(material.server(&rustls::version::TLS13, false)).await;
    let socket = TcpStream::connect(server.address).await.unwrap();
    let mut stream = client.connect(socket, "proxy.test", false).await.unwrap();
    let ProxyStream::Tls(tls) = &mut stream else {
        panic!("TLS connection must remain encrypted");
    };
    let count = tls.get_mut().1.writer().write(&[0x5a; 32768]).unwrap();
    assert!(count > 0 && count <= 16384);
    stream.shutdown().await.unwrap();
    let mut response = Vec::new();
    tokio::time::timeout(WAIT, stream.read_to_end(&mut response))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(response, vec![0x5a; count]);
    server.finish().await.unwrap();
}

#[tokio::test]
async fn plain_stream_preserves_socket_io_and_addresses() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let socket = TcpStream::connect(listener.local_addr().unwrap())
        .await
        .unwrap();
    let local = socket.local_addr().unwrap();
    let (mut peer, _) = listener.accept().await.unwrap();
    let mut stream = ProxyStream::from(socket);
    assert_eq!(stream.local_addr().unwrap(), local);
    assert_eq!(stream.peer_addr().unwrap(), listener.local_addr().unwrap());
    stream.write_all(b"plain").await.unwrap();
    let mut bytes = [0; 5];
    peer.read_exact(&mut bytes).await.unwrap();
    assert_eq!(&bytes, b"plain");
    stream.shutdown().await.unwrap();
    assert_eq!(peer.read(&mut [0]).await.unwrap(), 0);
}

#[tokio::test]
async fn cancelling_tls_handshake_closes_the_owned_socket_and_configuration_reference() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let socket = TcpStream::connect(listener.local_addr().unwrap())
        .await
        .unwrap();
    let (mut peer, _) = listener.accept().await.unwrap();
    let client = Arc::new(TlsClient::from_roots(rustls::RootCertStore::empty()).unwrap());
    let shared = client.clone();
    let task = tokio::spawn(async move { shared.connect(socket, "proxy.test", true).await });
    let mut hello = [0; 4096];
    assert!(
        tokio::time::timeout(WAIT, peer.read(&mut hello))
            .await
            .unwrap()
            .unwrap()
            > 0
    );
    task.abort();
    assert!(task.await.unwrap_err().is_cancelled());
    let mut remainder = Vec::new();
    tokio::time::timeout(WAIT, peer.read_to_end(&mut remainder))
        .await
        .expect("cancellation must close TLS transport")
        .unwrap();
    assert_eq!(Arc::strong_count(&client.insecure), 1);
}

#[tokio::test]
async fn caller_timeout_cancels_tls_handshake_without_background_work() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let socket = TcpStream::connect(listener.local_addr().unwrap())
        .await
        .unwrap();
    let (mut peer, _) = listener.accept().await.unwrap();
    let client = Arc::new(TlsClient::from_roots(rustls::RootCertStore::empty()).unwrap());
    let shared = client.clone();
    let task = tokio::spawn(async move {
        tokio::time::timeout(
            Duration::from_secs(10),
            shared.connect(socket, "proxy.test", true),
        )
        .await
    });
    let mut hello = [0; 4096];
    assert!(
        tokio::time::timeout(WAIT, peer.read(&mut hello))
            .await
            .unwrap()
            .unwrap()
            > 0
    );
    tokio::time::pause();
    tokio::time::advance(Duration::from_secs(11)).await;
    tokio::time::resume();
    assert!(task.await.unwrap().is_err());
    let mut remainder = Vec::new();
    tokio::time::timeout(WAIT, peer.read_to_end(&mut remainder))
        .await
        .expect("timeout must close TLS transport")
        .unwrap();
    assert_eq!(Arc::strong_count(&client.insecure), 1);
}

#[test]
fn tls_server_names_are_validated_without_io() {
    for name in ["proxy.test", "127.0.0.1", "::1"] {
        assert!(valid_tls_server_name(name));
    }
    for name in [
        "",
        "proxy.test:443",
        "https://proxy.test",
        "bad name",
        "proxy\n.test",
        "[::1]",
    ] {
        assert!(!valid_tls_server_name(name));
    }
}

#[test]
fn system_roots_are_not_loaded_when_only_skip_verify_is_needed() {
    let roots = load_roots(false, || panic!("native trust loader must not be touched")).unwrap();
    assert!(roots.is_empty());
    let client = TlsClient::from_system(false).unwrap();
    for config in [&client.verified, &client.insecure] {
        assert!(!config.enable_early_data);

        assert!(config.alpn_protocols.is_empty());
        assert!(config.cert_decompressors.is_empty());
        assert!(config.cert_compressors.is_empty());
        assert!(config.reality_callback.is_none());
        assert!(config.client_hello_callback.is_none());
    }
}

#[test]
fn native_root_failures_are_strict_and_diagnostics_do_not_expose_paths() {
    let failure = load_roots(true, || {
        let mut loaded = rustls_native_certs::CertificateResult::default();
        loaded.errors.push(rustls_native_certs::Error {
            context: "synthetic-secret",
            kind: rustls_native_certs::ErrorKind::Io {
                inner: io::Error::other("synthetic-secret"),
                path: "/synthetic-secret/certs".into(),
            },
        });
        loaded
    })
    .unwrap_err();
    assert_eq!(failure.to_string(), "cannot load native TLS roots");
    let malformed = load_roots(true, || {
        let mut loaded = rustls_native_certs::CertificateResult::default();
        loaded.certs.push(CertificateDer::from(vec![0, 1, 2]));
        loaded
    })
    .unwrap_err();
    assert_eq!(malformed.to_string(), "cannot import native TLS root");
}

#[test]
fn native_and_webpki_root_stores_are_combined() {
    let material = Material::new(&["proxy.test"], false);
    let roots = load_roots(true, || {
        let mut loaded = rustls_native_certs::CertificateResult::default();
        loaded.certs.push(material.root);
        loaded
    })
    .unwrap();
    assert_eq!(roots.len(), webpki_roots::TLS_SERVER_ROOTS.len() + 1);
}

#[tokio::test]
async fn repeated_connections_share_config_without_resuming_sessions() {
    let material = Material::new(&["proxy.test"], false);
    let client = TlsClient::from_roots(material.roots()).unwrap();
    for version in [&rustls::version::TLS12, &rustls::version::TLS13] {
        let config = material.server(version, false);
        for _ in 0..2 {
            let mut server = Server::start(config.clone()).await;
            let socket = TcpStream::connect(server.address).await.unwrap();
            let mut stream = client.connect(socket, "proxy.test", false).await.unwrap();
            let ProxyStream::Tls(tls) = &stream else {
                panic!("encrypted transport required");
            };
            assert!(matches!(
                tls.get_ref().1.handshake_kind(),
                Some(
                    rustls::HandshakeKind::Full | rustls::HandshakeKind::FullWithHelloRetryRequest
                )
            ));
            stream.shutdown().await.unwrap();
            stream.read_to_end(&mut Vec::new()).await.unwrap();
            drop(stream);
            server.finish().await.unwrap();
        }
    }
    assert_eq!(Arc::strong_count(&client.verified), 1);
}

#[tokio::test]
async fn invalid_server_name_closes_socket_before_sending_tls_bytes() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let socket = TcpStream::connect(listener.local_addr().unwrap())
        .await
        .unwrap();
    let (mut peer, _) = listener.accept().await.unwrap();
    let client = TlsClient::from_roots(rustls::RootCertStore::empty()).unwrap();
    let error = client
        .connect(socket, "invalid host:443", true)
        .await
        .unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
    let mut bytes = Vec::new();
    tokio::time::timeout(WAIT, peer.read_to_end(&mut bytes))
        .await
        .unwrap()
        .unwrap();
    assert!(bytes.is_empty());
}

#[tokio::test]
async fn oversized_declared_handshake_is_rejected_without_waiting_for_its_payload() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let socket = TcpStream::connect(listener.local_addr().unwrap())
        .await
        .unwrap();
    let (mut peer, _) = listener.accept().await.unwrap();
    let client = Arc::new(TlsClient::from_roots(rustls::RootCertStore::empty()).unwrap());
    let shared = client.clone();
    let task = tokio::spawn(async move { shared.connect(socket, "proxy.test", true).await });
    assert!(
        tokio::time::timeout(WAIT, peer.read(&mut [0; 4096]))
            .await
            .unwrap()
            .unwrap()
            > 0
    );
    // One TLS Handshake record containing only a ServerHello header whose
    // declared body is 65536 bytes, above rustls's 65535-byte assembly limit.
    peer.write_all(&[22, 3, 3, 0, 4, 2, 1, 0, 0]).await.unwrap();
    assert!(tokio::time::timeout(WAIT, task)
        .await
        .expect("oversized handshake must fail before receiving its declared payload")
        .unwrap()
        .is_err());
    assert_eq!(Arc::strong_count(&client.insecure), 1);
}

#[tokio::test]
async fn https_tls_profile_negotiates_h2_or_http1_and_keeps_required_verification() {
    let material = Material::new(&["proxy.test"], false);
    let client = TlsClient::from_roots(material.roots()).unwrap();
    for alpn in [b"h2".as_slice(), b"http/1.1".as_slice()] {
        for version in [&rustls::version::TLS12, &rustls::version::TLS13] {
            let mut config = material.server(version, false);
            Arc::get_mut(&mut config).unwrap().alpn_protocols = vec![alpn.to_vec()];
            let mut server = Server::start(config).await;
            let socket = TcpStream::connect(server.address).await.unwrap();
            let mut stream = client
                .connect_http_stream(socket, "proxy.test")
                .await
                .unwrap();
            assert_eq!(stream.get_ref().1.alpn_protocol(), Some(alpn));
            assert_eq!(server.metadata().await.alpn.as_deref(), Some(alpn));
            stream.write_all(b"https-transport").await.unwrap();
            stream.shutdown().await.unwrap();
            let mut echoed = Vec::new();
            stream.read_to_end(&mut echoed).await.unwrap();
            assert_eq!(echoed, b"https-transport");
            server.finish().await.unwrap();
        }
    }
    for (trusted, name) in [(true, "wrong.test"), (false, "proxy.test")] {
        let client = TlsClient::from_roots(if trusted {
            material.roots()
        } else {
            RootCertStore::empty()
        })
        .unwrap();
        let mut server = Server::start(material.server(&rustls::version::TLS13, false)).await;
        let socket = TcpStream::connect(server.address).await.unwrap();
        assert!(client.connect_http_stream(socket, name).await.is_err());
        assert!(server.finish().await.is_err());
    }
    assert!(client.verified.alpn_protocols.is_empty());
    assert_eq!(client.http1_verified.alpn_protocols, [b"http/1.1".to_vec()]);
    assert_eq!(
        client.http_verified.alpn_protocols,
        [b"h2".to_vec(), b"http/1.1".to_vec()]
    );
    assert!(!client.http_verified.enable_early_data);
}

#[tokio::test]
async fn custom_alpn_keeps_profiles_independent_and_preserves_tls_policy() {
    let material = Material::new(&["proxy.test"], false);
    let client = TlsClient::from_roots(material.roots()).unwrap();
    for version in [&rustls::version::TLS12, &rustls::version::TLS13] {
        for alpn in [vec![b"h2".to_vec(), b"http/1.1".to_vec()], Vec::new()] {
            let mut config = material.server(version, false);
            Arc::get_mut(&mut config).unwrap().alpn_protocols = vec![b"h2".to_vec()];
            let mut server = Server::start(config).await;
            let socket = TcpStream::connect(server.address).await.unwrap();
            let mut stream = client
                .connect_alpn(socket, "proxy.test", false, &alpn)
                .await
                .unwrap();
            assert_eq!(server.metadata().await.alpn, alpn.first().cloned());
            stream.write_all(b"custom-alpn").await.unwrap();
            stream.shutdown().await.unwrap();
            let mut echoed = Vec::new();
            stream.read_to_end(&mut echoed).await.unwrap();
            assert_eq!(echoed, b"custom-alpn");
            server.finish().await.unwrap();
        }
    }
    for (skip, mismatch, name, succeeds) in [
        (false, false, "wrong.test", false),
        (true, false, "wrong.test", true),
        (true, true, "proxy.test", false),
    ] {
        let mut server = Server::start(material.server(&rustls::version::TLS13, mismatch)).await;
        let socket = TcpStream::connect(server.address).await.unwrap();
        let result = client.connect_alpn(socket, name, skip, &[]).await;
        assert_eq!(result.is_ok(), succeeds);
        if let Ok(mut stream) = result {
            stream.shutdown().await.unwrap();
            let mut reply = Vec::new();
            stream.read_to_end(&mut reply).await.unwrap();
            assert!(reply.is_empty());
        }
        let closed = server.finish().await;
        assert_eq!(
            closed.is_ok(),
            succeeds,
            "skip={skip}, mismatch={mismatch}, server={closed:?}"
        );
    }
    assert!(client.verified.alpn_protocols.is_empty());
    assert!(client.insecure.alpn_protocols.is_empty());
    assert_eq!(client.http1_verified.alpn_protocols, [b"http/1.1".to_vec()]);
    assert_eq!(
        client.http_verified.alpn_protocols,
        [b"h2".to_vec(), b"http/1.1".to_vec()]
    );
}

#[tokio::test]
async fn custom_alpn_limits_reject_before_sending_a_clienthello() {
    let client = TlsClient::from_roots(RootCertStore::empty()).unwrap();
    for alpn in [
        vec![Vec::new()],
        vec![vec![b'x'; 256]],
        vec![vec![b'x']; 17],
        vec![vec![b'x'; 255]; 9],
    ] {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let socket = TcpStream::connect(listener.local_addr().unwrap())
            .await
            .unwrap();
        let (mut peer, _) = listener.accept().await.unwrap();
        let error = client
            .connect_alpn(socket, "proxy.test", true, &alpn)
            .await
            .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
        assert_eq!(
            tokio::time::timeout(WAIT, peer.read(&mut [0; 1]))
                .await
                .unwrap()
                .unwrap(),
            0
        );
    }
}
