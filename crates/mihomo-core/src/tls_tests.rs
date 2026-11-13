use super::*;
use mihomo_config::parse_config_str;
use mihomo_protocol::{encode_socks5_reply, parse_socks5_request, Parse, Socks5Command};
use rcgen::{BasicConstraints, CertificateParams, CertifiedIssuer, IsCa, KeyPair, KeyUsagePurpose};
use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::{RootCertStore, ServerConfig};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, UdpSocket};
use tokio_rustls::TlsAcceptor;

fn snapshot(yaml: &str) -> RuntimeSnapshot {
    RuntimeSnapshot::from_config(&parse_config_str(yaml).unwrap()).unwrap()
}

fn target() -> FlowMetadata {
    FlowMetadata::new(
        Network::Tcp,
        Destination::Domain("remote.invalid".into()),
        443,
    )
}

fn fixture() -> (TlsAcceptor, RootCertStore) {
    let mut params = CertificateParams::new(Vec::<String>::new()).unwrap();
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    params.key_usages = vec![
        KeyUsagePurpose::KeyCertSign,
        KeyUsagePurpose::DigitalSignature,
    ];
    let issuer = CertifiedIssuer::self_signed(params, KeyPair::generate().unwrap()).unwrap();
    let signing_key = KeyPair::generate().unwrap();
    let params = CertificateParams::new(vec!["localhost".into(), "127.0.0.1".into()]).unwrap();
    let cert = params
        .signed_by(&signing_key, &issuer)
        .unwrap()
        .der()
        .clone();
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(signing_key.serialize_der()));
    let config =
        ServerConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
            .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![cert, issuer.der().clone()], key)
            .unwrap();
    let mut roots = RootCertStore::empty();
    roots.add(issuer.der().clone()).unwrap();
    (TlsAcceptor::from(Arc::new(config)), roots)
}

#[test]
fn tls_options_compile_without_os_initialization_and_default_names_are_explicit() {
    for (kind, options, expected_name, skip) in [
        ("http", "", "127.0.0.1", false),
        (
            "http",
            ", sni: localhost, skip-cert-verify: true",
            "localhost",
            true,
        ),
        ("http", ", sni: ''", "127.0.0.1", false),
        ("socks5", ", udp: true", "127.0.0.1", false),
        ("socks5", ", skip-cert-verify: true", "127.0.0.1", true),
    ] {
        let state = snapshot(&format!("proxies: [{{name: proxy, type: {kind}, server: 127.0.0.1, port: 1080, tls: true{options}}}]\nrules: ['MATCH,proxy']"));
        assert!(state.unsupported_proxies().is_empty());
        let settings = match &state.adapters[0] {
            TcpAdapter::Http(settings) | TcpAdapter::Socks5(settings) => settings,
            _ => panic!("supported TLS node must remain available"),
        };
        let tls = settings.tls.as_ref().unwrap();
        assert_eq!(tls.server_name, expected_name);
        assert_eq!(tls.skip_cert_verify, skip);
        assert!(state.tls.get().is_none());
        assert!(state.resolver.get().is_none());
    }
}

#[test]
fn tls_options_are_typed_even_when_plain_and_unknown_features_stay_isolated() {
    for kind in ["http", "socks5"] {
        let extra = if kind == "http" {
            ", sni: localhost"
        } else {
            ""
        };
        let state = snapshot(&format!("proxies: [{{name: proxy, type: {kind}, server: 127.0.0.1, port: 1080, skip-cert-verify: true, certificate: ignored, private-key: ignored, fingerprint: ignored{extra}}}]\nrules: ['MATCH,proxy']"));
        assert!(state.unsupported_proxies().is_empty());
        assert!(match &state.adapters[0] {
            TcpAdapter::Http(settings) | TcpAdapter::Socks5(settings) => settings.tls.is_none(),
            _ => false,
        });
        state.initialize_tls().unwrap();
        assert!(state.tls.get().is_none());
    }
    for node in [
        "{type: http, skip-cert-verify: 'true'}",
        "{type: http, sni: false}",
        "{type: http, certificate: false}",
        "{type: socks5, sni: localhost}",
        "{type: socks5, servername: localhost}",
        "{type: http, tls: true, sni: 'bad:name'}",
        "{type: http, tls: true, certificate: synthetic-cert}",
        "{type: socks5, tls: true, private-key: synthetic-key}",
        "{type: http, tls: true, fingerprint: synthetic-pin}",
        "{type: socks5, tls: true, client-fingerprint: chrome}",
        "{type: direct, tls: true}",
    ] {
        let node = node.trim_start_matches('{').trim_end_matches('}');
        let state = snapshot(&format!("proxies: [{{name: proxy, server: 127.0.0.1, port: 1080, {node}}}]\nrules: ['MATCH,proxy']"));
        assert_eq!(state.unsupported_proxies().len(), 1, "{node}");
        assert!(!format!("{state:?}").contains("synthetic-cert"));
        state.initialize_tls().unwrap();
        assert!(state.tls.get().is_none());
    }
}

#[test]
fn tls_initialization_skips_plain_nodes_and_caches_sanitized_failures() {
    for yaml in [
        "{}",
        "proxies: [{name: proxy, type: http, server: localhost, port: 1080}]",
    ] {
        let state = snapshot(yaml);
        state.initialize_tls().unwrap();
        assert!(state.tls.get().is_none());
    }
    let state =
        snapshot("proxies: [{name: proxy, type: http, server: localhost, port: 1080, tls: true}]");
    assert!(state
        .tls
        .set(Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "synthetic-private-error"
        )))
        .is_ok());
    for _ in 0..2 {
        let error = state.initialize_tls().unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
        assert_eq!(error.to_string(), "cannot initialize runtime TLS client");
    }
}

#[test]
fn tls_initialization_requires_native_trust_only_for_verified_supported_nodes() {
    let state = snapshot("proxies: [{name: insecure, type: socks5, server: 127.0.0.1, port: 1080, tls: true, skip-cert-verify: true}, {name: isolated, type: http, server: localhost, port: 8080, tls: true, certificate: synthetic-cert}]");
    assert_eq!(state.tls_requirement(), Some(false));
    state.initialize_tls().unwrap();
    assert!(state.tls.get().unwrap().is_ok());
    let state = snapshot("proxies: [{name: insecure, type: socks5, server: 127.0.0.1, port: 1080, tls: true, skip-cert-verify: true}, {name: verified, type: http, server: localhost, port: 8080, tls: true}]");
    assert_eq!(state.tls_requirement(), Some(true));
    assert!(state.tls.get().is_none());
    let plain = snapshot(
        "proxies: [{name: ignored, type: http, server: 127.0.0.1, port: 8080, sni: 'bad:name'}]",
    );
    assert!(plain.unsupported_proxies().is_empty());
    assert_eq!(plain.tls_requirement(), None);
}

#[test]
fn mixed_protocol_tls_requirements_ignore_reality_and_isolated_nodes_in_either_order() {
    let reality = "{name: reality, type: vless, server: 127.0.0.1, port: 443, uuid: b831381d-6324-4d53-ad4f-8cda48b30811, tls: true, servername: example.test, reality-opts: {public-key: hSDwCYkwp1R0i33ctD73Wg2_Og0mOBr066SpjqqbTmo}}";
    let isolated = "{name: isolated, type: http, server: 127.0.0.1, port: 443, tls: true, certificate: private-sentinel}";
    let insecure_vmess = "{name: vmess, type: vmess, server: 127.0.0.1, port: 443, uuid: b831381d-6324-4d53-ad4f-8cda48b30811, tls: true, skip-cert-verify: true}";
    let insecure_trojan = "{name: trojan, type: trojan, server: 127.0.0.1, port: 443, password: fixture-password, skip-cert-verify: true}";
    let verified_vless = "{name: vless, type: vless, server: 127.0.0.1, port: 443, uuid: b831381d-6324-4d53-ad4f-8cda48b30811, tls: true}";
    for (extra, expected) in [
        (vec![], None),
        (vec![insecure_vmess, insecure_trojan], Some(false)),
        (
            vec![insecure_vmess, verified_vless, insecure_trojan],
            Some(true),
        ),
    ] {
        for reverse in [false, true] {
            let mut nodes = vec![reality, isolated];
            nodes.extend(&extra);
            if reverse {
                nodes.reverse();
            }
            let state = snapshot(&format!("proxies: [{}]", nodes.join(",")));
            assert_eq!(state.unsupported_proxies().len(), 1);
            assert_eq!(state.tls_requirement(), expected);
            assert!(state.tls.get().is_none());
            assert!(state.resolver.get().is_none());
            if expected.is_none() {
                state.initialize_tls().unwrap();
                assert!(state.tls.get().is_none());
            }
        }
    }
}

async fn socks_request<S: AsyncRead + AsyncWrite + Unpin>(stream: &mut S, command: Socks5Command) {
    let mut greeting = [0; 3];
    stream.read_exact(&mut greeting).await.unwrap();
    assert_eq!(greeting, [5, 1, 2]);
    stream.write_all(&[5, 2]).await.unwrap();
    stream.flush().await.unwrap();
    assert_eq!(stream.read_u8().await.unwrap(), 1);
    let length = stream.read_u8().await.unwrap();
    let mut user = vec![0; usize::from(length)];
    stream.read_exact(&mut user).await.unwrap();
    assert_eq!(user, b"user");
    let length = stream.read_u8().await.unwrap();
    let mut password = vec![0; usize::from(length)];
    stream.read_exact(&mut password).await.unwrap();
    assert_eq!(password, b"pass");
    stream.write_all(&[1, 0]).await.unwrap();
    stream.flush().await.unwrap();
    let mut request = Vec::new();
    loop {
        assert!(request.len() < 262);
        request.push(stream.read_u8().await.unwrap());
        match parse_socks5_request(&request) {
            Parse::NeedMore => {}
            Parse::Ready((request, _)) => {
                assert_eq!(request.command, command);
                if command == Socks5Command::Connect {
                    assert_eq!(request.address.address, b"remote.invalid");
                }
                return;
            }
            Parse::Error => panic!("malformed SOCKS request over TLS"),
        }
    }
}

#[tokio::test]
async fn tls_http_and_socks_tcp_keep_authentication_preload_and_half_close() {
    tokio::time::timeout(Duration::from_secs(5), async {
        for kind in ["http", "socks5"] {
            let (acceptor, roots) = fixture();
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let endpoint = listener.local_addr().unwrap();
            let server = tokio::spawn(async move {
                let (socket, _) = listener.accept().await.unwrap();
                let mut stream = acceptor.accept(socket).await.unwrap();
                if kind == "http" {
                    let mut request = Vec::new();
                    while !request.ends_with(b"\r\n\r\n") {
                        assert!(request.len() < 8192);
                        request.push(stream.read_u8().await.unwrap());
                    }
                    assert!(request.starts_with(b"CONNECT remote.invalid:443 HTTP/1.1\r\n"));
                    assert!(String::from_utf8(request).unwrap().contains("Proxy-Authorization: Basic dXNlcjpwYXNz\r\n"));
                    stream.write_all(b"HTTP/1.1 200 OK\r\n\r\nearly").await.unwrap();
                } else {
                    socks_request(&mut stream, Socks5Command::Connect).await;
                    stream.write_all(encode_socks5_reply(0, &Destination::Ip(Ipv4Addr::LOCALHOST.into()), 443).unwrap().as_bytes()).await.unwrap();
                    stream.write_all(b"early").await.unwrap();
                }
                stream.flush().await.unwrap();
                let mut upload = Vec::new();
                stream.read_to_end(&mut upload).await.unwrap();
                assert_eq!(upload, b"upload");
                stream.write_all(b"tail").await.unwrap();
                stream.shutdown().await.unwrap();
            });
            let state = snapshot(&format!("proxies: [{{name: proxy, type: {kind}, server: 127.0.0.1, port: {}, tls: true, username: user, password: pass}}]\nrules: ['MATCH,proxy']", endpoint.port()));
            // Synthetic roots and a literal proxy need no native DNS state.
            state.resolver.set(mihomo_transport::AddressResolver::from_nameserver("127.0.0.1:9".parse().unwrap())).unwrap();
            assert!(state.tls.set(Ok(TlsClient::from_roots(roots).unwrap())).is_ok());
            let mut stream = state.connect_tcp(&target()).await.unwrap();
            let mut early = [0; 5];
            stream.read_exact(&mut early).await.unwrap();
            assert_eq!(&early, b"early");
            stream.write_all(b"upload").await.unwrap();
            stream.shutdown().await.unwrap();
            let mut tail = Vec::new();
            stream.read_to_end(&mut tail).await.unwrap();
            assert_eq!(tail, b"tail");
            server.await.unwrap();
            state.shutdown_resolver().await;
        }
    }).await.expect("authenticated TLS TCP proxies must preserve tunneled half-close");
}

#[tokio::test]
async fn tls_http_sni_override_and_skip_verification_are_applied() {
    tokio::time::timeout(Duration::from_secs(5), async {
        for skip in [false, true] {
            let (acceptor, roots) = fixture();
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let endpoint = listener.local_addr().unwrap();
            let server = tokio::spawn(async move {
                let (socket, _) = listener.accept().await.unwrap();
                let mut stream = acceptor.accept(socket).await.unwrap();
                assert_eq!(stream.get_ref().1.server_name(), Some(if skip { "untrusted.integration.test" } else { "localhost" }));
                let mut request = Vec::new();
                while !request.ends_with(b"\r\n\r\n") { request.push(stream.read_u8().await.unwrap()); }
                stream.write_all(b"HTTP/1.1 200 OK\r\n\r\n").await.unwrap();
                stream.shutdown().await.unwrap();
            });
            let name = if skip { "untrusted.integration.test" } else { "localhost" };
            let state = snapshot(&format!("proxies: [{{name: proxy, type: http, server: 127.0.0.1, port: {}, tls: true, sni: {name}, skip-cert-verify: {skip}}}]\nrules: ['MATCH,proxy']", endpoint.port()));
            // SNI is a certificate name, not a locally resolved dial target.
            state.resolver.set(mihomo_transport::AddressResolver::from_nameserver("127.0.0.1:9".parse().unwrap())).unwrap();
            let roots = if skip { RootCertStore::empty() } else { roots };
            assert!(state.tls.set(Ok(TlsClient::from_roots(roots).unwrap())).is_ok());
            let _stream = state.connect_tcp(&target()).await.unwrap();
            server.await.unwrap();
            state.shutdown_resolver().await;
        }
    }).await.expect("HTTP TLS name override and explicit skip policy must be used");
}

#[tokio::test]
async fn tls_untrusted_or_wrong_name_is_rejected_without_direct_fallback() {
    tokio::time::timeout(Duration::from_secs(5), async {
        for untrusted in [false, true] {
            let (acceptor, roots) = fixture();
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let endpoint = listener.local_addr().unwrap();
            let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let origin_addr = origin.local_addr().unwrap();
            let server = tokio::spawn(async move {
                let (socket, _) = listener.accept().await.unwrap();
                assert!(acceptor.accept(socket).await.is_err());
            });
            let sni = if untrusted { "localhost" } else { "wrong.integration.test" };
            let state = snapshot(&format!("proxies: [{{name: proxy, type: http, server: 127.0.0.1, port: {}, tls: true, sni: {sni}}}]\nrules: ['MATCH,proxy', 'MATCH,DIRECT']", endpoint.port()));
            let roots = if untrusted { RootCertStore::empty() } else { roots };
            assert!(state.tls.set(Ok(TlsClient::from_roots(roots).unwrap())).is_ok());
            let flow = FlowMetadata::new(Network::Tcp, Destination::Ip(origin_addr.ip()), origin_addr.port());
            assert!(state.connect_tcp(&flow).await.is_err());
            assert!(tokio::time::timeout(Duration::from_millis(50), origin.accept()).await.is_err());
            server.await.unwrap();
            state.shutdown_resolver().await;
        }
    }).await.expect("TLS verification failure must remain fail-closed");
}

#[tokio::test]
async fn tls_socks_udp_owns_the_tls_control_and_connects_real_bound_udp() {
    tokio::time::timeout(Duration::from_secs(5), async {
        let (acceptor, roots) = fixture();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let endpoint = listener.local_addr().unwrap();
        let relay = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let bound = relay.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (socket, _) = listener.accept().await.unwrap();
            let mut stream = acceptor.accept(socket).await.unwrap();
            socks_request(&mut stream, Socks5Command::UdpAssociate).await;
            stream.write_all(encode_socks5_reply(0, &Destination::Ip(bound.ip()), bound.port()).unwrap().as_bytes()).await.unwrap();
            stream.flush().await.unwrap();
            match stream.read(&mut [0]).await { Ok(0) => {}, Err(error) if error.kind()==io::ErrorKind::UnexpectedEof => {}, other => panic!("dropping UDP proxy must close TLS control: {other:?}") }
        });
        let state = snapshot(&format!("proxies: [{{name: proxy, type: socks5, server: 127.0.0.1, port: {}, tls: true, udp: true, username: user, password: pass}}]\nrules: ['MATCH,proxy']", endpoint.port()));
        assert!(state.tls.set(Ok(TlsClient::from_roots(roots).unwrap())).is_ok());
        let proxy = state.connect_udp_proxy(state.registry.resolve_name("proxy").unwrap()).await.unwrap();
        assert_eq!(proxy.control.peer_addr().unwrap(), endpoint);
        assert_eq!(proxy.socket.peer_addr().unwrap(), bound);
        proxy.socket.send(b"udp over TLS control").await.unwrap();
        let mut bytes = [0; 64];
        let (length, source) = relay.recv_from(&mut bytes).await.unwrap();
        assert_eq!(&bytes[..length], b"udp over TLS control");
        relay.send_to(b"reply", source).await.unwrap();
        let length = proxy.socket.recv(&mut bytes).await.unwrap();
        assert_eq!(&bytes[..length], b"reply");
        drop(proxy);
        server.await.unwrap();
        state.shutdown_resolver().await;
    }).await.expect("SOCKS5 UDP must retain a real TLS control connection");
}
