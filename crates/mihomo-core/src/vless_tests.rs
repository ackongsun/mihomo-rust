use super::*;
use mihomo_config::parse_config_str;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

const USER: &str = "b831381d-6324-4d53-ad4f-8cda48b30811";
const KEY: &str = "hSDwCYkwp1R0i33ctD73Wg2_Og0mOBr066SpjqqbTmo";

fn state(options: &str) -> RuntimeSnapshot {
    let yaml = format!(
        "proxies: [{{name: proxy, type: vless, server: 127.0.0.1, port: 8388, uuid: {USER}{options}}}]\nproxy-groups: [{{name: choice, type: select, proxies: [proxy,DIRECT]}}]\nrules: ['MATCH,choice']"
    );
    RuntimeSnapshot::from_config(&parse_config_str(&yaml).unwrap()).unwrap()
}

#[test]
fn compiles_vless_reality_vision_and_ordinary_streams_without_io() {
    for options in [
        "".to_string(),
        ", network: tcp, encryption: none, udp: true".into(),
        ", tls: true, servername: proxy.test".into(),
        ", tls: true, servername: proxy.test, flow: xtls-rprx-vision".into(),
        ", tls: true, network: tcp, servername: proxy.test, flow: xtls-rprx-vision, udp: true".into(),
        ", tls: true, network: '', servername: proxy.test, flow: xtls-rprx-vision, skip-cert-verify: true".into(),
        format!(", tls: true, servername: example.test, reality-opts: {{public-key: {KEY}}}"),
        format!(", tls: true, servername: example.test, reality-opts: {{public-key: {KEY}, short-id: ab12}}, client-fingerprint: firefox, flow: xtls-rprx-vision, udp: true, packet-encoding: xudp"),
    ] {
        let state = state(&options);
        assert!(state.unsupported_proxies().is_empty(), "{options}");
        let route = state.registry.resolve_name("proxy").unwrap();
        assert_eq!(state.registry.describe(route).adapter_type, AdapterType::Vless);
        assert_eq!(state.registry.describe(route).udp, options.contains("udp: true"));
        assert!(state.resolver.get().is_none());
        assert!(state.tls.get().is_none());
        assert!(!format!("{state:?}").contains(USER));
        assert!(!format!("{state:?}").contains(KEY));
        if options.contains("reality-opts") { assert!(state.tls_requirement().is_none()); }
    }
}

#[test]
fn optional_browser_fingerprints_preserve_native_tls_names_and_verification() {
    for fingerprint in ["chrome", "safari", "ios", "private-unimplemented-profile"] {
        for (transport, expected_name) in [
            (", network: tcp, servername: sni.example", "sni.example"),
            (
                ", network: ws, servername: sni.example, ws-opts: {headers: {Host: cdn.example}}",
                "sni.example",
            ),
            (
                ", network: ws, ws-opts: {headers: {Host: cdn.example}}",
                "cdn.example",
            ),
        ] {
            let state = state(&format!(
                ", tls: true, client-fingerprint: {fingerprint}{transport}"
            ));
            assert!(
                state.unsupported_proxies().is_empty(),
                "{fingerprint}/{transport}"
            );
            let TcpAdapter::Vless(settings) = &state.adapters[0] else {
                panic!("optional browser metadata must not isolate the VLESS node");
            };
            let tls = settings.endpoint.tls.as_ref().unwrap();
            assert_eq!(tls.server_name, expected_name);
            assert!(
                !tls.skip_cert_verify,
                "fingerprint fallback must not disable certificate verification"
            );
            assert_eq!(state.tls_requirement(), Some(true));
            assert!(state.tls.get().is_none());
            assert!(state.resolver.get().is_none());
        }
        let inactive = state(&format!(", client-fingerprint: {fingerprint}"));
        assert!(inactive.unsupported_proxies().is_empty());
        assert_eq!(inactive.tls_requirement(), None);
    }
}

#[test]
fn optional_fingerprint_fallback_keeps_malformed_and_authentication_options_isolated() {
    for options in [
        ", client-fingerprint: false".to_owned(),
        ", tls: true, client-fingerprint: 7".into(),
        ", tls: true, client-fingerprint: [private-sentinel]".into(),
        ", tls: true, client-fingerprint: {private-sentinel: value}".into(),
        ", tls: true, client-fingerprint: safari, servername: 'bad:name'".into(),
        ", tls: true, client-fingerprint: safari, fingerprint: private-sentinel".into(),
        ", tls: true, client-fingerprint: safari, certificate: private-sentinel".into(),
        format!(", tls: true, servername: example.test, client-fingerprint: safari, reality-opts: {{public-key: {KEY}, short-id: zz}}"),
        ", tls: true, servername: example.test, client-fingerprint: ios, reality-opts: {public-key: private-sentinel}".into(),
    ] {
        let state = state(&options);
        assert_eq!(state.unsupported_proxies().len(), 1, "{options}");
        assert!(state.tls.get().is_none());
        assert!(state.resolver.get().is_none());
        assert!(!state.unsupported_proxies()[0].reason.contains("private-sentinel"));
    }
    for fingerprint in [
        "safari",
        "ios",
        "chrome133",
        "private-unimplemented-profile",
    ] {
        let state = state(&format!(", tls: true, servername: example.test, client-fingerprint: {fingerprint}, reality-opts: {{public-key: {KEY}, short-id: ab12}}"));
        assert!(state.unsupported_proxies().is_empty(), "{fingerprint}");
        assert_eq!(
            state.tls_requirement(),
            None,
            "Reality retains its own authenticated TLS transport"
        );
        assert!(state.tls.get().is_none());
        assert!(state.resolver.get().is_none());
    }
}

#[tokio::test]
async fn optional_browser_fingerprint_native_tls_validates_certificates_and_carries_vless() {
    use std::sync::Arc;
    tokio::time::timeout(Duration::from_secs(5), async {
        for (fingerprint, trusted, servername, accepted) in [
            ("chrome", true, "proxy.test", true),
            ("safari", true, "proxy.test", true),
            ("private-unimplemented-profile", false, "proxy.test", false),
            ("chrome", true, "wrong.test", false),
        ] {
            let (config, certificate) = vision_tls_server(&[&rustls::version::TLS13]);
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let yaml = format!("proxies: [{{name: proxy, type: vless, server: 127.0.0.1, port: {}, uuid: {USER}, tls: true, servername: {servername}, client-fingerprint: {fingerprint}}}]\nrules: ['MATCH,proxy']", listener.local_addr().unwrap().port());
            let state = RuntimeSnapshot::from_config(&parse_config_str(&yaml).unwrap()).unwrap();
            assert!(state.unsupported_proxies().is_empty());
            let mut roots = rustls::RootCertStore::empty();
            if trusted {
                roots.add(certificate).unwrap();
            }
            state.tls.set(Ok(TlsClient::from_roots(roots).unwrap())).unwrap();
            let client = async {
                let flow = FlowMetadata::new(Network::Tcp, Destination::Domain("private.invalid".into()), 443);
                let result = state.connect_tcp(&flow).await;
                if accepted {
                    let mut stream = result.unwrap();
                    let mut bytes = [0; 2];
                    stream.read_exact(&mut bytes).await.unwrap();
                    assert_eq!(&bytes, b"ok");
                } else {
                    assert!(result.is_err(), "fallback must retain certificate and SNI validation");
                }
            };
            let server = async {
                let (socket, _) = listener.accept().await.unwrap();
                let result = tokio_rustls::TlsAcceptor::from(Arc::new(config)).accept(socket).await;
                if accepted {
                    let mut stream = result.unwrap();
                    assert_eq!(stream.get_ref().1.server_name(), Some("proxy.test"));
                    let mut request = [0; 22];
                    stream.read_exact(&mut request).await.unwrap();
                    assert_eq!(&request[17..], &[0, 1, 1, 187, 2]);
                    let length = stream.read_u8().await.unwrap();
                    let mut host = vec![0; usize::from(length)];
                    stream.read_exact(&mut host).await.unwrap();
                    assert_eq!(host, b"private.invalid");
                    stream.write_all(&[0, 0, b'o', b'k']).await.unwrap();
                    stream.flush().await.unwrap();
                } else {
                    assert!(result.is_err());
                }
            };
            tokio::join!(client, server);
        }
    }).await.expect("bounded local native-TLS fingerprint fallback fixture");
}

#[test]
fn vless_websocket_tcp_and_xudp_compile_and_tls_uses_host_fallback() {
    for options in [
        ", network: ws",
        ", network: ws, udp: true, ws-opts: {path: /proxy, headers: {Host: cdn.example}}",
        ", network: ws, tls: true, servername: sni.example, ws-opts: {headers: {Host: cdn.example}}",
        ", network: ws, ws-opts: {path: '/proxy?ed=2048'}",
        ", network: ws, ws-opts: {max-early-data: 256, early-data-header-name: Sec-WebSocket-Protocol}",
    ] {
        let state = state(options);
        assert!(state.unsupported_proxies().is_empty(), "{options}");
        let route = state.registry.resolve_name("proxy").unwrap();
        assert_eq!(
            state.registry.describe(route).udp,
            options.contains("udp: true")
        );
        assert!(state.resolver.get().is_none());
        assert!(state.tls.get().is_none());
    }
    let state = state(", network: ws, tls: true, ws-opts: {headers: {Host: cdn.example}}");
    let TcpAdapter::Vless(settings) = &state.adapters[0] else {
        panic!("VLESS websocket settings");
    };
    assert_eq!(
        settings.endpoint.tls.as_ref().unwrap().server_name,
        "cdn.example"
    );
}

#[tokio::test]
async fn websocket_cannot_enable_reality_or_vision_raw_handoff() {
    for options in [
        ", network: ws, flow: xtls-rprx-vision".to_owned(),
        ", network: ws, tls: true, flow: xtls-rprx-vision".into(),
        format!(
            ", network: ws, tls: true, servername: example.test, reality-opts: {{public-key: {KEY}}}"
        ),
        format!(
            ", network: ws, tls: true, servername: example.test, flow: xtls-rprx-vision, reality-opts: {{public-key: {KEY}}}"
        ),
        ", network: ws, ws-opts: {v2ray-http-upgrade: true}".into(),
        ", network: ws, ws-opts: {headers: {X-Fixture: false}}".into(),
    ] {
        let state = state(&options);
        assert_eq!(state.unsupported_proxies().len(), 1, "{options}");
        let flow = FlowMetadata::new(
            Network::Tcp,
            Destination::Domain("private.invalid".into()),
            443,
        );
        assert_eq!(
            state.connect_tcp(&flow).await.unwrap_err().kind(),
            io::ErrorKind::Unsupported
        );
        assert!(state.resolver.get().is_none());
        assert!(state.tls.get().is_none());
    }
}

#[tokio::test]
async fn unsupported_vless_options_remain_isolated_and_fail_before_dns() {
    for options in [
        ", network: http".to_string(),
        ", network: grpc".into(),
        ", network: 7".into(),
        ", flow: xtls-rprx-direct".into(),
        ", flow: xtls-rprx-vision".into(),
        ", encryption: aes-128-gcm".into(),
        ", udp: 'true'".into(),
        ", packet-encoding: packetaddr".into(),
        ", packet-addr: true".into(),
        ", username: synthetic-secret".into(),
        ", headers: {X-Test: synthetic-secret}".into(),
        ", reality-opts: {}".into(),
        format!(", reality-opts: {{public-key: {KEY}}}"),
        ", tls: true, reality-opts: {public-key: synthetic-secret}".into(),
        format!(", tls: true, reality-opts: {{public-key: {KEY}, short-id: zz}}"),
    ] {
        let state = state(&options);
        assert_eq!(state.unsupported_proxies().len(), 1, "{options}");
        let request = FlowMetadata::new(
            Network::Tcp,
            Destination::Domain("private.invalid".into()),
            443,
        );
        let error = state.connect_tcp(&request).await.unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::Unsupported, "{options}");
        assert!(!error.to_string().contains("synthetic-secret"));
        state.initialize_tls().unwrap();
        assert!(state.resolver.get().is_none());
        assert!(state.tls.get().is_none());
    }
}

#[tokio::test]
async fn vless_udp_routes_follow_selection_and_require_explicit_capability() {
    let state = state(", udp: true");
    let route = state.registry.resolve_name("proxy").unwrap();
    let target = "192.0.2.1:53".parse::<std::net::SocketAddr>().unwrap();
    let flow = FlowMetadata::new(Network::Udp, Destination::Ip(target.ip()), target.port());
    assert_eq!(
        state.udp_route(&flow).await.unwrap(),
        UdpRoute::Vless { route, target }
    );
    assert!(state.select_group("choice", "DIRECT"));
    assert_eq!(
        state.udp_route(&flow).await.unwrap(),
        UdpRoute::Direct(target)
    );
    let disabled = self::state("");
    let error = disabled.connect_vless_udp_proxy(route).await.unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::Unsupported);
    assert!(disabled.resolver.get().is_none());
}

#[tokio::test]
async fn vless_plain_runtime_preserves_domain_and_response_payload() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let config = parse_config_str(&format!("proxies: [{{name: proxy, type: vless, server: 127.0.0.1, port: {}, uuid: {USER}}}]\nrules: ['MATCH,proxy']", listener.local_addr().unwrap().port())).unwrap();
    let state = RuntimeSnapshot::from_config(&config).unwrap();
    let server = async {
        let (mut socket, _) = listener.accept().await.unwrap();
        let mut header = [0; 22];
        socket.read_exact(&mut header).await.unwrap();
        assert_eq!(header[0], 0);
        assert_eq!(&header[17..], &[0, 1, 1, 187, 2]);
        let length = socket.read_u8().await.unwrap();
        let mut domain = vec![0; usize::from(length)];
        socket.read_exact(&mut domain).await.unwrap();
        assert_eq!(&domain, b"private.invalid");
        socket
            .write_all(&[0, 3, 7, 8, 9, b'p', b'o', b'n', b'g'])
            .await
            .unwrap();
        let mut ping = [0; 4];
        socket.read_exact(&mut ping).await.unwrap();
        assert_eq!(&ping, b"ping");
        socket.shutdown().await.unwrap();
    };
    let client = async {
        let flow = FlowMetadata::new(
            Network::Tcp,
            Destination::Domain("private.invalid".into()),
            443,
        );
        let mut tunnel = state.connect_tcp(&flow).await.unwrap();
        tunnel.write_all(b"ping").await.unwrap();
        tunnel.flush().await.unwrap();
        let mut pong = [0; 4];
        tunnel.read_exact(&mut pong).await.unwrap();
        assert_eq!(&pong, b"pong");
    };
    tokio::time::timeout(Duration::from_secs(5), async {
        tokio::join!(client, server);
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn vless_tls_finishes_before_request_and_uses_requested_server_name() {
    use rustls::pki_types::PrivatePkcs8KeyDer;
    use std::sync::Arc;
    let generated = rcgen::generate_simple_self_signed(vec!["proxy.test".into()]).unwrap();
    let config = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_protocol_versions(&[&rustls::version::TLS13])
    .unwrap()
    .with_no_client_auth()
    .with_single_cert(
        vec![generated.cert.der().clone()],
        PrivatePkcs8KeyDer::from(generated.signing_key.serialize_der()).into(),
    )
    .unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let yaml = format!(
        "proxies: [{{name: proxy, type: vless, server: 127.0.0.1, port: {}, uuid: {USER}, tls: true, servername: proxy.test, skip-cert-verify: true}}]\nrules: ['MATCH,proxy']",
        listener.local_addr().unwrap().port()
    );
    let state = RuntimeSnapshot::from_config(&parse_config_str(&yaml).unwrap()).unwrap();
    let client = async {
        let flow = FlowMetadata::new(
            Network::Tcp,
            Destination::Domain("private.invalid".into()),
            443,
        );
        let mut stream = state.connect_tcp(&flow).await.unwrap();
        let mut payload = [0; 2];
        stream.read_exact(&mut payload).await.unwrap();
        assert_eq!(&payload, b"ok");
    };
    let server = async {
        let (socket, _) = listener.accept().await.unwrap();
        let mut stream = tokio_rustls::TlsAcceptor::from(Arc::new(config))
            .accept(socket)
            .await
            .unwrap();
        assert_eq!(stream.get_ref().1.server_name(), Some("proxy.test"));
        let mut request = [0; 22];
        stream.read_exact(&mut request).await.unwrap();
        assert_eq!(&request[17..], &[0, 1, 1, 187, 2]);
        let length = stream.read_u8().await.unwrap();
        let mut host = vec![0; length as usize];
        stream.read_exact(&mut host).await.unwrap();
        assert_eq!(&host, b"private.invalid");
        stream.write_all(&[0, 0, b'o', b'k']).await.unwrap();
        stream.flush().await.unwrap();
    };
    tokio::time::timeout(Duration::from_secs(5), async {
        tokio::join!(client, server);
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn vless_xudp_runtime_carries_two_targets_and_empty_datagrams_on_one_connection() {
    use mihomo_protocol::Parse;
    use mihomo_vless::xudp::{encode_xudp, parse_xudp, XudpEncode, XudpHost, XudpStatus};
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let yaml = format!(
        "proxies: [{{name: proxy, type: vless, server: 127.0.0.1, port: {}, uuid: {USER}, udp: true}}]\nrules: ['MATCH,proxy']",
        listener.local_addr().unwrap().port()
    );
    let state = RuntimeSnapshot::from_config(&parse_config_str(&yaml).unwrap()).unwrap();
    let route = state.registry.resolve_name("proxy").unwrap();
    let targets = [
        "192.0.2.1:53".parse::<std::net::SocketAddr>().unwrap(),
        "[2001:db8::2]:5353".parse().unwrap(),
    ];
    let client = async {
        let mut stream = state.connect_vless_udp_proxy(route).await.unwrap();
        for (index, target) in targets.into_iter().enumerate() {
            let payload: &[u8] = if index == 0 { b"one" } else { b"" };
            stream.send(target, payload).await.unwrap();
            let mut reply = [0; 32];
            let (length, source) = stream.recv(&mut reply).await.unwrap().unwrap();
            assert_eq!(source, target);
            assert_eq!(&reply[..length], payload);
        }
    };
    let server = async {
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut request = [0; 19];
        stream.read_exact(&mut request).await.unwrap();
        assert_eq!(&request[17..], &[0, 3]);
        stream.write_all(&[0, 0]).await.unwrap();
        for (index, target) in targets.into_iter().enumerate() {
            let header_length = stream.read_u16().await.unwrap() as usize;
            assert!((4..=272).contains(&header_length));
            let mut frame = vec![0; header_length + 2];
            frame[..2].copy_from_slice(&(header_length as u16).to_be_bytes());
            stream.read_exact(&mut frame[2..]).await.unwrap();
            assert_eq!(frame[5] & 1, 1);
            let length = stream.read_u16().await.unwrap() as usize;
            frame.extend_from_slice(&(length as u16).to_be_bytes());
            let start = frame.len();
            frame.resize(start + length, 0);
            stream.read_exact(&mut frame[start..]).await.unwrap();
            let Parse::Ready((parsed, consumed)) = parse_xudp(&frame) else {
                panic!("XUDP frame must parse");
            };
            assert_eq!(consumed, frame.len());
            assert_eq!(
                parsed.status,
                if index == 0 {
                    XudpStatus::New
                } else {
                    XudpStatus::Keep
                }
            );
            assert_eq!(parsed.target.unwrap().host, XudpHost::Ip(target.ip()));
            let destination = Destination::Ip(target.ip());
            let mut reply = vec![0; 1024];
            let length = encode_xudp(
                &XudpEncode {
                    session: 0,
                    status: XudpStatus::Keep,
                    error: false,
                    target: Some((&destination, target.port())),
                    global_id: None,
                    payload: parsed.payload,
                },
                &mut reply,
            )
            .unwrap();
            stream.write_all(&reply[..length]).await.unwrap();
        }
    };
    tokio::time::timeout(Duration::from_secs(5), async {
        tokio::join!(client, server);
    })
    .await
    .unwrap();
}

#[test]
fn ordinary_tls_vision_participates_in_tls_resource_scan_without_initializing_it() {
    for (options, need_verified) in [
        (", tls: true, flow: xtls-rprx-vision", true),
        (
            ", tls: true, flow: xtls-rprx-vision, skip-cert-verify: false, udp: true",
            true,
        ),
        (
            ", tls: true, flow: xtls-rprx-vision, skip-cert-verify: true, udp: true",
            false,
        ),
    ] {
        let state = state(options);
        assert!(state.unsupported_proxies().is_empty());
        assert_eq!(state.tls_requirement(), Some(need_verified));
        assert!(state.tls.get().is_none());
        assert!(state.resolver.get().is_none());
    }
    for options in [
        ", flow: xtls-rprx-vision",
        ", tls: true, network: ws, flow: xtls-rprx-vision",
        ", tls: true, flow: xtls-rprx-vision, alpn: [h2]",
        ", tls: true, flow: xtls-rprx-direct",
    ] {
        let state = state(options);
        assert_eq!(state.unsupported_proxies().len(), 1);
        assert_eq!(state.tls_requirement(), None);
        assert!(state.tls.get().is_none());
    }
}

const USER_BYTES: [u8; 16] = [
    0xb8, 0x31, 0x38, 0x1d, 0x63, 0x24, 0x4d, 0x53, 0xad, 0x4f, 0x8c, 0xda, 0x48, 0xb3, 0x08, 0x11,
];

fn vision_tls_server(
    versions: &[&'static rustls::SupportedProtocolVersion],
) -> (
    rustls::ServerConfig,
    rustls::pki_types::CertificateDer<'static>,
) {
    use rustls::pki_types::PrivatePkcs8KeyDer;
    use std::sync::Arc;
    let generated = rcgen::generate_simple_self_signed(vec!["proxy.test".into()]).unwrap();
    let certificate = generated.cert.der().clone();
    let mut config = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_protocol_versions(versions)
    .unwrap()
    .with_no_client_auth()
    .with_single_cert(
        vec![certificate.clone()],
        PrivatePkcs8KeyDer::from(generated.signing_key.serialize_der()).into(),
    )
    .unwrap();
    // Offering these server-side detects an accidental HTTP/1 Vision profile.
    config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    (config, certificate)
}

fn vision_tls_state(port: u16, extra: &str, roots: rustls::RootCertStore) -> RuntimeSnapshot {
    let yaml = format!(
        "proxies: [{{name: proxy, type: vless, server: 127.0.0.1, port: {port}, uuid: {USER}, tls: true, flow: xtls-rprx-vision{extra}}}]\nrules: ['MATCH,proxy']"
    );
    let state = RuntimeSnapshot::from_config(&parse_config_str(&yaml).unwrap()).unwrap();
    assert!(state.unsupported_proxies().is_empty());
    // Tests use only synthetic roots, never the machine's trust store.
    state
        .tls
        .set(Ok(TlsClient::from_roots(roots).unwrap()))
        .unwrap();
    state
}

async fn read_vision_request<S: tokio::io::AsyncRead + Unpin>(stream: &mut S, mux: bool) {
    let mut expected = vec![0];
    expected.extend_from_slice(&USER_BYTES);
    expected.extend_from_slice(&[18, 10, 16]);
    expected.extend_from_slice(b"xtls-rprx-vision");
    expected.push(if mux { 3 } else { 1 });
    if !mux {
        expected.extend_from_slice(&[1, 187, 2, 15]);
        expected.extend_from_slice(b"private.invalid");
    }
    let mut request = vec![0; expected.len()];
    stream.read_exact(&mut request).await.unwrap();
    assert_eq!(request, expected);
    let (content, _) = read_vision_frame(stream, true).await;
    assert!(
        content.is_empty(),
        "initial Vision padding must precede application data"
    );
}

async fn read_vision_frame<S: tokio::io::AsyncRead + Unpin>(
    stream: &mut S,
    first: bool,
) -> (Vec<u8>, u8) {
    if first {
        let mut uuid = [0; 16];
        stream.read_exact(&mut uuid).await.unwrap();
        assert_eq!(uuid, USER_BYTES);
    }
    let mut header = [0; 5];
    stream.read_exact(&mut header).await.unwrap();
    assert!(header[0] <= 2);
    let length = usize::from(u16::from_be_bytes([header[1], header[2]]));
    let padding = usize::from(u16::from_be_bytes([header[3], header[4]]));
    assert!(length <= 4096);
    assert!(padding < 1400);
    let mut content = vec![0; length];
    stream.read_exact(&mut content).await.unwrap();
    let mut discarded = vec![0; padding];
    stream.read_exact(&mut discarded).await.unwrap();
    (content, header[0])
}

fn vision_response(first: bool, command: u8, content: &[u8]) -> Vec<u8> {
    let mut response = Vec::new();
    if first {
        response.extend_from_slice(&[0, 0]); // VLESS response precedes Vision.
        response.extend_from_slice(&USER_BYTES);
    }
    response.push(command);
    response.extend_from_slice(&(content.len() as u16).to_be_bytes());
    response.extend_from_slice(&[0, 3]);
    response.extend_from_slice(content);
    response.extend_from_slice(&[0; 3]);
    response
}

#[tokio::test]
async fn ordinary_tls_vision_tcp_authenticates_then_sends_flow_and_server_first_padding() {
    use std::sync::Arc;
    for skip_verify in [false, true] {
        let (config, certificate) = vision_tls_server(&[&rustls::version::TLS13]);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut roots = rustls::RootCertStore::empty();
        if !skip_verify {
            roots.add(certificate).unwrap();
        }
        let state = vision_tls_state(
            listener.local_addr().unwrap().port(),
            &format!(", servername: proxy.test, skip-cert-verify: {skip_verify}"),
            roots,
        );
        let client = async {
            let flow = FlowMetadata::new(
                Network::Tcp,
                Destination::Domain("private.invalid".into()),
                443,
            );
            let mut stream = state.connect_tcp(&flow).await.unwrap();
            let mut greeting = [0; 5];
            stream.read_exact(&mut greeting).await.unwrap();
            assert_eq!(&greeting, b"hello");
            stream.write_all(b"ping").await.unwrap();
            stream.flush().await.unwrap();
            let mut reply = [0; 8];
            stream.read_exact(&mut reply).await.unwrap();
            assert_eq!(&reply, b"pongtail");
        };
        let server = async {
            let (socket, _) = listener.accept().await.unwrap();
            let mut stream = tokio_rustls::TlsAcceptor::from(Arc::new(config))
                .accept(socket)
                .await
                .unwrap();
            assert_eq!(
                stream.get_ref().1.protocol_version(),
                Some(rustls::ProtocolVersion::TLSv1_3)
            );
            assert_eq!(stream.get_ref().1.server_name(), Some("proxy.test"));
            assert!(stream.get_ref().1.alpn_protocol().is_none());
            read_vision_request(&mut stream, false).await;
            stream
                .write_all(&vision_response(true, 0, b"hello"))
                .await
                .unwrap();
            stream.flush().await.unwrap();
            assert_eq!(read_vision_frame(&mut stream, false).await.0, b"ping");
            let mut response = vision_response(false, 1, b"pong");
            response.extend_from_slice(b"tail");
            stream.write_all(&response).await.unwrap();
            stream.flush().await.unwrap();
        };
        tokio::time::timeout(Duration::from_secs(5), async {
            tokio::join!(client, server);
        })
        .await
        .unwrap();
    }
}

#[tokio::test]
async fn ordinary_tls_vision_xudp_shares_authenticated_endpoint_for_two_targets() {
    use mihomo_protocol::Parse;
    use mihomo_vless::xudp::{encode_xudp, parse_xudp, XudpEncode, XudpHost, XudpStatus};
    use std::sync::Arc;
    let (config, certificate) = vision_tls_server(&[&rustls::version::TLS13]);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mut roots = rustls::RootCertStore::empty();
    roots.add(certificate).unwrap();
    let state = vision_tls_state(
        listener.local_addr().unwrap().port(),
        ", servername: proxy.test, udp: true",
        roots,
    );
    let route = state.registry.resolve_name("proxy").unwrap();
    let targets: [std::net::SocketAddr; 2] = [
        "192.0.2.1:53".parse().unwrap(),
        "[2001:db8::2]:5353".parse().unwrap(),
    ];
    let client = async {
        let mut proxy = state.connect_vless_udp_proxy(route).await.unwrap();
        for (index, target) in targets.into_iter().enumerate() {
            let payload: &[u8] = if index == 0 { b"one" } else { b"" };
            proxy.send(target, payload).await.unwrap();
            let mut reply = [0; 32];
            let (length, source) = proxy.recv(&mut reply).await.unwrap().unwrap();
            assert_eq!(source, target);
            assert_eq!(&reply[..length], payload);
        }
    };
    let server = async {
        let (socket, _) = listener.accept().await.unwrap();
        let mut stream = tokio_rustls::TlsAcceptor::from(Arc::new(config))
            .accept(socket)
            .await
            .unwrap();
        assert!(stream.get_ref().1.alpn_protocol().is_none());
        read_vision_request(&mut stream, true).await;
        for (index, target) in targets.into_iter().enumerate() {
            let (frame, _) = read_vision_frame(&mut stream, false).await;
            let Parse::Ready((parsed, consumed)) = parse_xudp(&frame) else {
                panic!("complete XUDP request");
            };
            assert_eq!(consumed, frame.len());
            assert_eq!(parsed.target.unwrap().host, XudpHost::Ip(target.ip()));
            let destination = Destination::Ip(target.ip());
            let mut reply = [0; 1024];
            let length = encode_xudp(
                &XudpEncode {
                    session: 0,
                    status: XudpStatus::Keep,
                    error: false,
                    target: Some((&destination, target.port())),
                    global_id: None,
                    payload: parsed.payload,
                },
                &mut reply,
            )
            .unwrap();
            stream
                .write_all(&vision_response(
                    index == 0,
                    if index == 0 { 0 } else { 1 },
                    &reply[..length],
                ))
                .await
                .unwrap();
            stream.flush().await.unwrap();
        }
    };
    tokio::time::timeout(Duration::from_secs(5), async {
        tokio::join!(client, server);
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn ordinary_tls_vision_rejects_untrusted_wrong_name_and_tls12_before_vless_bytes() {
    use std::sync::Arc;
    for case in ["untrusted", "wrong-name", "tls12"] {
        let version = if case == "tls12" {
            &rustls::version::TLS12
        } else {
            &rustls::version::TLS13
        };
        let (config, certificate) = vision_tls_server(&[version]);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut roots = rustls::RootCertStore::empty();
        if case == "wrong-name" {
            roots.add(certificate).unwrap();
        }
        let extra = if case == "wrong-name" {
            ", servername: wrong.test"
        } else if case == "tls12" {
            ", servername: proxy.test, skip-cert-verify: true"
        } else {
            ", servername: proxy.test"
        };
        let state = vision_tls_state(listener.local_addr().unwrap().port(), extra, roots);
        let client = async {
            let flow = FlowMetadata::new(
                Network::Tcp,
                Destination::Domain("private.invalid".into()),
                443,
            );
            assert!(state.connect_tcp(&flow).await.is_err(), "{case}");
        };
        let server = async {
            let (socket, _) = listener.accept().await.unwrap();
            if let Ok(mut stream) = tokio_rustls::TlsAcceptor::from(Arc::new(config))
                .accept(socket)
                .await
            {
                assert!(
                    stream.read_u8().await.is_err(),
                    "VLESS request leaked after {case}"
                );
            }
        };
        tokio::time::timeout(Duration::from_secs(5), async {
            tokio::join!(client, server);
        })
        .await
        .unwrap();
    }
}

#[test]
fn reality_compatibility_metadata_preserves_type_checks_and_fixed_profiles() {
    let long = "a".repeat(4096);
    for fingerprint in ["chrome", "chrome120", "firefox", "firefox120"] {
        for flag in [
            "",
            ", support-x25519mlkem768: false",
            ", support-x25519mlkem768: true",
        ] {
            for alpn in [
                String::new(),
                ", alpn: []".into(),
                ", alpn: [h2, http/1.1]".into(),
                ", alpn: ['h2,http/1.1']".into(),
                ", alpn: ['']".into(),
                format!(", alpn: ['{}']", "a".repeat(255)),
                format!(", alpn: ['{}']", "a".repeat(256)),
                format!(", alpn: ['{long}']"),
            ] {
                let options = format!(
                    ", tls: true, servername: example.test, client-fingerprint: {fingerprint}, \
                     flow: xtls-rprx-vision, reality-opts: {{public-key: {KEY}, short-id: ab12{flag}}}{alpn}"
                );
                let snapshot = state(&options);
                assert!(
                    snapshot.unsupported_proxies().is_empty(),
                    "{fingerprint}/{flag}/{alpn}"
                );
                assert!(snapshot.resolver.get().is_none());
                assert!(snapshot.tls.get().is_none());
                assert!(snapshot.tls_requirement().is_none());
                assert!(!format!("{snapshot:?}").contains(KEY));
                assert!(!format!("{snapshot:?}").contains(USER));
            }
        }
    }
}

#[tokio::test]
async fn malformed_reality_metadata_and_ordinary_alpn_remain_isolated() {
    let mut cases = Vec::new();
    for alpn in ["h2", "null", "{}", "[h2, 7]", "[false]", "[[h2]]"] {
        cases.push(format!(
            ", tls: true, servername: example.test, reality-opts: {{public-key: {KEY}}}, alpn: {alpn}"
        ));
    }
    for flag in ["'true'", "1", "null", "[]", "{}"] {
        cases.push(format!(
            ", tls: true, servername: example.test, reality-opts: {{public-key: {KEY}, support-x25519mlkem768: {flag}}}"
        ));
    }
    for alpn in ["[]", "[h2]", "['h2,http/1.1']"] {
        cases.push(format!(
            ", tls: true, servername: example.test, alpn: {alpn}"
        ));
    }
    for options in cases {
        let snapshot = state(&options);
        assert_eq!(snapshot.unsupported_proxies().len(), 1, "{options}");
        let flow = FlowMetadata::new(
            Network::Tcp,
            Destination::Domain("private.invalid".into()),
            443,
        );
        let error = snapshot.connect_tcp(&flow).await.unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::Unsupported, "{options}");
        assert!(!error.to_string().contains(KEY));
        assert!(snapshot.resolver.get().is_none());
        assert!(snapshot.tls.get().is_none());
    }
}

fn reality_hello_extension(hello: &[u8], wanted: u16) -> &[u8] {
    assert_eq!(hello[0], 1);
    let mut cursor = 38;
    cursor += 1 + usize::from(hello[cursor]);
    let ciphers = usize::from(u16::from_be_bytes([hello[cursor], hello[cursor + 1]]));
    cursor += 2 + ciphers;
    cursor += 1 + usize::from(hello[cursor]);
    let extensions = usize::from(u16::from_be_bytes([hello[cursor], hello[cursor + 1]]));
    cursor += 2;
    assert_eq!(cursor + extensions, hello.len());
    let mut found = None;
    while cursor < hello.len() {
        let kind = u16::from_be_bytes([hello[cursor], hello[cursor + 1]]);
        let length = usize::from(u16::from_be_bytes([hello[cursor + 2], hello[cursor + 3]]));
        cursor += 4;
        let payload = &hello[cursor..cursor + length];
        if kind == wanted {
            assert!(found.replace(payload).is_none(), "duplicate extension");
        }
        cursor += length;
    }
    found.expect("required ClientHello extension")
}

#[tokio::test]
async fn compiled_reality_options_never_override_profile_alpn_or_add_pq() {
    for fingerprint in ["chrome", "chrome120", "firefox", "firefox120"] {
        for flag in [false, true] {
            for alpn in [
                "[]".into(),
                "['']".into(),
                "['h2,http/1.1']".into(),
                format!("['{}']", "x".repeat(4096)),
            ] {
                let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
                let port = listener.local_addr().unwrap().port();
                let yaml = format!(
                    "proxies: [{{name: proxy, type: vless, server: 127.0.0.1, port: {port}, uuid: {USER}, \
                     tls: true, servername: example.test, client-fingerprint: {fingerprint}, \
                     reality-opts: {{public-key: {KEY}, short-id: ab12, support-x25519mlkem768: {flag}}}, \
                     alpn: {alpn}}}]\nrules: ['MATCH,proxy']"
                );
                let snapshot =
                    RuntimeSnapshot::from_config(&parse_config_str(&yaml).unwrap()).unwrap();
                // The capture peer is a literal loopback endpoint. Native
                // system DNS discovery is outside this ClientHello contract.
                snapshot
                    .resolver
                    .set(mihomo_transport::AddressResolver::from_nameserver(
                        "127.0.0.1:9".parse().unwrap(),
                    ))
                    .unwrap();
                assert!(snapshot.unsupported_proxies().is_empty());
                let flow = FlowMetadata::new(
                    Network::Tcp,
                    Destination::Ip("192.0.2.1".parse().unwrap()),
                    443,
                );
                let client = snapshot.connect_tcp(&flow);
                let server = async {
                    let (mut socket, _) = listener.accept().await.unwrap();
                    let mut header = [0; 5];
                    socket.read_exact(&mut header).await.unwrap();
                    assert_eq!(header[0], 22);
                    let length = usize::from(u16::from_be_bytes([header[3], header[4]]));
                    assert!(length <= 16_384);
                    let mut hello = vec![0; length];
                    socket.read_exact(&mut hello).await.unwrap();
                    assert_eq!(
                        reality_hello_extension(&hello, 16),
                        b"\x00\x0c\x02h2\x08http/1.1"
                    );
                    let groups = reality_hello_extension(&hello, 10);
                    assert_eq!(
                        usize::from(u16::from_be_bytes([groups[0], groups[1]])),
                        groups.len() - 2
                    );
                    assert!(!groups[2..].as_chunks::<2>().0.contains(&[0x11, 0xec]));
                    assert!(groups[2..].as_chunks::<2>().0.contains(&[0, 29]));
                    let shares = reality_hello_extension(&hello, 51);
                    let mut cursor = 2;
                    let mut actual = Vec::new();
                    while cursor < shares.len() {
                        let group = u16::from_be_bytes([shares[cursor], shares[cursor + 1]]);
                        let length = usize::from(u16::from_be_bytes([
                            shares[cursor + 2],
                            shares[cursor + 3],
                        ]));
                        cursor += 4;
                        let share = &shares[cursor..cursor + length];
                        assert_ne!(group, 0x11ec);
                        if group == 29 {
                            assert_eq!(share.len(), 32);
                        }
                        if group == 23 {
                            assert_eq!(share.len(), 65);
                            assert_eq!(share[0], 4);
                        }
                        if group == 29 || group == 23 {
                            actual.push(group);
                        }
                        cursor += length;
                    }
                    assert_eq!(
                        actual,
                        if fingerprint.starts_with("firefox") {
                            vec![29, 23]
                        } else {
                            vec![29]
                        }
                    );
                };
                let (result, ()) = tokio::time::timeout(Duration::from_secs(3), async {
                    tokio::join!(client, server)
                })
                .await
                .unwrap();
                assert!(
                    result.is_err(),
                    "capture-only peer cannot authenticate Reality"
                );
            }
        }
    }
}
