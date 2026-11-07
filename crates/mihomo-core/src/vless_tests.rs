use super::*;
use mihomo_config::parse_config_str;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

const USER: &str = "b831381d-6324-4d53-ad4f-8cda48b30811";
const KEY: &str = "hSDwCYkwp1R0i33ctD73Wg2_Og0mOBr066SpjqqbTmo";

fn state(options: &str) -> RuntimeSnapshot {
    let yaml = format!("proxies: [{{name: proxy, type: vless, server: 127.0.0.1, port: 8388, uuid: {USER}{options}}}]\nproxy-groups: [{{name: choice, type: select, proxies: [proxy,DIRECT]}}]\nrules: ['MATCH,choice']");
    RuntimeSnapshot::from_config(&parse_config_str(&yaml).unwrap()).unwrap()
}

#[test]
fn compiles_vless_reality_vision_and_ordinary_streams_without_io() {
    for options in [
        "".to_string(),
        ", network: tcp, encryption: none, udp: true".into(),
        ", tls: true, servername: proxy.test".into(),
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
        assert_eq!(state.registry.describe(route).udp, options.contains("udp: true"));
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
        format!(", network: ws, tls: true, servername: example.test, reality-opts: {{public-key: {KEY}}}"),
        format!(", network: ws, tls: true, servername: example.test, flow: xtls-rprx-vision, reality-opts: {{public-key: {KEY}}}"),
        ", network: ws, ws-opts: {v2ray-http-upgrade: true}".into(),
        ", network: ws, ws-opts: {headers: {X-Fixture: false}}".into(),
    ] {
        let state = state(&options);
        assert_eq!(state.unsupported_proxies().len(), 1, "{options}");
        let flow = FlowMetadata::new(Network::Tcp, Destination::Domain("private.invalid".into()), 443);
        assert_eq!(state.connect_tcp(&flow).await.unwrap_err().kind(), io::ErrorKind::Unsupported);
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
        ", tls: true, flow: xtls-rprx-vision".into(),
        ", encryption: aes-128-gcm".into(),
        ", udp: 'true'".into(),
        ", packet-encoding: packetaddr".into(),
        ", packet-addr: true".into(),
        ", client-fingerprint: chrome".into(),
        ", tls: true, client-fingerprint: chrome".into(),
        ", username: synthetic-secret".into(),
        ", headers: {X-Test: synthetic-secret}".into(),
        ", reality-opts: {}".into(),
        format!(", reality-opts: {{public-key: {KEY}}}"),
        ", tls: true, reality-opts: {public-key: synthetic-secret}".into(),
        format!(", tls: true, reality-opts: {{public-key: {KEY}, short-id: zz}}"),
        format!(", tls: true, reality-opts: {{public-key: {KEY}, support-x25519mlkem768: true}}"),
        format!(", tls: true, reality-opts: {{public-key: {KEY}}}, client-fingerprint: chrome133"),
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
    let yaml = format!("proxies: [{{name: proxy, type: vless, server: 127.0.0.1, port: {}, uuid: {USER}, tls: true, servername: proxy.test, skip-cert-verify: true}}]\nrules: ['MATCH,proxy']", listener.local_addr().unwrap().port());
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
    let yaml = format!("proxies: [{{name: proxy, type: vless, server: 127.0.0.1, port: {}, uuid: {USER}, udp: true}}]\nrules: ['MATCH,proxy']", listener.local_addr().unwrap().port());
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
