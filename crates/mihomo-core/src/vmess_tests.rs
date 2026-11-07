use super::*;
use mihomo_config::parse_config_str;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::AsyncReadExt;
use tokio::net::TcpListener;

const USER: &str = "b831381d-6324-4d53-ad4f-8cda48b30811";

fn snapshot(options: &str, rules: &str) -> RuntimeSnapshot {
    let config = parse_config_str(&format!("proxies: [{{name: proxy, type: vmess, server: 127.0.0.1, port: 8388, uuid: {USER}{options}}}]\n{rules}")).unwrap();
    RuntimeSnapshot::from_config(&config).unwrap()
}

fn request(network: Network, host: &str) -> FlowMetadata {
    FlowMetadata::new(network, Destination::Domain(host.into()), 443)
}

#[test]
fn vmess_methods_defaults_and_tls_options_compile_without_io() {
    for cipher in [
        "auto",
        "aes-128-gcm",
        "chacha20-poly1305",
        "none",
        "zero",
        "AES-128-GCM",
    ] {
        for udp in [false, true] {
            let state=snapshot(&format!(", cipher: {cipher}, alterId: 0, global-padding: true, udp: {udp}, network: tcp"),"rules: ['MATCH,proxy']");
            assert!(state.unsupported_proxies().is_empty());
            let route = state.registry.resolve_name("proxy").unwrap();
            assert_eq!(
                state.registry.describe(route).adapter_type,
                AdapterType::Vmess
            );
            assert!(state.registry.describe(route).tcp);
            assert_eq!(state.registry.describe(route).udp, udp);
            assert!(state.resolver.get().is_none());
            assert!(state.tls.get().is_none());
            assert!(state.ss.get().is_none());
            assert!(!format!("{state:?}").contains(USER));
        }
    }
    let state = snapshot("", "rules: ['MATCH,proxy']");
    assert!(state.unsupported_proxies().is_empty());
    for options in [
        ", tls: true",
        ", tls: true, servername: proxy.test",
        ", tls: true, skip-cert-verify: true, servername: 127.0.0.1",
    ] {
        let state = snapshot(options, "rules: ['MATCH,proxy']");
        assert!(state.unsupported_proxies().is_empty());
        let TcpAdapter::Vmess(settings) = &state.adapters[0] else {
            panic!("VMess settings must compile");
        };
        assert!(settings.endpoint.username.is_none());
        assert!(settings.endpoint.password.is_none());
        assert!(settings.endpoint.headers.is_empty());
        assert_eq!(
            settings.endpoint.tls.as_ref().unwrap().server_name,
            if options.contains("servername: proxy.test") {
                "proxy.test"
            } else {
                "127.0.0.1"
            }
        );
        assert_eq!(
            state.tls_requirement(),
            Some(!options.contains("skip-cert-verify: true"))
        );
        assert!(state.tls.get().is_none());
        assert!(state.resolver.get().is_none());
    }
}

#[tokio::test]
async fn vmess_unsupported_options_are_isolated_before_dns_and_never_fall_back() {
    for options in [
        ", alterId: 1",
        ", alterId: -1",
        ", alterId: 4294967296",
        ", alterId: '0'",
        ", cipher: unknown",
        ", cipher: true",
        ", uuid: ''",
        ", uuid: 7",
        ", global-padding: 'true'",
        ", authenticated-length: true",
        ", authenticated-length: 'false'",
        ", network: ws",
        ", network: grpc",
        ", network: h2",
        ", network: true",
        ", udp: 'true'",
        ", username: synthetic-secret",
        ", password: synthetic-secret",
        ", headers: {X-Test: synthetic-secret}",
        ", servername: false",
        ", tls: true, servername: 'bad:name'",
        ", skip-cert-verify: 'true'",
        ", certificate: synthetic-secret",
        ", fingerprint: synthetic-secret",
        ", private-key: synthetic-secret",
        ", packet-addr: true",
        ", xudp: true",
        ", packet-encoding: xudp",
        ", alpn: [h2]",
    ] {
        // Replace uuid rather than allowing duplicate YAML keys.
        let options = if options.starts_with(", uuid:") {
            options.replacen(", uuid:", ", replacement:", 1)
        } else {
            options.to_string()
        };
        let state = if let Some(value) = options.strip_prefix(", replacement:") {
            let yaml=format!("proxies: [{{name: proxy, type: vmess, server: proxy.invalid, port: 8388, uuid:{value}}}]\nproxy-groups: [{{name: choice, type: select, proxies: [proxy, DIRECT]}}]\nrules: ['DOMAIN,private.invalid,choice','MATCH,DIRECT']");
            RuntimeSnapshot::from_config(&parse_config_str(&yaml).unwrap()).unwrap()
        } else {
            snapshot(&options,"proxy-groups: [{name: choice, type: select, proxies: [proxy, DIRECT]}]\nrules: ['DOMAIN,private.invalid,choice','MATCH,DIRECT']")
        };
        assert_eq!(state.unsupported_proxies().len(), 1, "{options}");
        assert!(!format!("{state:?}").contains("synthetic-secret"));
        for network in [Network::Tcp, Network::Udp] {
            let request = request(network, "private.invalid");
            let error = match network {
                Network::Tcp => state.connect_tcp(&request).await.unwrap_err(),
                Network::Udp => state.udp_route(&request).await.unwrap_err(),
            };
            assert_eq!(error.kind(), io::ErrorKind::Unsupported, "{options}");
            assert!(!error.to_string().contains("synthetic-secret"));
            assert!(state.resolver.get().is_none());
            assert!(state.tls.get().is_none());
        }
        state.initialize_tls().unwrap();
        assert!(state.tls.get().is_none());
    }
}

#[tokio::test]
async fn vmess_udp_plans_pin_targets_and_require_explicit_capability() {
    for options in ["", ", udp: false"] {
        let state = snapshot(options, "rules: ['MATCH,proxy','MATCH,DIRECT']");
        let route = state.registry.resolve_name("proxy").unwrap();
        assert!(state
            .udp_route(&request(Network::Udp, "private.invalid"))
            .await
            .is_err());
        assert!(state
            .connect_vmess_udp_proxy(route, "192.0.2.1:53".parse().unwrap())
            .await
            .is_err());
        assert!(state.resolver.get().is_none());
    }
    let state=snapshot(", udp: true","proxy-groups: [{name: choice, type: select, proxies: [proxy,DIRECT,REJECT]}]\nrules: ['MATCH,choice']");
    let route = state.registry.resolve_name("proxy").unwrap();
    for address in ["192.0.2.1:53", "[2001:db8::1]:5353"] {
        let target: SocketAddr = address.parse().unwrap();
        let request = FlowMetadata::new(Network::Udp, Destination::Ip(target.ip()), target.port());
        assert_eq!(
            state.udp_route(&request).await.unwrap(),
            UdpRoute::Vmess { route, target }
        );
        assert!(state.select_group("choice", "DIRECT"));
        assert_eq!(
            state.udp_route(&request).await.unwrap(),
            UdpRoute::Direct(target)
        );
        assert!(state.select_group("choice", "REJECT"));
        assert_eq!(state.udp_route(&request).await.unwrap(), UdpRoute::Drop);
        assert!(state.select_group("choice", "proxy"));
    }
    for route in [DIRECT_ROUTE, REJECT_ROUTE, u16::MAX] {
        assert!(state
            .connect_vmess_udp_proxy(route, "192.0.2.1:53".parse().unwrap())
            .await
            .is_err());
    }
    assert!(state
        .connect_vmess_udp_proxy(route, "192.0.2.1:0".parse().unwrap())
        .await
        .is_err());
    assert!(state.resolver.get().is_none());
}

#[tokio::test]
async fn vmess_tcp_and_udp_send_headers_without_waiting_for_server_payload() {
    tokio::time::timeout(Duration::from_secs(5),async {
        for udp in [false,true] {
            let listener=TcpListener::bind("127.0.0.1:0").await.unwrap();let endpoint=listener.local_addr().unwrap();
            let observed=tokio::spawn(async move {
                let (mut socket,_)=listener.accept().await.unwrap();
                let mut prefix=[0;42];socket.read_exact(&mut prefix).await.unwrap();
                assert!(prefix.iter().any(|byte|*byte!=0));
                prefix
            });
            let yaml=format!("proxies: [{{name: proxy, type: vmess, server: 127.0.0.1, port: {}, uuid: {USER}, udp: true}}]\nrules: ['MATCH,proxy']",endpoint.port());
            let state=RuntimeSnapshot::from_config(&parse_config_str(&yaml).unwrap()).unwrap();
            if udp {
                let route=state.registry.resolve_name("proxy").unwrap();let target="192.0.2.1:53".parse().unwrap();
                let channel=state.connect_vmess_udp_proxy(route,target).await.unwrap();assert_eq!(channel.target,target);
                drop(channel);
            } else {
                let tunnel=state.connect_tcp(&request(Network::Tcp,"must-stay-remote.invalid")).await.unwrap();assert!(tunnel.local_addr().unwrap().ip().is_loopback());drop(tunnel);
            }
            observed.await.unwrap();state.shutdown_resolver().await;
        }
    }).await.expect("VMess core must send its header before a server banner");
}

#[tokio::test]
async fn vmess_tls_uses_servername_and_skip_verification_before_codec_header() {
    tokio::time::timeout(Duration::from_secs(5),async {
        use rustls::pki_types::PrivatePkcs8KeyDer;
        let generated=rcgen::generate_simple_self_signed(vec!["proxy.test".into()]).unwrap();
        let configuration=rustls::ServerConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
            .with_protocol_versions(&[&rustls::version::TLS13]).unwrap().with_no_client_auth()
            .with_single_cert(vec![generated.cert.der().clone()],PrivatePkcs8KeyDer::from(generated.signing_key.serialize_der()).into()).unwrap();
        let acceptor=tokio_rustls::TlsAcceptor::from(Arc::new(configuration));
        let listener=TcpListener::bind("127.0.0.1:0").await.unwrap();let endpoint=listener.local_addr().unwrap();
        let server=tokio::spawn(async move {
            let (socket,_)=listener.accept().await.unwrap();let mut stream=acceptor.accept(socket).await.unwrap();
            assert_eq!(stream.get_ref().1.server_name(),Some("proxy.test"));
            let mut header=[0;42];stream.read_exact(&mut header).await.unwrap();assert!(header.iter().any(|byte|*byte!=0));
        });
        let yaml=format!("proxies: [{{name: proxy, type: vmess, server: 127.0.0.1, port: {}, uuid: {USER}, tls: true, servername: proxy.test, skip-cert-verify: true}}]\nrules: ['MATCH,proxy']",endpoint.port());
        let state=RuntimeSnapshot::from_config(&parse_config_str(&yaml).unwrap()).unwrap();
        let tunnel=state.connect_tcp(&request(Network::Tcp,"remote.invalid")).await.unwrap();drop(tunnel);
        server.await.unwrap();state.shutdown_resolver().await;
    }).await.expect("VMess TLS must finish before encrypted protocol setup");
}
