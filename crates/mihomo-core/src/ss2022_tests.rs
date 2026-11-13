use super::*;
use mihomo_config::parse_config_str;
use mihomo_transport::dns_exchange::DnsDialer;
use shadowsocks::config::ServerType;
use shadowsocks::context::Context;
use shadowsocks::relay::socks5::Address;
use shadowsocks::relay::tcprelay::proxy_stream::ProxyServerStream;
use shadowsocks::{crypto::CipherKind, ServerConfig};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, UdpSocket};
const WAIT: Duration = Duration::from_secs(5);
const METHODS: [(&str, &str); 3] = [
    ("2022-blake3-aes-128-gcm", "AAAAAAAAAAAAAAAAAAAAAA=="),
    (
        "2022-blake3-aes-256-gcm",
        "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
    ),
    (
        "2022-blake3-chacha20-poly1305",
        "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
    ),
];
fn snapshot(method: &str, password: &str, port: u16, udp: bool) -> RuntimeSnapshot {
    RuntimeSnapshot::from_config(&parse_config_str(&format!("proxies: [{{name: node, type: ss, server: 127.0.0.1, port: {port}, cipher: {method}, password: '{password}', udp: {udp}}}]\nproxy-groups: [{{name: choice, type: select, proxies: [node, DIRECT]}}]\nrules: ['MATCH,choice']")).unwrap()).unwrap()
}
#[tokio::test]
async fn ss2022_configuration_admits_valid_keys_and_keeps_udp_opt_in_fail_closed() {
    for (method, password) in METHODS {
        for udp in [false, true] {
            let state = snapshot(method, password, 8388, udp);
            assert!(state.unsupported_proxies().is_empty());
            let route = state.registry.resolve_name("node").unwrap();
            assert!(state.registry.describe(route).tcp);
            assert_eq!(state.registry.describe(route).udp, udp);
            let flow = FlowMetadata::new(
                Network::Udp,
                Destination::Ip("192.0.2.11".parse().unwrap()),
                53,
            );
            let plan = state.udp_route(&flow).await;
            if udp {
                assert_eq!(
                    plan.unwrap(),
                    UdpRoute::Shadowsocks {
                        route,
                        target: "192.0.2.11:53".parse().unwrap()
                    }
                );
            } else {
                assert!(plan.is_err());
                assert!(state.connect_ss_udp_proxy(route).await.is_err());
            }
            assert!(state.resolver.get().is_none());
            assert!(state.ss.get().is_none());
            assert!(!format!("{state:?}").contains(password));
        }
        for bad in ["private-key-sentinel", "AAAAAAAAAAAAAAAAAAAAAA", ""] {
            let state = snapshot(method, bad, 8388, true);
            assert_eq!(state.unsupported_proxies().len(), 1);
            let flow = FlowMetadata::new(
                Network::Udp,
                Destination::Ip("192.0.2.11".parse().unwrap()),
                53,
            );
            let error = state.udp_route(&flow).await.unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::Unsupported);
            assert!(!error.to_string().contains("private-key-sentinel"));
        }
    }
}
#[tokio::test]
async fn ss2022_core_tcp_sends_address_before_banner_and_preserves_large_half_closed_stream() {
    tokio::time::timeout(WAIT, async {
        for (method, password) in METHODS {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let address = listener.local_addr().unwrap();
            let config =
                ServerConfig::new(address, password, method.parse::<CipherKind>().unwrap())
                    .unwrap();
            let server = tokio::spawn(async move {
                let mut stream = ProxyServerStream::from_stream(
                    Arc::new(Context::new(ServerType::Local)),
                    listener.accept().await.unwrap().0,
                    config.method(),
                    config.key(),
                );
                assert_eq!(
                    stream.handshake().await.unwrap(),
                    Address::DomainNameAddress("ss2022.core.test".into(), 443)
                );
                stream.write_all(b"server-first").await.unwrap();
                stream.flush().await.unwrap();
                let mut body = Vec::new();
                (&mut stream)
                    .take(131072)
                    .read_to_end(&mut body)
                    .await
                    .unwrap();
                assert_eq!(body, vec![0x31; 131071]);
                stream.write_all(b"tail").await.unwrap();
                stream.shutdown().await.unwrap();
            });
            let state = snapshot(method, password, address.port(), true);
            let flow = FlowMetadata::new(
                Network::Tcp,
                Destination::Domain("ss2022.core.test".into()),
                443,
            );
            let mut stream = state.connect_tcp(&flow).await.unwrap();
            let mut banner = [0; 12];
            stream.read_exact(&mut banner).await.unwrap();
            assert_eq!(&banner, b"server-first");
            stream.write_all(&vec![0x31; 131071]).await.unwrap();
            stream.shutdown().await.unwrap();
            let mut tail = Vec::new();
            stream.read_to_end(&mut tail).await.unwrap();
            assert_eq!(tail, b"tail");
            server.await.unwrap();
            state.shutdown_resolver().await;
        }
    })
    .await
    .expect("SS2022 core TCP fixture deadline");
}
#[tokio::test]
async fn ss2022_dns_dialer_keeps_room_for_maximum_identity_chain_and_ipv6_target() {
    tokio::time::timeout(WAIT, async {
        let proxy = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let password = std::iter::repeat_n(METHODS[0].1, 8)
            .collect::<Vec<_>>()
            .join(":");
        let state = Arc::new(snapshot(
            METHODS[0].0,
            &password,
            proxy.local_addr().unwrap().port(),
            true,
        ));
        assert!(state.unsupported_proxies().is_empty());
        let dialer = crate::dns_routing::RuleDnsDialer(Arc::downgrade(&state));
        let mut channel = dialer
            .connect_udp("[2001:db8::53]:53".parse().unwrap())
            .await
            .unwrap();
        assert_eq!(channel.send(&[0x42; 512]).await.unwrap(), 512);
        let mut wire = vec![0; 65536];
        let (size, _) = proxy.recv_from(&mut wire).await.unwrap();
        assert_eq!(
            size,
            512 + 174,
            "SS2022 eight-key request overhead must fit routed DNS scratch"
        );
        drop(channel);
        state.shutdown_resolver().await;
    })
    .await
    .expect("SS2022 routed DNS fixture deadline");
}
