use super::*;
use hickory_resolver::proto::op::Message;
use hickory_resolver::proto::rr::{RData, Record, RecordType};
use mihomo_config::parse_config_str;
use mihomo_shadowsocks::SsContext;
use shadowsocks::config::{ReplayAttackPolicy, ServerType};
use shadowsocks::context::Context as CryptoContext;
use shadowsocks::crypto::CipherKind;
use shadowsocks::relay::socks5::Address;
use shadowsocks::relay::tcprelay::proxy_stream::ProxyServerStream;
use shadowsocks::ServerConfig;
use std::net::{Ipv6Addr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, UdpSocket};

const WAIT: Duration = Duration::from_secs(5);
const METHODS: [&str; 3] = ["aes-128-gcm", "aes-256-gcm", "chacha20-ietf-poly1305"];
const PASSWORD: &str = "synthetic-ss-password";

fn snapshot(yaml: &str) -> RuntimeSnapshot {
    RuntimeSnapshot::from_config(&parse_config_str(yaml).unwrap()).unwrap()
}

fn ss_node(method: &str, server: &str, port: u16, extra: &str) -> String {
    format!("{{name: proxy, type: ss, server: {server}, port: {port}, cipher: {method}, password: {PASSWORD}{extra}}}")
}

fn flow(network: Network, destination: Destination) -> FlowMetadata {
    FlowMetadata::new(network, destination, 443)
}

fn domain(network: Network, host: &str) -> FlowMetadata {
    flow(network, Destination::Domain(host.into()))
}

fn server_context() -> Arc<CryptoContext> {
    // Even fixtures use the bounded Local budget, never the 1M-entry Server
    // filter. StreamType is carried by ProxyServerStream independently.
    let mut context = CryptoContext::new(ServerType::Local);
    context.set_replay_attack_policy(ReplayAttackPolicy::Reject);
    Arc::new(context)
}

#[test]
fn ss_three_classic_methods_compile_without_initializing_resources() {
    for method in METHODS {
        for (option, udp) in [("", false), (", udp: false", false), (", udp: true", true)] {
            let state = snapshot(&format!(
                "proxies: [{}]\nrules: ['MATCH,proxy']",
                ss_node(method, "proxy.invalid", 8388, option)
            ));
            assert!(state.unsupported_proxies().is_empty());
            let route = state.registry.resolve_name("proxy").unwrap();
            assert!(state.registry.describe(route).tcp);
            assert_eq!(state.registry.describe(route).udp, udp);
            assert_eq!(
                state.registry.decide(route, Network::Tcp).kind,
                Kind::Adapter
            );
            assert!(state.resolver.get().is_none());
            assert!(state.tls.get().is_none());
            assert!(state.ss.get().is_none());
            assert!(!format!("{state:?}").contains(PASSWORD));
        }
    }
}

#[tokio::test]
async fn ss_invalid_nodes_are_isolated_before_dns_without_direct_fallback_or_secret_errors() {
    let invalid = [
        "{type: ss, server: proxy.invalid, port: 8388, cipher: aes-128-gcm}",
        "{type: ss, server: proxy.invalid, port: 8388, cipher: aes-128-gcm, password: ''}",
        "{type: ss, server: proxy.invalid, port: 8388, cipher: none, password: synthetic-ss-password}",
        "{type: ss, server: proxy.invalid, port: 8388, cipher: aes-128-cfb, password: synthetic-ss-password}",
        "{type: ss, server: proxy.invalid, port: 8388, cipher: 2022-blake3-aes-128-gcm, password: synthetic-ss-password}",
        "{type: ss, server: proxy.invalid, port: 8388, cipher: true, password: synthetic-ss-password}",
        "{type: ss, server: 'bad:name', port: 8388, cipher: aes-128-gcm, password: synthetic-ss-password}",
    ];
    let mut nodes: Vec<String> = invalid.iter().map(|node| (*node).to_string()).collect();
    for extra in [
        ", username: synthetic-ss-password",
        ", headers: {X-Test: synthetic-ss-password}",
        ", tls: true",
        ", plugin: obfs",
        ", plugin-opts: {mode: websocket}",
        ", udp-over-tcp: true",
        ", smux: {enabled: true}",
        ", udp: 'true'",
    ] {
        nodes.push(ss_node(METHODS[0], "proxy.invalid", 8388, extra).replacen(
            "name: proxy, ",
            "",
            1,
        ));
    }
    for node in nodes {
        let node = node.strip_prefix('{').unwrap().strip_suffix('}').unwrap();
        // The valid sibling and DIRECT group member must not rescue an
        // explicitly selected unsupported leaf.
        let state = snapshot(&format!(
            "proxies: [{{{node}, name: isolated}}, {}]\nproxy-groups: [{{name: choice, type: select, proxies: [isolated, DIRECT]}}]\nrules: ['DOMAIN,private.invalid,choice', 'MATCH,DIRECT']",
            ss_node(METHODS[0], "127.0.0.1", 8388, ", udp: true")
        ));
        assert_eq!(state.unsupported_proxies().len(), 1, "{node}");
        assert!(state.known_outbound("proxy"));
        assert!(!format!("{state:?}").contains(PASSWORD));
        for network in [Network::Tcp, Network::Udp] {
            let request = domain(network, "private.invalid");
            let error = match network {
                Network::Tcp => state.connect_tcp(&request).await.unwrap_err(),
                Network::Udp => state.udp_route(&request).await.unwrap_err(),
            };
            assert_eq!(error.kind(), io::ErrorKind::Unsupported, "{node}");
            assert!(!error.to_string().contains(PASSWORD));
            assert!(state.resolver.get().is_none());
            assert!(state.ss.get().is_none());
        }
    }
}

#[test]
fn ss_malformed_port_is_rejected_during_configuration_validation() {
    for port in [0, 65536] {
        let config = format!(
            "proxies: [{{name: proxy, type: ss, server: 127.0.0.1, port: {port}, cipher: aes-128-gcm, password: synthetic-ss-password}}]"
        );
        let error = parse_config_str(&config).unwrap_err();
        assert!(!error.to_string().contains(PASSWORD));
    }
}

#[tokio::test]
async fn ss_udp_capability_requires_explicit_enable_and_selection_is_checked_per_packet() {
    let destination: IpAddr = Ipv4Addr::new(192, 0, 2, 8).into();
    let request = flow(Network::Udp, Destination::Ip(destination));
    for option in ["", ", udp: false"] {
        let state = snapshot(&format!(
            "proxies: [{}]\nrules: ['MATCH,proxy', 'MATCH,DIRECT']",
            ss_node(METHODS[0], "proxy.invalid", 8388, option)
        ));
        let route = state.registry.resolve_name("proxy").unwrap();
        assert!(state.udp_route(&request).await.is_err());
        assert!(state.connect_ss_udp_proxy(route).await.is_err());
        assert!(state.resolver.get().is_none());
    }
    let state = snapshot(&format!(
        "proxies: [{}]\nproxy-groups: [{{name: choice, type: select, proxies: [proxy, DIRECT, REJECT]}}]\nrules: ['MATCH,choice']",
        ss_node(METHODS[0], "proxy.invalid", 8388, ", udp: true")
    ));
    let route = state.registry.resolve_name("proxy").unwrap();
    let target = SocketAddr::new(destination, 443);
    assert_eq!(
        state.udp_route(&request).await.unwrap(),
        UdpRoute::Shadowsocks { route, target }
    );
    assert!(state.select_group("choice", "DIRECT"));
    assert_eq!(
        state.udp_route(&request).await.unwrap(),
        UdpRoute::Direct(target)
    );
    assert!(state.select_group("choice", "REJECT"));
    assert_eq!(
        state
            .udp_route(&domain(Network::Udp, "must-not-resolve.invalid"))
            .await
            .unwrap(),
        UdpRoute::Drop
    );
    assert!(state.select_group("choice", "proxy"));
    assert_eq!(
        state.udp_route(&request).await.unwrap(),
        UdpRoute::Shadowsocks { route, target }
    );
    for invalid_route in [DIRECT_ROUTE, REJECT_ROUTE, u16::MAX] {
        assert!(state.connect_ss_udp_proxy(invalid_route).await.is_err());
    }
    assert!(state.resolver.get().is_none());
    assert!(state.ss.get().is_none());
}

#[tokio::test]
async fn ss_tcp_preserves_remote_domain_sends_header_before_banner_and_keeps_half_close() {
    tokio::time::timeout(WAIT, async {
        for method in METHODS {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let endpoint = listener.local_addr().unwrap();
            let method: CipherKind = method.parse().unwrap();
            let configuration = ServerConfig::new(endpoint, PASSWORD, method).unwrap();
            let server = tokio::spawn(async move {
                let (socket, _) = listener.accept().await.unwrap();
                let mut stream = ProxyServerStream::from_stream(
                    server_context(),
                    socket,
                    configuration.method(),
                    configuration.key(),
                );
                assert_eq!(
                    stream.handshake().await.unwrap(),
                    Address::DomainNameAddress("remote.invalid".into(), 443)
                );
                stream.write_all(b"server banner").await.unwrap();
                let mut request = Vec::new();
                (&mut stream)
                    .take(65537)
                    .read_to_end(&mut request)
                    .await
                    .unwrap();
                assert_eq!(request, vec![0x5a; 65536]);
                stream.write_all(b"response after EOF").await.unwrap();
                stream.shutdown().await.unwrap();
            });
            let state = snapshot(&format!(
                "proxies: [{}]\nrules: ['MATCH,proxy']",
                ss_node(&method.to_string(), "127.0.0.1", endpoint.port(), "")
            ));
            // Only the protocol target is a domain; the proxy is literal.
            state
                .resolver
                .set(mihomo_transport::AddressResolver::from_nameserver(
                    "127.0.0.1:9".parse().unwrap(),
                ))
                .unwrap();
            let mut tunnel = state
                .connect_tcp(&domain(Network::Tcp, "remote.invalid"))
                .await
                .unwrap();
            let mut banner = [0; 13];
            tunnel.read_exact(&mut banner).await.unwrap();
            assert_eq!(&banner, b"server banner");
            tunnel.write_all(&vec![0x5a; 65536]).await.unwrap();
            tunnel.shutdown().await.unwrap();
            let mut response = Vec::new();
            tunnel.read_to_end(&mut response).await.unwrap();
            assert_eq!(response, b"response after EOF");
            server.await.unwrap();
            state.shutdown_resolver().await;
        }
    })
    .await
    .expect("SS TCP must preserve remote domains and server-first half-close");
}

#[tokio::test]
async fn ss_udp_sockets_filter_outer_sources_and_share_configuration_and_replay_state() {
    tokio::time::timeout(WAIT, async {
        for method in METHODS {
            let relay = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let endpoint = relay.local_addr().unwrap();
            let state = snapshot(&format!(
                "proxies: [{}, {}]\nrules: ['MATCH,proxy']",
                ss_node(method, "127.0.0.1", endpoint.port(), ", udp: true"),
                ss_node(method, "127.0.0.1", endpoint.port(), ", udp: true").replacen(
                    "name: proxy,",
                    "name: alternate,",
                    1
                )
            ));
            let route = state.registry.resolve_name("proxy").unwrap();
            let first = state.connect_ss_udp_proxy(route).await.unwrap();
            let second = state.connect_ss_udp_proxy(route).await.unwrap();
            let alternate_route = state.registry.resolve_name("alternate").unwrap();
            let alternate = state.connect_ss_udp_proxy(alternate_route).await.unwrap();
            assert!(state.ss.get().is_some());
            assert!(
                Arc::ptr_eq(&first.config, &second.config),
                "compiled keys must be shared between channels"
            );
            assert_eq!(first.socket.peer_addr().unwrap(), endpoint);
            assert_eq!(second.socket.peer_addr().unwrap(), endpoint);
            let server = SsContext::new();
            let target: SocketAddr = "198.51.100.8:443".parse().unwrap();
            let mut packet = vec![0; 65536];
            packet[128..131].copy_from_slice(b"udp");
            let length = first
                .context
                .encode_udp(&first.config, target, &mut packet, 128, 131)
                .unwrap();
            first.socket.send(&packet[..length]).await.unwrap();
            let mut incoming = vec![0; 65536];
            let (size, source) = relay.recv_from(&mut incoming).await.unwrap();
            assert_eq!(source, first.socket.local_addr().unwrap());
            let (observed, body) = server
                .decode_udp(&first.config, &mut incoming[..size])
                .unwrap();
            assert_eq!(observed, target);
            assert_eq!(&incoming[body], b"udp");
            let length = server
                .encode_udp(&first.config, target, &mut packet, 128, 131)
                .unwrap();
            let foreign = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            foreign
                .send_to(b"forged outer source", first.socket.local_addr().unwrap())
                .await
                .unwrap();
            relay.send_to(&packet[..length], source).await.unwrap();
            let size = first.socket.recv(&mut incoming).await.unwrap();
            let (_, body) = first
                .context
                .decode_udp(&first.config, &mut incoming[..size])
                .unwrap();
            assert_eq!(&incoming[body], b"udp");
            relay
                .send_to(&packet[..length], second.socket.local_addr().unwrap())
                .await
                .unwrap();
            let size = second.socket.recv(&mut incoming).await.unwrap();
            assert!(
                second
                    .context
                    .decode_udp(&second.config, &mut incoming[..size])
                    .is_err(),
                "snapshot channels must reject a shared salt replay"
            );
            relay
                .send_to(&packet[..length], alternate.socket.local_addr().unwrap())
                .await
                .unwrap();
            let size = alternate.socket.recv(&mut incoming).await.unwrap();
            assert!(
                alternate
                    .context
                    .decode_udp(&alternate.config, &mut incoming[..size])
                    .is_err(),
                "different SS nodes must share the snapshot replay filter"
            );
            state.shutdown_resolver().await;
        }
    })
    .await
    .expect("SS UDP must keep connected outer-source filtering and shared state");
}

struct LocalDns {
    address: SocketAddr,
    answer: Arc<Mutex<Ipv4Addr>>,
    queries: Arc<Mutex<Vec<String>>>,
    task: tokio::task::JoinHandle<()>,
}

impl LocalDns {
    async fn start() -> Self {
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let address = socket.local_addr().unwrap();
        let answer = Arc::new(Mutex::new(Ipv4Addr::LOCALHOST));
        let queries = Arc::new(Mutex::new(Vec::new()));
        let observed = queries.clone();
        let reply = answer.clone();
        let task = tokio::spawn(async move {
            let mut packet = [0; 2048];
            loop {
                let (length, peer) = socket.recv_from(&mut packet).await.unwrap();
                let request = Message::from_vec(&packet[..length]).unwrap();
                let mut response = Message::response(request.id, request.op_code);
                response.metadata.recursion_desired = request.recursion_desired;
                response.metadata.recursion_available = true;
                response.add_queries(request.queries.clone());
                for query in &request.queries {
                    {
                        let mut received = observed.lock().unwrap();
                        assert!(received.len() < 64);
                        received.push(query.name().to_ascii().to_ascii_lowercase());
                    }
                    if query.query_type() == RecordType::A {
                        response.add_answer(Record::from_rdata(
                            query.name().clone(),
                            0,
                            RData::A((*reply.lock().unwrap()).into()),
                        ));
                    }
                }
                socket
                    .send_to(&response.to_vec().unwrap(), peer)
                    .await
                    .unwrap();
            }
        });
        Self {
            address,
            answer,
            queries,
            task,
        }
    }

    fn install(&self, state: &RuntimeSnapshot) {
        assert!(state
            .resolver
            .set(AddressResolver::from_nameserver(self.address))
            .is_ok());
    }
}

impl Drop for LocalDns {
    fn drop(&mut self) {
        self.task.abort();
    }
}

#[tokio::test]
async fn ss_tcp_shared_proxy_dns_keeps_original_domain_after_ip_rule_resolution() {
    tokio::time::timeout(WAIT, async {
        let dns = LocalDns::start().await;
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let endpoint = listener.local_addr().unwrap();
        let configuration = ServerConfig::new(endpoint, PASSWORD, CipherKind::AES_128_GCM).unwrap();
        let server = tokio::spawn(async move {
            let (socket, _) = listener.accept().await.unwrap();
            let mut stream = ProxyServerStream::from_stream(
                server_context(),
                socket,
                configuration.method(),
                configuration.key(),
            );
            assert_eq!(
                stream.handshake().await.unwrap(),
                Address::DomainNameAddress("origin.integration.test.".into(), 443)
            );
            stream.write_all(b"ok").await.unwrap();
            stream.shutdown().await.unwrap();
        });
        let state = snapshot(&format!(
            "proxies: [{}]\nrules: ['IP-CIDR,127.0.0.0/8,proxy', 'MATCH,REJECT']",
            ss_node(METHODS[0], "proxy.integration.test.", endpoint.port(), "")
        ));
        dns.install(&state);
        let mut tunnel = state
            .connect_tcp(&domain(Network::Tcp, "origin.integration.test."))
            .await
            .unwrap();
        let mut response = Vec::new();
        tunnel.read_to_end(&mut response).await.unwrap();
        assert_eq!(response, b"ok");
        assert_eq!(
            *dns.queries.lock().unwrap(),
            ["origin.integration.test.", "proxy.integration.test."]
        );
        server.await.unwrap();
        state.shutdown_resolver().await;
    })
    .await
    .expect("SS must use shared DNS while keeping the remote TCP domain");
}

#[tokio::test]
async fn ss_udp_ip_rule_pins_one_result_per_datagram_and_server_uses_shared_dns() {
    tokio::time::timeout(WAIT, async {
        let dns = LocalDns::start().await;
        let relay = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let endpoint = relay.local_addr().unwrap();
        let state = snapshot(&format!(
            "proxies: [{}]\nrules: ['IP-CIDR,127.0.0.0/8,proxy', 'MATCH,REJECT']",
            ss_node(
                METHODS[0],
                "proxy.integration.test.",
                endpoint.port(),
                ", udp: true"
            )
        ));
        dns.install(&state);
        let route = state.registry.resolve_name("proxy").unwrap();
        let request = domain(Network::Udp, "origin.integration.test.");
        assert_eq!(
            state.udp_route(&request).await.unwrap(),
            UdpRoute::Shadowsocks {
                route,
                target: SocketAddr::from((Ipv4Addr::LOCALHOST, 443))
            }
        );
        assert_eq!(*dns.queries.lock().unwrap(), ["origin.integration.test."]);
        let proxy = state.connect_ss_udp_proxy(route).await.unwrap();
        assert_eq!(proxy.socket.peer_addr().unwrap(), endpoint);
        assert_eq!(
            *dns.queries.lock().unwrap(),
            ["origin.integration.test.", "proxy.integration.test."]
        );
        *dns.answer.lock().unwrap() = Ipv4Addr::new(127, 0, 0, 2);
        assert_eq!(
            state.udp_route(&request).await.unwrap(),
            UdpRoute::Shadowsocks {
                route,
                target: SocketAddr::from((Ipv4Addr::new(127, 0, 0, 2), 443))
            }
        );
        assert_eq!(
            *dns.queries.lock().unwrap(),
            [
                "origin.integration.test.",
                "proxy.integration.test.",
                "origin.integration.test."
            ]
        );
        state.shutdown_resolver().await;
    })
    .await
    .expect("SS UDP must not repeat destination DNS or resolve the proxy while planning");
}

#[tokio::test]
async fn ss_direct_mode_overrides_proxy_routes_without_initializing_proxy_resources() {
    let state = snapshot(&format!(
        "mode: direct\nproxies: [{}]\nrules: ['MATCH,proxy']",
        ss_node(METHODS[0], "proxy.invalid", 8388, ", udp: true")
    ));
    for ip in [
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        IpAddr::V6(Ipv6Addr::LOCALHOST),
    ] {
        assert_eq!(
            state
                .udp_route(&flow(Network::Udp, Destination::Ip(ip)))
                .await
                .unwrap(),
            UdpRoute::Direct(SocketAddr::new(ip, 443))
        );
    }
    assert!(state.resolver.get().is_none());
    assert!(state.tls.get().is_none());
    assert!(state.ss.get().is_none());
}
