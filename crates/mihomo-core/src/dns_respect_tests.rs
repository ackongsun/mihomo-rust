use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use hickory_resolver::proto::op::Message;
use hickory_resolver::proto::rr::{RData, Record, RecordType};
use mihomo_config::parse_config_str;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::task::{JoinHandle, JoinSet};

use crate::{RoutingMode, RuntimeSnapshot};

const WAIT: Duration = Duration::from_secs(5);
const ANSWER: Ipv4Addr = Ipv4Addr::new(198, 51, 100, 7);

fn answer(bytes: &[u8]) -> Vec<u8> {
    let request = Message::from_vec(bytes).unwrap();
    let mut response = Message::response(request.id, request.op_code);
    response.queries = request.queries.clone();
    response.metadata.recursion_available = true;
    let query = &request.queries[0];
    if query.query_type() == RecordType::A {
        let ip = if matches!(
            query.name().to_ascii().as_str(),
            "proxy.rules.test." | "resolver.rules.test."
        ) {
            Ipv4Addr::LOCALHOST
        } else {
            ANSWER
        };
        response.add_answer(Record::from_rdata(
            query.name().clone(),
            0,
            RData::A(ip.into()),
        ));
    }
    response.to_vec().unwrap()
}

struct Nameserver {
    address: SocketAddr,
    queries: Arc<AtomicUsize>,
    tcp_connections: Arc<AtomicUsize>,
    task: JoinHandle<()>,
}

impl Nameserver {
    async fn new() -> Self {
        let mut bound = None;
        for _ in 0..32 {
            let listener = match TcpListener::bind("127.0.0.1:0").await {
                Ok(listener) => listener,
                Err(error) if error.kind() == io::ErrorKind::AddrInUse => continue,
                Err(error) => panic!("cannot bind synthetic TCP nameserver: {error}"),
            };
            match UdpSocket::bind(listener.local_addr().unwrap()).await {
                Ok(udp) => {
                    bound = Some((listener, udp));
                    break;
                }
                Err(error) if error.kind() == io::ErrorKind::AddrInUse => continue,
                Err(error) => panic!("cannot bind synthetic UDP nameserver: {error}"),
            }
        }
        let (listener, udp) = bound.expect("synthetic nameserver port setup exhausted 32 attempts");
        let address = listener.local_addr().unwrap();
        let queries = Arc::new(AtomicUsize::new(0));
        let counter = queries.clone();
        let tcp_connections = Arc::new(AtomicUsize::new(0));
        let connections = tcp_connections.clone();
        let task = tokio::spawn(async move {
            let mut children = JoinSet::new();
            let mut bytes = [0; 2048];
            loop {
                tokio::select! {
                    received = udp.recv_from(&mut bytes) => {
                        let (length, peer) = received.unwrap();
                        counter.fetch_add(1, Ordering::Relaxed);
                        udp.send_to(&answer(&bytes[..length]), peer).await.unwrap();
                    }
                    accepted = listener.accept() => {
                        let (mut stream, _) = accepted.unwrap();
                        connections.fetch_add(1, Ordering::Relaxed);
                        let counter = counter.clone();
                        children.spawn(async move {
                            while let Ok(length) = stream.read_u16().await {
                                let mut bytes = vec![0; usize::from(length)];
                                stream.read_exact(&mut bytes).await.unwrap();
                                counter.fetch_add(1, Ordering::Relaxed);
                                let response = answer(&bytes);
                                stream.write_u16(response.len() as u16).await.unwrap();
                                stream.write_all(&response).await.unwrap();
                            }
                        });
                    }
                    result = children.join_next(), if !children.is_empty() => {
                        result.unwrap().unwrap();
                    }
                }
            }
        });
        Self {
            address,
            queries,
            tcp_connections,
            task,
        }
    }

    fn count(&self) -> usize {
        self.queries.load(Ordering::Relaxed)
    }
}

impl Drop for Nameserver {
    fn drop(&mut self) {
        self.task.abort();
    }
}

struct Socks {
    address: SocketAddr,
    udp_queries: Arc<AtomicUsize>,
    tcp_queries: Arc<AtomicUsize>,
    task: JoinHandle<()>,
}

impl Socks {
    async fn new(target: SocketAddr) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let udp_queries = Arc::new(AtomicUsize::new(0));
        let tcp_queries = Arc::new(AtomicUsize::new(0));
        let udp_counter = udp_queries.clone();
        let tcp_counter = tcp_queries.clone();
        let task = tokio::spawn(async move {
            let mut children = JoinSet::new();
            loop {
                tokio::select! {
                    accepted = listener.accept() => {
                        let (mut stream, _) = accepted.unwrap();
                        let udp_counter = udp_counter.clone();
                        let tcp_counter = tcp_counter.clone();
                        children.spawn(async move {
                            let mut greeting = [0; 3];
                            stream.read_exact(&mut greeting).await.unwrap();
                            assert_eq!(greeting, [5, 1, 0]);
                            stream.write_all(&[5, 0]).await.unwrap();
                            let mut request = [0; 10];
                            stream.read_exact(&mut request).await.unwrap();
                            assert_eq!(request[0], 5);
                            assert_eq!(&request[2..4], &[0, 1]);
                            if request[1] == 1 {
                                let destination = SocketAddr::from((
                                    Ipv4Addr::new(request[4], request[5], request[6], request[7]),
                                    u16::from_be_bytes([request[8], request[9]]),
                                ));
                                assert_eq!(destination, target);
                                let mut remote = TcpStream::connect(target).await.unwrap();
                                stream.write_all(&[5, 0, 0, 1, 127, 0, 0, 1, 0, 0]).await.unwrap();
                                tcp_counter.fetch_add(1, Ordering::Relaxed);
                                let _ = tokio::io::copy_bidirectional(&mut stream, &mut remote).await;
                            } else {
                                assert_eq!(request[1], 3);
                                let relay = UdpSocket::bind("127.0.0.1:0").await.unwrap();
                                let port = relay.local_addr().unwrap().port().to_be_bytes();
                                stream.write_all(&[5, 0, 0, 1, 127, 0, 0, 1, port[0], port[1]]).await.unwrap();
                                let remote = UdpSocket::bind("127.0.0.1:0").await.unwrap();
                                remote.connect(target).await.unwrap();
                                let mut packet = [0; 2048];
                                let mut control = [0];
                                loop {
                                    tokio::select! {
                                        _ = stream.read(&mut control) => break,
                                        received = relay.recv_from(&mut packet) => {
                                            let (length, peer) = received.unwrap();
                                            assert!(length >= 10);
                                            assert_eq!(&packet[..4], &[0, 0, 0, 1]);
                                            assert_eq!(SocketAddr::from((Ipv4Addr::new(packet[4], packet[5], packet[6], packet[7]), u16::from_be_bytes([packet[8], packet[9]]))), target);
                                            udp_counter.fetch_add(1, Ordering::Relaxed);
                                            remote.send(&packet[10..length]).await.unwrap();
                                            let received = remote.recv(&mut packet[10..]).await.unwrap();
                                            relay.send_to(&packet[..10 + received], peer).await.unwrap();
                                        }
                                    }
                                }
                            }
                        });
                    }
                    result = children.join_next(), if !children.is_empty() => {
                        result.unwrap().unwrap();
                    }
                }
            }
        });
        Self {
            address,
            udp_queries,
            tcp_queries,
            task,
        }
    }

    fn count(&self) -> usize {
        self.udp_queries.load(Ordering::Relaxed) + self.tcp_queries.load(Ordering::Relaxed)
    }
}

impl Drop for Socks {
    fn drop(&mut self) {
        self.task.abort();
    }
}

fn snapshot(
    server: &Nameserver,
    socks: Option<&Socks>,
    protocol: &str,
    rules: &str,
    direct: bool,
    domain_proxy: bool,
) -> Arc<RuntimeSnapshot> {
    let proxies = socks.map_or_else(String::new, |socks| {
        format!(
            "proxies: [{{name: routed, type: socks5, server: {}, port: {}, udp: true}}]\n",
            if domain_proxy {
                "proxy.rules.test"
            } else {
                "127.0.0.1"
            },
            socks.address.port(),
        )
    });
    let direct = if direct {
        format!("  direct-nameserver: ['{}']\n", server.address)
    } else {
        String::new()
    };
    let config = parse_config_str(&format!(
        "{proxies}dns:\n  enable: true\n  respect-rules: true\n  nameserver: ['{protocol}://{}']\n  proxy-server-nameserver: ['{}']\n  use-hosts: false\n  use-system-hosts: false\n{direct}rules: {rules}",
        server.address, server.address,
    )).unwrap();
    let state = Arc::new(RuntimeSnapshot::from_config(&config).unwrap());
    state.initialize_dns_with_router(Path::new(".")).unwrap();
    state
}

#[tokio::test]
async fn dns_upstream_ip_rules_route_udp_and_tcp_instead_of_question_domain() {
    tokio::time::timeout(WAIT, async {
        for protocol in ["udp", "tcp"] {
            let server = Nameserver::new().await;
            let socks = Socks::new(server.address).await;
            let state = snapshot(
                &server,
                Some(&socks),
                protocol,
                "['DOMAIN,query.rules.test,REJECT', 'IP-CIDR,127.0.0.1/32,routed', 'MATCH,REJECT']",
                false,
                false,
            );
            let result = state
                .dns_runtime()
                .unwrap()
                .unwrap()
                .route_resolver()
                .lookup_ip("query.rules.test")
                .await
                .unwrap();
            assert_eq!(result, vec![IpAddr::V4(ANSWER)]);
            assert_eq!(server.count(), 1);
            assert_eq!(socks.count(), 1);
            assert_eq!(
                socks.udp_queries.load(Ordering::Relaxed),
                usize::from(protocol == "udp")
            );
            assert_eq!(
                socks.tcp_queries.load(Ordering::Relaxed),
                usize::from(protocol == "tcp")
            );
            state.shutdown_resolver().await;
        }
    })
    .await
    .expect("bounded rules-routed UDP/TCP DNS fixture");
}

#[tokio::test]
async fn rejected_dns_upstream_never_sends_direct_queries() {
    tokio::time::timeout(WAIT, async {
        for protocol in ["udp", "tcp"] {
            let server = Nameserver::new().await;
            let state = snapshot(
                &server,
                None,
                protocol,
                "['IP-CIDR,127.0.0.1/32,REJECT', 'MATCH,DIRECT']",
                false,
                false,
            );
            assert!(state
                .dns_runtime()
                .unwrap()
                .unwrap()
                .route_resolver()
                .lookup_ip("rejected.rules.test")
                .await
                .is_err());
            state.shutdown_resolver().await;
            assert_eq!(server.count(), 0);
        }
    })
    .await
    .expect("DNS rejection must not retry over DIRECT");
}

#[tokio::test]
async fn explicit_same_endpoint_bootstrap_and_direct_roles_stay_unrouted() {
    tokio::time::timeout(WAIT, async {
        let server = Nameserver::new().await;
        let socks = Socks::new(server.address).await;
        let state = snapshot(&server, Some(&socks), "udp", "['MATCH,routed']", true, true);
        let runtime = state.dns_runtime().unwrap().unwrap();
        assert_eq!(
            runtime
                .route_resolver()
                .lookup_ip("query.rules.test")
                .await
                .unwrap(),
            vec![IpAddr::V4(ANSWER)]
        );
        assert_eq!(socks.count(), 1);
        assert_eq!(
            server.count(),
            2,
            "one bootstrap query plus one proxied query"
        );
        assert_eq!(
            runtime
                .proxy_resolver()
                .lookup_ip("bootstrap.rules.test")
                .await
                .unwrap(),
            vec![IpAddr::V4(ANSWER)]
        );
        assert_eq!(
            runtime
                .direct_resolver()
                .lookup_ip("direct.rules.test")
                .await
                .unwrap(),
            vec![IpAddr::V4(ANSWER)]
        );
        assert_eq!(
            socks.count(),
            1,
            "explicit role endpoints do not inherit main routing"
        );
        assert_eq!(server.count(), 4);
        state.shutdown_resolver().await;
    })
    .await
    .expect("node hostname bootstrap must not recurse into routed main DNS");
}

#[tokio::test]
async fn dns_modes_and_implicit_direct_resolver_follow_current_route_policy() {
    tokio::time::timeout(WAIT, async {
        let server = Nameserver::new().await;
        let socks = Socks::new(server.address).await;
        let state = snapshot(
            &server,
            Some(&socks),
            "udp",
            "['MATCH,REJECT']",
            false,
            false,
        );
        let runtime = state.dns_runtime().unwrap().unwrap();
        state.set_mode(RoutingMode::Direct);
        assert_eq!(
            runtime
                .route_resolver()
                .lookup_ip("direct-mode.rules.test")
                .await
                .unwrap(),
            vec![IpAddr::V4(ANSWER)]
        );
        assert_eq!(socks.count(), 0);
        state.try_select_group("GLOBAL", "routed").unwrap();
        state.set_mode(RoutingMode::Global);
        assert_eq!(
            runtime
                .route_resolver()
                .lookup_ip("global-mode.rules.test")
                .await
                .unwrap(),
            vec![IpAddr::V4(ANSWER)]
        );
        assert_eq!(
            runtime
                .direct_resolver()
                .lookup_ip("implicit-direct.rules.test")
                .await
                .unwrap(),
            vec![IpAddr::V4(ANSWER)]
        );
        assert_eq!(socks.count(), 2);
        assert_eq!(server.count(), 3);
        state.set_mode(RoutingMode::Rule);
        assert!(runtime
            .route_resolver()
            .lookup_ip("rule-mode.rules.test")
            .await
            .is_err());
        assert_eq!(server.count(), 3);
        state.shutdown_resolver().await;
    })
    .await
    .expect("bounded live DNS mode fixture");
}

#[tokio::test]
async fn dns_dialer_retains_only_a_weak_snapshot_reference() {
    tokio::time::timeout(WAIT, async {
        let server = Nameserver::new().await;
        let state = snapshot(&server, None, "udp", "['MATCH,DIRECT']", false, false);
        let weak = Arc::downgrade(&state);
        let runtime = state.dns_runtime().unwrap().unwrap().clone();
        drop(state);
        assert!(
            weak.upgrade().is_none(),
            "DNS runtime must not keep the snapshot alive"
        );
        assert!(runtime
            .route_resolver()
            .lookup_ip("dropped.rules.test")
            .await
            .is_err());
        assert_eq!(server.count(), 0);
        runtime.shutdown().await;
    })
    .await
    .expect("weak DNS callback fixture");
}

fn pool_snapshot(server: &Nameserver, extra: &str, rules: &str) -> Arc<RuntimeSnapshot> {
    let config = parse_config_str(&format!(
        "{extra}\ndns:\n  enable: true\n  enhanced-mode: normal\n  ipv6: false\n  respect-rules: true\n  nameserver: ['tcp://{}']\n  proxy-server-nameserver: ['{}']\n  use-hosts: false\n  use-system-hosts: false\nrules: {rules}",
        server.address, server.address,
    )).unwrap();
    let state = Arc::new(RuntimeSnapshot::from_config(&config).unwrap());
    state.initialize_dns_with_router(Path::new(".")).unwrap();
    state
}

fn proxy_yaml(first: &Socks, second: Option<&Socks>) -> String {
    let second = second.map_or_else(String::new, |proxy| {
        format!(
            "  - {{name: second, type: socks5, server: 127.0.0.1, port: {}}}\n",
            proxy.address.port()
        )
    });
    format!(
        "proxies:\n  - {{name: first, type: socks5, server: 127.0.0.1, port: {}}}\n{second}",
        first.address.port()
    )
}

async fn pool_lookup(state: &RuntimeSnapshot, name: &str) -> io::Result<Vec<IpAddr>> {
    state
        .dns_runtime()
        .unwrap()
        .unwrap()
        .route_resolver()
        .lookup_ip(name)
        .await
}

async fn pool_answer(state: &RuntimeSnapshot, name: &str) {
    assert_eq!(
        pool_lookup(state, name).await.unwrap(),
        vec![IpAddr::V4(ANSWER)]
    );
}

#[tokio::test]
async fn routed_tcp_dns_reuses_one_proxy_connection_for_distinct_questions() {
    tokio::time::timeout(WAIT, async {
        let server = Nameserver::new().await;
        let socks = Socks::new(server.address).await;
        let state = pool_snapshot(&server, &proxy_yaml(&socks, None), "['MATCH,first']");
        pool_answer(&state, "one.pool.rules.test").await;
        pool_answer(&state, "two.pool.rules.test").await;
        assert_eq!(server.count(), 2);
        assert_eq!(socks.tcp_queries.load(Ordering::Relaxed), 1);
        assert_eq!(server.tcp_connections.load(Ordering::Relaxed), 1);
        state.shutdown_resolver().await;
    })
    .await
    .expect("routed DNS TCP reuse fixture");
}

#[tokio::test]
async fn routed_tcp_pool_checks_live_group_selection_before_borrowing_warm_streams() {
    tokio::time::timeout(WAIT, async {
        let server = Nameserver::new().await;
        let first = Socks::new(server.address).await;
        let second = Socks::new(server.address).await;
        let extra = format!(
            "{}proxy-groups: [{{name: choose, type: select, proxies: [first, second, REJECT]}}]",
            proxy_yaml(&first, Some(&second))
        );
        let state = pool_snapshot(&server, &extra, "['MATCH,choose']");
        pool_answer(&state, "first.pool.rules.test").await;
        state.try_select_group("choose", "second").unwrap();
        pool_answer(&state, "second.pool.rules.test").await;
        state.try_select_group("choose", "REJECT").unwrap();
        assert!(pool_lookup(&state, "reject.pool.rules.test").await.is_err());
        assert_eq!(
            server.count(),
            2,
            "warm leaves cannot bypass the new REJECT selection"
        );
        state.try_select_group("choose", "first").unwrap();
        pool_answer(&state, "first-again.pool.rules.test").await;
        assert_eq!(first.tcp_queries.load(Ordering::Relaxed), 1);
        assert_eq!(second.tcp_queries.load(Ordering::Relaxed), 1);
        assert_eq!(server.count(), 3);
        state.shutdown_resolver().await;
    })
    .await
    .expect("live DNS group selection pool fixture");
}

#[tokio::test]
async fn routed_dns_pool_identity_follows_direct_global_and_rule_mode_changes() {
    tokio::time::timeout(WAIT, async {
        let server = Nameserver::new().await;
        let socks = Socks::new(server.address).await;
        let state = pool_snapshot(&server, &proxy_yaml(&socks, None), "['MATCH,REJECT']");
        state.set_mode(RoutingMode::Direct);
        pool_answer(&state, "direct-one.pool.rules.test").await;
        pool_answer(&state, "direct-two.pool.rules.test").await;
        assert_eq!(socks.count(), 0);
        state.try_select_group("GLOBAL", "first").unwrap();
        state.set_mode(RoutingMode::Global);
        pool_answer(&state, "global-one.pool.rules.test").await;
        pool_answer(&state, "global-two.pool.rules.test").await;
        state.set_mode(RoutingMode::Direct);
        pool_answer(&state, "direct-again.pool.rules.test").await;
        state.set_mode(RoutingMode::Rule);
        assert!(pool_lookup(&state, "rule-reject.pool.rules.test")
            .await
            .is_err());
        assert_eq!(server.count(), 5);
        assert_eq!(socks.tcp_queries.load(Ordering::Relaxed), 1);
        assert_eq!(
            server.tcp_connections.load(Ordering::Relaxed),
            2,
            "DIRECT and proxy streams use distinct leaf identities"
        );
        state.shutdown_resolver().await;
    })
    .await
    .expect("live DNS modes and stream identity fixture");
}

#[tokio::test]
async fn warm_routed_dns_idle_streams_never_keep_the_snapshot_alive() {
    tokio::time::timeout(WAIT, async {
        let server = Nameserver::new().await;
        let socks = Socks::new(server.address).await;
        let state = pool_snapshot(&server, &proxy_yaml(&socks, None), "['MATCH,first']");
        pool_answer(&state, "one.pool.rules.test").await;
        pool_answer(&state, "two.pool.rules.test").await;
        let weak = Arc::downgrade(&state);
        let runtime = state.dns_runtime().unwrap().unwrap().clone();
        drop(state);
        assert!(
            weak.upgrade().is_none(),
            "idle stream, prepared leaf and callbacks must not form a snapshot ownership cycle"
        );
        assert!(runtime
            .route_resolver()
            .lookup_ip("retired.pool.rules.test")
            .await
            .is_err());
        assert_eq!(
            server.count(),
            2,
            "an old idle stream still requires a live routing decision"
        );
        assert_eq!(socks.tcp_queries.load(Ordering::Relaxed), 1);
        runtime.shutdown().await;
    })
    .await
    .expect("warm DNS pool weak snapshot fixture");
}

#[tokio::test]
async fn rule_provider_updates_can_reject_warm_dns_streams_and_restore_the_same_leaf() {
    use mihomo_rule_provider::{compile_inline, Behavior, Limits};
    tokio::time::timeout(WAIT, async {
        let server = Nameserver::new().await;
        let socks = Socks::new(server.address).await;
        let extra = format!(
            "{}rule-providers: {{blocked: {{type: inline, behavior: ipcidr, payload: []}}}}",
            proxy_yaml(&socks, None)
        );
        let state = pool_snapshot(
            &server,
            &extra,
            "['RULE-SET,blocked,REJECT', 'MATCH,first']",
        );
        let mut writer = state.take_rule_provider_writer().unwrap();
        pool_answer(&state, "before.pool.rules.test").await;
        let blocked = compile_inline(
            Behavior::IpCidr,
            &["127.0.0.1/32".into()],
            &Limits::default(),
        )
        .unwrap();
        writer
            .prepare_update(0, blocked, SystemTime::UNIX_EPOCH + Duration::from_secs(1))
            .unwrap()
            .commit();
        assert!(pool_lookup(&state, "blocked.pool.rules.test")
            .await
            .is_err());
        assert_eq!(server.count(), 1);
        let empty = compile_inline(Behavior::IpCidr, &[], &Limits::default()).unwrap();
        writer
            .prepare_update(0, empty, SystemTime::UNIX_EPOCH + Duration::from_secs(2))
            .unwrap()
            .commit();
        pool_answer(&state, "restored.pool.rules.test").await;
        assert_eq!(server.count(), 2);
        assert_eq!(socks.tcp_queries.load(Ordering::Relaxed), 1);
        state.shutdown_resolver().await;
    })
    .await
    .expect("provider publication must precede DNS idle checkout");
}

struct PoolDotServer {
    address: SocketAddr,
    tls: mihomo_transport::TlsClient,
    handshakes: Arc<AtomicUsize>,
    queries: Arc<AtomicUsize>,
    task: JoinHandle<()>,
}
impl Drop for PoolDotServer {
    fn drop(&mut self) {
        self.task.abort();
    }
}
impl PoolDotServer {
    async fn new() -> Self {
        use rcgen::{CertificateParams, KeyPair};
        use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
        let key = KeyPair::generate().unwrap();
        let certificate = CertificateParams::new(vec!["resolver.rules.test".into()])
            .unwrap()
            .self_signed(&key)
            .unwrap();
        let mut roots = rustls::RootCertStore::empty();
        roots.add(certificate.der().clone()).unwrap();
        let config = rustls::ServerConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![certificate.der().clone()],
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der())),
        )
        .unwrap();
        let tls = mihomo_transport::TlsClient::from_roots(roots).unwrap();
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let handshakes = Arc::new(AtomicUsize::new(0));
        let queries = Arc::new(AtomicUsize::new(0));
        let connections = handshakes.clone();
        let counter = queries.clone();
        let task = tokio::spawn(async move {
            let mut children = JoinSet::new();
            loop {
                tokio::select! {
                    accepted = listener.accept() => {
                        let (socket, _) = accepted.unwrap();
                        let acceptor = acceptor.clone();
                        let counter = counter.clone();
                        let handshakes = connections.clone();
                        children.spawn(async move {
                            let mut stream = acceptor.accept(socket).await.unwrap();
                            assert_eq!(stream.get_ref().1.server_name(), Some("resolver.rules.test"));
                            assert!(stream.get_ref().1.alpn_protocol().is_none());
                            handshakes.fetch_add(1, Ordering::Relaxed);
                            while let Ok(length) = stream.read_u16().await {
                                assert!((12..=2048).contains(&length));
                                let mut bytes = vec![0; usize::from(length)];
                                stream.read_exact(&mut bytes).await.unwrap();
                                counter.fetch_add(1, Ordering::Relaxed);
                                let response = answer(&bytes);
                                stream.write_u16(response.len() as u16).await.unwrap();
                                stream.write_all(&response).await.unwrap();
                                stream.flush().await.unwrap();
                            }
                        });
                    }
                    result = children.join_next(), if !children.is_empty() => {
                        result.unwrap().unwrap();
                    }
                }
            }
        });
        Self {
            address,
            tls,
            handshakes,
            queries,
            task,
        }
    }
}

#[tokio::test]
async fn named_routed_dot_reuses_verified_stream_but_rechecks_domain_route_and_bootstrap() {
    tokio::time::timeout(WAIT, async {
        let bootstrap = Nameserver::new().await;
        let origin = PoolDotServer::new().await;
        let socks = Socks::new(origin.address).await;
        let config = parse_config_str(&format!(
            "{}proxy-groups: [{{name: choose, type: select, proxies: [first, REJECT]}}]\ndns:\n  enable: true\n  enhanced-mode: normal\n  ipv6: false\n  respect-rules: true\n  nameserver: ['tls://resolver.rules.test:{}']\n  default-nameserver: ['{}']\n  proxy-server-nameserver: ['{}']\n  use-hosts: false\n  use-system-hosts: false\nrules: ['DOMAIN,resolver.rules.test,choose', 'MATCH,REJECT']",
            proxy_yaml(&socks, None), origin.address.port(), bootstrap.address, bootstrap.address,
        )).unwrap();
        let state = Arc::new(RuntimeSnapshot::from_config(&config).unwrap());
        state.initialize_tls_with(|verified| { assert!(verified); Ok(origin.tls.clone()) }).unwrap();
        state.initialize_dns_with_router(Path::new(".")).unwrap();
        pool_answer(&state, "one.pool.rules.test").await;
        pool_answer(&state, "two.pool.rules.test").await;
        assert_eq!(bootstrap.count(), 2, "named DNS repeats its independent lookup for each attempt even when a stream is warm");
        state.try_select_group("choose", "REJECT").unwrap();
        assert!(pool_lookup(&state, "rejected.pool.rules.test").await.is_err());
        assert_eq!(bootstrap.count(), 2, "a rejected domain route must not bootstrap");
        assert_eq!(origin.queries.load(Ordering::Relaxed), 2);
        state.try_select_group("choose", "first").unwrap();
        pool_answer(&state, "restored.pool.rules.test").await;
        assert_eq!(bootstrap.count(), 3);
        assert_eq!(origin.queries.load(Ordering::Relaxed), 3);
        assert_eq!(origin.handshakes.load(Ordering::Relaxed), 1);
        assert_eq!(socks.tcp_queries.load(Ordering::Relaxed), 1);
        state.shutdown_resolver().await;
    }).await.expect("named rule-routed DoT prepared connection fixture");
}
