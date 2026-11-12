use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use hickory_resolver::proto::op::{Message, Query};
use hickory_resolver::proto::rr::rdata::CNAME;
use hickory_resolver::proto::rr::{Name, RData, Record, RecordType};
use mihomo_common::{Destination, FlowMetadata, Network};
use mihomo_config::parse_config_str;
use mihomo_outbound::{DIRECT_ROUTE, REJECT_ROUTE};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, UdpSocket};
use tokio::task::{JoinHandle, JoinSet};

use crate::{RuntimeSnapshot, UdpRoute};

const HOST: &str = "alias.redir.test";
const V4: Ipv4Addr = Ipv4Addr::new(203, 0, 113, 77);
const V6: Ipv6Addr = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 77);
const WAIT: Duration = Duration::from_secs(5);

fn response(bytes: &[u8]) -> Vec<u8> {
    let query = Message::from_vec(bytes).unwrap();
    let mut answer = Message::response(query.id, query.op_code);
    answer.queries = query.queries.clone();
    let canonical = Name::from_ascii("canonical.redir.test.").unwrap();
    answer.add_answer(Record::from_rdata(
        query.queries[0].name().clone(),
        60,
        RData::CNAME(CNAME(canonical.clone())),
    ));
    let data = if query.queries[0].query_type() == RecordType::AAAA {
        RData::AAAA(V6.into())
    } else {
        RData::A(V4.into())
    };
    answer.add_answer(Record::from_rdata(canonical, 60, data));
    answer.to_vec().unwrap()
}

struct Nameserver {
    address: SocketAddr,
    queries: Arc<AtomicUsize>,
    task: JoinHandle<()>,
}

impl Nameserver {
    async fn new() -> Self {
        let (tcp, udp) = loop {
            let tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
            match UdpSocket::bind(tcp.local_addr().unwrap()).await {
                Ok(udp) => break (tcp, udp),
                Err(error) if error.kind() == io::ErrorKind::AddrInUse => continue,
                Err(error) => panic!("synthetic DNS bind failed: {error}"),
            }
        };
        let address = tcp.local_addr().unwrap();
        let queries = Arc::new(AtomicUsize::new(0));
        let counter = queries.clone();
        let task = tokio::spawn(async move {
            let mut children = JoinSet::new();
            let mut buffer = [0; 2048];
            loop {
                tokio::select! {
                    received = udp.recv_from(&mut buffer) => {
                        let (size, peer) = received.unwrap();
                        counter.fetch_add(1, Ordering::Relaxed);
                        udp.send_to(&response(&buffer[..size]), peer).await.unwrap();
                    }
                    accepted = tcp.accept() => {
                        let (mut socket, _) = accepted.unwrap();
                        let counter = counter.clone();
                        children.spawn(async move {
                            while let Ok(size) = socket.read_u16().await {
                                let mut buffer = vec![0; usize::from(size)];
                                socket.read_exact(&mut buffer).await.unwrap();
                                counter.fetch_add(1, Ordering::Relaxed);
                                let bytes = response(&buffer);
                                socket.write_u16(bytes.len() as u16).await.unwrap();
                                socket.write_all(&bytes).await.unwrap();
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
            task,
        }
    }
}

impl Drop for Nameserver {
    fn drop(&mut self) {
        self.task.abort();
    }
}

fn snapshot(
    server: &str,
    rules: &str,
    proxies: &str,
    respect: bool,
    hosts: bool,
) -> RuntimeSnapshot {
    let config = parse_config_str(&format!(
        "dns: {{enable: true, enhanced-mode: redir-host, ipv6: true, nameserver: ['{server}'], proxy-server-nameserver: ['{server}'], respect-rules: {respect}, use-hosts: {hosts}, use-system-hosts: false}}\nproxies: {proxies}\nrules: {rules}"
    )).unwrap();
    RuntimeSnapshot::from_config(&config).unwrap()
}

async fn learn(state: &RuntimeSnapshot, host: &str, record_type: RecordType) {
    let mut request = Message::query();
    request.queries.push(Query::query(
        Name::from_ascii(format!("{}.", host.trim_end_matches('.'))).unwrap(),
        record_type,
    ));
    state
        .dns_runtime()
        .unwrap()
        .unwrap()
        .answer(request)
        .await
        .unwrap();
}

fn flow(network: Network, ip: impl Into<IpAddr>) -> FlowMetadata {
    FlowMetadata::new(network, Destination::Ip(ip.into()), 443)
}

#[tokio::test]
async fn learned_alias_routes_tcp_udp_and_pure_queries_while_preserving_real_ip() {
    tokio::time::timeout(WAIT, async {
        let server = Nameserver::new().await;
        let state = snapshot(
            &server.address.to_string(),
            "['DOMAIN,alias.redir.test,REJECT', 'MATCH,DIRECT']",
            "[]",
            false,
            false,
        );
        state.initialize_dns(Path::new(".")).unwrap();
        learn(&state, HOST, RecordType::A).await;
        for destination in [
            Destination::Ip(V4.into()),
            Destination::Domain(V4.to_string()),
        ] {
            let tcp = FlowMetadata::new(Network::Tcp, destination.clone(), 443)
                .with_source_addr("127.0.0.1:44000".parse().unwrap())
                .with_inbound_port(7890);
            let restored = state.restore_fake_destination(&tcp).unwrap();
            assert_eq!(restored.destination, Destination::Ip(V4.into()));
            assert_eq!(restored.dns_host.as_deref(), Some(HOST));
            assert_eq!(restored.source_port, Some(44000));
            assert_eq!(restored.inbound_port, Some(7890));
            assert_eq!(restored.destination_port, 443);
            assert_eq!(
                state.resolve_route(&tcp, None, None).unwrap(),
                Some("REJECT")
            );
            assert_eq!(state.tcp_route(&tcp).await.unwrap(), REJECT_ROUTE);
            let udp = FlowMetadata::new(Network::Udp, destination, 443);
            assert_eq!(state.udp_route(&udp).await.unwrap(), UdpRoute::Drop);
        }
        assert_eq!(server.queries.load(Ordering::Relaxed), 1);
        state.shutdown_resolver().await;
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn real_ip_rules_and_direct_udp_keep_original_ipv4_ipv6_without_requery() {
    tokio::time::timeout(WAIT, async {
        let server = Nameserver::new().await;
        let state = snapshot(&server.address.to_string(), "['DOMAIN,other.redir.test,REJECT', 'IP-CIDR,203.0.113.77/32,DIRECT', 'IP-CIDR6,2001:db8::4d/128,DIRECT', 'MATCH,REJECT']", "[]", false, false);
        state.initialize_dns(Path::new(".")).unwrap();
        learn(&state, HOST, RecordType::A).await;
        learn(&state, HOST, RecordType::AAAA).await;
        for ip in [IpAddr::V4(V4), IpAddr::V6(V6)] {
            assert_eq!(state.resolve_route(&flow(Network::Tcp, ip), Some("sniffed.redir.test"), None).unwrap(), Some("DIRECT"), "a sniffed host must not discard the original real IP");
            assert_eq!(state.tcp_route(&flow(Network::Tcp, ip)).await.unwrap(), DIRECT_ROUTE);
            assert_eq!(state.udp_route(&flow(Network::Udp, ip)).await.unwrap(), UdpRoute::Direct(SocketAddr::new(ip, 443)));
        }
        assert_eq!(server.queries.load(Ordering::Relaxed), 2, "learned names must not replace the real UDP/DIRECT destination with another DNS lookup");
        state.shutdown_resolver().await;
    }).await.unwrap();
}

#[tokio::test]
async fn unknown_real_ip_keeps_ip_routing_and_no_fake_reply_alias() {
    let server = Nameserver::new().await;
    let state = snapshot(
        &server.address.to_string(),
        "['DOMAIN,alias.redir.test,REJECT', 'MATCH,DIRECT']",
        "[]",
        false,
        false,
    );
    state.initialize_dns(Path::new(".")).unwrap();
    let tcp = flow(Network::Tcp, V4);
    assert_eq!(state.tcp_route(&tcp).await.unwrap(), DIRECT_ROUTE);
    assert_eq!(state.restore_fake_destination(&tcp).unwrap().dns_host, None);
    assert_eq!(state.fake_reply_target(&tcp).unwrap(), None);
    assert_eq!(server.queries.load(Ordering::Relaxed), 0);
    state.shutdown_resolver().await;
}

#[tokio::test]
async fn learned_tcp_proxy_domain_and_explicit_probe_ip_remain_distinct() {
    tokio::time::timeout(WAIT, async {
        let server = Nameserver::new().await;
        let socks = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = socks.local_addr().unwrap().port();
        let peer = tokio::spawn(async move {
            for kind in [3, 1] {
                let (mut socket, _) = socks.accept().await.unwrap();
                let mut greeting = [0; 3];
                socket.read_exact(&mut greeting).await.unwrap();
                assert_eq!(greeting, [5, 1, 0]);
                socket.write_all(&[5, 0]).await.unwrap();
                let mut header = [0; 4];
                socket.read_exact(&mut header).await.unwrap();
                assert_eq!(header, [5, 1, 0, kind]);
                if kind == 3 {
                    let size = socket.read_u8().await.unwrap();
                    let mut host = vec![0; usize::from(size)];
                    socket.read_exact(&mut host).await.unwrap();
                    assert_eq!(host, HOST.as_bytes());
                } else {
                    let mut ip = [0; 4];
                    socket.read_exact(&mut ip).await.unwrap();
                    assert_eq!(ip, V4.octets());
                }
                assert_eq!(socket.read_u16().await.unwrap(), 443);
                socket
                    .write_all(&[5, 0, 0, 1, 127, 0, 0, 1, 0, 1])
                    .await
                    .unwrap();
            }
        });
        let proxies =
            format!("[{{name: local-proxy, type: socks5, server: 127.0.0.1, port: {port}}}]");
        let state = snapshot(
            &server.address.to_string(),
            "['DOMAIN,alias.redir.test,local-proxy', 'MATCH,REJECT']",
            &proxies,
            false,
            false,
        );
        state.initialize_dns(Path::new(".")).unwrap();
        learn(&state, HOST, RecordType::A).await;
        let stream = state.connect_tcp(&flow(Network::Tcp, V4)).await.unwrap();
        drop(stream);
        let probe = state
            .connect_tcp_via("local-proxy", &flow(Network::Tcp, V4))
            .await
            .unwrap();
        drop(probe);
        peer.await.unwrap();
        assert_eq!(server.queries.load(Ordering::Relaxed), 1);
        state.shutdown_resolver().await;
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn internal_rules_routed_dns_bypasses_client_host_mapping() {
    tokio::time::timeout(WAIT, async {
        for protocol in ["udp", "tcp"] {
            let server = Nameserver::new().await;
            let state = Arc::new(snapshot(
                &format!("{protocol}://{}", server.address),
                "['DOMAIN,localhost,REJECT', 'MATCH,DIRECT']",
                "[]",
                true,
                true,
            ));
            state.initialize_dns_with_router(Path::new(".")).unwrap();
            learn(&state, "localhost", RecordType::A).await;
            assert_eq!(
                state
                    .tcp_route(&flow(Network::Tcp, Ipv4Addr::LOCALHOST))
                    .await
                    .unwrap(),
                REJECT_ROUTE
            );
            assert_eq!(
                state
                    .udp_route(&flow(Network::Udp, Ipv4Addr::LOCALHOST))
                    .await
                    .unwrap(),
                UdpRoute::Drop
            );
            let ips = state
                .dns_runtime()
                .unwrap()
                .unwrap()
                .route_resolver()
                .lookup_ip("internal.redir.test")
                .await
                .unwrap();
            assert!(ips.contains(&IpAddr::V4(V4)));
            assert!(server.queries.load(Ordering::Relaxed) >= 1);
            state.shutdown_resolver().await;
        }
    })
    .await
    .unwrap();
}
