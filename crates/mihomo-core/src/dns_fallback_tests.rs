use super::*;
use hickory_resolver::proto::op::Message;
use hickory_resolver::proto::rr::{RData, Record, RecordType};
use mihomo_config::parse_config_str;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, UdpSocket};

const WAIT: std::time::Duration = std::time::Duration::from_secs(3);
const META: &[u8] = include_bytes!("../../mihomo-geodata/tests/data/meta.mmdb");

struct Directory(PathBuf);
impl Directory {
    fn new() -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let path = std::env::temp_dir().join(format!(
            "mihomo-fallback-core-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir(&path).unwrap();
        Self(path)
    }
}
impl Drop for Directory {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn snapshot(dns: &str, rules: &str) -> RuntimeSnapshot {
    let config = parse_config_str(&format!("dns:\n{dns}\nrules: {rules}"))
        .expect("the implemented fallback configuration must compile without resource IO");
    RuntimeSnapshot::from_config(&config).unwrap()
}

#[test]
fn dns_fallback_alone_requires_geoip_and_preserves_sticky_resource_failure() {
    let directory = Directory::new();
    let dns = "  enable: true\n  nameserver: ['127.0.0.1:9']\n  fallback: ['127.0.0.1:10']\n  use-hosts: false\n  use-system-hosts: false";
    let state = snapshot(dns, "['MATCH,DIRECT']");
    assert!(
        state.geoip.get().is_none(),
        "pure compilation must not load MMDB"
    );
    assert_eq!(
        state.initialize_dns(&directory.0).unwrap_err().kind(),
        io::ErrorKind::NotFound
    );
    std::fs::write(directory.0.join("geoip.metadb"), META).unwrap();
    assert_eq!(
        state.initialize_dns(&directory.0).unwrap_err().kind(),
        io::ErrorKind::NotFound,
        "failed required initialization must remain sticky"
    );
    let fresh = snapshot(dns, "['MATCH,DIRECT']");
    fresh.initialize_dns(&directory.0).unwrap();
    assert!(fresh.geoip.get().is_some());
    assert!(fresh.dns_runtime().unwrap().is_some());
}

#[test]
fn dns_fallback_and_rules_share_the_prepared_database_after_its_file_is_removed() {
    let directory = Directory::new();
    let database = directory.0.join("Country.mmdb");
    std::fs::write(&database, META).unwrap();
    let state = snapshot(
        "  enable: true\n  nameserver: ['127.0.0.1:9']\n  fallback: ['127.0.0.1:10']\n  fallback-filter: {geoip: true, geoip-code: zz}\n  use-hosts: false\n  use-system-hosts: false",
        "['GEOIP,bb,REJECT', 'MATCH,DIRECT']",
    );
    state.initialize_geoip(&directory.0).unwrap();
    std::fs::remove_file(database).unwrap();
    state.initialize_dns(&directory.0).unwrap();
    state.initialize_geoip(&directory.0).unwrap();
    let flow = FlowMetadata::new(
        Network::Tcp,
        Destination::Ip("192.0.2.1".parse().unwrap()),
        443,
    );
    assert_eq!(
        state.resolve_route(&flow, None, None).unwrap(),
        Some("REJECT")
    );
}

#[test]
fn dns_fallback_only_geoip_rejects_invalid_metadata_before_runtime_publication() {
    let directory = Directory::new();
    std::fs::write(
        directory.0.join("geoip.metadb"),
        b"synthetic invalid database",
    )
    .unwrap();
    let state = snapshot(
        "  enable: true\n  nameserver: ['127.0.0.1:9']\n  fallback: ['127.0.0.1:10']\n  use-hosts: false\n  use-system-hosts: false",
        "['MATCH,DIRECT']",
    );
    let error = state.initialize_dns(&directory.0).unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::InvalidData);
    assert!(!error
        .to_string()
        .contains(&directory.0.to_string_lossy().to_string()));
    assert!(state.dns_runtime().is_err());
}

#[test]
fn dns_fallback_inert_disabled_and_lan_policies_do_not_load_a_database() {
    let directory = Directory::new();
    let absent = directory.0.join("not-created");
    for dns in [
        "  enable: false\n  fallback: ['synthetic.invalid']\n  fallback-filter: {geoip: true, ipcidr: ['invalid synthetic prefix']}",
        "  enable: true\n  nameserver: ['127.0.0.1:9']\n  fallback: []\n  fallback-filter: {geoip: true, ipcidr: ['invalid synthetic prefix']}\n  use-hosts: false\n  use-system-hosts: false",
        "  enable: true\n  nameserver: ['127.0.0.1:9']\n  fallback: ['127.0.0.1:10']\n  fallback-filter: {geoip: false}\n  use-hosts: false\n  use-system-hosts: false",
        "  enable: true\n  nameserver: ['127.0.0.1:9']\n  fallback: ['127.0.0.1:10']\n  fallback-filter: {geoip: true, geoip-code: LAN}\n  use-hosts: false\n  use-system-hosts: false",
    ] {
        let state = snapshot(dns, "['MATCH,DIRECT']");
        state.initialize_geoip(&absent).unwrap();
        state.initialize_dns(&absent).unwrap();
        assert!(state.geoip.get().is_none());
    }
    assert!(!absent.exists());
}

struct Nameserver {
    address: std::net::SocketAddr,
    queries: Arc<AtomicUsize>,
    task: tokio::task::JoinHandle<()>,
}
impl Nameserver {
    async fn new(ip: Ipv4Addr) -> Self {
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let address = socket.local_addr().unwrap();
        let queries = Arc::new(AtomicUsize::new(0));
        let counter = queries.clone();
        let task = tokio::spawn(async move {
            let mut bytes = [0; 2048];
            loop {
                let (length, peer) = socket.recv_from(&mut bytes).await.unwrap();
                assert!(counter.fetch_add(1, Ordering::Relaxed) < 32);
                let query = Message::from_vec(&bytes[..length]).unwrap();
                let mut response = Message::response(query.id, query.op_code);
                response.queries = query.queries.clone();
                response.metadata.recursion_available = true;
                if query.queries[0].query_type() == RecordType::A {
                    response.add_answer(Record::from_rdata(
                        query.queries[0].name().clone(),
                        0,
                        RData::A(ip.into()),
                    ));
                }
                socket
                    .send_to(&response.to_vec().unwrap(), peer)
                    .await
                    .unwrap();
            }
        });
        Self {
            address,
            queries,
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

fn dns_options(main: &Nameserver, fallback: &Nameserver, rejected: Ipv4Addr, role: &str) -> String {
    format!(
        "  enable: true\n  nameserver: ['{}']\n  fallback: ['{}']\n  fallback-lazy-query: true\n  fallback-filter: {{geoip: false, ipcidr: ['{rejected}/32']}}\n  use-hosts: false\n  use-system-hosts: false\n{role}",
        main.address, fallback.address
    )
}

#[tokio::test]
async fn dns_fallback_internal_direct_uses_main_policy_and_explicit_same_endpoint_override() {
    tokio::time::timeout(WAIT, async {
        for explicit in [false, true] {
            let rejected = if explicit {
                Ipv4Addr::LOCALHOST
            } else {
                Ipv4Addr::new(127, 0, 0, 2)
            };
            let chosen = if explicit {
                Ipv4Addr::new(127, 0, 0, 2)
            } else {
                Ipv4Addr::LOCALHOST
            };
            let main = Nameserver::new(rejected).await;
            let fallback = Nameserver::new(chosen).await;
            let role = if explicit {
                format!("  direct-nameserver: ['{}']", main.address)
            } else {
                String::new()
            };
            let state = snapshot(
                &dns_options(&main, &fallback, rejected, &role),
                "['IP-CIDR,127.0.0.0/8,DIRECT', 'MATCH,REJECT']",
            );
            state.initialize_dns(Path::new(".")).unwrap();
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let port = listener.local_addr().unwrap().port();
            let flow = FlowMetadata::new(
                Network::Tcp,
                Destination::Domain("direct.fallback.test".into()),
                port,
            );
            let mut tunnel = state.connect_tcp(&flow).await.unwrap();
            tunnel.write_all(b"fallback-core").await.unwrap();
            let (mut accepted, _) = listener.accept().await.unwrap();
            let mut bytes = [0; 13];
            accepted.read_exact(&mut bytes).await.unwrap();
            assert_eq!(&bytes, b"fallback-core");
            assert_eq!(main.count(), if explicit { 2 } else { 1 });
            assert_eq!(fallback.count(), 1);
            let udp = FlowMetadata::new(
                Network::Udp,
                Destination::Domain("udp.fallback.test".into()),
                port,
            );
            assert_eq!(
                state.udp_route(&udp).await.unwrap(),
                UdpRoute::Direct((Ipv4Addr::LOCALHOST, port).into())
            );
            state.shutdown_resolver().await;
        }
    })
    .await
    .expect("original bounded DIRECT integration fixture");
}

#[tokio::test]
async fn dns_fallback_proxy_server_explicit_same_endpoint_uses_plain_role() {
    tokio::time::timeout(WAIT, async {
        let main = Nameserver::new(Ipv4Addr::LOCALHOST).await;
        let fallback = Nameserver::new(Ipv4Addr::new(127, 0, 0, 2)).await;
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let role = format!("  proxy-server-nameserver: ['{}']", main.address);
        let dns = dns_options(&main, &fallback, Ipv4Addr::LOCALHOST, &role);
        let config = parse_config_str(&format!("dns:\n{dns}\nproxies: [{{name: upstream, type: socks5, server: proxy.fallback.test, port: {}}}]\nrules: ['MATCH,upstream']", listener.local_addr().unwrap().port())).unwrap();
        let state = RuntimeSnapshot::from_config(&config).unwrap();
        state.initialize_dns(Path::new(".")).unwrap();
        let backend = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut greeting = [0; 3];
            socket.read_exact(&mut greeting).await.unwrap();
            assert_eq!(greeting, [5, 1, 0]);
            socket.write_all(&[5, 0]).await.unwrap();
            let mut request = [0; 10];
            socket.read_exact(&mut request).await.unwrap();
            assert_eq!(request, [5, 1, 0, 1, 127, 0, 0, 1, 1, 187]);
            socket.write_all(&[5, 0, 0, 1, 127, 0, 0, 1, 0, 0]).await.unwrap();
            let mut bytes = [0; 13];
            socket.read_exact(&mut bytes).await.unwrap();
            assert_eq!(&bytes, b"fallback-core");
        });
        let flow = FlowMetadata::new(Network::Tcp, Destination::Ip(Ipv4Addr::LOCALHOST.into()), 443);
        let mut tunnel = state.connect_tcp(&flow).await.unwrap();
        tunnel.write_all(b"fallback-core").await.unwrap();
        backend.await.unwrap();
        assert_eq!(main.count(), 1);
        assert_eq!(fallback.count(), 0);
        state.shutdown_resolver().await;
    }).await.expect("original bounded proxy role integration fixture");
}
