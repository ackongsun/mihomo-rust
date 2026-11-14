use super::*;
use hickory_resolver::proto::rr::rdata::A;
use mihomo_config::parse_config_str;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Mutex;
use tokio::net::UdpSocket;

fn runtime(root: SocketAddr, main: SocketAddr, hosts: &str) -> Arc<DnsRuntime> {
    let config = parse_config_str(&format!(
        "hosts: {hosts}\nprofile: {{store-fake-ip: false}}\ndns: {{enable: true, ipv6: false, use-hosts: false, use-system-hosts: false, default-nameserver: ['{root}'], nameserver: ['{main}'], nameserver-policy: {{final.root.test: ['{main}']}}}}"
    ))
    .unwrap();
    let compiled = CompiledDns::compile_with_hosts(&config.dns, config.hosts).unwrap();
    DnsRuntime::from_compiled_with_resources(
        &compiled,
        &config.profile,
        Path::new("."),
        DnsRuntimeResources::default(),
    )
    .unwrap()
}

#[tokio::test]
async fn literal_bootstrap_resolver_uses_static_alias_and_both_ip_families_without_packets() {
    tokio::time::timeout(Duration::from_secs(5), async {
        let root = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let main = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let runtime = runtime(
            root.local_addr().unwrap(),
            main.local_addr().unwrap(),
            "{static.root.test: ['192.0.2.41', '2001:db8::41'], alias.root.test: middle.root.test, middle.root.test: static.root.test}",
        );
        let (_, resolver) = runtime.bootstrap.as_ref().unwrap();
        assert!(!runtime.config.use_hosts);
        assert!(!runtime.config.ipv6);
        for host in ["static.root.test", "STATIC.ROOT.TEST", "alias.root.test"] {
            assert_eq!(
                resolver.lookup_ip(host).await.unwrap(),
                vec![
                    "192.0.2.41".parse::<IpAddr>().unwrap(),
                    "2001:db8::41".parse().unwrap(),
                ]
            );
        }
        for socket in [&root, &main] {
            assert_eq!(
                socket.try_recv_from(&mut [0; 512]).unwrap_err().kind(),
                io::ErrorKind::WouldBlock
            );
        }
        runtime.shutdown().await;
        assert_eq!(
            resolver.lookup_ip("alias.root.test").await.unwrap_err().kind(),
            io::ErrorKind::NotConnected
        );
    })
    .await
    .expect("bootstrap static hosts lookup must not need the network");
}

struct RootPeer {
    address: SocketAddr,
    requests: Arc<Mutex<Vec<String>>>,
    task: tokio::task::JoinHandle<()>,
}

impl RootPeer {
    async fn start() -> Self {
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let address = socket.local_addr().unwrap();
        let requests = Arc::new(Mutex::new(Vec::new()));
        let observed = requests.clone();
        let task = tokio::spawn(async move {
            let mut packet = [0; 2048];
            loop {
                let (length, peer) = socket.recv_from(&mut packet).await.unwrap();
                let request = Message::from_vec(&packet[..length]).unwrap();
                let query = &request.queries[0];
                assert_eq!(query.query_type(), RecordType::A);
                observed.lock().unwrap().push(query.name().to_ascii());
                let mut response = Message::response(request.id, request.op_code);
                response.queries = request.queries.clone();
                response.metadata.recursion_available = true;
                response.add_answer(Record::from_rdata(
                    query.name().clone(),
                    60,
                    RData::A(A(Ipv4Addr::new(192, 0, 2, 42))),
                ));
                socket
                    .send_to(&response.to_vec().unwrap(), peer)
                    .await
                    .unwrap();
            }
        });
        Self {
            address,
            requests,
            task,
        }
    }
}

impl Drop for RootPeer {
    fn drop(&mut self) {
        self.task.abort();
    }
}

#[tokio::test]
async fn dangling_alias_uses_literal_root_wire_and_cannot_rewrite_its_socket_destination() {
    tokio::time::timeout(Duration::from_secs(5), async {
        let root = RootPeer::start().await;
        let main = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let runtime = runtime(
            root.address,
            main.local_addr().unwrap(),
            "{'127.0.0.1': 192.0.2.99, alias.root.test: middle.root.test, middle.root.test: final.root.test}",
        );
        let (_, resolver) = runtime.bootstrap.as_ref().unwrap();
        assert_eq!(
            resolver.lookup_ip("alias.root.test").await.unwrap(),
            vec![IpAddr::V4(Ipv4Addr::new(192, 0, 2, 42))]
        );
        assert_eq!(root.requests.lock().unwrap().as_slice(), &["final.root.test."]);
        assert_eq!(
            main.try_recv_from(&mut [0; 512]).unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
        // Root endpoint literals bypass hostname hosts patterns even though
        // their textual spelling is also a configured table key.
        assert_eq!(
            resolver.lookup_ip("127.0.0.1").await.unwrap(),
            vec![IpAddr::V4(Ipv4Addr::LOCALHOST)]
        );
        runtime.shutdown().await;
    })
    .await
    .expect("bootstrap aliases must retain the literal root and omit main policy");
}
