use super::*;
use crate::dns_exchange::{
    DnsBudget, DnsClientOptions, DnsEndpoint, DnsPolicy, DnsPolicySelection,
};
use hickory_resolver::proto::op::Message;
use hickory_resolver::proto::rr::{RData, Record, RecordType};
use mihomo_hosts::Hosts as CustomHosts;
use std::sync::atomic::{AtomicU64, Ordering};
use tokio::net::UdpSocket;

fn hosts(json: &str) -> CustomHosts {
    serde_json::from_str(json).unwrap()
}

#[tokio::test]
async fn custom_hosts_match_before_network_admission_and_ignore_role_ipv6_setting() {
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let client = Arc::new(
        DnsClient::with_options(
            vec![DnsEndpoint::parse(&socket.local_addr().unwrap().to_string()).unwrap()],
            None,
            Arc::new(DnsBudget::new()),
            None,
            DnsClientOptions::default(),
        )
        .unwrap(),
    );
    let resolver = AddressResolver::from_dns_client_with_hosts(
        client.clone(),
        Arc::new(Hosts::default()),
        false,
    )
    .unwrap()
    .with_custom_hosts(hosts(
        r#"{
            "exact.test": ["192.0.2.1", "2001:db8::1"],
            "*.wild.test": "192.0.2.2",
            "first.test": "second.test",
            "second.test": "exact.test"
        }"#,
    ));
    let permit = resolver
        .budget
        .acquire_many(MAXIMUM_LOOKUPS as u32)
        .await
        .unwrap();
    let dual = vec![
        "192.0.2.1".parse::<IpAddr>().unwrap(),
        "2001:db8::1".parse().unwrap(),
    ];
    for name in ["exact.test", "EXACT.TEST", "first.test"] {
        assert_eq!(resolver.lookup_ip(name).await.unwrap(), dual);
    }
    assert_eq!(
        resolver.lookup_ip("nested.wild.test").await.unwrap(),
        vec!["192.0.2.2".parse::<IpAddr>().unwrap()]
    );
    assert_eq!(
        resolver.lookup_ip("LOCALHOST").await.unwrap(),
        vec![IpAddr::V4(Ipv4Addr::LOCALHOST)]
    );
    assert_eq!(
        resolver
            .lookup_ip("unmapped.test")
            .await
            .unwrap_err()
            .kind(),
        io::ErrorKind::WouldBlock
    );
    assert_eq!(
        socket.try_recv_from(&mut [0; 512]).unwrap_err().kind(),
        io::ErrorKind::WouldBlock
    );
    drop(permit);
    resolver.shutdown().await;
    for name in ["exact.test", "first.test", "localhost", "192.0.2.1"] {
        assert_eq!(
            resolver.lookup_ip(name).await.unwrap_err().kind(),
            io::ErrorKind::NotConnected
        );
    }
    client.shutdown().await;
}

#[tokio::test]
async fn custom_hosts_keep_address_budget_and_fake_ip_filter() {
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addresses: Vec<_> = (1..=64).map(|index| format!("192.0.2.{index}")).collect();
    let table = serde_json::json!({
        "full.test": addresses,
        "filtered.test": ["198.18.0.1", "::ffff:198.18.0.2"],
        "mixed.test": ["198.18.0.1", "::ffff:192.0.2.9", "2001:db8::2"],
        "filter-alias.test": "filtered.test"
    });
    let mut resolver = AddressResolver::from_nameserver(socket.local_addr().unwrap())
        .unwrap()
        .with_custom_hosts(serde_json::from_value(table).unwrap());
    resolver.forbid_fake_ipv4("198.18.0.0/15".parse().unwrap());
    let full = resolver.lookup_ip("full.test").await.unwrap();
    assert_eq!(full.len(), MAXIMUM_ADDRESSES);
    assert_eq!(full.last().copied(), Some("192.0.2.64".parse().unwrap()));
    for name in ["filtered.test", "filter-alias.test"] {
        assert_eq!(
            resolver.lookup_ip(name).await.unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
    }
    assert_eq!(
        resolver.lookup_ip("mixed.test").await.unwrap(),
        vec![
            "192.0.2.9".parse::<IpAddr>().unwrap(),
            "2001:db8::2".parse().unwrap()
        ]
    );
    assert_eq!(
        socket.try_recv_from(&mut [0; 512]).unwrap_err().kind(),
        io::ErrorKind::WouldBlock
    );
    resolver.shutdown().await;
}

struct Peer {
    address: SocketAddr,
    task: tokio::task::JoinHandle<()>,
}

impl Peer {
    async fn start(ip: Ipv4Addr) -> Self {
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let address = socket.local_addr().unwrap();
        let task = tokio::spawn(async move {
            let mut bytes = [0; 2048];
            loop {
                let (length, source) = socket.recv_from(&mut bytes).await.unwrap();
                let request = Message::from_vec(&bytes[..length]).unwrap();
                assert_eq!(request.queries[0].name().to_ascii(), "final.role.test.");
                assert_eq!(request.queries[0].query_type(), RecordType::A);
                let mut response = Message::response(request.id, request.op_code);
                response.queries = request.queries.clone();
                response.metadata.recursion_available = true;
                response.add_answer(Record::from_rdata(
                    request.queries[0].name().clone(),
                    60,
                    RData::A(ip.into()),
                ));
                socket
                    .send_to(&response.to_vec().unwrap(), source)
                    .await
                    .unwrap();
            }
        });
        Self { address, task }
    }
}

impl Drop for Peer {
    fn drop(&mut self) {
        self.task.abort();
    }
}

struct Policy {
    generation: AtomicU64,
    old: Arc<[DnsEndpoint]>,
    new: Arc<[DnsEndpoint]>,
}

impl DnsPolicy for Policy {
    fn generation(&self) -> u64 {
        self.generation.load(Ordering::Acquire)
    }
    fn select(&self, domain: &str) -> io::Result<Option<Arc<[DnsEndpoint]>>> {
        Ok(self.select_for_cache(domain)?.endpoints)
    }
    fn select_for_cache(&self, domain: &str) -> io::Result<DnsPolicySelection> {
        assert_eq!(domain.trim_end_matches('.'), "final.role.test");
        let generation = self.generation();
        Ok(DnsPolicySelection {
            generation,
            endpoints: Some(if generation == 1 {
                self.old.clone()
            } else {
                self.new.clone()
            }),
        })
    }
}

#[tokio::test]
async fn dangling_alias_keeps_its_original_role_and_hosts_survive_policy_generation() {
    tokio::time::timeout(Duration::from_secs(3), async {
        let old = Peer::start(Ipv4Addr::new(192, 0, 2, 11)).await;
        let new = Peer::start(Ipv4Addr::new(192, 0, 2, 12)).await;
        let policy = Arc::new(Policy {
            generation: AtomicU64::new(1),
            old: vec![DnsEndpoint::parse(&old.address.to_string()).unwrap()].into(),
            new: vec![DnsEndpoint::parse(&new.address.to_string()).unwrap()].into(),
        });
        let client = Arc::new(DnsClient::with_options(
            vec![DnsEndpoint::parse(&old.address.to_string()).unwrap()],
            None,
            Arc::new(DnsBudget::new()),
            None,
            DnsClientOptions { policy: Some(policy.clone()), ..DnsClientOptions::default() },
        ).unwrap());
        let resolver = AddressResolver::from_dns_client(client.clone()).unwrap().with_custom_hosts(hosts(
            r#"{"alias.test":"second.test","second.test":"final.role.test","fixed.test":"192.0.2.99"}"#,
        ));
        for (generation, answer) in [(1, "192.0.2.11"), (2, "192.0.2.12")] {
            policy.generation.store(generation, Ordering::Release);
            assert_eq!(resolver.lookup_ip("alias.test").await.unwrap(), vec![answer.parse::<IpAddr>().unwrap()]);
            assert_eq!(resolver.lookup_ip("fixed.test").await.unwrap(), vec!["192.0.2.99".parse::<IpAddr>().unwrap()]);
        }
        resolver.shutdown().await;
        client.shutdown().await;
    }).await.expect("alias lookup must stay inside its bounded role resolver");
}
