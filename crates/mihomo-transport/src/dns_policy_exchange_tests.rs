use super::*;
use std::sync::atomic::{AtomicUsize, Ordering};

struct Policy {
    endpoint: DnsEndpoint,
    calls: Arc<AtomicUsize>,
}
impl DnsPolicy for Policy {
    fn select(&self, name: &str) -> io::Result<Option<Arc<[DnsEndpoint]>>> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        Ok(name
            .starts_with("policy.")
            .then(|| Arc::from([self.endpoint.clone()])))
    }
}
struct Filter;
impl DnsFallbackFilter for Filter {
    fn matches_domain(&self, _: &str) -> bool {
        true
    }
    fn rejects_main_ip(&self, _: IpAddr) -> io::Result<bool> {
        Ok(true)
    }
}
struct Peer {
    endpoint: DnsEndpoint,
    count: Arc<AtomicUsize>,
    task: tokio::task::JoinHandle<()>,
}
impl Peer {
    async fn new(code: ResponseCode) -> Self {
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let endpoint = DnsEndpoint::new(socket.local_addr().unwrap(), DnsProtocol::Udp).unwrap();
        let count = Arc::new(AtomicUsize::new(0));
        let observed = count.clone();
        let task = tokio::spawn(async move {
            let mut bytes = vec![0; MAX_DNS_MESSAGE_BYTES];
            loop {
                let (size, source) = socket.recv_from(&mut bytes).await.unwrap();
                observed.fetch_add(1, Ordering::SeqCst);
                let mut message = decode_message(&bytes[..size]).unwrap();
                message.metadata.message_type = MessageType::Response;
                message.metadata.response_code = code;
                let body = message.to_vec().unwrap();
                socket.send_to(&body, source).await.unwrap();
            }
        });
        Self {
            endpoint,
            count,
            task,
        }
    }
    async fn stop(self) {
        self.task.abort();
        let _ = self.task.await;
    }
}
fn query(name: &str, kind: RecordType) -> Message {
    let mut message = Message::query();
    message.metadata.id = 99;
    message.queries.push(Query::query(
        Name::from_ascii(format!("{name}.")).unwrap(),
        kind,
    ));
    message
}

#[tokio::test]
async fn policy_selection_replaces_both_groups_for_every_qtype_and_never_fails_open() {
    let main = Peer::new(ResponseCode::NoError).await;
    let fallback = Peer::new(ResponseCode::NoError).await;
    let policy = Peer::new(ResponseCode::Refused).await;
    let calls = Arc::new(AtomicUsize::new(0));
    let client = DnsClient::with_options(
        vec![main.endpoint.clone()],
        Some(DnsFallback {
            endpoints: vec![fallback.endpoint.clone()],
            lazy: false,
            filter: Arc::new(Filter),
        }),
        Arc::new(DnsBudget::new()),
        None,
        DnsClientOptions {
            policy: Some(Arc::new(Policy {
                endpoint: policy.endpoint.clone(),
                calls: calls.clone(),
            })),
            ..Default::default()
        },
    )
    .unwrap();
    for kind in [
        RecordType::A,
        RecordType::AAAA,
        RecordType::CNAME,
        RecordType::TXT,
    ] {
        assert!(client
            .exchange(query("policy.selection.test", kind))
            .await
            .is_err());
    }
    assert_eq!(policy.count.load(Ordering::SeqCst), 4);
    assert_eq!(main.count.load(Ordering::SeqCst), 0);
    assert_eq!(fallback.count.load(Ordering::SeqCst), 0);
    assert_eq!(calls.load(Ordering::SeqCst), 4);
    let response = client
        .exchange(query("ordinary.selection.test", RecordType::TXT))
        .await
        .unwrap();
    assert_eq!(response.id, 99);
    assert_eq!(main.count.load(Ordering::SeqCst), 1);
    assert_eq!(fallback.count.load(Ordering::SeqCst), 0);
    client.shutdown().await;
    main.stop().await;
    fallback.stop().await;
    policy.stop().await;
}

#[tokio::test]
async fn address_resolver_enters_the_same_policy_boundary_without_service_fake_ip() {
    let main = Peer::new(ResponseCode::NoError).await;
    let policy = Peer::new(ResponseCode::Refused).await;
    let calls = Arc::new(AtomicUsize::new(0));
    let client = Arc::new(
        DnsClient::with_options(
            vec![main.endpoint.clone()],
            None,
            Arc::new(DnsBudget::new()),
            None,
            DnsClientOptions {
                policy: Some(Arc::new(Policy {
                    endpoint: policy.endpoint.clone(),
                    calls: calls.clone(),
                })),
                ..Default::default()
            },
        )
        .unwrap(),
    );
    let resolver = crate::AddressResolver::from_dns_client(client.clone()).unwrap();
    assert!(resolver.lookup_ip("policy.address.test").await.is_err());
    assert_eq!(main.count.load(Ordering::SeqCst), 0);
    assert!(policy.count.load(Ordering::SeqCst) > 0);
    assert!(calls.load(Ordering::SeqCst) > 0);
    resolver.shutdown().await;
    client.shutdown().await;
    main.stop().await;
    policy.stop().await;
}

#[test]
fn dependent_domain_admission_reserves_network_and_releases_bootstrap_slots() {
    let budget = DnsBudget::new();
    let endpoint = DnsEndpoint::parse("https://endpoint.bootstrap.test/dns-query").unwrap();
    let endpoints = vec![endpoint; MAX_WORK];
    let mut attempts = admit(&endpoints, &budget, true);
    assert_eq!(attempts.len(), MAX_BOOTSTRAP_WORK);
    assert_eq!(budget.available_work(), MAX_WORK - MAX_BOOTSTRAP_WORK);
    assert_eq!(budget.bootstrap.available_permits(), 0);
    for attempt in &mut attempts {
        drop(attempt.bootstrap_permit.take());
    }
    assert_eq!(budget.bootstrap.available_permits(), MAX_BOOTSTRAP_WORK);
    // Eight routed owners and four hostname-dependent middle attempts still
    // leave four of the sixteen actual-network slots for the literal root.
    drop(attempts);
    let literal = DnsEndpoint::new("127.0.0.1:53".parse().unwrap(), DnsProtocol::Udp).unwrap();
    let outer = admit(&vec![literal.clone(); MAX_WORK], &budget, true);
    let middle = admit(&endpoints, &budget, false);
    let roots = admit(&vec![literal; MAX_WORK], &budget, false);
    assert_eq!(outer.len(), MAX_ROUTED_WORK);
    assert_eq!(middle.len(), MAX_BOOTSTRAP_WORK);
    assert_eq!(roots.len(), MAX_WORK - MAX_ROUTED_WORK - MAX_BOOTSTRAP_WORK);
    drop((outer, middle, roots));
    assert_eq!(budget.available_work(), MAX_WORK);
}

#[tokio::test]
async fn bootstrap_failure_is_not_retried_within_one_admitted_endpoint() {
    let peer = Peer::new(ResponseCode::ServFail).await;
    let budget = Arc::new(DnsBudget::new());
    let root = Arc::new(DnsClient::new(vec![peer.endpoint.clone()], budget.clone()).unwrap());
    let resolver = crate::AddressResolver::from_dns_client_with_hosts(
        root.clone(),
        Arc::new(hickory_resolver::Hosts::default()),
        false,
    )
    .unwrap();
    let endpoint = DnsEndpoint::parse("https://missing.bootstrap.test/dns-query").unwrap();
    let mut attempt = admit_one(endpoint, &budget, true).unwrap();
    let bootstrap = DnsBootstrap {
        host: "missing.bootstrap.test",
        resolver: &resolver,
        slot: std::sync::Mutex::new(attempt.bootstrap_permit.take()),
        result: tokio::sync::OnceCell::new(),
    };
    let first = bootstrap
        .lookup("missing.bootstrap.test")
        .await
        .unwrap_err();
    let second = bootstrap
        .lookup("missing.bootstrap.test")
        .await
        .unwrap_err();
    assert_eq!(first.kind(), second.kind());
    assert_eq!(
        peer.count.load(Ordering::SeqCst),
        1,
        "one endpoint must not retry bootstrap after routing consumed its failure"
    );
    assert_eq!(budget.bootstrap.available_permits(), MAX_BOOTSTRAP_WORK);
    // Failure is memoized only within this attempt, never across DNS queries.
    let endpoint = DnsEndpoint::parse("https://missing.bootstrap.test/dns-query").unwrap();
    let mut fresh_attempt = admit_one(endpoint, &budget, true).unwrap();
    let fresh = DnsBootstrap {
        host: "missing.bootstrap.test",
        resolver: &resolver,
        slot: std::sync::Mutex::new(fresh_attempt.bootstrap_permit.take()),
        result: tokio::sync::OnceCell::new(),
    };
    assert_eq!(
        fresh
            .lookup("missing.bootstrap.test")
            .await
            .unwrap_err()
            .kind(),
        first.kind()
    );
    assert_eq!(peer.count.load(Ordering::SeqCst), 2);
    drop((fresh, fresh_attempt));
    resolver.shutdown().await;
    root.shutdown().await;
    drop((bootstrap, attempt));
    assert_eq!(budget.available_work(), MAX_WORK);
    peer.stop().await;
}

#[tokio::test]
async fn bootstrap_success_is_shared_and_bound_to_its_admitted_hostname() {
    use hickory_resolver::proto::rr::{rdata::A, RData, Record};

    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let endpoint = DnsEndpoint::new(socket.local_addr().unwrap(), DnsProtocol::Udp).unwrap();
    let count = Arc::new(AtomicUsize::new(0));
    let observed = count.clone();
    let task = tokio::spawn(async move {
        let mut bytes = vec![0; MAX_DNS_MESSAGE_BYTES];
        loop {
            let (size, source) = socket.recv_from(&mut bytes).await.unwrap();
            observed.fetch_add(1, Ordering::SeqCst);
            let mut message = decode_message(&bytes[..size]).unwrap();
            message.metadata.message_type = MessageType::Response;
            message.add_answer(Record::from_rdata(
                message.queries[0].name().clone(),
                60,
                RData::A(A(Ipv4Addr::LOCALHOST)),
            ));
            socket
                .send_to(&message.to_vec().unwrap(), source)
                .await
                .unwrap();
        }
    });
    let budget = Arc::new(DnsBudget::new());
    let root = Arc::new(DnsClient::new(vec![endpoint], budget.clone()).unwrap());
    let resolver = crate::AddressResolver::from_dns_client_with_hosts(
        root.clone(),
        Arc::new(hickory_resolver::Hosts::default()),
        false,
    )
    .unwrap();
    let endpoint = DnsEndpoint::parse("https://memo.bootstrap.test/dns-query").unwrap();
    let mut attempt = admit_one(endpoint, &budget, true).unwrap();
    let bootstrap = DnsBootstrap {
        host: "memo.bootstrap.test",
        resolver: &resolver,
        slot: std::sync::Mutex::new(attempt.bootstrap_permit.take()),
        result: tokio::sync::OnceCell::new(),
    };
    assert_eq!(
        bootstrap
            .lookup("other.bootstrap.test")
            .await
            .unwrap_err()
            .kind(),
        io::ErrorKind::InvalidInput
    );
    assert_eq!(count.load(Ordering::SeqCst), 0);
    let (first, second) = tokio::join!(
        bootstrap.lookup("memo.bootstrap.test"),
        bootstrap.lookup("memo.bootstrap.test"),
    );
    assert_eq!(first.unwrap(), IpAddr::V4(Ipv4Addr::LOCALHOST));
    assert_eq!(second.unwrap(), IpAddr::V4(Ipv4Addr::LOCALHOST));
    assert_eq!(count.load(Ordering::SeqCst), 1);
    assert_eq!(budget.bootstrap.available_permits(), MAX_BOOTSTRAP_WORK);
    resolver.shutdown().await;
    root.shutdown().await;
    drop((bootstrap, attempt));
    assert_eq!(budget.available_work(), MAX_WORK);
    task.abort();
    let _ = task.await;
}

#[test]
fn a_custom_policy_cannot_tag_old_endpoints_with_a_new_generation() {
    struct Changing(std::sync::atomic::AtomicU64);
    impl DnsPolicy for Changing {
        fn generation(&self) -> u64 {
            self.0.load(Ordering::SeqCst)
        }
        fn select(&self, _: &str) -> io::Result<Option<Arc<[DnsEndpoint]>>> {
            self.0.fetch_add(1, Ordering::SeqCst);
            Ok(None)
        }
    }
    let policy = Changing(std::sync::atomic::AtomicU64::new(1));
    assert_eq!(
        policy
            .select_for_cache("changing.test")
            .err()
            .unwrap()
            .kind(),
        io::ErrorKind::WouldBlock
    );
}
