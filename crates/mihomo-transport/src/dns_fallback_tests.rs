use super::*;
use hickory_resolver::proto::op::Edns;
use hickory_resolver::proto::rr::{
    rdata::{A, AAAA, CNAME, SOA, TXT},
    DNSClass, Name, RData, Record, RecordType,
};
use std::future::Future;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Mutex as StdMutex;
use tokio::net::TcpListener;
use tokio::task::JoinHandle;

const MAIN_IP: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 1);
const FALLBACK_IP: Ipv4Addr = Ipv4Addr::new(198, 51, 100, 9);

#[derive(Default)]
struct Filter {
    domain: bool,
    rejected: Vec<IpAddr>,
    fail: bool,
    domains: AtomicUsize,
    ips: StdMutex<Vec<IpAddr>>,
}
impl DnsFallbackFilter for Filter {
    fn matches_domain(&self, _: &str) -> bool {
        self.domains.fetch_add(1, Ordering::SeqCst);
        self.domain
    }

    fn rejects_main_ip(&self, ip: IpAddr) -> io::Result<bool> {
        self.ips.lock().unwrap().push(ip);
        if self.fail {
            Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "synthetic-private-filter-detail",
            ))
        } else {
            Ok(self.rejected.contains(&ip))
        }
    }
}

fn query(record_type: RecordType, class: DNSClass) -> Message {
    let mut request = Message::query();
    request.metadata.id = 0x71ab;
    request.metadata.recursion_desired = true;
    let mut query = Query::query(Name::from_ascii("request.test.").unwrap(), record_type);
    query.set_query_class(class);
    request.queries.push(query);
    request
}

fn empty_answer(request: &Message, code: ResponseCode) -> Message {
    let mut response = Message::response(request.id, request.op_code);
    response.queries = request.queries.clone();
    response.metadata.response_code = code;
    response.metadata.recursion_desired = request.recursion_desired;
    response.metadata.recursion_available = true;
    response
}

fn rich_answer(request: &Message, ip: Ipv4Addr) -> Message {
    let mut response = empty_answer(request, ResponseCode::NoError);
    response.metadata.authoritative = true;
    response.metadata.checking_disabled = true;
    response.add_answer(Record::from_rdata(
        request.queries[0].name().clone(),
        71,
        RData::A(A(ip)),
    ));
    response.add_answer(Record::from_rdata(
        request.queries[0].name().clone(),
        79,
        RData::TXT(TXT::new(vec!["synthetic-section-marker".into()])),
    ));
    response.add_authority(Record::from_rdata(
        Name::from_ascii("test.").unwrap(),
        83,
        RData::SOA(SOA::new(
            Name::from_ascii("ns.test.").unwrap(),
            Name::from_ascii("hostmaster.test.").unwrap(),
            1,
            2,
            3,
            4,
            5,
        )),
    ));
    // Additional addresses do not participate in Go's main-answer filter.
    response.add_additional(Record::from_rdata(
        Name::from_ascii("ns.test.").unwrap(),
        89,
        RData::A(A(FALLBACK_IP)),
    ));
    let mut edns = Edns::new();
    edns.set_max_payload(1232).set_dnssec_ok(true);
    response.edns = Some(edns);
    response
}

async fn bounded(test: impl Future<Output = ()>) {
    tokio::time::timeout(Duration::from_secs(15), test)
        .await
        .expect("fallback fixture must complete within fifteen seconds");
}

async fn receive(socket: &UdpSocket) -> (Message, SocketAddr) {
    let mut bytes = vec![0; MAX_DNS_MESSAGE_BYTES + 1];
    let (size, peer) = socket.recv_from(&mut bytes).await.unwrap();
    (decode_message(&bytes[..size]).unwrap(), peer)
}

async fn send(socket: &UdpSocket, peer: SocketAddr, response: Message) {
    socket
        .send_to(&response.to_vec().unwrap(), peer)
        .await
        .unwrap();
}

struct Peer {
    endpoint: DnsEndpoint,
    hits: Arc<AtomicUsize>,
    task: JoinHandle<()>,
}
impl Peer {
    async fn udp(mut reply: impl FnMut(&Message) -> Message + Send + 'static) -> Self {
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let endpoint = DnsEndpoint::new(socket.local_addr().unwrap(), DnsProtocol::Udp).unwrap();
        let hits = Arc::new(AtomicUsize::new(0));
        let counted = hits.clone();
        let task = tokio::spawn(async move {
            loop {
                let (request, peer) = receive(&socket).await;
                counted.fetch_add(1, Ordering::SeqCst);
                send(&socket, peer, reply(&request)).await;
            }
        });
        Self {
            endpoint,
            hits,
            task,
        }
    }
}
impl Drop for Peer {
    fn drop(&mut self) {
        self.task.abort();
    }
}

fn udp_endpoint(socket: &UdpSocket) -> DnsEndpoint {
    DnsEndpoint::new(socket.local_addr().unwrap(), DnsProtocol::Udp).unwrap()
}

fn client(
    main: Vec<DnsEndpoint>,
    fallback: Vec<DnsEndpoint>,
    lazy: bool,
    filter: Arc<Filter>,
    budget: Arc<DnsBudget>,
) -> Arc<DnsClient> {
    Arc::new(
        DnsClient::with_fallback(
            main,
            DnsFallback {
                endpoints: fallback,
                lazy,
                filter,
            },
            budget,
        )
        .unwrap(),
    )
}

async fn exchange(owner: &DnsClient, request: Message, current_task: bool) -> io::Result<Message> {
    if current_task {
        owner.exchange_in_current_task(request).await
    } else {
        owner.exchange(request).await
    }
}

fn assert_packet(actual: &Message, expected: &Message) {
    assert_eq!(actual.to_vec().unwrap(), expected.to_vec().unwrap());
}

#[test]
fn fallback_constructor_bounds_each_group_independently_without_expanding_shared_work() {
    let endpoint = DnsEndpoint::parse("127.0.0.1:53").unwrap();
    let budget = Arc::new(DnsBudget::new());
    let options = |endpoints| DnsFallback {
        endpoints,
        lazy: false,
        filter: Arc::new(Filter::default()),
    };
    for (main, fallback) in [
        (vec![], vec![endpoint.clone()]),
        (vec![endpoint.clone()], vec![]),
        (vec![endpoint.clone(); 9], vec![endpoint.clone()]),
        (vec![endpoint.clone()], vec![endpoint.clone(); 9]),
        (
            vec![endpoint.clone()],
            vec![DnsEndpoint::Plain {
                address: "127.0.0.1:0".parse().unwrap(),
                protocol: DnsProtocol::Udp,
            }],
        ),
    ] {
        assert_eq!(
            DnsClient::with_fallback(main, options(fallback), budget.clone())
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidInput
        );
    }
    let _owner = DnsClient::with_fallback(
        vec![endpoint.clone(); 8],
        options(vec![endpoint.clone(); 8]),
        budget.clone(),
    )
    .unwrap();
    assert_eq!(budget.available_work(), 16);
}

#[tokio::test]
async fn nonlazy_fallback_is_polled_concurrently_but_cannot_beat_a_qualified_main_packet() {
    bounded(async {
        for current_task in [false, true] {
            let main = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let fallback = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let filter = Arc::new(Filter {
                rejected: vec![FALLBACK_IP.into()],
                ..Filter::default()
            });
            let budget = Arc::new(DnsBudget::new());
            let owner = client(
                vec![udp_endpoint(&main)],
                vec![udp_endpoint(&fallback)],
                false,
                filter.clone(),
                budget.clone(),
            );
            let task_owner = owner.clone();
            let request = query(RecordType::A, DNSClass::IN);
            let original = request.clone();
            let caller =
                tokio::spawn(async move { exchange(&task_owner, request, current_task).await });
            let ((main_query, main_peer), (fallback_query, fallback_peer)) =
                tokio::join!(receive(&main), receive(&fallback));
            assert_eq!(budget.available_work(), 14);
            send(
                &fallback,
                fallback_peer,
                rich_answer(&fallback_query, FALLBACK_IP),
            )
            .await;
            for _ in 0..16 {
                tokio::task::yield_now().await;
            }
            assert!(
                !caller.is_finished(),
                "fallback must wait for main eligibility"
            );
            send(&main, main_peer, rich_answer(&main_query, MAIN_IP)).await;
            let response = caller.await.unwrap().unwrap();
            assert_packet(&response, &rich_answer(&original, MAIN_IP));
            assert_eq!(*filter.ips.lock().unwrap(), vec![IpAddr::V4(MAIN_IP)]);
            if current_task {
                assert!(owner.jobs.lock().await.is_empty());
            }
            owner.shutdown().await;
            assert_eq!(budget.available_work(), 16);
        }
    })
    .await;
}

#[tokio::test]
async fn lazy_fallback_starts_only_after_main_is_unqualified_and_keeps_the_whole_packet() {
    bounded(async {
        for reject_main in [false, true] {
            let main = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let fallback = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let filter = Arc::new(Filter {
                rejected: if reject_main { vec![MAIN_IP.into()] } else { vec![] },
                ..Filter::default()
            });
            let budget = Arc::new(DnsBudget::new());
            let owner = client(
                vec![udp_endpoint(&main)], vec![udp_endpoint(&fallback)], true,
                filter.clone(), budget.clone(),
            );
            let task_owner = owner.clone();
            let original = query(RecordType::A, DNSClass::IN);
            let request = original.clone();
            let caller = tokio::spawn(async move { task_owner.exchange(request).await });
            let (request, peer) = receive(&main).await;
            assert!(matches!(fallback.try_recv_from(&mut [0; 4096]), Err(error) if error.kind() == io::ErrorKind::WouldBlock));
            assert_eq!(budget.available_work(), 15);
            send(&main, peer, rich_answer(&request, MAIN_IP)).await;
            let expected = if reject_main {
                let (request, peer) = receive(&fallback).await;
                send(&fallback, peer, rich_answer(&request, FALLBACK_IP)).await;
                rich_answer(&original, FALLBACK_IP)
            } else {
                rich_answer(&original, MAIN_IP)
            };
            assert_packet(&caller.await.unwrap().unwrap(), &expected);
            if !reject_main {
                assert!(matches!(fallback.try_recv_from(&mut [0; 4096]), Err(error) if error.kind() == io::ErrorKind::WouldBlock));
            }
            assert_eq!(*filter.ips.lock().unwrap(), vec![IpAddr::V4(MAIN_IP)]);
            owner.shutdown().await;
            assert_eq!(budget.available_work(), 16);
        }
    }).await;
}

#[tokio::test]
async fn domain_matches_use_only_fallback_for_in_a_aaaa_cname_and_bypass_other_questions() {
    bounded(async {
        let main = Peer::udp(|request| rich_answer(request, MAIN_IP)).await;
        let fallback = Peer::udp(|request| rich_answer(request, FALLBACK_IP)).await;
        let filter = Arc::new(Filter {
            domain: true,
            fail: true,
            ..Filter::default()
        });
        let owner = client(
            vec![main.endpoint.clone()],
            vec![fallback.endpoint.clone()],
            false,
            filter.clone(),
            Arc::new(DnsBudget::new()),
        );
        for (kind, class, selected) in [
            (RecordType::A, DNSClass::IN, FALLBACK_IP),
            (RecordType::AAAA, DNSClass::IN, FALLBACK_IP),
            (RecordType::CNAME, DNSClass::IN, FALLBACK_IP),
            (RecordType::TXT, DNSClass::IN, MAIN_IP),
            (RecordType::MX, DNSClass::IN, MAIN_IP),
            (RecordType::HTTPS, DNSClass::IN, MAIN_IP),
            (RecordType::A, DNSClass::CH, MAIN_IP),
        ] {
            let request = query(kind, class);
            assert_packet(
                &owner.exchange(request.clone()).await.unwrap(),
                &rich_answer(&request, selected),
            );
        }
        assert_eq!(main.hits.load(Ordering::SeqCst), 4);
        assert_eq!(fallback.hits.load(Ordering::SeqCst), 3);
        assert_eq!(filter.domains.load(Ordering::SeqCst), 3);
        assert!(filter.ips.lock().unwrap().is_empty());
        owner.shutdown().await;
    })
    .await;
}

#[tokio::test]
async fn no_answer_ip_negative_and_cname_only_main_packets_select_fallback_without_merging() {
    bounded(async {
        for code in [ResponseCode::NoError, ResponseCode::NXDomain] {
            for cname in [false, true] {
                let main = Peer::udp(move |request| {
                    let mut response = empty_answer(request, code);
                    if cname {
                        response.add_answer(Record::from_rdata(
                            request.queries[0].name().clone(),
                            41,
                            RData::CNAME(CNAME(Name::from_ascii("alias.test.").unwrap())),
                        ));
                    }
                    response.add_additional(Record::from_rdata(
                        Name::from_ascii("ns.test.").unwrap(),
                        43,
                        RData::A(A(MAIN_IP)),
                    ));
                    response
                })
                .await;
                let fallback = Peer::udp(|request| rich_answer(request, FALLBACK_IP)).await;
                let filter = Arc::new(Filter::default());
                let owner = client(
                    vec![main.endpoint.clone()],
                    vec![fallback.endpoint.clone()],
                    true,
                    filter.clone(),
                    Arc::new(DnsBudget::new()),
                );
                let request = query(
                    if cname {
                        RecordType::CNAME
                    } else {
                        RecordType::A
                    },
                    DNSClass::IN,
                );
                assert_packet(
                    &owner.exchange(request.clone()).await.unwrap(),
                    &rich_answer(&request, FALLBACK_IP),
                );
                assert!(filter.ips.lock().unwrap().is_empty());
                owner.shutdown().await;
            }
        }
    })
    .await;
}

#[tokio::test]
async fn fallback_negative_and_nodata_packets_return_unchanged_without_a_second_filter() {
    bounded(async {
        for code in [ResponseCode::NoError, ResponseCode::NXDomain] {
            let main = Peer::udp(|request| empty_answer(request, ResponseCode::NoError)).await;
            let fallback = Peer::udp(move |request| {
                let mut response = rich_answer(request, FALLBACK_IP);
                response.answers.clear();
                response.metadata.response_code = code;
                response
            })
            .await;
            let filter = Arc::new(Filter {
                fail: true,
                ..Filter::default()
            });
            let owner = client(
                vec![main.endpoint.clone()],
                vec![fallback.endpoint.clone()],
                true,
                filter.clone(),
                Arc::new(DnsBudget::new()),
            );
            let request = query(RecordType::A, DNSClass::IN);
            let mut expected = rich_answer(&request, FALLBACK_IP);
            expected.answers.clear();
            expected.metadata.response_code = code;
            assert_packet(&owner.exchange(request).await.unwrap(), &expected);
            assert!(filter.ips.lock().unwrap().is_empty());
            owner.shutdown().await;
        }
    })
    .await;
}

#[tokio::test]
async fn first_negative_main_packet_selects_fallback_without_waiting_for_another_main() {
    bounded(async {
        let negative = Peer::udp(|request| empty_answer(request, ResponseCode::NXDomain)).await;
        let silent = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let fallback = Peer::udp(|request| rich_answer(request, FALLBACK_IP)).await;
        let budget = Arc::new(DnsBudget::new());
        let owner = client(
            vec![negative.endpoint.clone(), udp_endpoint(&silent)],
            vec![fallback.endpoint.clone()],
            false,
            Arc::new(Filter::default()),
            budget.clone(),
        );
        let request = query(RecordType::A, DNSClass::IN);
        let response =
            tokio::time::timeout(Duration::from_secs(1), owner.exchange(request.clone()))
                .await
                .expect(
                    "a valid negative main packet wins its group without waiting for a silent peer",
                )
                .unwrap();
        assert_packet(&response, &rich_answer(&request, FALLBACK_IP));
        assert_eq!(budget.available_work(), 16);
        owner.shutdown().await;
    })
    .await;
}

#[tokio::test]
async fn every_answer_ip_is_checked_across_families_and_ipv4_mapped_addresses_are_canonical() {
    bounded(async {
        let main = Peer::udp(|request| {
            let mut response = rich_answer(request, MAIN_IP);
            response.add_answer(Record::from_rdata(
                request.queries[0].name().clone(),
                97,
                RData::AAAA(AAAA(FALLBACK_IP.to_ipv6_mapped())),
            ));
            response
        })
        .await;
        let fallback = Peer::udp(|request| rich_answer(request, FALLBACK_IP)).await;
        let filter = Arc::new(Filter {
            rejected: vec![FALLBACK_IP.into()],
            ..Filter::default()
        });
        let owner = client(
            vec![main.endpoint.clone()],
            vec![fallback.endpoint.clone()],
            true,
            filter.clone(),
            Arc::new(DnsBudget::new()),
        );
        let request = query(RecordType::A, DNSClass::IN);
        assert_packet(
            &owner.exchange(request.clone()).await.unwrap(),
            &rich_answer(&request, FALLBACK_IP),
        );
        assert_eq!(
            *filter.ips.lock().unwrap(),
            vec![IpAddr::V4(MAIN_IP), IpAddr::V4(FALLBACK_IP)]
        );
        owner.shutdown().await;
    })
    .await;
}

#[tokio::test]
async fn a_qualified_cname_chain_with_an_answer_ip_stays_main() {
    bounded(async {
        let main = Peer::udp(|request| {
            let mut response = rich_answer(request, MAIN_IP);
            response.add_answer(Record::from_rdata(
                request.queries[0].name().clone(),
                47,
                RData::CNAME(CNAME(Name::from_ascii("alias.test.").unwrap())),
            ));
            response
        })
        .await;
        let fallback = Peer::udp(|request| rich_answer(request, FALLBACK_IP)).await;
        let owner = client(
            vec![main.endpoint.clone()],
            vec![fallback.endpoint.clone()],
            true,
            Arc::new(Filter::default()),
            Arc::new(DnsBudget::new()),
        );
        let request = query(RecordType::CNAME, DNSClass::IN);
        let mut expected = rich_answer(&request, MAIN_IP);
        expected.add_answer(Record::from_rdata(
            request.queries[0].name().clone(),
            47,
            RData::CNAME(CNAME(Name::from_ascii("alias.test.").unwrap())),
        ));
        assert_packet(&owner.exchange(request).await.unwrap(), &expected);
        assert_eq!(fallback.hits.load(Ordering::SeqCst), 0);
        owner.shutdown().await;
    })
    .await;
}

#[tokio::test]
async fn main_servfail_refused_and_transport_errors_use_fallback_but_fallback_errors_propagate() {
    bounded(async {
        for code in [ResponseCode::ServFail, ResponseCode::Refused] {
            let main = Peer::udp(move |request| empty_answer(request, code)).await;
            let fallback = Peer::udp(|request| rich_answer(request, FALLBACK_IP)).await;
            let owner = client(
                vec![main.endpoint.clone()],
                vec![fallback.endpoint.clone()],
                true,
                Arc::new(Filter::default()),
                Arc::new(DnsBudget::new()),
            );
            let request = query(RecordType::AAAA, DNSClass::IN);
            assert_packet(
                &owner.exchange(request.clone()).await.unwrap(),
                &rich_answer(&request, FALLBACK_IP),
            );
            owner.shutdown().await;
        }
        let main_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let main_endpoint =
            DnsEndpoint::new(main_listener.local_addr().unwrap(), DnsProtocol::Tcp).unwrap();
        let main_peer = tokio::spawn(async move {
            let (mut socket, _) = main_listener.accept().await.unwrap();
            let size = socket.read_u16().await.unwrap() as usize;
            socket.read_exact(&mut vec![0; size]).await.unwrap();
            socket.shutdown().await.unwrap();
        });
        let fallback = Peer::udp(|request| rich_answer(request, FALLBACK_IP)).await;
        let owner = client(
            vec![main_endpoint],
            vec![fallback.endpoint.clone()],
            true,
            Arc::new(Filter::default()),
            Arc::new(DnsBudget::new()),
        );
        assert!(owner
            .exchange(query(RecordType::A, DNSClass::IN))
            .await
            .is_ok());
        main_peer.await.unwrap();
        owner.shutdown().await;
        let main = Peer::udp(|request| empty_answer(request, ResponseCode::NoError)).await;
        let fallback = Peer::udp(|request| empty_answer(request, ResponseCode::ServFail)).await;
        let budget = Arc::new(DnsBudget::new());
        let owner = client(
            vec![main.endpoint.clone()],
            vec![fallback.endpoint.clone()],
            true,
            Arc::new(Filter::default()),
            budget.clone(),
        );
        assert!(owner
            .exchange(query(RecordType::A, DNSClass::IN))
            .await
            .is_err());
        owner.shutdown().await;
        assert_eq!(budget.available_work(), 16);
    })
    .await;
}

#[tokio::test]
async fn filter_errors_propagate_redacted_and_cancel_the_parallel_fallback_socket() {
    bounded(async {
        let main = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let fallback = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let budget = Arc::new(DnsBudget::new());
        let owner = client(
            vec![udp_endpoint(&main)],
            vec![DnsEndpoint::new(fallback.local_addr().unwrap(), DnsProtocol::Tcp).unwrap()],
            false,
            Arc::new(Filter {
                fail: true,
                ..Filter::default()
            }),
            budget.clone(),
        );
        let task_owner = owner.clone();
        let caller = tokio::spawn(async move {
            task_owner
                .exchange(query(RecordType::A, DNSClass::IN))
                .await
        });
        let (request, peer) = receive(&main).await;
        let (mut socket, _) = fallback.accept().await.unwrap();
        let size = socket.read_u16().await.unwrap() as usize;
        socket.read_exact(&mut vec![0; size]).await.unwrap();
        assert_eq!(budget.available_work(), 14);
        send(&main, peer, rich_answer(&request, MAIN_IP)).await;
        let error = caller.await.unwrap().unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
        assert!(!error
            .to_string()
            .contains("synthetic-private-filter-detail"));
        assert_eq!(socket.read(&mut [0; 1]).await.unwrap(), 0);
        assert_eq!(budget.available_work(), 16);
        owner.shutdown().await;
    })
    .await;
}

#[tokio::test]
async fn eight_plus_eight_attempts_share_the_sixteen_cap_and_caller_cancellation_keeps_them_owned()
{
    bounded(async {
        let main = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let fallback = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let budget = Arc::new(DnsBudget::new());
        let owner = client(vec![udp_endpoint(&main); 8], vec![udp_endpoint(&fallback); 8], false, Arc::new(Filter::default()), budget.clone());
        let other = DnsClient::new(vec![udp_endpoint(&main)], budget.clone()).unwrap();
        let task_owner = owner.clone();
        let caller = tokio::spawn(async move { task_owner.exchange(query(RecordType::A, DNSClass::IN)).await });
        for _ in 0..8 {
            receive(&main).await;
            receive(&fallback).await;
        }
        assert_eq!(budget.available_work(), 0);
        assert_eq!(owner.jobs.lock().await.len(), 1);
        caller.abort();
        assert!(caller.await.unwrap_err().is_cancelled());
        assert_eq!(budget.available_work(), 0);
        assert_eq!(other.exchange(query(RecordType::A, DNSClass::IN)).await.unwrap_err().kind(), io::ErrorKind::WouldBlock);
        assert_eq!(owner.exchange(query(RecordType::A, DNSClass::IN)).await.unwrap_err().kind(), io::ErrorKind::WouldBlock);
        owner.shutdown().await;
        assert_eq!(budget.available_work(), 16);
        assert!(matches!(main.try_recv_from(&mut [0; 4096]), Err(error) if error.kind() == io::ErrorKind::WouldBlock));
        assert!(matches!(fallback.try_recv_from(&mut [0; 4096]), Err(error) if error.kind() == io::ErrorKind::WouldBlock));
        other.shutdown().await;
    }).await;
}

#[tokio::test]
async fn a_partly_used_shared_budget_still_polls_each_admitted_nonlazy_group() {
    bounded(async {
        let main = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let fallback = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let budget = Arc::new(DnsBudget::new());
        let other_work = budget.network.clone().try_acquire_many_owned(14).unwrap();
        let owner = client(
            vec![udp_endpoint(&main); 8],
            vec![udp_endpoint(&fallback); 8],
            false,
            Arc::new(Filter::default()),
            budget.clone(),
        );
        let original = query(RecordType::A, DNSClass::IN);
        let request = original.clone();
        let task_owner = owner.clone();
        let caller = tokio::spawn(async move { task_owner.exchange(request).await });
        let ((request, peer), _) = tokio::join!(receive(&main), receive(&fallback));
        assert_eq!(budget.available_work(), 0);
        send(&main, peer, rich_answer(&request, MAIN_IP)).await;
        assert_packet(
            &caller.await.unwrap().unwrap(),
            &rich_answer(&original, MAIN_IP),
        );
        assert_eq!(budget.available_work(), 2);
        owner.shutdown().await;
        drop(other_work);
        assert_eq!(budget.available_work(), 16);
    })
    .await;
}

#[tokio::test]
async fn fallback_tc_retries_tcp_with_one_attempt_and_retains_the_full_selected_packet() {
    bounded(async {
        let tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let udp = UdpSocket::bind(tcp.local_addr().unwrap()).await.unwrap();
        let main = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let filter = Arc::new(Filter { domain: true, fail: true, ..Filter::default() });
        let budget = Arc::new(DnsBudget::new());
        let owner = client(vec![udp_endpoint(&main)], vec![udp_endpoint(&udp)], false, filter.clone(), budget.clone());
        let task_owner = owner.clone();
        let original = query(RecordType::A, DNSClass::IN);
        let request = original.clone();
        let caller = tokio::spawn(async move { task_owner.exchange(request).await });
        let (request, peer) = receive(&udp).await;
        let mut truncated = empty_answer(&request, ResponseCode::NoError);
        truncated.metadata.truncation = true;
        send(&udp, peer, truncated).await;
        let (mut socket, _) = tcp.accept().await.unwrap();
        let size = socket.read_u16().await.unwrap() as usize;
        let mut bytes = vec![0; size];
        socket.read_exact(&mut bytes).await.unwrap();
        let tcp_request = decode_message(&bytes).unwrap();
        assert_eq!(tcp_request.id, request.id);
        assert_eq!(budget.available_work(), 15);
        let reply = rich_answer(&tcp_request, FALLBACK_IP).to_vec().unwrap();
        let prefix = (reply.len() as u16).to_be_bytes();
        socket.write_all(&prefix[..1]).await.unwrap();
        socket.write_all(&prefix[1..]).await.unwrap();
        for chunk in reply.chunks(7) { socket.write_all(chunk).await.unwrap(); }
        assert_packet(&caller.await.unwrap().unwrap(), &rich_answer(&original, FALLBACK_IP));
        assert!(filter.ips.lock().unwrap().is_empty());
        assert!(matches!(main.try_recv_from(&mut [0; 4096]), Err(error) if error.kind() == io::ErrorKind::WouldBlock));
        owner.shutdown().await;
        assert_eq!(budget.available_work(), 16);
    }).await;
}

#[tokio::test]
async fn lazy_fallback_and_tc_retry_share_the_original_absolute_deadline_in_both_entry_points() {
    bounded(async {
        for current_task in [false, true] {
            let main = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let fallback = UdpSocket::bind(tcp.local_addr().unwrap()).await.unwrap();
            let budget = Arc::new(DnsBudget::new());
            let owner = client(
                vec![udp_endpoint(&main)],
                vec![udp_endpoint(&fallback)],
                true,
                Arc::new(Filter::default()),
                budget.clone(),
            );
            let task_owner = owner.clone();
            let caller = tokio::spawn(async move {
                exchange(
                    &task_owner,
                    query(RecordType::A, DNSClass::IN),
                    current_task,
                )
                .await
            });
            let (request, peer) = receive(&main).await;
            tokio::time::pause();
            tokio::time::advance(Duration::from_secs(4)).await;
            tokio::time::resume();
            send(&main, peer, empty_answer(&request, ResponseCode::NoError)).await;
            let (request, peer) = receive(&fallback).await;
            let mut response = empty_answer(&request, ResponseCode::NoError);
            response.metadata.truncation = true;
            send(&fallback, peer, response).await;
            let (mut socket, _) = tcp.accept().await.unwrap();
            let size = socket.read_u16().await.unwrap() as usize;
            socket.read_exact(&mut vec![0; size]).await.unwrap();
            assert_eq!(budget.available_work(), 15);
            tokio::time::pause();
            tokio::time::advance(Duration::from_secs(1)).await;
            assert_eq!(
                caller.await.unwrap().unwrap_err().kind(),
                io::ErrorKind::TimedOut
            );
            tokio::time::resume();
            assert_eq!(socket.read(&mut [0; 1]).await.unwrap(), 0);
            owner.shutdown().await;
            assert_eq!(budget.available_work(), 16);
        }
    })
    .await;
}

#[tokio::test]
async fn current_task_cancellation_releases_both_groups_and_shutdown_closes_owned_tcp_work() {
    bounded(async {
        for current_task in [false, true] {
            let main = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let fallback = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let budget = Arc::new(DnsBudget::new());
            let owner = client(
                vec![DnsEndpoint::new(main.local_addr().unwrap(), DnsProtocol::Tcp).unwrap()],
                vec![DnsEndpoint::new(fallback.local_addr().unwrap(), DnsProtocol::Tcp).unwrap()],
                false,
                Arc::new(Filter::default()),
                budget.clone(),
            );
            let task_owner = owner.clone();
            let caller = tokio::spawn(async move {
                exchange(
                    &task_owner,
                    query(RecordType::A, DNSClass::IN),
                    current_task,
                )
                .await
            });
            let (mut first, _) = main.accept().await.unwrap();
            let (mut second, _) = fallback.accept().await.unwrap();
            for socket in [&mut first, &mut second] {
                let size = socket.read_u16().await.unwrap() as usize;
                socket.read_exact(&mut vec![0; size]).await.unwrap();
            }
            assert_eq!(budget.available_work(), 14);
            caller.abort();
            assert!(caller.await.unwrap_err().is_cancelled());
            if current_task {
                assert_eq!(first.read(&mut [0; 1]).await.unwrap(), 0);
                assert_eq!(second.read(&mut [0; 1]).await.unwrap(), 0);
                assert_eq!(budget.available_work(), 16);
                assert!(owner.jobs.lock().await.is_empty());
            } else {
                assert_eq!(budget.available_work(), 14);
            }
            owner.shutdown().await;
            if !current_task {
                assert_eq!(first.read(&mut [0; 1]).await.unwrap(), 0);
                assert_eq!(second.read(&mut [0; 1]).await.unwrap(), 0);
            }
            assert_eq!(budget.available_work(), 16);
            assert_eq!(
                owner
                    .exchange(query(RecordType::A, DNSClass::IN))
                    .await
                    .unwrap_err()
                    .kind(),
                io::ErrorKind::NotConnected
            );
        }
    })
    .await;
}

struct DomainKeyFilter {
    expected: String,
    observed: StdMutex<Vec<String>>,
}
impl DnsFallbackFilter for DomainKeyFilter {
    fn matches_domain(&self, name: &str) -> bool {
        self.observed.lock().unwrap().push(name.to_owned());
        name == self.expected
    }

    fn rejects_main_ip(&self, _: IpAddr) -> io::Result<bool> {
        Ok(false)
    }
}

async fn assert_wire_domain_key(labels: &[&[u8]], expected: String) {
    let main = Peer::udp(|request| rich_answer(request, MAIN_IP)).await;
    let fallback = Peer::udp(|request| rich_answer(request, FALLBACK_IP)).await;
    let filter = Arc::new(DomainKeyFilter {
        expected: expected.clone(),
        observed: StdMutex::new(Vec::new()),
    });
    let owner = DnsClient::with_fallback(
        vec![main.endpoint.clone()],
        DnsFallback {
            endpoints: vec![fallback.endpoint.clone()],
            lazy: true,
            filter: filter.clone(),
        },
        Arc::new(DnsBudget::new()),
    )
    .unwrap();
    let mut request = query(RecordType::A, DNSClass::IN);
    request.queries[0].set_name(Name::from_labels(labels.iter().copied()).unwrap());
    let response = owner.exchange(request.clone()).await.unwrap();
    assert_eq!(*filter.observed.lock().unwrap(), vec![expected]);
    assert_packet(&response, &rich_answer(&request, FALLBACK_IP));
    assert_eq!(main.hits.load(Ordering::SeqCst), 0);
    assert_eq!(fallback.hits.load(Ordering::SeqCst), 1);
    owner.shutdown().await;
}

#[tokio::test]
async fn fallback_wire_domain_keys_keep_go_printable_slash_colon_plus_dash_and_case() {
    bounded(async {
        for (label, expected) in [
            (b"a/b:c".as_slice(), "a/b:c.test"),
            (b"plus+label".as_slice(), "plus+label.test"),
            (b"-first".as_slice(), "-first.test"),
            (b"MiXeD".as_slice(), "MiXeD.test"),
            (b"*".as_slice(), "*.test"),
        ] {
            assert_wire_domain_key(&[label, b"test"], expected.to_owned()).await;
        }
    })
    .await;
}

#[tokio::test]
async fn fallback_wire_domain_keys_use_go_special_character_and_decimal_byte_escapes() {
    bounded(async {
        assert_wire_domain_key(
            &[b". '@;()\"\\", b"test"],
            r#"\.\ \'\@\;\(\)\"\\.test"#.to_owned(),
        )
        .await;
        assert_wire_domain_key(
            &[&[0, 1, 10, 31, 127, 128, 255, b'a'], b"test"],
            r"\000\001\010\031\127\128\255a.test".to_owned(),
        )
        .await;
    })
    .await;
}

#[tokio::test]
async fn fallback_wire_domain_keys_reproduce_go_trimright_even_after_a_literal_trailing_dot() {
    bounded(async {
        for (labels, expected) in [
            (
                vec![b"normal".as_slice(), b"test".as_slice()],
                "normal.test",
            ),
            (vec![b"end.".as_slice()], "end\\"),
            (vec![b"end\\".as_slice()], "end\\\\"),
            (
                vec![b"inner.".as_slice(), b"test".as_slice()],
                r"inner\..test",
            ),
        ] {
            assert_wire_domain_key(&labels, expected.to_owned()).await;
        }
    })
    .await;
}

#[tokio::test]
async fn fallback_wire_domain_key_expansion_stays_bounded_at_the_typed_dns_name_limit() {
    bounded(async {
        let labels = [vec![255; 63], vec![255; 63], vec![255; 63], vec![255; 61]];
        let expected = [
            r"\255".repeat(63),
            r"\255".repeat(63),
            r"\255".repeat(63),
            r"\255".repeat(61),
        ]
        .join(".");
        assert!(expected.len() < 1024);
        let borrowed: Vec<_> = labels.iter().map(Vec::as_slice).collect();
        assert_wire_domain_key(&borrowed, expected).await;
    })
    .await;
}

#[tokio::test]
async fn root_question_has_no_domain_key_and_cannot_be_forced_to_fallback() {
    bounded(async {
        let main = Peer::udp(|request| rich_answer(request, MAIN_IP)).await;
        let fallback = Peer::udp(|request| rich_answer(request, FALLBACK_IP)).await;
        let filter = Arc::new(DomainKeyFilter {
            expected: String::new(),
            observed: StdMutex::new(Vec::new()),
        });
        let owner = DnsClient::with_fallback(
            vec![main.endpoint.clone()],
            DnsFallback {
                endpoints: vec![fallback.endpoint.clone()],
                lazy: true,
                filter: filter.clone(),
            },
            Arc::new(DnsBudget::new()),
        )
        .unwrap();
        let mut request = query(RecordType::A, DNSClass::IN);
        request.queries[0].set_name(Name::root());
        assert_packet(
            &owner.exchange(request.clone()).await.unwrap(),
            &rich_answer(&request, MAIN_IP),
        );
        assert!(filter.observed.lock().unwrap().is_empty());
        assert_eq!(fallback.hits.load(Ordering::SeqCst), 0);
        owner.shutdown().await;
    })
    .await;
}
