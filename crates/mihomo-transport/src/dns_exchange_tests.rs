use super::*;
use hickory_resolver::proto::op::{Edns, Query};
use hickory_resolver::proto::rr::{
    rdata::{A, AAAA, CNAME, SOA, TXT},
    Name, RData, Record, RecordType,
};
use std::net::{Ipv4Addr, Ipv6Addr};
use tokio::net::TcpListener;
use tokio::task::JoinHandle;

fn query() -> Message {
    let mut message = Message::query();
    message.metadata.id = 0x4123;
    message.metadata.recursion_desired = true;
    message.queries.push(Query::query(
        Name::from_ascii("request.test.").unwrap(),
        RecordType::A,
    ));
    message
}
fn answer(request: &Message, code: ResponseCode) -> Message {
    let mut message = Message::response(request.id, request.op_code);
    message.queries = request.queries.clone();
    message.metadata.recursion_desired = request.recursion_desired;
    message.metadata.recursion_available = true;
    message.metadata.response_code = code;
    message
}
fn address_answer(request: &Message) -> Message {
    let mut message = answer(request, ResponseCode::NoError);
    message.add_answer(Record::from_rdata(
        request.queries[0].name().clone(),
        123,
        RData::A(A(Ipv4Addr::new(192, 0, 2, 1))),
    ));
    message
}
struct Fixture {
    address: SocketAddr,
    task: JoinHandle<()>,
}
impl Drop for Fixture {
    fn drop(&mut self) {
        self.task.abort();
    }
}
impl Fixture {
    async fn udp(mut response: impl FnMut(&Message) -> Message + Send + 'static) -> Self {
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let address = socket.local_addr().unwrap();
        let task = tokio::spawn(async move {
            let mut buffer = vec![0; MAX_DNS_MESSAGE_BYTES + 1];
            loop {
                let (size, peer) = socket.recv_from(&mut buffer).await.unwrap();
                let request = decode_message(&buffer[..size]).unwrap();
                let response = response(&request).to_vec().unwrap();
                socket.send_to(&response, peer).await.unwrap();
            }
        });
        Self { address, task }
    }
}
fn client(address: SocketAddr, protocol: DnsProtocol) -> Arc<DnsClient> {
    Arc::new(
        DnsClient::new(
            vec![DnsEndpoint::new(address, protocol).unwrap()],
            Arc::new(DnsBudget::new()),
        )
        .unwrap(),
    )
}

// An ephemeral TCP port may already belong to a UDP socket. Reserve both
// before functional traffic; only allocation collisions are retried.
async fn reserve_udp_tcp() -> (SocketAddr, TcpListener, UdpSocket) {
    for _ in 0..32 {
        let tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = tcp.local_addr().unwrap();
        match UdpSocket::bind(address).await {
            Ok(udp) => return (address, tcp, udp),
            Err(error) if error.kind() == io::ErrorKind::AddrInUse => {}
            Err(error) => panic!("synthetic DNS allocation failed: {error}"),
        }
    }
    panic!("synthetic DNS allocation exhausted")
}

#[test]
fn plain_endpoint_parsing_and_client_resource_limits_remain_strict() {
    for (text, address, protocol) in [
        ("192.0.2.1", "192.0.2.1:53", DnsProtocol::Udp),
        ("udp://192.0.2.1:5353", "192.0.2.1:5353", DnsProtocol::Udp),
        (
            "tcp://[2001:db8::1]:5353",
            "[2001:db8::1]:5353",
            DnsProtocol::Tcp,
        ),
        ("2001:db8::1", "[2001:db8::1]:53", DnsProtocol::Udp),
    ] {
        assert_eq!(
            DnsEndpoint::parse(text).unwrap(),
            DnsEndpoint::Plain {
                address: address.parse().unwrap(),
                protocol
            }
        );
    }
    for text in [
        "",
        "dns.test",
        "https://192.0.2.1/dns-query#proxy",
        "udp://192.0.2.1:0",
        "udp://192.0.2.1#proxy",
        "tcp://user@192.0.2.1",
    ] {
        assert!(DnsEndpoint::parse(text).is_err(), "{text}");
    }
    let budget = Arc::new(DnsBudget::new());
    assert!(DnsClient::new(vec![], budget.clone()).is_err());
    assert!(DnsClient::new(
        vec![DnsEndpoint::Plain {
            address: "127.0.0.1:0".parse().unwrap(),
            protocol: DnsProtocol::Udp
        }],
        budget.clone()
    )
    .is_err());
    assert!(DnsClient::new(vec![DnsEndpoint::parse("127.0.0.1").unwrap(); 9], budget).is_err());
}

#[test]
fn header_preflight_rejects_declared_allocations_invalid_compression_and_packet_limits() {
    let request = query().to_vec().unwrap();
    assert!(decode_message(&request).is_ok());
    for (offset, value) in [(4, 65535u16), (6, 65535), (8, 65535), (10, 65535)] {
        let mut forged = request.clone();
        forged[offset..offset + 2].copy_from_slice(&value.to_be_bytes());
        assert!(decode_message(&forged).is_err());
    }
    let mut cyclic = request[..12].to_vec();
    cyclic.extend_from_slice(&[0xc0, 0x0c, 0, 1, 0, 1]);
    assert!(decode_message(&cyclic).is_err());
    assert!(decode_message(&[0; 11]).is_err());
    assert!(decode_message(&vec![0; MAX_DNS_MESSAGE_BYTES + 1]).is_err());
}

async fn bounded_test(test: impl std::future::Future<Output = ()>) {
    // This exceeds the client's five-second deadline and the explicit virtual
    // clock advances below, while still failing missing-fixture IO promptly.
    tokio::time::timeout(Duration::from_secs(15), test)
        .await
        .expect("DNS fixture must complete within fifteen seconds");
}

#[tokio::test]
async fn udp_retains_full_negative_response_sections_flags_ttls_and_edns() {
    bounded_test(async {
        let fixture = Fixture::udp(|request| {
            let mut message = answer(request, ResponseCode::NXDomain);
            message.metadata.authoritative = true;
            message.metadata.checking_disabled = true;
            message.add_authority(Record::from_rdata(
                Name::from_ascii("invalid.").unwrap(),
                47,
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
            message.add_additional(Record::from_rdata(
                Name::from_ascii("ns.test.").unwrap(),
                91,
                RData::A(A(Ipv4Addr::LOCALHOST)),
            ));
            let mut edns = Edns::new();
            edns.set_max_payload(1232).set_dnssec_ok(true);
            message.edns = Some(edns);
            message
        })
        .await;
        let owner = client(fixture.address, DnsProtocol::Udp);
        let mut request = query();
        let mut edns = Edns::new();
        edns.set_max_payload(1232).set_dnssec_ok(true);
        request.edns = Some(edns);
        let response = owner.exchange(request.clone()).await.unwrap();
        assert_eq!(response.id, request.id);
        assert_eq!(response.response_code, ResponseCode::NXDomain);
        assert!(
            response.authoritative
                && response.checking_disabled
                && response.recursion_available
                && response.recursion_desired
        );
        assert_eq!(response.authorities[0].ttl, 47);
        assert_eq!(response.additionals[0].ttl, 91);
        assert!(response.edns.as_ref().unwrap().flags().dnssec_ok);
        owner.shutdown().await;
    })
    .await;
}

#[tokio::test]
async fn tcp_partial_frames_and_wrong_response_pipeline_preserve_the_final_message() {
    bounded_test(async {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let peer = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let size = socket.read_u16().await.unwrap() as usize;
            let mut bytes = vec![0; size];
            socket.read_exact(&mut bytes).await.unwrap();
            let request = decode_message(&bytes).unwrap();
            let mut wrong = address_answer(&request);
            wrong.metadata.id ^= 1;
            let correct = address_answer(&request);
            let mut wire = Vec::new();
            for message in [wrong, correct] {
                let bytes = message.to_vec().unwrap();
                wire.extend_from_slice(&(bytes.len() as u16).to_be_bytes());
                wire.extend_from_slice(&bytes);
            }
            for chunk in wire.chunks(3) {
                socket.write_all(chunk).await.unwrap();
                tokio::task::yield_now().await;
            }
            assert_eq!(socket.read(&mut [0; 1]).await.unwrap(), 0);
        });
        let owner = client(address, DnsProtocol::Tcp);
        assert_eq!(owner.exchange(query()).await.unwrap().answers[0].ttl, 123);
        peer.await.unwrap();
        owner.shutdown().await;
    })
    .await;
}

#[tokio::test]
async fn udp_tc_retries_over_tcp_on_same_port_even_when_the_udp_answer_record_is_partial() {
    bounded_test(async {
        let (address, tcp, udp) = reserve_udp_tcp().await;
        let peer = tokio::spawn(async move {
            let mut bytes = vec![0; 4096];
            let (size, client) = udp.recv_from(&mut bytes).await.unwrap();
            let request = decode_message(&bytes[..size]).unwrap();
            let mut response = answer(&request, ResponseCode::NoError);
            response.metadata.truncation = true;
            let mut wire = response.to_vec().unwrap();
            wire[6..8].copy_from_slice(&1u16.to_be_bytes());
            wire.push(0);
            udp.send_to(&wire, client).await.unwrap();
            let (mut socket, _) = tcp.accept().await.unwrap();
            let size = socket.read_u16().await.unwrap() as usize;
            socket.read_exact(&mut bytes[..size]).await.unwrap();
            let request = decode_message(&bytes[..size]).unwrap();
            let wire = address_answer(&request).to_vec().unwrap();
            socket
                .write_all(&(wire.len() as u16).to_be_bytes())
                .await
                .unwrap();
            socket.write_all(&wire).await.unwrap();
        });
        let owner = client(address, DnsProtocol::Udp);
        assert_eq!(owner.exchange(query()).await.unwrap().answers.len(), 1);
        peer.await.unwrap();
        owner.shutdown().await;
    })
    .await;
}

#[tokio::test]
async fn wrong_id_question_source_and_headers_are_discarded_before_a_valid_answer() {
    bounded_test(async {
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let address = socket.local_addr().unwrap();
        let peer = tokio::spawn(async move {
            let mut bytes = [0; 4096];
            let (size, address) = socket.recv_from(&mut bytes).await.unwrap();
            let request = decode_message(&bytes[..size]).unwrap();
            let correct = address_answer(&request);
            let foreign = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            foreign
                .send_to(&correct.to_vec().unwrap(), address)
                .await
                .unwrap();
            let mut wrong = correct.clone();
            wrong.metadata.id ^= 1;
            socket
                .send_to(&wrong.to_vec().unwrap(), address)
                .await
                .unwrap();
            let mut wrong = correct.clone();
            wrong.queries[0] =
                Query::query(Name::from_ascii("poison.test.").unwrap(), RecordType::A);
            socket
                .send_to(&wrong.to_vec().unwrap(), address)
                .await
                .unwrap();
            let mut wrong = correct.to_vec().unwrap();
            wrong[4..6].copy_from_slice(&65535u16.to_be_bytes());
            socket.send_to(&wrong, address).await.unwrap();
            socket
                .send_to(&correct.to_vec().unwrap(), address)
                .await
                .unwrap();
        });
        let owner = client(address, DnsProtocol::Udp);
        assert_eq!(owner.exchange(query()).await.unwrap().answers.len(), 1);
        peer.await.unwrap();
        owner.shutdown().await;
    })
    .await;
}

#[tokio::test]
async fn invalid_responses_have_a_fixed_discard_budget() {
    bounded_test(async {
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let address = socket.local_addr().unwrap();
        let peer = tokio::spawn(async move {
            let mut bytes = [0; 4096];
            let (size, address) = socket.recv_from(&mut bytes).await.unwrap();
            let mut response = address_answer(&decode_message(&bytes[..size]).unwrap());
            response.metadata.id ^= 1;
            for _ in 0..16 {
                socket
                    .send_to(&response.to_vec().unwrap(), address)
                    .await
                    .unwrap();
            }
        });
        let owner = client(address, DnsProtocol::Udp);
        assert_eq!(
            owner.exchange(query()).await.unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
        peer.await.unwrap();
        owner.shutdown().await;
    })
    .await;
}

#[tokio::test]
async fn race_accepts_negative_answers_but_skips_servfail_and_refused() {
    bounded_test(async {
        for code in [ResponseCode::ServFail, ResponseCode::Refused] {
            let failed = Fixture::udp(move |request| answer(request, code)).await;
            let good = Fixture::udp(address_answer).await;
            let owner = DnsClient::new(
                vec![
                    DnsEndpoint::new(failed.address, DnsProtocol::Udp).unwrap(),
                    DnsEndpoint::new(good.address, DnsProtocol::Udp).unwrap(),
                ],
                Arc::new(DnsBudget::new()),
            )
            .unwrap();
            assert_eq!(
                owner.exchange(query()).await.unwrap().response_code,
                ResponseCode::NoError
            );
            owner.shutdown().await;
        }
        let negative = Fixture::udp(|request| answer(request, ResponseCode::NXDomain)).await;
        let silent = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let owner = DnsClient::new(
            vec![
                DnsEndpoint::new(silent.local_addr().unwrap(), DnsProtocol::Udp).unwrap(),
                DnsEndpoint::new(negative.address, DnsProtocol::Udp).unwrap(),
            ],
            Arc::new(DnsBudget::new()),
        )
        .unwrap();
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(1), owner.exchange(query()))
                .await
                .unwrap()
                .unwrap()
                .response_code,
            ResponseCode::NXDomain
        );
        owner.shutdown().await;
    })
    .await;
}

#[tokio::test]
async fn cancelled_callers_cannot_release_owned_work_and_shared_roles_cannot_exceed_sixteen() {
    bounded_test(async {
        let silent = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let endpoint = DnsEndpoint::new(silent.local_addr().unwrap(), DnsProtocol::Udp).unwrap();
        let budget = Arc::new(DnsBudget::new());
        let owner = Arc::new(DnsClient::new(vec![endpoint.clone()], budget.clone()).unwrap());
        let other_role = DnsClient::new(vec![endpoint.clone()], budget.clone()).unwrap();
        let mut callers = Vec::new();
        for _ in 0..16 {
            let owner = owner.clone();
            callers.push(tokio::spawn(async move { owner.exchange(query()).await }));
        }
        for _ in 0..16 {
            silent.recv_from(&mut [0; 4096]).await.unwrap();
        }
        assert_eq!(budget.available_work(), 0);
        for caller in callers {
            caller.abort();
            let _ = caller.await;
        }
        assert_eq!(
            other_role.exchange(query()).await.unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
        assert_eq!(
            owner.exchange(query()).await.unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
        owner.shutdown().await;
        assert_eq!(budget.available_work(), 16);
        let live = Fixture::udp(address_answer).await;
        let still_open = DnsClient::new(
            vec![DnsEndpoint::new(live.address, DnsProtocol::Udp).unwrap()],
            budget.clone(),
        )
        .unwrap();
        assert!(still_open.exchange(query()).await.is_ok());
        still_open.shutdown().await;
        other_role.shutdown().await;
    })
    .await;
}

#[tokio::test]
async fn deadline_is_absolute_and_raw_current_task_queries_stop_with_the_client() {
    bounded_test(async {
        let silent = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let owner = client(silent.local_addr().unwrap(), DnsProtocol::Udp);
        let task_owner = owner.clone();
        let caller =
            tokio::spawn(async move { task_owner.exchange_in_current_task(query()).await });
        silent.recv_from(&mut [0; 4096]).await.unwrap();
        owner.shutdown().await;
        assert_eq!(
            caller.await.unwrap().unwrap_err().kind(),
            io::ErrorKind::NotConnected
        );
        assert_eq!(
            owner.exchange(query()).await.unwrap_err().kind(),
            io::ErrorKind::NotConnected
        );
        let silent = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let owner = client(silent.local_addr().unwrap(), DnsProtocol::Udp);
        let task_owner = owner.clone();
        let caller = tokio::spawn(async move { task_owner.exchange(query()).await });
        silent.recv_from(&mut [0; 4096]).await.unwrap();
        tokio::time::pause();
        tokio::time::advance(Duration::from_secs(5)).await;
        assert_eq!(
            caller.await.unwrap().unwrap_err().kind(),
            io::ErrorKind::TimedOut
        );
        owner.shutdown().await;
    })
    .await;
}

#[tokio::test]
async fn owner_drop_aborts_cancelled_caller_work_and_releases_network_capacity() {
    bounded_test(async {
        let silent = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let budget = Arc::new(DnsBudget::new());
        let owner = Arc::new(
            DnsClient::new(
                vec![DnsEndpoint::new(silent.local_addr().unwrap(), DnsProtocol::Udp).unwrap()],
                budget.clone(),
            )
            .unwrap(),
        );
        let task_owner = owner.clone();
        let caller = tokio::spawn(async move { task_owner.exchange(query()).await });
        silent.recv_from(&mut [0; 4096]).await.unwrap();
        caller.abort();
        let _ = caller.await;
        assert_eq!(budget.available_work(), 15);
        drop(owner);
        tokio::time::timeout(Duration::from_secs(1), async {
            while budget.available_work() != 16 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
    })
    .await;
}

#[tokio::test]
async fn raw_dns_client_address_resolver_keeps_cname_and_aaaa_resolution() {
    bounded_test(async {
        let fixture = Fixture::udp(|request| {
            let mut response = answer(request, ResponseCode::NoError);
            let q = &request.queries[0];
            if q.name().to_ascii() == "request.test." {
                response.add_answer(Record::from_rdata(
                    q.name().clone(),
                    80,
                    RData::CNAME(CNAME(Name::from_ascii("target.test.").unwrap())),
                ));
            } else if q.query_type() == RecordType::AAAA {
                response.add_answer(Record::from_rdata(
                    q.name().clone(),
                    90,
                    RData::AAAA(AAAA(Ipv6Addr::LOCALHOST)),
                ));
            }
            response
        })
        .await;
        let upstream = client(fixture.address, DnsProtocol::Udp);
        let resolver = crate::AddressResolver::from_dns_client(upstream.clone()).unwrap();
        assert_eq!(
            resolver.lookup_ip("request.test.").await.unwrap(),
            vec![IpAddr::V6(Ipv6Addr::LOCALHOST)]
        );
        resolver.shutdown().await;
        upstream.shutdown().await;
    })
    .await;
}

#[tokio::test]
async fn valid_compressed_names_and_txt_records_survive_the_exchange() {
    bounded_test(async {
        let fixture = Fixture::udp(|request| {
            let mut response = address_answer(request);
            response.add_answer(Record::from_rdata(
                request.queries[0].name().clone(),
                42,
                RData::TXT(TXT::new(vec!["synthetic".into()])),
            ));
            response
        })
        .await;
        let owner = client(fixture.address, DnsProtocol::Udp);
        let response = owner.exchange(query()).await.unwrap();
        assert_eq!(response.answers.len(), 2);
        assert!(matches!(&response.answers[1].data, RData::TXT(_)));
        owner.shutdown().await;
    })
    .await;
}

#[tokio::test]
async fn tcp_partial_frame_eof_is_an_error_and_does_not_retain_a_socket() {
    bounded_test(async {
        for partial in [b"\x00".as_slice(), &[0, 30, 1, 2]] {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let owner = client(listener.local_addr().unwrap(), DnsProtocol::Tcp);
            let partial = partial.to_vec();
            let peer = tokio::spawn(async move {
                let (mut socket, _) = listener.accept().await.unwrap();
                let size = socket.read_u16().await.unwrap() as usize;
                socket.read_exact(&mut vec![0; size]).await.unwrap();
                socket.write_all(&partial).await.unwrap();
                socket.shutdown().await.unwrap();
            });
            assert_eq!(
                owner.exchange(query()).await.unwrap_err().kind(),
                io::ErrorKind::UnexpectedEof
            );
            peer.await.unwrap();
            owner.shutdown().await;
            assert_eq!(owner.state.budget.available_work(), 16);
        }
    })
    .await;
}

#[tokio::test]
async fn tc_fallback_does_not_restart_the_absolute_five_second_deadline() {
    bounded_test(async {
        let (address, tcp, udp) = reserve_udp_tcp().await;
        let owner = client(address, DnsProtocol::Udp);
        let task_owner = owner.clone();
        let caller = tokio::spawn(async move { task_owner.exchange(query()).await });
        let mut buffer = [0; 4096];
        let (size, source) = udp.recv_from(&mut buffer).await.unwrap();
        let request = decode_message(&buffer[..size]).unwrap();
        tokio::time::pause();
        tokio::time::advance(Duration::from_secs(4)).await;
        let mut response = answer(&request, ResponseCode::NoError);
        response.metadata.truncation = true;
        udp.send_to(&response.to_vec().unwrap(), source)
            .await
            .unwrap();
        // Resume while waiting for real socket readiness, so Tokio does not jump
        // its clock to the deadline before the local TCP handshake can run.
        tokio::time::resume();
        let (mut socket, _) = tcp.accept().await.unwrap();
        let size = socket.read_u16().await.unwrap() as usize;
        socket.read_exact(&mut buffer[..size]).await.unwrap();
        tokio::time::pause();
        tokio::time::advance(Duration::from_secs(1)).await;
        assert_eq!(
            caller.await.unwrap().unwrap_err().kind(),
            io::ErrorKind::TimedOut
        );
        tokio::time::resume();
        assert_eq!(socket.read(&mut [0; 1]).await.unwrap(), 0);
        owner.shutdown().await;
    })
    .await;
}

#[tokio::test]
async fn raw_resolver_cancellation_keeps_its_cpu_jobs_bounded_and_shutdown_closes_raw_queries() {
    bounded_test(async {
        let silent = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let upstream = client(silent.local_addr().unwrap(), DnsProtocol::Udp);
        let resolver = Arc::new(crate::AddressResolver::from_dns_client(upstream.clone()).unwrap());
        let mut callers = Vec::new();
        for number in 0..16 {
            let resolver = resolver.clone();
            callers.push(tokio::spawn(async move {
                resolver.lookup_ip(&format!("raw-{number}.test.")).await
            }));
        }
        for _ in 0..16 {
            silent.recv_from(&mut [0; 4096]).await.unwrap();
        }
        for caller in callers {
            caller.abort();
            let _ = caller.await;
        }
        assert_eq!(
            resolver.lookup_ip("excess.test.").await.unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
        resolver.shutdown().await;
        assert_eq!(upstream.state.budget.available_work(), 16);
        upstream.shutdown().await;
    })
    .await;
}

#[tokio::test]
async fn address_roles_reuse_one_explicit_hosts_table_without_network_work() {
    bounded_test(async {
        let silent = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let upstream = client(silent.local_addr().unwrap(), DnsProtocol::Udp);
        let mut hosts = hickory_resolver::Hosts::default();
        hosts
            .read_hosts_conf(b"192.0.2.77 shared.test\n".as_slice())
            .unwrap();
        let hosts = Arc::new(hosts);
        let first = crate::AddressResolver::from_dns_client_with_hosts(
            upstream.clone(),
            hosts.clone(),
            true,
        )
        .unwrap();
        let second = crate::AddressResolver::from_dns_client_with_hosts(
            upstream.clone(),
            hosts.clone(),
            true,
        )
        .unwrap();
        for resolver in [&first, &second] {
            assert_eq!(
                resolver.lookup_ip("shared.test.").await.unwrap(),
                vec![IpAddr::V4(Ipv4Addr::new(192, 0, 2, 77))]
            );
        }
        assert!(Arc::strong_count(&hosts) >= 3);
        assert_eq!(upstream.state.budget.available_work(), 16);
        first.shutdown().await;
        second.shutdown().await;
        upstream.shutdown().await;
    })
    .await;
}

#[tokio::test]
async fn stream_reconnect_keeps_the_original_absolute_deadline() {
    bounded_test(async {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let owner = client(listener.local_addr().unwrap(), DnsProtocol::Tcp);
        let prime_owner = owner.clone();
        let prime = tokio::spawn(async move { prime_owner.exchange(query()).await });
        let (mut first, _) = listener.accept().await.unwrap();
        let mut buffer = [0; 4096];
        let size = first.read_u16().await.unwrap() as usize;
        first.read_exact(&mut buffer[..size]).await.unwrap();
        let request = decode_message(&buffer[..size]).unwrap();
        let reply = address_answer(&request).to_vec().unwrap();
        first.write_u16(reply.len() as u16).await.unwrap();
        first.write_all(&reply).await.unwrap();
        prime.await.unwrap().unwrap();
        let next_owner = owner.clone();
        let next = tokio::spawn(async move { next_owner.exchange(query()).await });
        let size = first.read_u16().await.unwrap() as usize;
        first.read_exact(&mut buffer[..size]).await.unwrap();
        // The old connection fails four seconds into the second query. Its
        // single replacement must retain the original one-second remainder.
        tokio::time::pause();
        tokio::time::advance(Duration::from_secs(4)).await;
        tokio::time::resume();
        drop(first);
        let (mut replacement, _) = listener.accept().await.unwrap();
        let size = replacement.read_u16().await.unwrap() as usize;
        replacement.read_exact(&mut buffer[..size]).await.unwrap();
        tokio::time::pause();
        tokio::time::advance(Duration::from_millis(1100)).await;
        tokio::time::resume();
        assert_eq!(
            next.await.unwrap().unwrap_err().kind(),
            io::ErrorKind::TimedOut
        );
        assert_eq!(replacement.read(&mut [0; 1]).await.unwrap(), 0);
        owner.shutdown().await;
        assert_eq!(owner.state.budget.available_work(), 16);
    })
    .await;
}
