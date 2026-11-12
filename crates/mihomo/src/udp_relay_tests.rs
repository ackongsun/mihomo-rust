use super::*;
use mihomo_common::Destination;
use mihomo_config::parse_config_str;
use mihomo_core::RuntimeSnapshot;
use mihomo_protocol::{
    encode_socks5_udp_header, parse_socks5_udp_datagram, socks_address_to_destination,
};
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::Semaphore;
use tokio::task::JoinHandle;

const WAIT: Duration = Duration::from_secs(3);

struct Association {
    control: Option<TcpStream>,
    endpoint: SocketAddr,
    status: u8,
    task: Option<JoinHandle<io::Result<()>>>,
    snapshot: Arc<RuntimeSnapshot>,
}

impl Association {
    async fn open(yaml: &str, budget: Arc<Semaphore>) -> Self {
        Self::open_on(yaml, budget, Ipv4Addr::LOCALHOST.into()).await
    }

    async fn open_on(yaml: &str, budget: Arc<Semaphore>, ip: IpAddr) -> Self {
        let snapshot =
            Arc::new(RuntimeSnapshot::from_config(&parse_config_str(yaml).unwrap()).unwrap());
        snapshot.initialize_dns(std::path::Path::new(".")).unwrap();
        let listener = TcpListener::bind(SocketAddr::new(ip, 0)).await.unwrap();
        let mut control = TcpStream::connect(listener.local_addr().unwrap())
            .await
            .unwrap();
        let (server, _) = listener.accept().await.unwrap();
        let state = snapshot.clone();
        let task = tokio::spawn(associate(server, state, budget));
        let (status, mut endpoint) = tokio::time::timeout(WAIT, async {
            let mut header = [0; 4];
            control.read_exact(&mut header).await.unwrap();
            assert_eq!(header[0], 5);
            assert_eq!(header[2], 0);
            let ip = match header[3] {
                1 => {
                    let mut bytes = [0; 4];
                    control.read_exact(&mut bytes).await.unwrap();
                    IpAddr::V4(Ipv4Addr::from(bytes))
                }
                4 => {
                    let mut bytes = [0; 16];
                    control.read_exact(&mut bytes).await.unwrap();
                    IpAddr::V6(Ipv6Addr::from(bytes))
                }
                atyp => panic!("association BND must be an IP literal, got ATYP {atyp}"),
            };
            let port = control.read_u16().await.unwrap();
            (header[1], SocketAddr::new(ip, port))
        })
        .await
        .expect("UDP association must reply promptly");
        if endpoint.ip().is_unspecified() {
            endpoint.set_ip(control.peer_addr().unwrap().ip());
        }
        if status == 0 {
            assert_ne!(endpoint.port(), 0);
        }
        Self {
            control: Some(control),
            endpoint,
            status,
            task: Some(task),
            snapshot,
        }
    }

    async fn ready(yaml: &str, budget: Arc<Semaphore>) -> Self {
        let association = Self::open(yaml, budget).await;
        assert_eq!(association.status, 0);
        association
    }

    async fn finish(mut self) {
        drop(self.control.take());
        tokio::time::timeout(WAIT, self.task.take().unwrap())
            .await
            .expect("TCP EOF must stop the UDP association")
            .unwrap()
            .unwrap();
        self.snapshot.shutdown_resolver().await;
    }
}

impl Drop for Association {
    fn drop(&mut self) {
        if let Some(task) = &self.task {
            task.abort();
        }
    }
}

fn packet(destination: &Destination, port: u16, payload: &[u8]) -> Vec<u8> {
    let mut packet = encode_socks5_udp_header(destination, port)
        .unwrap()
        .as_bytes()
        .to_vec();
    packet.extend_from_slice(payload);
    packet
}

async fn receive(socket: &UdpSocket) -> (Vec<u8>, SocketAddr) {
    let mut bytes = vec![0; 65536];
    let (length, peer) = tokio::time::timeout(WAIT, socket.recv_from(&mut bytes))
        .await
        .expect("a legitimate datagram must arrive")
        .unwrap();
    bytes.truncate(length);
    (bytes, peer)
}

async fn no_packet(socket: &UdpSocket) {
    assert!(
        tokio::time::timeout(Duration::from_millis(50), socket.recv_from(&mut [0; 512]))
            .await
            .is_err(),
        "untrusted traffic must not be forwarded"
    );
}

async fn exchange(
    association: &Association,
    client: &UdpSocket,
    origin: &UdpSocket,
    destination: Destination,
    payload: &[u8],
) -> SocketAddr {
    let target = origin.local_addr().unwrap();
    client
        .send_to(
            &packet(&destination, target.port(), payload),
            association.endpoint,
        )
        .await
        .unwrap();
    let (received, upstream) = receive(origin).await;
    assert_eq!(received, payload);
    origin.send_to(payload, upstream).await.unwrap();
    let (reply, relay) = receive(client).await;
    assert_eq!(relay, association.endpoint);
    let reply = parse_socks5_udp_datagram(&reply)
        .expect("downstream reply needs a valid SOCKS5 UDP envelope");
    assert_eq!(
        socks_address_to_destination(&reply.address),
        Some(Destination::Ip(target.ip()))
    );
    assert_eq!(reply.address.port, target.port());
    assert_eq!(reply.payload, payload);
    upstream
}

#[tokio::test]
async fn direct_ipv4_and_ipv6_payloads_and_empty_datagrams() {
    assert_eq!(DATAGRAM_CAPACITY, 65536);
    for ip in [
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        IpAddr::V6(Ipv6Addr::LOCALHOST),
    ] {
        let origin = UdpSocket::bind(SocketAddr::new(ip, 0))
            .await
            .expect("loopback family must be supported by the test host");
        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let budget = Arc::new(Semaphore::new(1));
        let association = Association::ready("rules: ['MATCH,DIRECT']", budget.clone()).await;
        for payload in [b"udp payload\x00\xff".as_slice(), b"".as_slice()] {
            exchange(&association, &client, &origin, Destination::Ip(ip), payload).await;
        }
        association.finish().await;
        assert_eq!(budget.available_permits(), 1);
    }
}

#[tokio::test]
async fn builtin_localhost_domain_is_routed_without_external_dns() {
    let origin = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let association = Association::ready(
        "rules: ['DOMAIN,localhost,DIRECT', 'MATCH,REJECT']",
        Arc::new(Semaphore::new(1)),
    )
    .await;
    exchange(
        &association,
        &client,
        &origin,
        Destination::Domain("localhost".into()),
        b"domain payload",
    )
    .await;
    association.finish().await;
}

#[tokio::test]
async fn malformed_datagrams_cannot_pin_the_client_port() {
    let origin = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let target = origin.local_addr().unwrap();
    for kind in ["frag", "rsv", "zero-port", "truncated", "invalid-domain"] {
        let association = Association::ready("{}", Arc::new(Semaphore::new(1))).await;
        let attacker = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let legitimate = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut malformed = packet(&Destination::Ip(target.ip()), target.port(), b"bad");
        match kind {
            "frag" => malformed[2] = 1,
            "rsv" => malformed[0] = 1,
            "zero-port" => {
                malformed[8] = 0;
                malformed[9] = 0;
            }
            "truncated" => malformed.truncate(5),
            "invalid-domain" => malformed = vec![0, 0, 0, 3, 3, b'b', 0xff, b'd', 0, 80],
            _ => unreachable!(),
        }
        attacker
            .send_to(&malformed, association.endpoint)
            .await
            .unwrap();
        exchange(
            &association,
            &legitimate,
            &origin,
            Destination::Ip(target.ip()),
            b"legitimate",
        )
        .await;
        no_packet(&origin).await;
        no_packet(&attacker).await;
        association.finish().await;
    }
}

#[tokio::test]
async fn pinned_client_port_rejects_other_udp_senders_without_ending_association() {
    let origin = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let target = origin.local_addr().unwrap();
    let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let stranger = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let association = Association::ready("{}", Arc::new(Semaphore::new(1))).await;
    exchange(
        &association,
        &client,
        &origin,
        Destination::Ip(target.ip()),
        b"pin",
    )
    .await;
    stranger
        .send_to(
            &packet(&Destination::Ip(target.ip()), target.port(), b"stranger"),
            association.endpoint,
        )
        .await
        .unwrap();
    no_packet(&origin).await;
    no_packet(&stranger).await;
    exchange(
        &association,
        &client,
        &origin,
        Destination::Ip(target.ip()),
        b"still pinned",
    )
    .await;
    association.finish().await;
}

#[tokio::test]
async fn rejected_and_unsupported_routes_do_not_leak_to_direct() {
    let origin = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let target = origin.local_addr().unwrap();
    for rejected in ["REJECT", "REJECT-DROP", "unsupported"] {
        let yaml = format!("proxies:\n- {{name: unsupported, type: ss, server: 127.0.0.1, port: 9}}\nrules: ['DOMAIN,blocked.invalid,{rejected}', 'MATCH,DIRECT']");
        let association = Association::ready(&yaml, Arc::new(Semaphore::new(1))).await;
        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        client
            .send_to(
                &packet(
                    &Destination::Domain("blocked.invalid".into()),
                    target.port(),
                    b"must not resolve or dial",
                ),
                association.endpoint,
            )
            .await
            .unwrap();
        no_packet(&origin).await;
        no_packet(&client).await;
        exchange(
            &association,
            &client,
            &origin,
            Destination::Ip(target.ip()),
            b"allowed afterwards",
        )
        .await;
        association.finish().await;
    }
}

#[tokio::test]
async fn unrelated_remote_socket_cannot_reflect_through_the_association() {
    let origin = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let target = origin.local_addr().unwrap();
    let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let stranger = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let association = Association::ready("{}", Arc::new(Semaphore::new(1))).await;
    let upstream = exchange(
        &association,
        &client,
        &origin,
        Destination::Ip(target.ip()),
        b"register peer",
    )
    .await;
    stranger.send_to(b"injected", upstream).await.unwrap();
    no_packet(&client).await;
    origin.send_to(b"trusted peer", upstream).await.unwrap();
    let (response, _) = receive(&client).await;
    let response = parse_socks5_udp_datagram(&response).unwrap();
    assert_eq!(response.payload, b"trusted peer");
    association.finish().await;
}

#[tokio::test]
async fn tcp_eof_releases_the_udp_endpoint_and_shared_permit() {
    let budget = Arc::new(Semaphore::new(1));
    let association = Association::ready("{}", budget.clone()).await;
    let endpoint = association.endpoint;
    assert_eq!(budget.available_permits(), 0);
    association.finish().await;
    assert_eq!(budget.available_permits(), 1);
    let _rebound = UdpSocket::bind(endpoint)
        .await
        .expect("control EOF must close the UDP endpoint");
}

#[tokio::test]
async fn task_cancellation_releases_the_udp_endpoint_and_shared_permit() {
    let budget = Arc::new(Semaphore::new(1));
    let mut association = Association::ready("{}", budget.clone()).await;
    let task = association.task.take().unwrap();
    task.abort();
    assert!(task.await.unwrap_err().is_cancelled());
    assert_eq!(budget.available_permits(), 1);
    let mut byte = [0];
    assert_eq!(
        tokio::time::timeout(WAIT, association.control.as_mut().unwrap().read(&mut byte))
            .await
            .unwrap()
            .unwrap(),
        0
    );
    let _rebound = UdpSocket::bind(association.endpoint)
        .await
        .expect("abort must close the UDP endpoint");
    association.snapshot.shutdown_resolver().await;
}

#[tokio::test]
async fn idle_deadline_closes_the_control_udp_endpoint_and_permit() {
    let origin = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let budget = Arc::new(Semaphore::new(1));
    let mut association = Association::ready("{}", budget.clone()).await;
    exchange(
        &association,
        &client,
        &origin,
        Destination::Ip(origin.local_addr().unwrap().ip()),
        b"start idle timer",
    )
    .await;
    tokio::time::pause();
    tokio::time::advance(IDLE_TIMEOUT - Duration::from_secs(1)).await;
    assert!(!association.task.as_ref().unwrap().is_finished());
    tokio::time::advance(Duration::from_secs(2)).await;
    tokio::time::resume();
    tokio::time::timeout(WAIT, association.task.take().unwrap())
        .await
        .expect("idle expiration must terminate the association")
        .unwrap()
        .unwrap();
    assert_eq!(budget.available_permits(), 1);
    assert_eq!(
        tokio::time::timeout(WAIT, association.control.as_mut().unwrap().read(&mut [0]))
            .await
            .unwrap()
            .unwrap(),
        0
    );
    let _rebound = UdpSocket::bind(association.endpoint)
        .await
        .expect("idle expiration must close the UDP endpoint");
    association.snapshot.shutdown_resolver().await;
}

#[tokio::test]
async fn full_global_budget_rejects_the_second_association_and_recovers() {
    let budget = Arc::new(Semaphore::new(1));
    let first = Association::ready("{}", budget.clone()).await;
    let mut second = Association::open("{}", budget.clone()).await;
    assert_eq!(second.status, 1);
    assert_eq!(budget.available_permits(), 0);
    assert_eq!(
        tokio::time::timeout(WAIT, second.control.as_mut().unwrap().read(&mut [0]))
            .await
            .unwrap()
            .unwrap(),
        0
    );
    let _ = tokio::time::timeout(WAIT, second.task.take().unwrap())
        .await
        .unwrap()
        .unwrap();
    first.finish().await;
    assert_eq!(budget.available_permits(), 1);
    Association::ready("{}", budget.clone())
        .await
        .finish()
        .await;
    assert_eq!(budget.available_permits(), 1);
}

#[tokio::test(start_paused = true)]
async fn peer_history_is_bounded_and_membership_checks_do_not_refresh_lru() {
    assert_eq!(MAXIMUM_PEERS, 64);
    let address = |index: u16| SocketAddr::from(([192, 0, 2, 1], 1000 + index));
    let mut history = PeerHistory::new();
    for index in 0..64 {
        history.record(address(index));
    }
    assert!(history.contains(address(0)));
    history.record(address(64));
    assert!(
        !history.contains(address(0)),
        "contains must not refresh the oldest peer"
    );
    assert!(history.contains(address(1)));
    history.record(address(1));
    history.record(address(65));
    assert!(!history.contains(address(2)));
    assert!(history.contains(address(1)));
    assert!(history.contains(address(65)));
    assert_eq!(history.entries.len(), 64);
}

#[tokio::test(start_paused = true)]
async fn peer_expiration_is_not_extended_by_membership_checks() {
    let address = SocketAddr::from(([192, 0, 2, 1], 9999));
    let mut history = PeerHistory::new();
    history.record(address);
    tokio::time::advance(IDLE_TIMEOUT - Duration::from_secs(1)).await;
    assert!(history.contains(address));
    tokio::time::advance(Duration::from_secs(2)).await;
    assert!(!history.contains(address));
    history.record(address);
    assert!(history.contains(address));
    tokio::time::advance(IDLE_TIMEOUT).await;
    assert!(!history.contains(address));
}

#[tokio::test]
async fn control_connection_data_does_not_end_a_live_association() {
    let origin = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let budget = Arc::new(Semaphore::new(1));
    let mut association = Association::ready("{}", budget.clone()).await;
    association
        .control
        .as_mut()
        .unwrap()
        .write_all(b"arbitrary control bytes\x00\xff")
        .await
        .unwrap();
    exchange(
        &association,
        &client,
        &origin,
        Destination::Ip(origin.local_addr().unwrap().ip()),
        b"control stays open",
    )
    .await;
    assert!(!association.task.as_ref().unwrap().is_finished());
    association.finish().await;
    assert_eq!(budget.available_permits(), 1);
}

#[tokio::test]
async fn datagrams_larger_than_eight_kib_remain_complete() {
    let origin = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let association = Association::ready("{}", Arc::new(Semaphore::new(1))).await;
    // 9000 bytes exceeds an 8 KiB receive buffer while remaining below the
    // host macOS default UDP maxdgram limit (including the SOCKS envelope).
    let payload: Vec<u8> = (0..9000).map(|index| (index % 251) as u8).collect();
    exchange(
        &association,
        &client,
        &origin,
        Destination::Ip(origin.local_addr().unwrap().ip()),
        &payload,
    )
    .await;
    association.finish().await;
}

#[tokio::test]
async fn ipv6_control_connection_binds_an_ipv6_udp_association() {
    let ip = IpAddr::V6(Ipv6Addr::LOCALHOST);
    let origin = UdpSocket::bind(SocketAddr::new(ip, 0))
        .await
        .expect("IPv6 loopback must be available for this target");
    let client = UdpSocket::bind(SocketAddr::new(ip, 0)).await.unwrap();
    let budget = Arc::new(Semaphore::new(1));
    let association = Association::open_on("{}", budget.clone(), ip).await;
    assert_eq!(association.status, 0);
    assert!(association.endpoint.is_ipv6());
    assert_eq!(association.endpoint.ip(), ip);
    exchange(
        &association,
        &client,
        &origin,
        Destination::Ip(ip),
        b"IPv6 control identity",
    )
    .await;
    association.finish().await;
    assert_eq!(budget.available_permits(), 1);
}

#[tokio::test]
async fn malformed_rejected_and_unknown_remote_packets_do_not_extend_idle() {
    for traffic in ["malformed", "rejected", "unknown-remote"] {
        let origin = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let target = origin.local_addr().unwrap();
        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let stranger = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let budget = Arc::new(Semaphore::new(1));
        let mut association = Association::ready(
            "rules: ['DOMAIN,blocked.invalid,REJECT', 'MATCH,DIRECT']",
            budget.clone(),
        )
        .await;
        let upstream = exchange(
            &association,
            &client,
            &origin,
            Destination::Ip(target.ip()),
            b"start activity",
        )
        .await;

        tokio::time::pause();
        tokio::time::advance(IDLE_TIMEOUT - Duration::from_secs(1)).await;
        tokio::time::resume();
        match traffic {
            "malformed" => {
                let mut malformed = packet(&Destination::Ip(target.ip()), target.port(), b"bad");
                malformed[2] = 1;
                client
                    .send_to(&malformed, association.endpoint)
                    .await
                    .unwrap();
            }
            "rejected" => {
                client
                    .send_to(
                        &packet(
                            &Destination::Domain("blocked.invalid".into()),
                            target.port(),
                            b"reject",
                        ),
                        association.endpoint,
                    )
                    .await
                    .unwrap();
            }
            "unknown-remote" => {
                stranger
                    .send_to(b"unregistered remote", upstream)
                    .await
                    .unwrap();
            }
            _ => unreachable!(),
        }
        // Run actual loopback IO while the clock is live; the packets are
        // silent. No 60-second real sleep is needed to exercise expiration.
        no_packet(&client).await;
        no_packet(&origin).await;
        assert!(!association.task.as_ref().unwrap().is_finished());
        tokio::time::pause();
        tokio::time::advance(Duration::from_secs(2)).await;
        tokio::time::resume();

        tokio::time::timeout(WAIT, association.task.take().unwrap())
            .await
            .expect("invalid traffic must not refresh association activity")
            .unwrap()
            .unwrap();
        assert_eq!(budget.available_permits(), 1);
        association.snapshot.shutdown_resolver().await;
    }
}

#[path = "udp_proxy_tests.rs"]
mod proxy_tests;

#[path = "ss_relay_tests.rs"]
mod ss_tests;

#[tokio::test]
async fn fake_domains_sharing_one_real_endpoint_keep_reply_namespaces_separate() {
    use hickory_resolver::proto::op::Message;
    use hickory_resolver::proto::rr::{RData, Record};
    let dns = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let nameserver = dns.local_addr().unwrap();
    let dns_task = tokio::spawn(async move {
        let mut bytes = [0; 2048];
        loop {
            let (n, peer) = dns.recv_from(&mut bytes).await.unwrap();
            let query = Message::from_vec(&bytes[..n]).unwrap();
            let mut answer = Message::response(query.id, query.op_code);
            answer.queries = query.queries.clone();
            answer.metadata.recursion_available = true;
            answer.add_answer(Record::from_rdata(
                query.queries[0].name().clone(),
                0,
                RData::A(Ipv4Addr::LOCALHOST.into()),
            ));
            dns.send_to(&answer.to_vec().unwrap(), peer).await.unwrap();
        }
    });
    let association=Association::ready(&format!("dns: {{enable: true, enhanced-mode: fake-ip, use-hosts: false, use-system-hosts: false, nameserver: ['{nameserver}']}}\nrules: ['MATCH,DIRECT']"),Arc::new(Semaphore::new(1))).await;
    let pool = association
        .snapshot
        .dns_runtime()
        .unwrap()
        .unwrap()
        .pool()
        .unwrap();
    let first = pool.allocate("first.test").unwrap();
    let second = pool.allocate("second.test").unwrap();
    let origin = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let port = origin.local_addr().unwrap().port();
    let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    client
        .send_to(
            &packet(&Destination::Ip(first.into()), port, b"first"),
            association.endpoint,
        )
        .await
        .unwrap();
    let (first_packet, first_peer) = receive(&origin).await;
    assert_eq!(first_packet, b"first");
    client
        .send_to(
            &packet(&Destination::Domain(format!("{second}.")), port, b"second"),
            association.endpoint,
        )
        .await
        .unwrap();
    let (second_packet, second_peer) = receive(&origin).await;
    assert_eq!(second_packet, b"second");
    assert_ne!(first_peer, second_peer);
    // Deliberately send the first request's reply after the second request;
    // a single shared real-target map would relabel it as the second fake IP.
    origin.send_to(b"first-reply", first_peer).await.unwrap();
    origin.send_to(b"second-reply", second_peer).await.unwrap();
    let mut seen = std::collections::HashSet::new();
    for _ in 0..2 {
        let (bytes, source) = receive(&client).await;
        assert_eq!(source, association.endpoint);
        let reply = parse_socks5_udp_datagram(&bytes).unwrap();
        let expected = match reply.payload {
            b"first-reply" => first,
            b"second-reply" => second,
            _ => panic!("unexpected synthetic UDP reply"),
        };
        assert!(seen.insert(expected), "duplicate synthetic UDP reply");
        assert_eq!(
            socks_address_to_destination(&reply.address),
            Some(Destination::Ip(expected.into()))
        );
        assert_eq!(reply.address.port, port);
    }
    association.finish().await;
    dns_task.abort();
}

#[tokio::test]
async fn port_rules_use_actual_udp_sender_and_logical_socks_listener() {
    for rule in ["NETWORK", "SRC-PORT", "DST-PORT", "IN-PORT"] {
        tokio::time::timeout(WAIT, async {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let inbound = listener.local_addr().unwrap();
            // Keep this UDP port occupied so the per-association endpoint
            // cannot accidentally equal the logical SOCKS listening port.
            let _reserved = UdpSocket::bind(inbound).await.unwrap();
            let mut control = TcpStream::connect(inbound).await.unwrap();
            let control_source = control.local_addr().unwrap().port();
            let (server, _) = listener.accept().await.unwrap();
            let mut client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            if client.local_addr().unwrap().port() == control_source {
                let replacement = UdpSocket::bind("127.0.0.1:0").await.unwrap();
                client = replacement;
            }
            let sender_port = client.local_addr().unwrap().port();
            assert_ne!(sender_port, control_source);
            let origin = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let target = origin.local_addr().unwrap();
            let payload = match rule {
                "NETWORK" => "UDP".to_string(),
                "SRC-PORT" => sender_port.to_string(),
                "DST-PORT" => target.port().to_string(),
                _ => inbound.port().to_string(),
            };
            let config = parse_config_str(&format!("rules: ['SRC-PORT,{control_source},REJECT', '{rule},{payload},DIRECT', 'MATCH,REJECT']")).unwrap();
            let snapshot = Arc::new(RuntimeSnapshot::from_config(&config).unwrap());
            let owner = tokio::spawn(associate(server, snapshot.clone(), Arc::new(Semaphore::new(1))));
            let mut response = [0; 10];
            control.read_exact(&mut response).await.unwrap();
            assert_eq!(&response[..4], &[5,0,0,1]);
            let endpoint = SocketAddr::from(([response[4],response[5],response[6],response[7]],u16::from_be_bytes([response[8],response[9]])));
            assert_ne!(endpoint.port(), inbound.port());
            client.send_to(&packet(&Destination::Ip(target.ip()), target.port(), b"metadata"), endpoint).await.unwrap();
            let (body, source) = receive(&origin).await;
            assert_eq!(body, b"metadata");
            origin.send_to(&body, source).await.unwrap();
            let (body, _) = receive(&client).await;
            assert_eq!(parse_socks5_udp_datagram(&body).unwrap().payload, b"metadata");
            drop(control);
            owner.await.unwrap().unwrap();
            snapshot.shutdown_resolver().await;
        }).await.unwrap();
    }
}
