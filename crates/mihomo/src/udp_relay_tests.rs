use super::*;
use mihomo_budget::Budget;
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
use tokio::task::JoinHandle;

const WAIT: Duration = Duration::from_secs(3);

#[tokio::test]
async fn fqdn_udp_destinations_match_normalized_domain_rules() {
    tokio::time::timeout(Duration::from_secs(10), async {
        let budget = Arc::new(Budget::new(1));
        let association = Association::ready(
            "rules: ['DOMAIN,localhost,DIRECT', 'MATCH,REJECT']",
            budget.clone(),
        )
        .await;
        let origin = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        for host in ["localhost.", "localhost..."] {
            exchange(
                &association,
                &client,
                &origin,
                Destination::Domain(host.into()),
                b"fqdn",
            )
            .await;
        }
        association.finish().await;
        assert_eq!(budget.available_permits(), 1);
    })
    .await
    .expect("FQDN association remains bounded and finishes normally");
}

struct Association {
    control: Option<TcpStream>,
    endpoint: SocketAddr,
    status: u8,
    task: Option<JoinHandle<io::Result<()>>>,
    snapshot: Arc<RuntimeSnapshot>,
}

impl Association {
    async fn open(yaml: &str, budget: Arc<Budget>) -> Self {
        Self::open_on(yaml, budget, Ipv4Addr::LOCALHOST.into()).await
    }

    async fn open_on(yaml: &str, budget: Arc<Budget>, ip: IpAddr) -> Self {
        let snapshot =
            Arc::new(RuntimeSnapshot::from_config(&parse_config_str(yaml).unwrap()).unwrap());
        snapshot.initialize_dns(std::path::Path::new(".")).unwrap();
        Self::open_snapshot(snapshot, budget, ip).await
    }

    async fn open_snapshot(
        snapshot: Arc<RuntimeSnapshot>,
        budget: Arc<Budget>,
        ip: IpAddr,
    ) -> Self {
        let listener = TcpListener::bind(SocketAddr::new(ip, 0)).await.unwrap();
        let mut control = TcpStream::connect(listener.local_addr().unwrap())
            .await
            .unwrap();
        let (server, _) = listener.accept().await.unwrap();
        let state = snapshot.clone();
        let mut context =
            mihomo_core::ConnectionContext::new("Socks5", Some(server.local_addr().unwrap()));
        context.inbound_name = "DEFAULT-SOCKS".into();
        context.inbound_user = "synthetic-user".into();
        let task = tokio::spawn(associate(server, state, budget, context));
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

    async fn ready(yaml: &str, budget: Arc<Budget>) -> Self {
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
        let budget = Arc::new(Budget::new(1));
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
        Arc::new(Budget::new(1)),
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
        let association = Association::ready("{}", Arc::new(Budget::new(1))).await;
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
    let association = Association::ready("{}", Arc::new(Budget::new(1))).await;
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
        let association = Association::ready(&yaml, Arc::new(Budget::new(1))).await;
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
    let association = Association::ready("{}", Arc::new(Budget::new(1))).await;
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
    let budget = Arc::new(Budget::new(1));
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
async fn resized_association_budget_keeps_existing_udp_and_rejects_only_new_owners() {
    let budget = Arc::new(Budget::new(2));
    let first = Association::ready("rules: ['MATCH,DIRECT']", budget.clone()).await;
    let second = Association::ready("rules: ['MATCH,DIRECT']", budget.clone()).await;
    let origin = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let target = origin.local_addr().unwrap();
    budget.set_limit(1);
    assert_eq!(budget.in_use(), 2);
    let rejected = Association::open("{}", budget.clone()).await;
    assert_ne!(rejected.status, 0);
    rejected.finish().await;
    let encoded = packet(&Destination::Ip(target.ip()), target.port(), b"retained");
    client.send_to(&encoded, first.endpoint).await.unwrap();
    let (payload, peer) = receive(&origin).await;
    assert_eq!(payload, b"retained");
    origin.send_to(b"retained-reply", peer).await.unwrap();
    let response = receive(&client).await.0;
    assert_eq!(
        parse_socks5_udp_datagram(&response).unwrap().payload,
        b"retained-reply"
    );
    second.finish().await;
    assert_eq!(budget.in_use(), 1);
    let still_full = Association::open("{}", budget.clone()).await;
    assert_ne!(still_full.status, 0);
    still_full.finish().await;
    budget.set_limit(2);
    let admitted = Association::ready("{}", budget.clone()).await;
    assert_eq!(budget.in_use(), 2);
    admitted.finish().await;
    first.finish().await;
    assert_eq!(budget.available_permits(), 2);
}

#[tokio::test]
async fn task_cancellation_releases_the_udp_endpoint_and_shared_permit() {
    let budget = Arc::new(Budget::new(1));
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
    let budget = Arc::new(Budget::new(1));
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
    let budget = Arc::new(Budget::new(1));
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
    let budget = Arc::new(Budget::new(1));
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
    let association = Association::ready("{}", Arc::new(Budget::new(1))).await;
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

async fn large_direct_datagrams(control_ip: IpAddr, target_ip: IpAddr, maximum: usize) {
    let origin = UdpSocket::bind(SocketAddr::new(target_ip, 0))
        .await
        .unwrap();
    let client = UdpSocket::bind(SocketAddr::new(control_ip, 0))
        .await
        .unwrap();
    // The fixture must accept and send the full wire packet independently of
    // the platform's defaults; only production sockets remain under test.
    mihomo_transport::configure_udp_buffers(&origin).unwrap();
    mihomo_transport::configure_udp_buffers(&client).unwrap();
    let budget = Arc::new(Budget::new(1));
    let association =
        Association::open_on("rules: ['MATCH,DIRECT']", budget.clone(), control_ip).await;
    assert_eq!(association.status, 0);
    let mut peer = None;
    let mut transferred = 0;
    for size in [0, 60000, maximum, 7] {
        let payload: Vec<u8> = (0..size).map(|index| (index % 251) as u8).collect();
        let actual = exchange(
            &association,
            &client,
            &origin,
            Destination::Ip(target_ip),
            &payload,
        )
        .await;
        if let Some(previous) = peer {
            assert_eq!(
                actual, previous,
                "large packets must not force a new channel"
            );
        }
        peer = Some(actual);
        transferred += size as u64;
    }
    let counters = association.snapshot.connections().snapshot();
    assert_eq!(counters.upload_total, transferred);
    assert_eq!(counters.download_total, transferred);
    association.finish().await;
    assert_eq!(budget.available_permits(), 1);
}

#[tokio::test]
async fn maximum_direct_datagrams_ipv4_control_ipv4_target() {
    // IPv4 UDP payload limit minus the ten-byte SOCKS IPv4 envelope.
    large_direct_datagrams(
        Ipv4Addr::LOCALHOST.into(),
        Ipv4Addr::LOCALHOST.into(),
        65497,
    )
    .await;
}

#[tokio::test]
async fn maximum_direct_datagrams_ipv4_control_ipv6_target() {
    large_direct_datagrams(
        Ipv4Addr::LOCALHOST.into(),
        Ipv6Addr::LOCALHOST.into(),
        65485,
    )
    .await;
}

#[tokio::test]
async fn maximum_direct_datagrams_ipv6_control_ipv4_target() {
    // The IPv4 target, rather than the IPv6 SOCKS envelope, limits this case.
    large_direct_datagrams(
        Ipv6Addr::LOCALHOST.into(),
        Ipv4Addr::LOCALHOST.into(),
        65507,
    )
    .await;
}

#[tokio::test]
async fn maximum_direct_datagrams_ipv6_control_ipv6_target() {
    large_direct_datagrams(
        Ipv6Addr::LOCALHOST.into(),
        Ipv6Addr::LOCALHOST.into(),
        65505,
    )
    .await;
}

async fn oversized_direct_reply(ip: IpAddr, size: usize) {
    let origin = UdpSocket::bind(SocketAddr::new(ip, 0)).await.unwrap();
    let client = UdpSocket::bind(SocketAddr::new(ip, 0)).await.unwrap();
    mihomo_transport::configure_udp_buffers(&origin).unwrap();
    mihomo_transport::configure_udp_buffers(&client).unwrap();
    let budget = Arc::new(Budget::new(1));
    let association = Association::open_on("rules: ['MATCH,DIRECT']", budget.clone(), ip).await;
    assert_eq!(association.status, 0);
    let peer = exchange(&association, &client, &origin, Destination::Ip(ip), b"warm").await;
    let payload = vec![0x73; size];
    // This packet is legal for the upstream family, but not after the relay
    // adds the SOCKS header. It must never arrive as a truncated datagram.
    assert_eq!(origin.send_to(&payload, peer).await.unwrap(), size);
    no_packet(&client).await;
    assert_eq!(
        exchange(
            &association,
            &client,
            &origin,
            Destination::Ip(ip),
            b"after"
        )
        .await,
        peer,
    );
    let counters = association.snapshot.connections().snapshot();
    assert_eq!(counters.upload_total, 9);
    assert_eq!(counters.download_total, 9);
    association.finish().await;
    assert_eq!(budget.available_permits(), 1);
}

#[tokio::test]
async fn oversized_direct_datagram_reply_ipv4_is_dropped_without_poisoning_the_association() {
    oversized_direct_reply(Ipv4Addr::LOCALHOST.into(), 65507).await;
}

#[tokio::test]
async fn oversized_direct_datagram_reply_ipv6_is_dropped_without_poisoning_the_association() {
    oversized_direct_reply(Ipv6Addr::LOCALHOST.into(), 65527).await;
}

#[tokio::test]
async fn ipv6_control_connection_binds_an_ipv6_udp_association() {
    let ip = IpAddr::V6(Ipv6Addr::LOCALHOST);
    let origin = UdpSocket::bind(SocketAddr::new(ip, 0))
        .await
        .expect("IPv6 loopback must be available for this target");
    let client = UdpSocket::bind(SocketAddr::new(ip, 0)).await.unwrap();
    let budget = Arc::new(Budget::new(1));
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
        let budget = Arc::new(Budget::new(1));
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
    let association=Association::ready(&format!("dns: {{enable: true, enhanced-mode: fake-ip, use-hosts: false, use-system-hosts: false, nameserver: ['{nameserver}']}}\nrules: ['MATCH,DIRECT']"),Arc::new(Budget::new(1))).await;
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
            // Reserve both protocols before creating the control or sending
            // traffic; a free TCP port may already be occupied by UDP.
            let (listener, inbound, _reserved) = {
                let mut reserved = None;
                for _ in 0..32 {
                    let listener = match TcpListener::bind("127.0.0.1:0").await {
                        Ok(listener) => listener,
                        Err(error) if error.kind() == io::ErrorKind::AddrInUse => continue,
                        Err(error) => panic!("binding synthetic SOCKS listener: {error}"),
                    };
                    let inbound = listener.local_addr().unwrap();
                    match UdpSocket::bind(inbound).await {
                        Ok(guard) => {
                            reserved = Some((listener, inbound, guard));
                            break;
                        }
                        Err(error) if error.kind() == io::ErrorKind::AddrInUse => continue,
                        Err(error) => panic!("reserving synthetic SOCKS UDP port: {error}"),
                    }
                }
                reserved.expect("reserve synthetic SOCKS TCP/UDP port within 32 attempts")
            };
            // Keep the UDP guard alive so the per-association endpoint cannot
            // accidentally equal the logical SOCKS listening port.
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
            let context = mihomo_core::ConnectionContext::new("Socks5", Some(server.local_addr().unwrap()));
            let owner = tokio::spawn(associate(server, snapshot.clone(), Arc::new(Budget::new(1)), context));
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

async fn tracked_udp(snapshot: &RuntimeSnapshot, count: usize) -> Vec<mihomo_core::ConnectionInfo> {
    tokio::time::timeout(WAIT, async {
        loop {
            let connections = snapshot.connections().snapshot().connections;
            if connections.len() == count {
                return connections;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("UDP source owner must update the tracker registry")
}

#[tokio::test]
async fn tracking_starts_with_the_first_valid_send_and_keeps_one_identity_for_all_targets() {
    let association = Association::ready("rules: ['MATCH,DIRECT']", Arc::new(Budget::new(1))).await;
    assert!(association
        .snapshot
        .connections()
        .snapshot()
        .connections
        .is_empty());
    let first = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let second = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    client.send_to(b"bad", association.endpoint).await.unwrap();
    no_packet(&first).await;
    assert!(association
        .snapshot
        .connections()
        .snapshot()
        .connections
        .is_empty());
    exchange(
        &association,
        &client,
        &first,
        Destination::Ip(first.local_addr().unwrap().ip()),
        b"",
    )
    .await;
    let initial = tracked_udp(&association.snapshot, 1).await.remove(0);
    assert_eq!((initial.upload, initial.download), (0, 0));
    assert_eq!(initial.metadata.network, "udp");
    assert_eq!(initial.metadata.inbound_type, "Socks5");
    assert_eq!(initial.metadata.inbound_name, "DEFAULT-SOCKS");
    assert_eq!(initial.metadata.inbound_user, "synthetic-user");
    assert_eq!(
        initial.metadata.source_port,
        client.local_addr().unwrap().port().to_string()
    );
    assert_eq!(
        initial.metadata.destination_port,
        first.local_addr().unwrap().port().to_string()
    );
    assert_eq!(initial.chains, ["DIRECT"]);
    exchange(
        &association,
        &client,
        &second,
        Destination::Ip(second.local_addr().unwrap().ip()),
        b"second",
    )
    .await;
    let after = tracked_udp(&association.snapshot, 1).await.remove(0);
    assert_eq!(after.id, initial.id);
    assert_eq!(
        after.metadata.destination_port,
        initial.metadata.destination_port
    );
    assert_eq!((after.upload, after.download), (6, 6));
    let snapshot = association.snapshot.clone();
    association.finish().await;
    assert!(snapshot.connections().snapshot().connections.is_empty());
}

#[tokio::test]
async fn tracking_excludes_policy_drops_malformed_and_unauthorized_datagrams() {
    let origin = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let target = origin.local_addr().unwrap();
    let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let stranger = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let association = Association::ready(
        "rules: ['DOMAIN,blocked.invalid,REJECT', 'MATCH,DIRECT']",
        Arc::new(Budget::new(1)),
    )
    .await;
    client
        .send_to(
            &packet(
                &Destination::Domain("blocked.invalid".into()),
                target.port(),
                b"dropped",
            ),
            association.endpoint,
        )
        .await
        .unwrap();
    no_packet(&origin).await;
    assert!(association
        .snapshot
        .connections()
        .snapshot()
        .connections
        .is_empty());
    let upstream = exchange(
        &association,
        &client,
        &origin,
        Destination::Ip(target.ip()),
        b"valid",
    )
    .await;
    let before = tracked_udp(&association.snapshot, 1).await.remove(0);
    stranger
        .send_to(
            &packet(
                &Destination::Ip(target.ip()),
                target.port(),
                b"wrong client",
            ),
            association.endpoint,
        )
        .await
        .unwrap();
    stranger.send_to(b"wrong remote", upstream).await.unwrap();
    client
        .send_to(b"malformed", association.endpoint)
        .await
        .unwrap();
    client
        .send_to(
            &packet(
                &Destination::Domain("blocked.invalid".into()),
                target.port(),
                b"drop again",
            ),
            association.endpoint,
        )
        .await
        .unwrap();
    no_packet(&origin).await;
    no_packet(&client).await;
    let after = tracked_udp(&association.snapshot, 1).await.remove(0);
    assert_eq!(after.id, before.id);
    assert_eq!((after.upload, after.download), (5, 5));
    association.finish().await;
}

#[tokio::test]
async fn tracking_control_close_resets_both_families_but_preserves_endpoint_control_and_source_lock(
) {
    let ipv4 = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let ipv6 = UdpSocket::bind("[::1]:0").await.unwrap();
    let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let stranger = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let budget = Arc::new(Budget::new(1));
    let mut association = Association::ready("rules: ['MATCH,DIRECT']", budget.clone()).await;
    let old4 = exchange(
        &association,
        &client,
        &ipv4,
        Destination::Ip(ipv4.local_addr().unwrap().ip()),
        b"four",
    )
    .await;
    let old6 = exchange(
        &association,
        &client,
        &ipv6,
        Destination::Ip(ipv6.local_addr().unwrap().ip()),
        b"six",
    )
    .await;
    let initial = tracked_udp(&association.snapshot, 1).await.remove(0);
    association.snapshot.connections().close(&initial.id);
    tracked_udp(&association.snapshot, 0).await;
    assert_eq!(budget.available_permits(), 0);
    assert!(!association.task.as_ref().unwrap().is_finished());
    assert!(UdpSocket::bind(association.endpoint).await.is_err());
    association
        .control
        .as_mut()
        .unwrap()
        .write_all(b"control remains live")
        .await
        .unwrap();
    ipv4.send_to(b"late", old4).await.unwrap();
    ipv6.send_to(b"late", old6).await.unwrap();
    stranger
        .send_to(
            &packet(
                &Destination::Ip(ipv4.local_addr().unwrap().ip()),
                ipv4.local_addr().unwrap().port(),
                b"steal",
            ),
            association.endpoint,
        )
        .await
        .unwrap();
    no_packet(&client).await;
    no_packet(&ipv4).await;
    exchange(
        &association,
        &client,
        &ipv4,
        Destination::Ip(ipv4.local_addr().unwrap().ip()),
        b"again",
    )
    .await;
    let next = tracked_udp(&association.snapshot, 1).await.remove(0);
    assert_ne!(next.id, initial.id);
    assert_eq!((next.upload, next.download), (5, 5));
    let totals = association.snapshot.connections().snapshot();
    assert_eq!((totals.upload_total, totals.download_total), (12, 12));
    association.finish().await;
    assert_eq!(budget.available_permits(), 1);
}

#[tokio::test]
async fn tracking_close_cancels_pending_proxy_setup_and_allows_a_new_generation() {
    tokio::time::timeout(WAIT, async {
        let origin = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let target = origin.local_addr().unwrap();
        let proxy = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = proxy.local_addr().unwrap();
        let association = Association::ready(&format!("proxies: [{{name: pending, type: socks5, server: 127.0.0.1, port: {}, udp: true}}]\nrules: ['DST-PORT,9,pending', 'MATCH,DIRECT']", address.port()), Arc::new(Budget::new(1))).await;
        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        exchange(&association, &client, &origin, Destination::Ip(target.ip()), b"first").await;
        let initial = tracked_udp(&association.snapshot, 1).await.remove(0);
        client.send_to(&packet(&Destination::Ip(target.ip()), 9, b"waiting"), association.endpoint).await.unwrap();
        let (mut stalled, _) = proxy.accept().await.unwrap();
        stalled.read_exact(&mut [0; 3]).await.unwrap();
        association.snapshot.connections().close(&initial.id);
        assert_eq!(stalled.read(&mut [0]).await.unwrap(), 0);
        tracked_udp(&association.snapshot, 0).await;
        exchange(&association, &client, &origin, Destination::Ip(target.ip()), b"new").await;
        assert_ne!(tracked_udp(&association.snapshot, 1).await[0].id, initial.id);
        association.finish().await;
    }).await.expect("DELETE must cancel setup rather than wait for its ten-second timeout");
}

#[tokio::test]
async fn tracking_control_close_does_not_extend_the_association_idle_deadline() {
    let origin = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let budget = Arc::new(Budget::new(1));
    let mut association = Association::ready("rules: ['MATCH,DIRECT']", budget.clone()).await;
    exchange(
        &association,
        &client,
        &origin,
        Destination::Ip(origin.local_addr().unwrap().ip()),
        b"last activity",
    )
    .await;
    let initial = tracked_udp(&association.snapshot, 1).await.remove(0);
    tokio::time::pause();
    tokio::time::advance(Duration::from_secs(59)).await;
    association.snapshot.connections().close(&initial.id);
    tracked_udp(&association.snapshot, 0).await;
    tokio::time::advance(Duration::from_secs(2)).await;
    tokio::time::resume();
    tokio::time::timeout(WAIT, association.task.take().unwrap())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(budget.available_permits(), 1);
    association.snapshot.shutdown_resolver().await;
}

#[tokio::test]
async fn tracking_four_proxy_slots_share_one_payload_counter_and_close_all_controls() {
    tokio::time::timeout(Duration::from_secs(5), async {
        let mut jobs = tokio::task::JoinSet::new();
        let mut yaml = String::from("proxies:\n");
        let mut rules = String::from("rules:\n");
        for port in 1..=4 {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let address = listener.local_addr().unwrap();
            let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let bound = udp.local_addr().unwrap();
            yaml.push_str(&format!(
                "- {{name: p{port}, type: socks5, server: 127.0.0.1, port: {}, udp: true}}\n",
                address.port()
            ));
            rules.push_str(&format!("- DST-PORT,{port},p{port}\n"));
            jobs.spawn(async move {
                let (mut control, _) = listener.accept().await.unwrap();
                control.read_exact(&mut [0; 3]).await.unwrap();
                control.write_all(&[5, 0]).await.unwrap();
                let mut header = [0; 4];
                control.read_exact(&mut header).await.unwrap();
                let size = match header[3] {
                    1 => 6,
                    4 => 18,
                    _ => panic!("literal UDP associate target"),
                };
                control.read_exact(&mut vec![0; size]).await.unwrap();
                let reply = mihomo_protocol::encode_socks5_reply(
                    0,
                    &Destination::Ip(bound.ip()),
                    bound.port(),
                )
                .unwrap();
                control.write_all(reply.as_bytes()).await.unwrap();
                let (envelope, source) = receive(&udp).await;
                let packet = parse_socks5_udp_datagram(&envelope).unwrap();
                assert_eq!(packet.payload, b"proxy");
                udp.send_to(&envelope, source).await.unwrap();
                assert_eq!(control.read(&mut [0]).await.unwrap(), 0);
            });
        }
        rules.push_str("- MATCH,DIRECT\n");
        yaml.push_str(&rules);
        let association = Association::ready(&yaml, Arc::new(Budget::new(1))).await;
        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut first_id = None;
        for port in 1..=4 {
            client
                .send_to(
                    &packet(
                        &Destination::Ip("192.0.2.1".parse().unwrap()),
                        port,
                        b"proxy",
                    ),
                    association.endpoint,
                )
                .await
                .unwrap();
            let (response, _) = receive(&client).await;
            assert_eq!(
                parse_socks5_udp_datagram(&response).unwrap().payload,
                b"proxy"
            );
            let info = tracked_udp(&association.snapshot, 1).await.remove(0);
            if let Some(id) = &first_id {
                assert_eq!(&info.id, id);
            } else {
                first_id = Some(info.id.clone());
            }
            assert_eq!(info.chains, ["p1"]);
            assert_eq!(info.metadata.destination_port, "1");
        }
        let info = tracked_udp(&association.snapshot, 1).await.remove(0);
        assert_eq!((info.upload, info.download), (20, 20));
        association.snapshot.connections().close_all();
        while let Some(result) = jobs.join_next().await {
            result.unwrap();
        }
        tracked_udp(&association.snapshot, 0).await;
        let origin = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        exchange(
            &association,
            &client,
            &origin,
            Destination::Ip(origin.local_addr().unwrap().ip()),
            b"new",
        )
        .await;
        assert_ne!(
            tracked_udp(&association.snapshot, 1).await[0].id,
            first_id.unwrap()
        );
        association.finish().await;
    })
    .await
    .expect("one control close must release all four proxy sessions");
}

#[tokio::test]
async fn tracking_same_udp_source_shares_identity_and_delete_fans_out_to_both_associations() {
    let snapshot = Arc::new(
        RuntimeSnapshot::from_config(&parse_config_str("rules: ['MATCH,DIRECT']").unwrap())
            .unwrap(),
    );
    snapshot.initialize_dns(std::path::Path::new(".")).unwrap();
    let budget = Arc::new(Budget::new(2));
    let first =
        Association::open_snapshot(snapshot.clone(), budget.clone(), Ipv4Addr::LOCALHOST.into())
            .await;
    let second =
        Association::open_snapshot(snapshot.clone(), budget.clone(), Ipv4Addr::LOCALHOST.into())
            .await;
    let origin = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    exchange(
        &first,
        &client,
        &origin,
        Destination::Ip(origin.local_addr().unwrap().ip()),
        b"one",
    )
    .await;
    let initial = tracked_udp(&snapshot, 1).await.remove(0);
    exchange(
        &second,
        &client,
        &origin,
        Destination::Ip(origin.local_addr().unwrap().ip()),
        b"two",
    )
    .await;
    let shared = tracked_udp(&snapshot, 1).await.remove(0);
    assert_eq!(shared.id, initial.id);
    assert_eq!((shared.upload, shared.download), (6, 6));
    snapshot.connections().close(&initial.id);
    tracked_udp(&snapshot, 0).await;
    assert!(!first.task.as_ref().unwrap().is_finished());
    assert!(!second.task.as_ref().unwrap().is_finished());
    exchange(
        &first,
        &client,
        &origin,
        Destination::Ip(origin.local_addr().unwrap().ip()),
        b"new",
    )
    .await;
    assert_ne!(tracked_udp(&snapshot, 1).await[0].id, initial.id);
    first.finish().await;
    second.finish().await;
}

#[tokio::test]
async fn tracking_close_cancels_pending_dns_without_replaying_the_old_datagram() {
    tokio::time::timeout(WAIT, async {
        let nameserver = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let origin = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let target = origin.local_addr().unwrap();
        let association = Association::ready(&format!(
            "dns: {{enable: true, use-hosts: false, use-system-hosts: false, nameserver: ['{}']}}\nrules: ['MATCH,DIRECT']",
            nameserver.local_addr().unwrap()
        ), Arc::new(Budget::new(1))).await;
        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        exchange(&association, &client, &origin, Destination::Ip(target.ip()), b"first").await;
        let initial = tracked_udp(&association.snapshot, 1).await.remove(0);
        client.send_to(&packet(&Destination::Domain("pending.test".into()), target.port(), b"cancelled lookup"), association.endpoint).await.unwrap();
        receive(&nameserver).await;
        association.snapshot.connections().close(&initial.id);
        tracked_udp(&association.snapshot, 0).await;
        exchange(&association, &client, &origin, Destination::Ip(target.ip()), b"next").await;
        let next = tracked_udp(&association.snapshot, 1).await.remove(0);
        assert_ne!(next.id, initial.id);
        assert_eq!((next.upload, next.download), (4, 4));
        no_packet(&origin).await;
        association.finish().await;
    }).await.expect("DELETE must cancel DNS work owned by the current UDP source");
}

#[tokio::test]
async fn tracking_failed_first_packet_borrows_cancellation_without_becoming_a_source_owner() {
    for setup_failure in [false, true] {
        tokio::time::timeout(Duration::from_secs(5), async {
            let proxy = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let proxy_port = proxy.local_addr().unwrap().port();
            let destination = if setup_failure { "pending" } else { "REJECT" };
            let config = parse_config_str(&format!(
                "proxies: [{{name: pending, type: socks5, server: 127.0.0.1, port: {proxy_port}, udp: true}}]\nrules: ['DST-PORT,9,{destination}', 'MATCH,DIRECT']"
            )).unwrap();
            let snapshot = Arc::new(RuntimeSnapshot::from_config(&config).unwrap());
            snapshot.initialize_dns(std::path::Path::new(".")).unwrap();
            let budget = Arc::new(Budget::new(2));
            let first = Association::open_snapshot(snapshot.clone(), budget.clone(), Ipv4Addr::LOCALHOST.into()).await;
            let mut second = Association::open_snapshot(snapshot.clone(), budget.clone(), Ipv4Addr::LOCALHOST.into()).await;
            let origin = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            exchange(&first, &client, &origin, Destination::Ip(origin.local_addr().unwrap().ip()), b"live").await;
            let initial = tracked_udp(&snapshot, 1).await.remove(0);
            client.send_to(&packet(&Destination::Ip("127.0.0.1".parse().unwrap()), 9, b"not sent"), second.endpoint).await.unwrap();
            if setup_failure {
                let (mut control, _) = proxy.accept().await.unwrap();
                control.read_exact(&mut [0; 3]).await.unwrap();
                drop(control);
            }
            no_packet(&client).await;
            no_packet(&origin).await;
            let unchanged = tracked_udp(&snapshot, 1).await.remove(0);
            assert_eq!(unchanged.id, initial.id);
            assert_eq!((unchanged.upload, unchanged.download), (4, 4));
            first.finish().await;
            tracked_udp(&snapshot, 0).await;
            assert_eq!(budget.available_permits(), 1);
            assert!(!second.task.as_ref().unwrap().is_finished());
            second.control.as_mut().unwrap().write_all(b"still associated").await.unwrap();
            assert!(matches!(second.control.as_ref().unwrap().try_read(&mut [0]), Err(error) if error.kind() == io::ErrorKind::WouldBlock));
            second.finish().await;
            assert_eq!(budget.available_permits(), 2);
        }).await.expect("a failed first packet must not keep another association's tracker alive");
    }
}
