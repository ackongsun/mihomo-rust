use super::*;
use mihomo_config::parse_config_str;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Mutex;

const WAIT: Duration = Duration::from_secs(3);

fn snapshot(yaml: &str) -> Arc<RuntimeSnapshot> {
    let state = Arc::new(RuntimeSnapshot::from_config(&parse_config_str(yaml).unwrap()).unwrap());
    state.initialize_dns(std::path::Path::new(".")).unwrap();
    state
}

fn local_reply(_: SocketAddr) -> io::Result<UdpSocket> {
    let socket = std::net::UdpSocket::bind("127.0.0.1:0")?;
    socket.set_nonblocking(true)?;
    UdpSocket::from_std(socket)
}

fn datagram(source: SocketAddr, destination: SocketAddr, length: usize) -> TransparentDatagram {
    TransparentDatagram {
        length,
        source,
        destination,
    }
}

async fn receive(socket: &UdpSocket) -> (Vec<u8>, SocketAddr) {
    let mut bytes = vec![0; 65536];
    let (length, source) = tokio::time::timeout(WAIT, socket.recv_from(&mut bytes))
        .await
        .unwrap()
        .unwrap();
    bytes.truncate(length);
    (bytes, source)
}

async fn finished<B>(table: &mut FlowTable<B>)
where
    B: Fn(SocketAddr) -> io::Result<UdpSocket> + Clone + Send + Sync + 'static,
{
    for _ in 0..1000 {
        table.reap().unwrap();
        if table.flows.is_empty() {
            return;
        }
        tokio::task::yield_now().await;
    }
    panic!("transparent flows did not finish");
}

#[tokio::test]
async fn repeated_flow_uses_one_channel_and_preserves_every_payload() {
    let state = snapshot("rules: ['MATCH,DIRECT']");
    let budget = Arc::new(Semaphore::new(32));
    let origin = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let source = client.local_addr().unwrap();
    let destination = origin.local_addr().unwrap();
    let binds = Arc::new(Mutex::new(Vec::new()));
    let observed = binds.clone();
    let mut table = FlowTable::new(state.clone(), budget.clone(), move |original| {
        observed.lock().unwrap().push(original);
        local_reply(original)
    });
    let mut upstream_peer = None;
    for payload in [b"first".as_slice(), b"second\0\xff", b""] {
        assert!(table.dispatch(datagram(source, destination, payload.len()), payload));
        let (received, peer) = receive(&origin).await;
        assert_eq!(received, payload);
        if let Some(previous) = upstream_peer {
            assert_eq!(peer, previous);
        }
        upstream_peer = Some(peer);
        origin.send_to(payload, peer).await.unwrap();
        assert_eq!(receive(&client).await.0, payload);
    }
    assert_eq!(*binds.lock().unwrap(), vec![destination]);
    assert_eq!(table.flows.len(), 1);
    table.stop().await;
    assert_eq!(budget.available_permits(), 32);
    state.shutdown_resolver().await;
}

#[tokio::test]
async fn sources_and_original_destinations_are_separate_flow_keys() {
    let state = snapshot("rules: ['MATCH,DIRECT']");
    let budget = Arc::new(Semaphore::new(32));
    let first_origin = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let second_origin = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let first_client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let second_client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let mut table = FlowTable::new(state.clone(), budget, local_reply);
    let cases = [
        (&first_client, &first_origin, b"one".as_slice()),
        (&second_client, &first_origin, b"two".as_slice()),
        (&first_client, &second_origin, b"three".as_slice()),
    ];
    let mut peers = Vec::new();
    for (client, origin, payload) in cases {
        assert!(table.dispatch(
            datagram(
                client.local_addr().unwrap(),
                origin.local_addr().unwrap(),
                payload.len()
            ),
            payload
        ));
        let (received, peer) = receive(origin).await;
        assert_eq!(received, payload);
        peers.push(peer);
        origin.send_to(payload, peer).await.unwrap();
        assert_eq!(receive(client).await.0, payload);
    }
    assert_ne!(peers[0], peers[1]);
    assert_eq!(table.flows.len(), 3);
    table.stop().await;
    state.shutdown_resolver().await;
}

#[tokio::test]
async fn reject_unknown_fake_and_invalid_metadata_never_bind_reply_sockets() {
    for yaml in ["rules: ['MATCH,REJECT']", "dns: {enable: true, enhanced-mode: fake-ip, nameserver: ['127.0.0.1:9'], use-hosts: false, use-system-hosts: false}\nrules: ['MATCH,DIRECT']"] {
        let state = snapshot(yaml);
        let binds = Arc::new(AtomicUsize::new(0));
        let seen = binds.clone();
        let budget = Arc::new(Semaphore::new(32));
        let mut table = FlowTable::new(state.clone(), budget.clone(), move |target| {
            seen.fetch_add(1, Ordering::Relaxed);
            local_reply(target)
        });
        let source = "127.0.0.1:12345".parse().unwrap();
        let destination = "198.18.0.99:43210".parse().unwrap();
        assert!(table.dispatch(datagram(source, destination, 3), b"bad"));
        finished(&mut table).await;
        assert_eq!(binds.load(Ordering::Relaxed), 0);
        assert_eq!(budget.available_permits(), 32);
        for (source, destination, length) in [
            ("0.0.0.0:12345", "127.0.0.1:43210", 3),
            ("127.0.0.1:0", "127.0.0.1:43210", 3),
            ("127.0.0.1:12345", "0.0.0.0:43210", 3),
            ("127.0.0.1:12345", "224.0.0.1:43210", 3),
            ("127.0.0.1:12345", "127.0.0.1:0", 3),
            ("127.0.0.1:12345", "127.0.0.1:43210", 4),
        ] {
            assert!(!table.dispatch(datagram(source.parse().unwrap(), destination.parse().unwrap(), length), b"bad"));
        }
        assert!(table.flows.is_empty());
        table.stop().await;
        state.shutdown_resolver().await;
    }
}

#[tokio::test]
async fn shared_budget_and_full_inbox_drop_without_waiting_or_losing_live_flow() {
    let state = snapshot("rules: ['MATCH,DIRECT']");
    let budget = Arc::new(Semaphore::new(1));
    let socks_owner = budget.clone().acquire_owned().await.unwrap();
    let origin = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let metadata = datagram(
        client.local_addr().unwrap(),
        origin.local_addr().unwrap(),
        3,
    );
    let mut table = FlowTable::new(state.clone(), budget.clone(), local_reply);
    assert!(!table.dispatch(metadata, b"one"));
    drop(socks_owner);
    assert!(table.dispatch(metadata, b"one"));
    // The current-thread executor has not polled the worker: its single slot
    // is still occupied. Full admission is a drop, never an awaited send.
    assert!(!table.dispatch(metadata, b"two"));
    let (payload, peer) = receive(&origin).await;
    assert_eq!(payload, b"one");
    let other = datagram("127.0.0.1:12346".parse().unwrap(), metadata.destination, 3);
    assert!(!table.dispatch(other, b"new"));
    origin.send_to(b"ok", peer).await.unwrap();
    assert_eq!(receive(&client).await.0, b"ok");
    assert!(table.dispatch(metadata, b"end"));
    assert_eq!(receive(&origin).await.0, b"end");
    assert_eq!(table.flows.len(), 1);
    table.stop().await;
    assert_eq!(budget.available_permits(), 1);
    state.shutdown_resolver().await;
}

#[tokio::test]
async fn idle_and_cancellation_release_flows_inboxes_and_socket_ownership() {
    let state = snapshot("rules: ['MATCH,DIRECT']");
    let budget = Arc::new(Semaphore::new(32));
    let origin = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let mut table = FlowTable::new(state.clone(), budget.clone(), local_reply);
    let metadata = datagram(
        client.local_addr().unwrap(),
        origin.local_addr().unwrap(),
        3,
    );
    assert!(table.dispatch(metadata, b"one"));
    receive(&origin).await;
    tokio::time::pause();
    tokio::time::advance(Duration::from_secs(59)).await;
    table.reap().unwrap();
    assert_eq!(table.flows.len(), 1);
    tokio::time::advance(Duration::from_secs(2)).await;
    finished(&mut table).await;
    assert_eq!(budget.available_permits(), 32);
    assert!(table.dispatch(metadata, b"two"));
    table.stop().await;
    assert!(table.flows.is_empty());
    assert_eq!(budget.available_permits(), 32);
    state.shutdown_resolver().await;
}

#[tokio::test]
async fn reply_socket_failure_never_falls_back_to_an_unrelated_source() {
    let state = snapshot("rules: ['MATCH,DIRECT']");
    let budget = Arc::new(Semaphore::new(32));
    let origin = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let mut table = FlowTable::new(state.clone(), budget.clone(), |_| {
        Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "synthetic reply bind denied",
        ))
    });
    assert!(table.dispatch(
        datagram(
            client.local_addr().unwrap(),
            origin.local_addr().unwrap(),
            3
        ),
        b"one"
    ));
    assert_eq!(receive(&origin).await.0, b"one");
    finished(&mut table).await;
    assert_eq!(budget.available_permits(), 32);
    let mut byte = [0];
    assert!(
        matches!(client.try_recv(&mut byte), Err(error) if error.kind() == io::ErrorKind::WouldBlock)
    );
    table.stop().await;
    state.shutdown_resolver().await;
}

#[test]
fn self_listener_guard_blocks_local_loops_without_blocking_a_remote_same_port() {
    let local = vec!["192.0.2.7".parse().unwrap()];
    let wildcard = "0.0.0.0:43210".parse().unwrap();
    for destination in ["127.0.0.1:43210", "192.0.2.7:43210"] {
        assert!(self_target(wildcard, destination.parse().unwrap(), &local));
    }
    assert!(!self_target(
        wildcard,
        "192.0.2.8:43210".parse().unwrap(),
        &local
    ));
    assert!(!self_target(
        wildcard,
        "192.0.2.7:43211".parse().unwrap(),
        &local
    ));
    assert!(self_target(
        "127.0.0.1:43210".parse().unwrap(),
        "127.0.0.1:43210".parse().unwrap(),
        &local
    ));
    assert!(!self_target(
        "127.0.0.1:43210".parse().unwrap(),
        "192.0.2.7:43210".parse().unwrap(),
        &local
    ));
}

#[tokio::test]
async fn thirty_two_flows_recycle_bounded_packets_and_admit_again_after_shutdown() {
    let state = snapshot("rules: ['MATCH,DIRECT']");
    let budget = Arc::new(Semaphore::new(32));
    let origin = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let destination = origin.local_addr().unwrap();
    let mut clients = Vec::new();
    for _ in 0..33 {
        clients.push(UdpSocket::bind("127.0.0.1:0").await.unwrap());
    }
    let mut table = FlowTable::new(state.clone(), budget.clone(), local_reply);
    for round in 0..4_u8 {
        for (index, client) in clients[..32].iter().enumerate() {
            let payload = [round, index as u8];
            assert!(table.dispatch(
                datagram(client.local_addr().unwrap(), destination, 2),
                &payload
            ));
        }
        assert!(!table.dispatch(
            datagram(clients[32].local_addr().unwrap(), destination, 2),
            b"no"
        ));
        let mut seen = std::collections::HashSet::new();
        for _ in 0..32 {
            let (payload, _) = receive(&origin).await;
            assert_eq!(payload[0], round);
            assert!(seen.insert(payload[1]));
        }
        assert_eq!(seen.len(), 32);
        assert_eq!(table.flows.len(), 32);
        assert_eq!(table.packet_budget.available_permits(), 32);
    }
    table.stop().await;
    assert_eq!(budget.available_permits(), 32);
    assert_eq!(table.packet_budget.available_permits(), MAX_PACKET_BUFFERS);
    assert!(table.dispatch(
        datagram(clients[32].local_addr().unwrap(), destination, 2),
        b"ok"
    ));
    assert_eq!(receive(&origin).await.0, b"ok");
    table.stop().await;
    state.shutdown_resolver().await;
}

#[tokio::test]
async fn fake_domains_same_real_peer_keep_original_reply_sources_when_replies_are_delayed() {
    use hickory_resolver::proto::op::Message;
    use hickory_resolver::proto::rr::{RData, Record};
    let dns = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let nameserver = dns.local_addr().unwrap();
    let dns_task = tokio::spawn(async move {
        let mut bytes = vec![0; 2048];
        loop {
            let (length, peer) = dns.recv_from(&mut bytes).await.unwrap();
            let request = Message::from_vec(&bytes[..length]).unwrap();
            let mut response = Message::response(request.id, request.op_code);
            response.queries = request.queries.clone();
            response.metadata.recursion_available = true;
            response.add_answer(Record::from_rdata(
                request.queries[0].name().clone(),
                1,
                RData::A(std::net::Ipv4Addr::LOCALHOST.into()),
            ));
            dns.send_to(&response.to_vec().unwrap(), peer)
                .await
                .unwrap();
        }
    });
    let state = snapshot(&format!("dns: {{enable: true, enhanced-mode: fake-ip, use-hosts: false, use-system-hosts: false, nameserver: ['{nameserver}']}}\nrules: ['DOMAIN,first.test,DIRECT', 'DOMAIN,second.test,DIRECT', 'MATCH,REJECT']"));
    let pool = state.dns_runtime().unwrap().unwrap().pool().unwrap();
    let first = pool.allocate("first.test").unwrap();
    let second = pool.allocate("second.test").unwrap();
    let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let source = client.local_addr().unwrap();
    let origin = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let port = origin.local_addr().unwrap().port();
    let original_first = SocketAddr::new(first.into(), port);
    let original_second = SocketAddr::new(second.into(), port);
    let bindings = Arc::new(Mutex::new(HashMap::new()));
    let observed = bindings.clone();
    let mut table = FlowTable::new(
        state.clone(),
        Arc::new(Semaphore::new(32)),
        move |original| {
            let socket = local_reply(original)?;
            observed
                .lock()
                .unwrap()
                .insert(original, socket.local_addr()?);
            Ok(socket)
        },
    );
    assert!(table.dispatch(datagram(source, original_first, 3), b"one"));
    let (payload, first_peer) = receive(&origin).await;
    assert_eq!(payload, b"one");
    assert!(table.dispatch(datagram(source, original_second, 3), b"two"));
    let (payload, second_peer) = receive(&origin).await;
    assert_eq!(payload, b"two");
    assert_ne!(first_peer, second_peer);
    origin.send_to(b"first-reply", first_peer).await.unwrap();
    origin.send_to(b"second-reply", second_peer).await.unwrap();
    let mut seen = std::collections::HashSet::new();
    for _ in 0..2 {
        let (bytes, source) = receive(&client).await;
        let original = match bytes.as_slice() {
            b"first-reply" => original_first,
            b"second-reply" => original_second,
            _ => panic!("unexpected transparent reply"),
        };
        assert_eq!(source, bindings.lock().unwrap()[&original]);
        assert!(seen.insert(original));
    }
    table.stop().await;
    state.shutdown_resolver().await;
    dns_task.abort();
    let _ = dns_task.await;
}

#[tokio::test]
async fn socks_channel_checks_source_envelope_and_closes_control_on_cancellation() {
    use mihomo_protocol::{
        encode_socks5_reply, encode_socks5_udp_header, parse_socks5_udp_datagram,
    };
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let proxy_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_port = proxy_listener.local_addr().unwrap().port();
    let proxy_udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let bound = proxy_udp.local_addr().unwrap();
    let handshake = tokio::spawn(async move {
        let (mut control, _) = proxy_listener.accept().await.unwrap();
        let mut greeting = [0; 3];
        control.read_exact(&mut greeting).await.unwrap();
        assert_eq!(greeting, [5, 1, 0]);
        control.write_all(&[5, 0]).await.unwrap();
        let mut request = [0; 10];
        control.read_exact(&mut request).await.unwrap();
        assert_eq!(&request[..4], &[5, 3, 0, 1]);
        let response = encode_socks5_reply(0, &Destination::Ip(bound.ip()), bound.port()).unwrap();
        control.write_all(response.as_bytes()).await.unwrap();
        control
    });
    let state = snapshot(&format!("proxies: [{{name: local, type: socks5, server: 127.0.0.1, port: {proxy_port}, udp: true}}]\nrules: ['MATCH,local']"));
    let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let origin_guard = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let target = origin_guard.local_addr().unwrap();
    let budget = Arc::new(Semaphore::new(32));
    let mut table = FlowTable::new(state.clone(), budget.clone(), local_reply);
    assert!(table.dispatch(
        datagram(client.local_addr().unwrap(), target, 7),
        b"payload"
    ));
    let (bytes, peer) = receive(&proxy_udp).await;
    let packet = parse_socks5_udp_datagram(&bytes).unwrap();
    assert_eq!(packet.address.port, target.port());
    assert_eq!(packet.payload, b"payload");
    let mut wrong =
        encode_socks5_udp_header(&Destination::Ip(target.ip()), target.port().wrapping_add(1))
            .unwrap()
            .as_bytes()
            .to_vec();
    wrong.extend_from_slice(b"unauthorized");
    proxy_udp.send_to(&wrong, peer).await.unwrap();
    proxy_udp.send_to(&bytes, peer).await.unwrap();
    assert_eq!(receive(&client).await.0, b"payload");
    let mut control = handshake.await.unwrap();
    table.stop().await;
    let mut byte = [0];
    assert_eq!(
        tokio::time::timeout(WAIT, control.read(&mut byte))
            .await
            .unwrap()
            .unwrap(),
        0
    );
    assert_eq!(budget.available_permits(), 32);
    assert!(
        matches!(origin_guard.try_recv(&mut byte), Err(error) if error.kind() == io::ErrorKind::WouldBlock)
    );
    state.shutdown_resolver().await;
}

#[tokio::test]
async fn authenticated_shadowsocks_replies_require_the_exact_sent_target() {
    use mihomo_shadowsocks::{SsConfig, SsContext};
    for cipher in ["aes-128-gcm", "aes-256-gcm", "chacha20-ietf-poly1305"] {
        let proxy = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let proxy_address = proxy.local_addr().unwrap();
        let state = snapshot(&format!("proxies: [{{name: local, type: ss, server: 127.0.0.1, port: {}, cipher: {cipher}, password: synthetic-transparent-only, udp: true}}]\nrules: ['MATCH,local']", proxy_address.port()));
        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let origin_guard = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let target = origin_guard.local_addr().unwrap();
        let mut table = FlowTable::new(state.clone(), Arc::new(Semaphore::new(32)), local_reply);
        assert!(table.dispatch(
            datagram(client.local_addr().unwrap(), target, 7),
            b"payload"
        ));
        let (mut bytes, peer) = receive(&proxy).await;
        let config = SsConfig::new(
            &Destination::Ip(proxy_address.ip()),
            proxy_address.port(),
            cipher,
            "synthetic-transparent-only",
        )
        .unwrap();
        let context = SsContext::new();
        let (decoded, payload) = context.decode_udp(&config, &mut bytes).unwrap();
        assert_eq!(decoded, target);
        assert_eq!(&bytes[payload], b"payload");
        let mut reply = vec![0; DATAGRAM_CAPACITY];
        reply[..5].copy_from_slice(b"wrong");
        let wrong = SocketAddr::new(target.ip(), target.port().wrapping_add(1));
        let length = context
            .encode_udp(&config, wrong, &mut reply, 0, 5)
            .unwrap();
        proxy.send_to(&reply[..length], peer).await.unwrap();
        reply[..5].copy_from_slice(b"valid");
        let length = context
            .encode_udp(&config, target, &mut reply, 0, 5)
            .unwrap();
        let mut unauthenticated = reply[..length].to_vec();
        unauthenticated[length - 1] ^= 1;
        proxy.send_to(&unauthenticated, peer).await.unwrap();
        proxy.send_to(&reply[..length], peer).await.unwrap();
        assert_eq!(receive(&client).await.0, b"valid");
        let mut byte = [0];
        assert!(
            matches!(origin_guard.try_recv(&mut byte), Err(error) if error.kind() == io::ErrorKind::WouldBlock)
        );
        table.stop().await;
        state.shutdown_resolver().await;
    }
}

#[tokio::test]
async fn cancellation_during_proxy_setup_releases_the_owned_job_and_packet_buffer() {
    use tokio::io::AsyncReadExt;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let state = snapshot(&format!("proxies: [{{name: local, type: socks5, server: 127.0.0.1, port: {port}, udp: true}}]\nrules: ['MATCH,local']"));
    let budget = Arc::new(Semaphore::new(32));
    let binds = Arc::new(AtomicUsize::new(0));
    let seen = binds.clone();
    let mut table = FlowTable::new(state.clone(), budget.clone(), move |target| {
        seen.fetch_add(1, Ordering::Relaxed);
        local_reply(target)
    });
    let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let origin_guard = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    assert!(table.dispatch(
        datagram(
            client.local_addr().unwrap(),
            origin_guard.local_addr().unwrap(),
            3
        ),
        b"one"
    ));
    let (mut control, _) = tokio::time::timeout(WAIT, listener.accept())
        .await
        .unwrap()
        .unwrap();
    let mut greeting = [0; 3];
    tokio::time::timeout(WAIT, control.read_exact(&mut greeting))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(greeting, [5, 1, 0]);
    table.stop().await;
    let mut byte = [0];
    assert_eq!(
        tokio::time::timeout(WAIT, control.read(&mut byte))
            .await
            .unwrap()
            .unwrap(),
        0
    );
    assert_eq!(binds.load(Ordering::Relaxed), 0);
    assert_eq!(budget.available_permits(), 32);
    assert_eq!(table.packet_budget.available_permits(), MAX_PACKET_BUFFERS);
    state.shutdown_resolver().await;
}
