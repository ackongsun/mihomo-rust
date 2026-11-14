use super::*;
use mihomo_config::parse_config_str;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Mutex;
use tokio::net::UdpSocket;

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

async fn receive(socket: &UdpSocket) -> (Vec<u8>, SocketAddr) {
    let mut bytes = vec![0; 65536];
    let (length, source) = tokio::time::timeout(WAIT, socket.recv_from(&mut bytes))
        .await
        .unwrap()
        .unwrap();
    bytes.truncate(length);
    (bytes, source)
}

async fn finished<B, S>(table: &mut FlowTable<B>)
where
    B: Fn(SocketAddr) -> io::Result<S> + Clone + Send + Sync + 'static,
    S: ReplySink + Send + 'static,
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
    let budget = Arc::new(Budget::new(32));
    let origin = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let source = client.local_addr().unwrap();
    let destination = origin.local_addr().unwrap();
    let binds = Arc::new(Mutex::new(Vec::new()));
    let observed = binds.clone();
    let mut table = FlowTable::new(state.clone(), budget.clone(), None, move |original| {
        observed.lock().unwrap().push(original);
        local_reply(original)
    });
    let mut upstream_peer = None;
    for payload in [b"first".as_slice(), b"second\0\xff", b""] {
        assert!(table.dispatch(source, destination, payload));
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
    let budget = Arc::new(Budget::new(32));
    let first_origin = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let second_origin = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let first_client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let second_client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let mut table = FlowTable::new(state.clone(), budget, None, local_reply);
    let cases = [
        (&first_client, &first_origin, b"one".as_slice()),
        (&second_client, &first_origin, b"two".as_slice()),
        (&first_client, &second_origin, b"three".as_slice()),
    ];
    let mut peers = Vec::new();
    for (client, origin, payload) in cases {
        assert!(table.dispatch(
            client.local_addr().unwrap(),
            origin.local_addr().unwrap(),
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
    for yaml in [
        "rules: ['MATCH,REJECT']",
        "dns: {enable: true, enhanced-mode: fake-ip, nameserver: ['127.0.0.1:9'], use-hosts: false, use-system-hosts: false}\nrules: ['MATCH,DIRECT']",
    ] {
        let state = snapshot(yaml);
        let binds = Arc::new(AtomicUsize::new(0));
        let seen = binds.clone();
        let budget = Arc::new(Budget::new(32));
        let mut table = FlowTable::new(state.clone(), budget.clone(), None, move |target| {
            seen.fetch_add(1, Ordering::Relaxed);
            local_reply(target)
        });
        let source = "127.0.0.1:12345".parse().unwrap();
        let destination = "198.18.0.99:43210".parse().unwrap();
        assert!(table.dispatch(source, destination, b"bad"));
        finished(&mut table).await;
        assert!(state.connections().snapshot().connections.is_empty());
        assert_eq!(state.connections().snapshot().upload_total, 0);
        assert_eq!(binds.load(Ordering::Relaxed), 0);
        assert_eq!(budget.available_permits(), 32);
        for (source, destination) in [
            ("0.0.0.0:12345", "127.0.0.1:43210"),
            ("127.0.0.1:0", "127.0.0.1:43210"),
            ("127.0.0.1:12345", "0.0.0.0:43210"),
            ("127.0.0.1:12345", "224.0.0.1:43210"),
            ("127.0.0.1:12345", "127.0.0.1:0"),
            ("[::ffff:0.0.0.0]:12345", "127.0.0.1:43210"),
            ("[::ffff:224.0.0.1]:12345", "127.0.0.1:43210"),
            ("[::ffff:255.255.255.255]:12345", "127.0.0.1:43210"),
            ("127.0.0.1:12345", "[::ffff:0.0.0.0]:43210"),
            ("127.0.0.1:12345", "[::ffff:224.0.0.1]:43210"),
            ("127.0.0.1:12345", "[::ffff:255.255.255.255]:43210"),
        ] {
            assert!(!table.dispatch(
                source.parse().unwrap(),
                destination.parse().unwrap(),
                b"bad"
            ));
        }
        assert!(!table.dispatch(source, destination, &vec![0; DATAGRAM_CAPACITY]));
        assert!(table.flows.is_empty());
        table.stop().await;
        state.shutdown_resolver().await;
    }
}

#[tokio::test]
async fn shared_budget_and_full_inbox_drop_without_waiting_or_losing_live_flow() {
    let state = snapshot("rules: ['MATCH,DIRECT']");
    let budget = Arc::new(Budget::new(1));
    let socks_owner = budget.clone().acquire_owned().await.unwrap();
    let origin = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let metadata = (client.local_addr().unwrap(), origin.local_addr().unwrap());
    let mut table = FlowTable::new(state.clone(), budget.clone(), None, local_reply);
    assert!(!table.dispatch(metadata.0, metadata.1, b"one"));
    drop(socks_owner);
    assert!(table.dispatch(metadata.0, metadata.1, b"one"));
    // The current-thread executor has not polled the worker: its single slot
    // is still occupied. Full admission is a drop, never an awaited send.
    assert!(!table.dispatch(metadata.0, metadata.1, b"two"));
    let (payload, peer) = receive(&origin).await;
    assert_eq!(payload, b"one");
    let other = ("127.0.0.1:12346".parse().unwrap(), metadata.1);
    assert!(!table.dispatch(other.0, other.1, b"new"));
    origin.send_to(b"ok", peer).await.unwrap();
    assert_eq!(receive(&client).await.0, b"ok");
    assert!(table.dispatch(metadata.0, metadata.1, b"end"));
    assert_eq!(receive(&origin).await.0, b"end");
    assert_eq!(table.flows.len(), 1);
    table.stop().await;
    assert_eq!(budget.available_permits(), 1);
    state.shutdown_resolver().await;
}

#[tokio::test]
async fn resizing_shared_flow_budget_preserves_live_udp_and_controls_only_new_flows() {
    let state = snapshot("rules: ['MATCH,DIRECT']");
    let budget = Arc::new(Budget::new(2));
    let origin = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let first = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let second = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let third = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let destination = origin.local_addr().unwrap();
    let mut table = FlowTable::new(state.clone(), budget.clone(), None, local_reply);
    for client in [&first, &second] {
        assert!(table.dispatch(client.local_addr().unwrap(), destination, b"before"));
        let (payload, peer) = receive(&origin).await;
        assert_eq!(payload, b"before");
        origin.send_to(b"before-reply", peer).await.unwrap();
        assert_eq!(receive(client).await.0, b"before-reply");
    }
    budget.set_limit(1);
    assert_eq!(budget.in_use(), 2);
    assert_eq!(budget.available_permits(), 0);
    for client in [&first, &second] {
        assert!(table.dispatch(client.local_addr().unwrap(), destination, b"retained"));
        let (payload, peer) = receive(&origin).await;
        assert_eq!(payload, b"retained");
        origin.send_to(b"retained-reply", peer).await.unwrap();
        assert_eq!(receive(client).await.0, b"retained-reply");
    }
    assert!(!table.dispatch(third.local_addr().unwrap(), destination, b"rejected"));
    assert_eq!(table.flows.len(), 2);
    budget.set_limit(3);
    assert!(table.dispatch(third.local_addr().unwrap(), destination, b"expanded"));
    assert_eq!(receive(&origin).await.0, b"expanded");
    assert_eq!(budget.in_use(), 3);
    assert_eq!(table.flows.len(), 3);
    table.stop().await;
    assert_eq!(budget.available_permits(), 3);
    state.shutdown_resolver().await;
}

#[tokio::test]
async fn idle_and_cancellation_release_flows_inboxes_and_socket_ownership() {
    let state = snapshot("rules: ['MATCH,DIRECT']");
    let budget = Arc::new(Budget::new(32));
    let origin = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let mut table = FlowTable::new(state.clone(), budget.clone(), None, local_reply);
    let metadata = (client.local_addr().unwrap(), origin.local_addr().unwrap());
    assert!(table.dispatch(metadata.0, metadata.1, b"one"));
    receive(&origin).await;
    tokio::time::pause();
    tokio::time::advance(Duration::from_secs(59)).await;
    table.reap().unwrap();
    assert_eq!(table.flows.len(), 1);
    tokio::time::advance(Duration::from_secs(2)).await;
    finished(&mut table).await;
    assert_eq!(budget.available_permits(), 32);
    assert!(table.dispatch(metadata.0, metadata.1, b"two"));
    table.stop().await;
    assert!(table.flows.is_empty());
    assert_eq!(budget.available_permits(), 32);
    state.shutdown_resolver().await;
}

#[tokio::test]
async fn reply_socket_failure_never_falls_back_to_an_unrelated_source() {
    let state = snapshot("rules: ['MATCH,DIRECT']");
    let budget = Arc::new(Budget::new(32));
    let origin = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let mut table = FlowTable::new(state.clone(), budget.clone(), None, |_| {
        Err::<UdpSocket, _>(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "synthetic reply bind denied",
        ))
    });
    assert!(table.dispatch(
        client.local_addr().unwrap(),
        origin.local_addr().unwrap(),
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

#[tokio::test]
async fn sixty_four_flows_recycle_bounded_packets_and_admit_again_after_shutdown() {
    let state = snapshot("rules: ['MATCH,DIRECT']");
    let budget = Arc::new(Budget::new(64));
    let origin = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let destination = origin.local_addr().unwrap();
    let mut clients = Vec::new();
    for _ in 0..65 {
        clients.push(UdpSocket::bind("127.0.0.1:0").await.unwrap());
    }
    let mut table = FlowTable::new(state.clone(), budget.clone(), None, local_reply);
    for round in 0..4_u8 {
        for (index, client) in clients[..64].iter().enumerate() {
            let payload = [round, index as u8];
            assert!(table.dispatch(client.local_addr().unwrap(), destination, &payload));
        }
        assert!(!table.dispatch(clients[64].local_addr().unwrap(), destination, b"no"));
        let mut seen = std::collections::HashSet::new();
        for _ in 0..64 {
            let (payload, _) = receive(&origin).await;
            assert_eq!(payload[0], round);
            assert!(seen.insert(payload[1]));
        }
        assert_eq!(seen.len(), 64);
        assert_eq!(table.flows.len(), 64);
        assert_eq!(table.packet_budget.available_permits(), 0);
    }
    table.stop().await;
    assert_eq!(budget.available_permits(), 64);
    assert_eq!(table.packet_budget.available_permits(), MAX_PACKET_BUFFERS);
    assert!(table.dispatch(clients[64].local_addr().unwrap(), destination, b"ok"));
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
    let state = snapshot(&format!(
        "dns: {{enable: true, enhanced-mode: fake-ip, use-hosts: false, use-system-hosts: false, nameserver: ['{nameserver}']}}\nrules: ['DOMAIN,first.test,DIRECT', 'DOMAIN,second.test,DIRECT', 'MATCH,REJECT']"
    ));
    let pool = state.dns_runtime().unwrap().unwrap().pool().unwrap();
    let first = pool.allocate("first.test").unwrap();
    let second = pool.allocate("second.test").unwrap();
    let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let source = client.local_addr().unwrap();
    let origin = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let port = origin.local_addr().unwrap().port();
    let original_first = SocketAddr::new(first.into(), port);
    let original_second = SocketAddr::new(second.into(), port);
    let (sender, mut replies) = mpsc::channel(2);
    let live = Arc::new(AtomicUsize::new(0));
    let observed = live.clone();
    let mut table = FlowTable::new(
        state.clone(),
        Arc::new(Budget::new(32)),
        None,
        move |original| {
            assert!([original_first, original_second].contains(&original));
            observed.fetch_add(1, Ordering::Relaxed);
            Ok(MemoryReply {
                sender: sender.clone(),
                live: observed.clone(),
                attempts: Arc::new(AtomicUsize::new(0)),
                attempting: Arc::new(tokio::sync::Notify::new()),
            })
        },
    );
    assert!(table.dispatch(source, original_first, b"one"));
    let (payload, first_peer) = receive(&origin).await;
    assert_eq!(payload, b"one");
    assert!(table.dispatch(source, original_second, b"two"));
    let (payload, second_peer) = receive(&origin).await;
    assert_eq!(payload, b"two");
    assert_ne!(first_peer, second_peer);
    origin.send_to(b"first-reply", first_peer).await.unwrap();
    origin.send_to(b"second-reply", second_peer).await.unwrap();
    let mut seen = std::collections::HashSet::new();
    for _ in 0..2 {
        let (reply_source, reply_destination, bytes) = tokio::time::timeout(WAIT, replies.recv())
            .await
            .unwrap()
            .unwrap();
        let original = match bytes.as_slice() {
            b"first-reply" => original_first,
            b"second-reply" => original_second,
            _ => panic!("unexpected transparent reply"),
        };
        assert_eq!(reply_source, original);
        assert_eq!(reply_destination, source);
        assert!(seen.insert(original));
    }
    table.stop().await;
    assert_eq!(live.load(Ordering::Relaxed), 0);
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
    let state = snapshot(&format!(
        "proxies: [{{name: local, type: socks5, server: 127.0.0.1, port: {proxy_port}, udp: true}}]\nrules: ['MATCH,local']"
    ));
    let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let origin_guard = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let target = origin_guard.local_addr().unwrap();
    let budget = Arc::new(Budget::new(32));
    let mut table = FlowTable::new(state.clone(), budget.clone(), None, local_reply);
    assert!(table.dispatch(client.local_addr().unwrap(), target, b"payload"));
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
        let state = snapshot(&format!(
            "proxies: [{{name: local, type: ss, server: 127.0.0.1, port: {}, cipher: {cipher}, password: synthetic-transparent-only, udp: true}}]\nrules: ['MATCH,local']",
            proxy_address.port()
        ));
        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let origin_guard = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let target = origin_guard.local_addr().unwrap();
        let mut table = FlowTable::new(state.clone(), Arc::new(Budget::new(32)), None, local_reply);
        assert!(table.dispatch(client.local_addr().unwrap(), target, b"payload"));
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
    let state = snapshot(&format!(
        "proxies: [{{name: local, type: socks5, server: 127.0.0.1, port: {port}, udp: true}}]\nrules: ['MATCH,local']"
    ));
    let budget = Arc::new(Budget::new(32));
    let binds = Arc::new(AtomicUsize::new(0));
    let seen = binds.clone();
    let mut table = FlowTable::new(state.clone(), budget.clone(), None, move |target| {
        seen.fetch_add(1, Ordering::Relaxed);
        local_reply(target)
    });
    let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let origin_guard = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    assert!(table.dispatch(
        client.local_addr().unwrap(),
        origin_guard.local_addr().unwrap(),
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

impl ReplySink for UdpSocket {
    async fn send(
        &mut self,
        _source: SocketAddr,
        destination: SocketAddr,
        payload: &[u8],
    ) -> io::Result<()> {
        if self.send_to(payload, destination).await? != payload.len() {
            return Err(io::ErrorKind::WriteZero.into());
        }
        Ok(())
    }
}

struct MemoryReply {
    sender: mpsc::Sender<(SocketAddr, SocketAddr, Vec<u8>)>,
    live: Arc<AtomicUsize>,
    attempts: Arc<AtomicUsize>,
    attempting: Arc<tokio::sync::Notify>,
}

impl Drop for MemoryReply {
    fn drop(&mut self) {
        self.live.fetch_sub(1, Ordering::Relaxed);
    }
}

impl ReplySink for MemoryReply {
    async fn send(
        &mut self,
        source: SocketAddr,
        destination: SocketAddr,
        payload: &[u8],
    ) -> io::Result<()> {
        self.attempts.fetch_add(1, Ordering::Relaxed);
        self.attempting.notify_one();
        self.sender
            .send((source, destination, payload.to_vec()))
            .await
            .map_err(|_| io::ErrorKind::BrokenPipe.into())
    }
}

#[tokio::test]
async fn memory_sink_preserves_original_tuple_and_cancellation_releases_backpressure() {
    let state = snapshot("rules: ['SRC-IP-CIDR,192.0.2.0/24,DIRECT', 'MATCH,REJECT']");
    let origin = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let destination = origin.local_addr().unwrap();
    let source = "192.0.2.7:32123".parse().unwrap();
    let budget = Arc::new(Budget::new(1));
    let live = Arc::new(AtomicUsize::new(0));
    let observed = live.clone();
    let attempts = Arc::new(AtomicUsize::new(0));
    let attempting = Arc::new(tokio::sync::Notify::new());
    let seen_attempts = attempts.clone();
    let seen_attempting = attempting.clone();
    let (sender, mut replies) = mpsc::channel(1);
    let mut table = FlowTable::new(state.clone(), budget.clone(), None, move |original| {
        assert_eq!(original, destination);
        observed.fetch_add(1, Ordering::Relaxed);
        Ok(MemoryReply {
            sender: sender.clone(),
            live: observed.clone(),
            attempts: seen_attempts.clone(),
            attempting: seen_attempting.clone(),
        })
    });
    assert!(table.dispatch(source, destination, b"first"));
    let (_, peer) = receive(&origin).await;
    origin.send_to(b"first-reply", peer).await.unwrap();
    let reply = tokio::time::timeout(WAIT, replies.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(reply, (destination, source, b"first-reply".to_vec()));
    // Fill the finite output queue, then hold the flow in its second send.
    origin.send_to(b"queued", peer).await.unwrap();
    origin.send_to(b"blocked", peer).await.unwrap();
    tokio::time::timeout(WAIT, async {
        while attempts.load(Ordering::Relaxed) < 3 {
            attempting.notified().await;
        }
    })
    .await
    .unwrap();
    assert_eq!(live.load(Ordering::Relaxed), 1);
    table.stop().await;
    assert_eq!(live.load(Ordering::Relaxed), 0);
    assert_eq!(budget.available_permits(), 1);
    assert_eq!(table.packet_budget.available_permits(), MAX_PACKET_BUFFERS);
    assert!(table.jobs.is_empty());
    state.shutdown_resolver().await;
}

#[tokio::test]
async fn exhausted_packet_budget_does_not_admit_an_empty_flow() {
    let state = snapshot("rules: ['MATCH,DIRECT']");
    let budget = Arc::new(Budget::new(64));
    let mut table = FlowTable::new(state.clone(), budget.clone(), None, local_reply);
    let held = table
        .packet_budget
        .clone()
        .acquire_many_owned(64)
        .await
        .unwrap();
    assert!(!table.dispatch(
        "127.0.0.1:12345".parse().unwrap(),
        "127.0.0.1:12346".parse().unwrap(),
        b"drop"
    ));
    assert!(table.flows.is_empty());
    assert!(table.jobs.is_empty());
    assert_eq!(budget.available_permits(), 64);
    drop(held);
    table.stop().await;
    state.shutdown_resolver().await;
}

#[tokio::test]
async fn continuous_one_way_flow_reopens_channel_without_replaying_payloads() {
    let state = snapshot("rules: ['MATCH,DIRECT']");
    let budget = Arc::new(Budget::new(64));
    let origin = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let source = client.local_addr().unwrap();
    let destination = origin.local_addr().unwrap();
    let mut table = FlowTable::new(state.clone(), budget.clone(), None, local_reply);
    assert!(table.dispatch(source, destination, b"first"));
    let (bytes, first) = receive(&origin).await;
    assert_eq!(bytes, b"first");
    for payload in [b"second".as_slice(), b"third"] {
        tokio::time::pause();
        tokio::time::advance(Duration::from_secs(31)).await;
        tokio::time::resume();
        assert!(table.dispatch(source, destination, payload));
        let (bytes, peer) = receive(&origin).await;
        assert_eq!(bytes, payload);
        if payload == b"second" {
            assert_eq!(peer, first);
        } else {
            assert_ne!(
                peer, first,
                "one-way sends must not retain a channel forever"
            );
            origin.send_to(b"recovered", peer).await.unwrap();
            assert_eq!(receive(&client).await.0, b"recovered");
        }
    }
    assert_eq!(table.flows.len(), 1);
    assert!(
        matches!(origin.try_recv(&mut [0; 32]), Err(error) if error.kind() == io::ErrorKind::WouldBlock)
    );
    table.stop().await;
    assert_eq!(budget.available_permits(), 64);
    state.shutdown_resolver().await;
}

#[tokio::test]
async fn authorized_downstream_activity_keeps_a_live_channel_past_its_open_age() {
    let state = snapshot("rules: ['MATCH,DIRECT']");
    let origin = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let source = client.local_addr().unwrap();
    let destination = origin.local_addr().unwrap();
    let mut table = FlowTable::new(state.clone(), Arc::new(Budget::new(64)), None, local_reply);
    assert!(table.dispatch(source, destination, b"initial"));
    let (_, first) = receive(&origin).await;
    for _ in 0..2 {
        tokio::time::pause();
        tokio::time::advance(Duration::from_secs(50)).await;
        tokio::time::resume();
        origin.send_to(b"alive", first).await.unwrap();
        assert_eq!(receive(&client).await.0, b"alive");
    }
    assert!(table.dispatch(source, destination, b"continued"));
    let (bytes, peer) = receive(&origin).await;
    assert_eq!(bytes, b"continued");
    assert_eq!(
        peer, first,
        "authorized replies should preserve the healthy channel"
    );
    table.stop().await;
    state.shutdown_resolver().await;
}

#[tokio::test]
async fn refused_udp_proxy_setup_requests_automatic_group_recheck() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    drop(listener);
    let state = snapshot(&format!(
        "proxies: [{{name: local, type: socks5, server: 127.0.0.1, port: {port}, udp: true}}]\nproxy-groups: [{{name: auto, type: url-test, proxies: [local]}}]\nrules: ['MATCH,auto']"
    ));
    let mut table = FlowTable::new(state.clone(), Arc::new(Budget::new(64)), None, local_reply);
    assert!(table.dispatch(
        "127.0.0.1:12345".parse().unwrap(),
        "127.0.0.1:12346".parse().unwrap(),
        b"one"
    ));
    finished(&mut table).await;
    assert_eq!(state.take_group_probe_requests(), ["auto"]);
    table.stop().await;
    state.shutdown_resolver().await;
}

#[tokio::test]
async fn flow_table_uses_listener_port_and_tun_keeps_unknown_inbound_port() {
    for transparent in [true, false] {
        let origin = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let target = origin.local_addr().unwrap();
        let listener_port = if target.port() == u16::MAX {
            1
        } else {
            target.port() + 1
        };
        let inbound_port = transparent.then_some(listener_port);
        let state = snapshot(&format!("rules: ['NETWORK,TCP,REJECT', 'IN-PORT,{},REJECT', 'IN-PORT,{},DIRECT', 'MATCH,REJECT']", target.port(), inbound_port.unwrap_or(0)));
        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut table = FlowTable::new(
            state.clone(),
            Arc::new(Budget::new(1)),
            inbound_port,
            local_reply,
        );
        assert!(table.dispatch(client.local_addr().unwrap(), target, b"metadata"));
        let (body, _) = receive(&origin).await;
        assert_eq!(body, b"metadata");
        table.stop().await;
        state.shutdown_resolver().await;
    }
}

async fn tracked_udp_connections(
    state: &RuntimeSnapshot,
    expected: usize,
) -> mihomo_core::ConnectionSnapshot {
    tokio::time::timeout(WAIT, async {
        loop {
            let view = state.connections().snapshot();
            if view.connections.len() == expected {
                return view;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("UDP connection registry did not reach the expected owner count")
}

#[tokio::test]
async fn tracked_udp_sources_share_targets_counts_first_metadata_and_empty_datagrams() {
    let first = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let second = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let first_target = first.local_addr().unwrap();
    let second_target = second.local_addr().unwrap();
    let state = snapshot(&format!(
        "proxies: [{{name: alternate, type: direct}}]\nrules: ['DST-PORT,{},alternate', 'MATCH,DIRECT']",
        second_target.port()
    ));
    let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let other = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let source = client.local_addr().unwrap();
    let budget = Arc::new(Budget::new(8));
    let listener: SocketAddr = "0.0.0.0:43210".parse().unwrap();
    let mut context = mihomo_core::ConnectionContext::new("TProxy", Some(listener));
    context.inbound_name = "DEFAULT-TPROXY".into();
    let mut table = FlowTable::with_context(state.clone(), budget.clone(), context, local_reply);
    assert!(state.connections().snapshot().connections.is_empty());
    for (from, origin, payload) in [
        (&client, &first, b"".as_slice()),
        (&client, &first, b"one".as_slice()),
        (&client, &second, b"two".as_slice()),
        (&other, &second, b"other".as_slice()),
    ] {
        assert!(table.dispatch(
            from.local_addr().unwrap(),
            origin.local_addr().unwrap(),
            payload
        ));
        let (bytes, peer) = receive(origin).await;
        assert_eq!(bytes, payload);
        origin.send_to(payload, peer).await.unwrap();
        assert_eq!(receive(from).await.0, payload);
        if payload.is_empty() {
            let empty = tracked_udp_connections(&state, 1).await;
            assert_eq!(
                (empty.connections[0].upload, empty.connections[0].download),
                (0, 0)
            );
        }
    }
    let view = tracked_udp_connections(&state, 2).await;
    let first_entry = view
        .connections
        .iter()
        .find(|entry| entry.metadata.source_port == source.port().to_string())
        .unwrap();
    assert_eq!(first_entry.metadata.network, "udp");
    assert_eq!(first_entry.metadata.inbound_type, "TProxy");
    assert_eq!(first_entry.metadata.inbound_name, "DEFAULT-TPROXY");
    assert_eq!(first_entry.metadata.inbound_ip, Some(listener.ip()));
    assert_eq!(
        first_entry.metadata.inbound_port,
        listener.port().to_string()
    );
    assert_eq!(
        first_entry.metadata.destination_port,
        first_target.port().to_string()
    );
    assert_eq!(first_entry.chains, ["DIRECT"]);
    assert_eq!((first_entry.upload, first_entry.download), (6, 6));
    let second_entry = view
        .connections
        .iter()
        .find(|entry| entry.metadata.source_port == other.local_addr().unwrap().port().to_string())
        .unwrap();
    assert_ne!(first_entry.id, second_entry.id);
    assert_eq!(second_entry.chains, ["alternate"]);
    assert_eq!((second_entry.upload, second_entry.download), (5, 5));
    assert_eq!((view.upload_total, view.download_total), (11, 11));
    table.stop().await;
    assert!(state.connections().snapshot().connections.is_empty());
    assert_eq!(budget.available_permits(), 8);
    state.shutdown_resolver().await;
}

#[tokio::test]
async fn tracked_udp_mapped_unicast_shares_the_native_source_flow() {
    let state = snapshot("rules: ['MATCH,DIRECT']");
    let origin = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let source = client.local_addr().unwrap();
    let target = origin.local_addr().unwrap();
    let mapped_source = format!("[::ffff:127.0.0.1]:{}", source.port())
        .parse()
        .unwrap();
    let mapped_target = format!("[::ffff:127.0.0.1]:{}", target.port())
        .parse()
        .unwrap();
    let mut table = FlowTable::new(state.clone(), Arc::new(Budget::new(4)), None, local_reply);
    let mut first_peer = None;
    for (from, destination, payload) in [
        (mapped_source, mapped_target, b"mapped".as_slice()),
        (source, target, b"native".as_slice()),
    ] {
        assert!(table.dispatch(from, destination, payload));
        let (bytes, peer) = receive(&origin).await;
        assert_eq!(bytes, payload);
        if let Some(first) = first_peer {
            assert_eq!(peer, first);
        }
        first_peer = Some(peer);
        origin.send_to(payload, peer).await.unwrap();
        assert_eq!(receive(&client).await.0, payload);
    }
    assert_eq!(table.flows.len(), 1);
    let view = tracked_udp_connections(&state, 1).await;
    assert_eq!(view.connections[0].metadata.source_ip, Some(source.ip()));
    assert_eq!(
        view.connections[0].metadata.destination_ip,
        Some(target.ip())
    );
    assert_eq!(
        (view.connections[0].upload, view.connections[0].download),
        (12, 12)
    );
    table.stop().await;
    state.shutdown_resolver().await;
}

#[tokio::test]
async fn tracked_udp_close_fans_out_and_immediate_packet_survives_old_completion() {
    let state = snapshot("rules: ['MATCH,DIRECT']");
    let first = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let second = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let other = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let source = client.local_addr().unwrap();
    let destination = first.local_addr().unwrap();
    let budget = Arc::new(Budget::new(8));
    let mut table = FlowTable::new(state.clone(), budget.clone(), None, local_reply);
    for (from, origin) in [(&client, &first), (&client, &second), (&other, &first)] {
        assert!(table.dispatch(
            from.local_addr().unwrap(),
            origin.local_addr().unwrap(),
            b"old"
        ));
        let (bytes, peer) = receive(origin).await;
        origin.send_to(&bytes, peer).await.unwrap();
        receive(from).await;
    }
    let before = tracked_udp_connections(&state, 2).await;
    let old = before
        .connections
        .iter()
        .find(|entry| entry.metadata.source_port == source.port().to_string())
        .unwrap();
    let key = FlowKey {
        source,
        destination,
    };
    let generation = table.flows[&key].generation;
    assert!(state.connections().close(&old.id));
    // There is deliberately no yield/reap between DELETE and this packet.
    assert!(table.dispatch(source, destination, b"replacement"));
    let (bytes, peer) = receive(&first).await;
    assert_eq!(bytes, b"replacement");
    first.send_to(&bytes, peer).await.unwrap();
    assert_eq!(receive(&client).await.0, b"replacement");
    table.reap().unwrap();
    assert!(table.flows[&key].generation > generation);
    let after = tracked_udp_connections(&state, 2).await;
    let fresh = after
        .connections
        .iter()
        .find(|entry| entry.metadata.source_port == source.port().to_string())
        .unwrap();
    assert_ne!(fresh.id, old.id);
    assert_eq!((fresh.upload, fresh.download), (11, 11));
    let other_id = before
        .connections
        .iter()
        .find(|entry| entry.id != old.id)
        .unwrap()
        .id
        .clone();
    assert!(after.connections.iter().any(|entry| entry.id == other_id));
    state.connections().close_all();
    finished(&mut table).await;
    assert!(state.connections().snapshot().connections.is_empty());
    assert_eq!(budget.available_permits(), 8);
    assert_eq!(
        table.packet_budget.available_permits() + table.recycled.len(),
        MAX_PACKET_BUFFERS
    );
    table.stop().await;
    assert_eq!(table.packet_budget.available_permits(), MAX_PACKET_BUFFERS);
    state.shutdown_resolver().await;
}

#[tokio::test]
async fn tracked_udp_dispatch_captures_existing_generation_before_worker_first_poll() {
    let state = snapshot("rules: ['MATCH,DIRECT']");
    let origin = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let source = client.local_addr().unwrap();
    let destination = origin.local_addr().unwrap();
    let flow = FlowMetadata::new(
        Network::Udp,
        Destination::Ip(destination.ip()),
        destination.port(),
    )
    .with_source_addr(source);
    let plan = state
        .udp_route_tracked(&flow, mihomo_core::ConnectionContext::new("Socks5", None))
        .await
        .unwrap();
    let channel = UdpChannel::open(&state, plan.route).await.unwrap();
    let guard = plan.register().unwrap();
    let old = state.connections().snapshot().connections[0].id.clone();
    let budget = Arc::new(Budget::new(4));
    let mut table = FlowTable::new(state.clone(), budget.clone(), None, local_reply);
    assert!(table.dispatch(source, destination, b"must-not-send"));
    assert!(state.connections().close(&old));
    assert!(table.dispatch(source, destination, b"fresh"));
    drop(channel);
    drop(guard);
    let (payload, peer) = receive(&origin).await;
    assert_eq!(
        payload, b"fresh",
        "the cancelled pre-poll packet reached the upstream"
    );
    origin.send_to(&payload, peer).await.unwrap();
    assert_eq!(receive(&client).await.0, b"fresh");
    table.reap().unwrap();
    let view = tracked_udp_connections(&state, 1).await;
    assert_ne!(view.connections[0].id, old);
    assert_eq!(
        (view.connections[0].upload, view.connections[0].download),
        (5, 5)
    );
    table.stop().await;
    state.shutdown_resolver().await;
}

#[tokio::test]
async fn tracked_udp_cross_tables_share_source_and_release_only_last_owner() {
    let state = snapshot("rules: ['MATCH,DIRECT']");
    let origin = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let destination = origin.local_addr().unwrap();
    let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let source = client.local_addr().unwrap();
    let budget = Arc::new(Budget::new(8));
    let mut tun = FlowTable::new(state.clone(), budget.clone(), None, local_reply);
    let mut context =
        mihomo_core::ConnectionContext::new("TProxy", Some("0.0.0.0:43210".parse().unwrap()));
    context.inbound_name = "DEFAULT-TPROXY".into();
    let mut transparent =
        FlowTable::with_context(state.clone(), budget.clone(), context, local_reply);
    for table in [&mut tun, &mut transparent] {
        assert!(table.dispatch(source, destination, b"one"));
        let (payload, peer) = receive(&origin).await;
        origin.send_to(&payload, peer).await.unwrap();
        receive(&client).await;
    }
    let before = tracked_udp_connections(&state, 1).await;
    assert_eq!(before.connections[0].metadata.inbound_type, "Tun");
    assert_eq!(before.connections[0].metadata.inbound_name, "DEFAULT-TUN");
    assert_eq!(before.connections[0].metadata.inbound_ip, None);
    assert_eq!(
        (before.connections[0].upload, before.connections[0].download),
        (6, 6)
    );
    assert!(state.connections().close(&before.connections[0].id));
    finished(&mut tun).await;
    finished(&mut transparent).await;
    assert!(state.connections().snapshot().connections.is_empty());
    for table in [&mut tun, &mut transparent] {
        assert!(table.dispatch(source, destination, b"again"));
        let (payload, peer) = receive(&origin).await;
        origin.send_to(&payload, peer).await.unwrap();
        receive(&client).await;
    }
    let current = tracked_udp_connections(&state, 1).await;
    assert_ne!(current.connections[0].id, before.connections[0].id);
    tun.stop().await;
    assert_eq!(state.connections().snapshot().connections.len(), 1);
    transparent.stop().await;
    assert!(state.connections().snapshot().connections.is_empty());
    assert_eq!(budget.available_permits(), 8);
    state.shutdown_resolver().await;
}

#[tokio::test]
async fn trojan_shared_udp_flow_preserves_frame_splits_sources_tracking_and_stop() {
    use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;
    let key = rcgen::KeyPair::generate().unwrap();
    let certificate = rcgen::CertificateParams::new(vec!["trojan.test".into()])
        .unwrap()
        .self_signed(&key)
        .unwrap();
    let config = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_no_client_auth()
    .with_single_cert(
        vec![certificate.der().clone()],
        PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der())),
    )
    .unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let state = snapshot(&format!("proxies: [{{name: node, type: trojan, server: 127.0.0.1, port: {port}, password: synthetic-trojan, sni: trojan.test, skip-cert-verify: true, udp: true}}]\nrules: ['MATCH,node']"));
    let upstream = tokio::spawn(async move {
        let (socket, _) = listener.accept().await.unwrap();
        let mut stream = tokio_rustls::TlsAcceptor::from(Arc::new(config))
            .accept(socket)
            .await
            .unwrap();
        assert_eq!(stream.get_ref().1.server_name(), Some("trojan.test"));
        let mut auth = [0; 59];
        stream.read_exact(&mut auth).await.unwrap();
        assert_eq!(
            &auth[..56],
            b"49222fa2e0944e823f6112a95cadfe950bd5145bcd3e69eed8799d6a"
        );
        assert_eq!(&auth[56..58], b"\r\n");
        assert_eq!(auth[58], 3);
        let mut initial = [0; 9];
        stream.read_exact(&mut initial).await.unwrap();
        assert_eq!(initial[0], 1);
        assert_eq!(&initial[7..], b"\r\n");
        let mut frames = 0;
        while let Ok(atyp) = stream.read_u8().await {
            assert_eq!(atyp, 1);
            let mut address = [0; 7];
            address[0] = atyp;
            stream.read_exact(&mut address[1..]).await.unwrap();
            let length = stream.read_u16().await.unwrap() as usize;
            assert!(length <= 8192);
            assert_eq!(stream.read_u16().await.unwrap(), 0x0d0a);
            let mut payload = vec![0; length];
            stream.read_exact(&mut payload).await.unwrap();
            stream.write_all(&address).await.unwrap();
            stream
                .write_all(&(length as u16).to_be_bytes())
                .await
                .unwrap();
            stream.write_all(b"\r\n").await.unwrap();
            stream.write_all(&payload).await.unwrap();
            stream.flush().await.unwrap();
            frames += 1;
        }
        frames
    });
    let origin = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let target = origin.local_addr().unwrap();
    let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let source = client.local_addr().unwrap();
    let budget = Arc::new(Budget::new(4));
    let mut table = FlowTable::new(state.clone(), budget.clone(), None, local_reply);
    let mut total = 0;
    for payload in [
        b"first".to_vec(),
        Vec::new(),
        vec![0x45; 8192],
        vec![0x67; 8193],
    ] {
        assert!(table.dispatch(source, target, &payload));
        if payload.is_empty() {
            assert!(receive(&client).await.0.is_empty());
        } else {
            for chunk in payload.chunks(8192) {
                assert_eq!(receive(&client).await.0, chunk);
            }
        }
        total += payload.len() as u64;
    }
    let view = state.connections().snapshot();
    assert_eq!(view.connections.len(), 1);
    assert_eq!(
        (view.connections[0].upload, view.connections[0].download),
        (total, total)
    );
    assert_eq!(view.connections[0].metadata.remote_destination, "127.0.0.1");
    table.stop().await;
    assert_eq!(budget.available_permits(), 4);
    assert!(state.connections().snapshot().connections.is_empty());
    assert_eq!(
        tokio::time::timeout(WAIT, upstream).await.unwrap().unwrap(),
        5
    );
    assert!(
        tokio::time::timeout(Duration::from_millis(20), origin.recv(&mut [0; 1]))
            .await
            .is_err(),
        "Trojan flow must never leak directly"
    );
    state.shutdown_resolver().await;
}

#[tokio::test]
async fn tracked_udp_close_cancels_reply_backpressure_without_counting_unsent_bytes() {
    let state = snapshot("rules: ['MATCH,DIRECT']");
    let origin = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let source = "192.0.2.7:32123".parse().unwrap();
    let destination = origin.local_addr().unwrap();
    let budget = Arc::new(Budget::new(4));
    let live = Arc::new(AtomicUsize::new(0));
    let attempts = Arc::new(AtomicUsize::new(0));
    let attempting = Arc::new(tokio::sync::Notify::new());
    let (sender, mut replies) = mpsc::channel(1);
    let observed = live.clone();
    let observed_attempts = attempts.clone();
    let observed_attempting = attempting.clone();
    let mut table = FlowTable::new(state.clone(), budget.clone(), None, move |_| {
        observed.fetch_add(1, Ordering::Relaxed);
        Ok(MemoryReply {
            sender: sender.clone(),
            live: observed.clone(),
            attempts: observed_attempts.clone(),
            attempting: observed_attempting.clone(),
        })
    });
    assert!(table.dispatch(source, destination, b"up"));
    let (_, peer) = receive(&origin).await;
    origin.send_to(b"queued", peer).await.unwrap();
    origin.send_to(b"blocked", peer).await.unwrap();
    tokio::time::timeout(WAIT, async {
        while attempts.load(Ordering::Relaxed) < 2 {
            attempting.notified().await;
        }
    })
    .await
    .unwrap();
    let view = tracked_udp_connections(&state, 1).await;
    assert_eq!(
        (view.connections[0].upload, view.connections[0].download),
        (2, 6)
    );
    assert!(state.connections().close(&view.connections[0].id));
    finished(&mut table).await;
    assert_eq!(live.load(Ordering::Relaxed), 0);
    assert_eq!(budget.available_permits(), 4);
    let closed = state.connections().snapshot();
    assert!(closed.connections.is_empty());
    assert_eq!((closed.upload_total, closed.download_total), (2, 6));
    assert_eq!(replies.recv().await.unwrap().2, b"queued");
    table.stop().await;
    state.shutdown_resolver().await;
}

#[tokio::test]
async fn tracked_udp_close_cancels_a_second_targets_pending_proxy_setup() {
    use tokio::io::AsyncReadExt;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_port = listener.local_addr().unwrap().port();
    let direct = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let proxy_target = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let state = snapshot(&format!(
        "proxies: [{{name: node, type: socks5, server: 127.0.0.1, port: {proxy_port}, udp: true}}]\nproxy-groups: [{{name: auto, type: url-test, proxies: [node]}}]\nrules: ['DST-PORT,{},DIRECT', 'MATCH,auto']",
        direct.local_addr().unwrap().port()
    ));
    let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let source = client.local_addr().unwrap();
    let budget = Arc::new(Budget::new(4));
    let mut table = FlowTable::new(state.clone(), budget.clone(), None, local_reply);
    assert!(table.dispatch(source, direct.local_addr().unwrap(), b"live"));
    receive(&direct).await;
    let id = tracked_udp_connections(&state, 1).await.connections[0]
        .id
        .clone();
    assert!(table.dispatch(source, proxy_target.local_addr().unwrap(), b"pending"));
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
    let _ = state.take_group_probe_requests();
    assert!(state.connections().close(&id));
    finished(&mut table).await;
    let mut byte = [0];
    assert_eq!(
        tokio::time::timeout(WAIT, control.read(&mut byte))
            .await
            .unwrap()
            .unwrap(),
        0
    );
    assert!(state.connections().snapshot().connections.is_empty());
    assert!(
        state.take_group_probe_requests().is_empty(),
        "API close was reported as a proxy failure"
    );
    assert_eq!(budget.available_permits(), 4);
    assert_eq!(table.packet_budget.available_permits(), MAX_PACKET_BUFFERS);
    table.stop().await;
    state.shutdown_resolver().await;
}

#[tokio::test]
async fn ss2022_shared_flow_uses_session_replay_state_and_tracks_only_fresh_payloads() {
    use bytes::BytesMut;
    use shadowsocks::config::ServerType;
    use shadowsocks::context::Context;
    use shadowsocks::relay::udprelay::crypto_io::{decrypt_client_payload, encrypt_server_payload};
    use shadowsocks::relay::udprelay::options::UdpSocketControlData;
    use shadowsocks::{crypto::CipherKind, ServerConfig};
    let test = async {
        for (method, password) in [
            ("2022-blake3-aes-128-gcm", "AAAAAAAAAAAAAAAAAAAAAA=="),
            (
                "2022-blake3-aes-256-gcm",
                "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
            ),
            (
                "2022-blake3-chacha20-poly1305",
                "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
            ),
        ] {
            let proxy = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let address = proxy.local_addr().unwrap();
            let config =
                ServerConfig::new(address, password, method.parse::<CipherKind>().unwrap())
                    .unwrap();
            let server = tokio::spawn(async move {
                let context = Context::new(ServerType::Local);
                let mut bytes = vec![0; 65536];
                let mut prior: Option<Vec<u8>> = None;
                let mut client_id = None;
                for expected in 0..3 {
                    let (size, peer) = proxy.recv_from(&mut bytes).await.unwrap();
                    let (length, target, control) = decrypt_client_payload(
                        &context,
                        config.method(),
                        config.key(),
                        &mut bytes[..size],
                        None,
                    )
                    .unwrap();
                    let control = control.unwrap();
                    if let Some(id) = client_id {
                        assert_eq!(control.client_session_id, id);
                    } else {
                        client_id = Some(control.client_session_id);
                    }
                    assert_eq!(control.packet_id, expected);
                    let mut response = UdpSocketControlData::default();
                    response.client_session_id = control.client_session_id;
                    response.server_session_id = 42;
                    response.packet_id = expected;
                    let mut wire = BytesMut::new();
                    encrypt_server_payload(
                        &context,
                        config.method(),
                        config.key(),
                        &target,
                        &response,
                        &bytes[..length],
                        &mut wire,
                    );
                    if let Some(old) = &prior {
                        proxy.send_to(old, peer).await.unwrap();
                    }
                    proxy.send_to(&wire, peer).await.unwrap();
                    prior = Some(wire.to_vec());
                }
            });
            let state=snapshot(&format!("proxies: [{{name: node, type: ss, server: 127.0.0.1, port: {}, cipher: {method}, password: '{password}', udp: true}}]\nrules: ['MATCH,node']",address.port()));
            let origin = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let target = origin.local_addr().unwrap();
            let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let budget = Arc::new(Budget::new(4));
            let mut table = FlowTable::new(state.clone(), budget.clone(), None, local_reply);
            for payload in [b"first".as_slice(), b"", b"last"] {
                assert!(table.dispatch(client.local_addr().unwrap(), target, payload));
                assert_eq!(receive(&client).await.0, payload);
            }
            server.await.unwrap();
            let view = state.connections().snapshot();
            assert_eq!(view.connections.len(), 1);
            assert_eq!(
                (view.connections[0].upload, view.connections[0].download),
                (9, 9)
            );
            table.stop().await;
            assert_eq!(budget.available_permits(), 4);
            assert!(state.connections().snapshot().connections.is_empty());
            assert!(
                tokio::time::timeout(Duration::from_millis(20), origin.recv(&mut [0; 1]))
                    .await
                    .is_err(),
                "SS2022 proxy traffic must not fall through DIRECT"
            );
            state.shutdown_resolver().await;
        }
    };
    tokio::time::timeout(WAIT, test)
        .await
        .expect("SS2022 shared flow deadline");
}

async fn maximum_direct_flow_datagrams(ip: IpAddr, maximum: usize) {
    tokio::time::timeout(Duration::from_secs(5), async {
        let state = snapshot("rules: ['MATCH,DIRECT']");
        let origin = UdpSocket::bind(SocketAddr::new(ip, 0)).await.unwrap();
        mihomo_transport::configure_udp_buffers(&origin).unwrap();
        let destination = origin.local_addr().unwrap();
        let client = UdpSocket::bind(SocketAddr::new(ip, 0)).await.unwrap();
        let source = client.local_addr().unwrap();
        let budget = Arc::new(Budget::new(4));
        let live = Arc::new(AtomicUsize::new(0));
        let attempts = Arc::new(AtomicUsize::new(0));
        let observed = live.clone();
        let observed_attempts = attempts.clone();
        let (sender, mut replies) = mpsc::channel(1);
        let mut table = FlowTable::new(state.clone(), budget.clone(), None, move |original| {
            assert_eq!(original, destination);
            observed.fetch_add(1, Ordering::Relaxed);
            Ok(MemoryReply {
                sender: sender.clone(),
                live: observed.clone(),
                attempts: observed_attempts.clone(),
                attempting: Arc::new(tokio::sync::Notify::new()),
            })
        });
        let payload: Vec<u8> = (0..maximum).map(|index| (index % 251) as u8).collect();
        let mut upstream_source = None;
        let mut total = 0;
        for payload in [payload.as_slice(), b"after-maximum\0\xff", b""] {
            assert!(table.dispatch(source, destination, payload));
            let (received, peer) = receive(&origin).await;
            assert_eq!(received, payload);
            if let Some(previous) = upstream_source {
                assert_eq!(
                    peer, previous,
                    "maximum datagram must preserve the live flow"
                );
            }
            upstream_source = Some(peer);
            assert_eq!(origin.send_to(payload, peer).await.unwrap(), payload.len());
            let (reply_source, reply_destination, received) =
                tokio::time::timeout(WAIT, replies.recv())
                    .await
                    .unwrap()
                    .unwrap();
            assert_eq!(reply_source, destination);
            assert_eq!(reply_destination, source);
            assert_eq!(received, payload);
            total += payload.len() as u64;
        }
        // Receiving MemoryReply's message may wake this test before the flow
        // finishes its accounting; wait for that explicit observable state.
        tokio::time::timeout(WAIT, async {
            loop {
                let view = state.connections().snapshot();
                if view.connections.len() == 1
                    && (view.connections[0].upload, view.connections[0].download) == (total, total)
                {
                    break;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        assert_eq!(attempts.load(Ordering::Relaxed), 3);
        assert_eq!(live.load(Ordering::Relaxed), 1);
        assert_eq!(table.flows.len(), 1);
        assert_eq!(budget.available_permits(), 3);
        table.stop().await;
        assert_eq!(budget.available_permits(), 4);
        assert_eq!(table.packet_budget.available_permits(), MAX_PACKET_BUFFERS);
        assert!(table.jobs.is_empty());
        assert!(table.flows.is_empty());
        assert_eq!(live.load(Ordering::Relaxed), 0);
        let view = state.connections().snapshot();
        assert!(view.connections.is_empty());
        assert_eq!((view.upload_total, view.download_total), (total, total));
        state.shutdown_resolver().await;
    })
    .await
    .expect("maximum DIRECT UDP datagrams must retain boundaries and release flow resources");
}

#[tokio::test]
async fn direct_ipv4_maximum_datagrams_track_bytes_and_keep_following_packets_usable() {
    maximum_direct_flow_datagrams("127.0.0.1".parse().unwrap(), 65507).await;
}

#[tokio::test]
async fn direct_ipv6_maximum_datagrams_track_bytes_and_keep_following_packets_usable() {
    maximum_direct_flow_datagrams("::1".parse().unwrap(), 65527).await;
}
