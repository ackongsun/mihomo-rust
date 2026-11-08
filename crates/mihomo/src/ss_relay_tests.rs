use super::*;
use mihomo_shadowsocks::{SsConfig, SsContext};

const CIPHERS: [&str; 3] = ["aes-128-gcm", "aes-256-gcm", "chacha20-ietf-poly1305"];
const PASSWORD: &str = "synthetic-ss-relay-only";

/// A local SS endpoint with no pump or detached task. The TCP listener shares
/// its numeric port only to detect accidental TCP setup for UDP traffic.
struct SsEndpoint {
    udp: UdpSocket,
    tcp_guard: TcpListener,
    cipher: &'static str,
    config: SsConfig,
    context: SsContext,
    buffer: Vec<u8>,
}

impl SsEndpoint {
    async fn new(cipher: &'static str) -> Self {
        let mut attempts = 0;
        let (udp, tcp_guard, address) = loop {
            assert!(
                attempts < 32,
                "SS fixture could not reserve a UDP/TCP port pair"
            );
            attempts += 1;
            let udp = match UdpSocket::bind("127.0.0.1:0").await {
                Ok(udp) => udp,
                Err(error) if error.kind() == std::io::ErrorKind::AddrInUse => continue,
                Err(error) => panic!("SS fixture UDP bind failed: {error}"),
            };
            let address = udp.local_addr().unwrap();
            match TcpListener::bind(address).await {
                Ok(tcp_guard) => break (udp, tcp_guard, address),
                // The UDP reservation is dropped before selecting another port.
                Err(error) if error.kind() == std::io::ErrorKind::AddrInUse => continue,
                Err(error) => panic!("SS fixture TCP bind failed: {error}"),
            }
        };
        let config = SsConfig::new(
            &Destination::Ip(address.ip()),
            address.port(),
            cipher,
            PASSWORD,
        )
        .unwrap();
        Self {
            udp,
            tcp_guard,
            cipher,
            config,
            context: SsContext::new(),
            buffer: vec![0; 65536],
        }
    }

    async fn request(&mut self, target: SocketAddr, payload: &[u8]) -> SocketAddr {
        let (length, peer) = tokio::time::timeout(WAIT, self.udp.recv_from(&mut self.buffer))
            .await
            .expect("SS must receive an encrypted request")
            .unwrap();
        let (received_target, range) = self
            .context
            .decode_udp(&self.config, &mut self.buffer[..length])
            .expect("SS request must authenticate and contain an IP target");
        assert_eq!(received_target, target);
        assert_eq!(&self.buffer[range], payload);
        peer
    }

    fn encode(&mut self, target: SocketAddr, payload: &[u8]) -> usize {
        self.buffer[..payload.len()].copy_from_slice(payload);
        self.context
            .encode_udp(&self.config, target, &mut self.buffer, 0, payload.len())
            .unwrap()
    }

    async fn reply(&mut self, peer: SocketAddr, target: SocketAddr, payload: &[u8]) {
        let length = self.encode(target, payload);
        assert_eq!(
            self.udp
                .send_to(&self.buffer[..length], peer)
                .await
                .unwrap(),
            length
        );
    }

    async fn no_tcp(&self) {
        assert!(
            tokio::time::timeout(Duration::from_millis(25), self.tcp_guard.accept())
                .await
                .is_err(),
            "SS UDP must not create a TCP control connection"
        );
    }
}

fn configuration(nodes: &[(&str, &SsEndpoint, bool)], rules: &[String]) -> String {
    let mut yaml = String::from("proxies:\n");
    for (name, endpoint, udp) in nodes {
        yaml.push_str(&format!(
            "- {{name: {name}, type: ss, server: 127.0.0.1, port: {}, cipher: {}, password: {PASSWORD}, udp: {udp}}}\n",
            endpoint.udp.local_addr().unwrap().port(),
            endpoint.cipher
        ));
    }
    yaml.push_str("rules:\n");
    for rule in rules {
        yaml.push_str(&format!("- {rule}\n"));
    }
    yaml
}

async fn send_request(
    association: &Association,
    client: &UdpSocket,
    target: SocketAddr,
    payload: &[u8],
) {
    client
        .send_to(
            &packet(&Destination::Ip(target.ip()), target.port(), payload),
            association.endpoint,
        )
        .await
        .unwrap();
}

async fn response(
    association: &Association,
    client: &UdpSocket,
    target: SocketAddr,
    payload: &[u8],
) {
    let (bytes, sender) = receive(client).await;
    assert_eq!(sender, association.endpoint);
    let envelope = parse_socks5_udp_datagram(&bytes).expect("valid downstream SOCKS5 envelope");
    assert_eq!(
        socks_address_to_destination(&envelope.address),
        Some(Destination::Ip(target.ip()))
    );
    assert_eq!(envelope.address.port, target.port());
    assert_eq!(envelope.payload, payload);
}

async fn ss_exchange(
    association: &Association,
    client: &UdpSocket,
    endpoint: &mut SsEndpoint,
    target: SocketAddr,
    payload: &[u8],
) -> SocketAddr {
    send_request(association, client, target, payload).await;
    let peer = endpoint.request(target, payload).await;
    endpoint.reply(peer, target, payload).await;
    response(association, client, target, payload).await;
    peer
}

#[tokio::test]
async fn all_ciphers_preserve_large_empty_and_ipv6_datagrams_without_direct_or_tcp_setup() {
    let large: Vec<u8> = (0..9000).map(|index| (index % 251) as u8).collect();
    for cipher in CIPHERS {
        let mut endpoint = SsEndpoint::new(cipher).await;
        let origin = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let target = origin.local_addr().unwrap();
        let yaml = configuration(&[("ss", &endpoint, true)], &["MATCH,ss".into()]);
        let budget = Arc::new(Semaphore::new(1));
        let association = Association::ready(&yaml, budget.clone()).await;
        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let peer = ss_exchange(&association, &client, &mut endpoint, target, &large).await;
        assert_eq!(
            ss_exchange(&association, &client, &mut endpoint, target, b"").await,
            peer
        );
        assert_eq!(
            ss_exchange(
                &association,
                &client,
                &mut endpoint,
                SocketAddr::new(Ipv6Addr::LOCALHOST.into(), 47001),
                b"IPv6 target\x00\xff"
            )
            .await,
            peer
        );
        no_packet(&origin).await;
        endpoint.no_tcp().await;
        association.finish().await;
        assert_eq!(budget.available_permits(), 1);
    }
}

#[tokio::test]
async fn bad_authentication_cannot_poison_a_salt_and_authenticated_replays_are_rejected() {
    for cipher in CIPHERS {
        let mut endpoint = SsEndpoint::new(cipher).await;
        let target = SocketAddr::from(([127, 0, 0, 1], 48001));
        let yaml = configuration(&[("ss", &endpoint, true)], &["MATCH,ss".into()]);
        let association = Association::ready(&yaml, Arc::new(Semaphore::new(1))).await;
        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let peer = ss_exchange(&association, &client, &mut endpoint, target, b"register").await;
        let length = endpoint.encode(target, b"authenticated reply");
        let valid = endpoint.buffer[..length].to_vec();
        let mut bad_tag = valid.clone();
        bad_tag[length - 1] ^= 1;
        endpoint.udp.send_to(&bad_tag, peer).await.unwrap();
        no_packet(&client).await;
        endpoint.udp.send_to(&valid, peer).await.unwrap();
        response(&association, &client, target, b"authenticated reply").await;
        endpoint.udp.send_to(&valid, peer).await.unwrap();
        no_packet(&client).await;
        endpoint.reply(peer, target, b"fresh reply").await;
        response(&association, &client, target, b"fresh reply").await;
        association.finish().await;
        endpoint.no_tcp().await;
    }
}

#[tokio::test]
async fn wrong_outer_sources_cannot_poison_salts_and_unknown_inner_peers_are_rejected() {
    let mut endpoint = SsEndpoint::new(CIPHERS[0]).await;
    let target = SocketAddr::from(([127, 0, 0, 1], 48002));
    let yaml = configuration(&[("ss", &endpoint, true)], &["MATCH,ss".into()]);
    let association = Association::ready(&yaml, Arc::new(Semaphore::new(1))).await;
    let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let peer = ss_exchange(&association, &client, &mut endpoint, target, b"register").await;
    let stranger = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let length = endpoint.encode(target, b"trusted source");
    let valid = endpoint.buffer[..length].to_vec();
    stranger.send_to(&valid, peer).await.unwrap();
    no_packet(&client).await;
    endpoint.udp.send_to(&valid, peer).await.unwrap();
    response(&association, &client, target, b"trusted source").await;
    for unknown in [
        SocketAddr::new(target.ip(), target.port() + 1),
        SocketAddr::from(([127, 0, 0, 2], target.port())),
    ] {
        endpoint.reply(peer, unknown, b"unsent inner peer").await;
        no_packet(&client).await;
    }
    endpoint.reply(peer, target, b"known peer survives").await;
    response(&association, &client, target, b"known peer survives").await;
    association.finish().await;
}

#[tokio::test]
async fn two_ss_channels_and_direct_return_independently_with_per_channel_peer_trust() {
    let mut first = SsEndpoint::new(CIPHERS[0]).await;
    let mut second = SsEndpoint::new(CIPHERS[1]).await;
    let targets = [
        SocketAddr::from(([127, 0, 0, 2], 49001)),
        SocketAddr::from(([127, 0, 0, 3], 49002)),
    ];
    let yaml = configuration(
        &[("first", &first, true), ("second", &second, true)],
        &[
            "IP-CIDR,127.0.0.2/32,first".into(),
            "IP-CIDR,127.0.0.3/32,second".into(),
            "MATCH,DIRECT".into(),
        ],
    );
    let association = Association::ready(&yaml, Arc::new(Semaphore::new(1))).await;
    let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    send_request(&association, &client, targets[0], b"first").await;
    send_request(&association, &client, targets[1], b"second").await;
    let first_peer = first.request(targets[0], b"first").await;
    let second_peer = second.request(targets[1], b"second").await;
    second
        .reply(second_peer, targets[0], b"cross channel injection")
        .await;
    no_packet(&client).await;
    let origin = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    exchange(
        &association,
        &client,
        &origin,
        Destination::Ip(origin.local_addr().unwrap().ip()),
        b"direct while SS replies wait",
    )
    .await;
    second.reply(second_peer, targets[1], b"second").await;
    response(&association, &client, targets[1], b"second").await;
    first.reply(first_peer, targets[0], b"first").await;
    response(&association, &client, targets[0], b"first").await;
    first.no_tcp().await;
    second.no_tcp().await;
    association.finish().await;
}

#[tokio::test]
async fn udp_disabled_ss_fails_closed_and_a_later_direct_packet_still_works() {
    let endpoint = SsEndpoint::new(CIPHERS[0]).await;
    let origin = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let target = origin.local_addr().unwrap();
    let yaml = configuration(
        &[("ss", &endpoint, false)],
        &["DOMAIN,localhost,DIRECT".into(), "MATCH,ss".into()],
    );
    let association = Association::ready(&yaml, Arc::new(Semaphore::new(1))).await;
    let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    send_request(&association, &client, target, b"must not go direct").await;
    no_packet(&origin).await;
    no_packet(&endpoint.udp).await;
    no_packet(&client).await;
    exchange(
        &association,
        &client,
        &origin,
        Destination::Domain("localhost".into()),
        b"later direct route",
    )
    .await;
    endpoint.no_tcp().await;
    association.finish().await;
}

#[tokio::test]
async fn eof_abort_and_idle_release_ss_sockets_endpoint_and_global_permit() {
    for termination in ["eof", "abort", "idle"] {
        let mut endpoint = SsEndpoint::new(CIPHERS[0]).await;
        let yaml = configuration(&[("ss", &endpoint, true)], &["MATCH,ss".into()]);
        let budget = Arc::new(Semaphore::new(1));
        let mut association = Association::ready(&yaml, budget.clone()).await;
        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let peer = ss_exchange(
            &association,
            &client,
            &mut endpoint,
            SocketAddr::from(([127, 0, 0, 1], 49101)),
            b"populate cache",
        )
        .await;
        assert_eq!(budget.available_permits(), 0);
        let task = association.task.take().unwrap();
        match termination {
            "eof" => {
                drop(association.control.take());
                tokio::time::timeout(WAIT, task)
                    .await
                    .expect("TCP EOF must close SS UDP channels")
                    .unwrap()
                    .unwrap();
            }
            "abort" => {
                task.abort();
                assert!(task.await.unwrap_err().is_cancelled());
            }
            "idle" => {
                tokio::time::pause();
                tokio::time::advance(super::super::IDLE_TIMEOUT + Duration::from_secs(1)).await;
                tokio::time::resume();
                tokio::time::timeout(WAIT, task)
                    .await
                    .expect("idle expiration must close SS UDP channels")
                    .unwrap()
                    .unwrap();
            }
            _ => unreachable!(),
        }
        assert_eq!(budget.available_permits(), 1);
        if let Some(control) = association.control.as_mut() {
            assert_eq!(
                tokio::time::timeout(WAIT, control.read(&mut [0]))
                    .await
                    .unwrap()
                    .unwrap(),
                0
            );
        }
        let _association_port = UdpSocket::bind(association.endpoint)
            .await
            .expect("the association endpoint must be released");
        let _ss_port = UdpSocket::bind(peer)
            .await
            .expect("the cached SS UDP socket must be released");
        association.snapshot.shutdown_resolver().await;
        endpoint.no_tcp().await;
    }
}

#[tokio::test]
async fn five_ss_routes_share_four_lru_slots_and_evicted_routes_reopen() {
    assert_eq!(super::super::MAX_PROXY_SESSIONS, 4);
    let mut endpoints = Vec::new();
    for index in 0..5 {
        endpoints.push(SsEndpoint::new(CIPHERS[index % CIPHERS.len()]).await);
    }
    let names: Vec<_> = (0..5).map(|index| format!("ss{index}")).collect();
    let nodes: Vec<_> = names
        .iter()
        .zip(&endpoints)
        .map(|(name, endpoint)| (name.as_str(), endpoint, true))
        .collect();
    let rules: Vec<_> = (0..5)
        .map(|index| format!("IP-CIDR,127.0.0.{}/32,ss{index}", index + 10))
        .collect();
    let yaml = configuration(&nodes, &rules);
    let association = Association::ready(&yaml, Arc::new(Semaphore::new(1))).await;
    let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let target = |index: u8| SocketAddr::from(([127, 0, 0, 10 + index], 49200 + u16::from(index)));
    let mut peers = Vec::new();
    for (index, endpoint) in endpoints.iter_mut().take(4).enumerate() {
        peers.push(
            ss_exchange(
                &association,
                &client,
                endpoint,
                target(index as u8),
                b"fill cache",
            )
            .await,
        );
    }
    assert_eq!(
        ss_exchange(
            &association,
            &client,
            &mut endpoints[0],
            target(0),
            b"touch first"
        )
        .await,
        peers[0]
    );
    ss_exchange(
        &association,
        &client,
        &mut endpoints[4],
        target(4),
        b"fifth route",
    )
    .await;
    let _evicted_port = UdpSocket::bind(peers[1])
        .await
        .expect("opening the fifth SS route must release the oldest untouched socket");
    assert_eq!(
        ss_exchange(
            &association,
            &client,
            &mut endpoints[0],
            target(0),
            b"first remains cached"
        )
        .await,
        peers[0]
    );
    let reopened = ss_exchange(
        &association,
        &client,
        &mut endpoints[1],
        target(1),
        b"reopen evicted route",
    )
    .await;
    assert_ne!(reopened, peers[1]);
    association.finish().await;
    for endpoint in endpoints {
        endpoint.no_tcp().await;
    }
}

#[tokio::test]
async fn downstream_only_ss_stream_refreshes_association_channel_and_peer_lifetimes() {
    let mut endpoint = SsEndpoint::new(CIPHERS[2]).await;
    let target = SocketAddr::from(([127, 0, 0, 1], 49301));
    let yaml = configuration(&[("ss", &endpoint, true)], &["MATCH,ss".into()]);
    let association = Association::ready(&yaml, Arc::new(Semaphore::new(1))).await;
    let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let peer = ss_exchange(
        &association,
        &client,
        &mut endpoint,
        target,
        b"single initial upload",
    )
    .await;
    // Keep real loopback IO outside the paused clock. A successful downstream
    // packet at t=50 must refresh trust so another at t=100 remains valid.
    for _ in 0..2 {
        tokio::time::pause();
        tokio::time::advance(Duration::from_secs(50)).await;
        tokio::time::resume();
        endpoint.reply(peer, target, b"continued download").await;
        response(&association, &client, target, b"continued download").await;
        assert!(!association.task.as_ref().unwrap().is_finished());
    }
    association.finish().await;
    endpoint.no_tcp().await;
}
