use super::*;
use tokio::sync::mpsc;

/// A local SOCKS5 peer. One owned task accepts and negotiates controls; the
/// bounded receiver keeps them alive until a test deliberately closes one.
/// UDP envelopes are read and answered directly by the test, without a pump.
struct FakeProxy {
    address: SocketAddr,
    udp: UdpSocket,
    controls: mpsc::Receiver<TcpStream>,
    accept: JoinHandle<()>,
}

impl FakeProxy {
    async fn new() -> Self {
        Self::bind(true).await
    }

    async fn bind(negotiate: bool) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let bound = udp.local_addr().unwrap();
        let (sender, controls) = mpsc::channel(8);
        let accept = tokio::spawn(async move {
            loop {
                let (mut control, _) = listener.accept().await.unwrap();
                if negotiate {
                    tokio::time::timeout(WAIT, async {
                        let mut greeting = [0; 3];
                        control.read_exact(&mut greeting).await.unwrap();
                        assert_eq!(greeting, [5, 1, 0]);
                        control.write_all(&[5, 0]).await.unwrap();
                        let mut request = [0; 4];
                        control.read_exact(&mut request).await.unwrap();
                        assert_eq!(&request[..3], &[5, 3, 0]);
                        let length = match request[3] {
                            1 => 6,
                            4 => 18,
                            3 => usize::from(control.read_u8().await.unwrap()) + 2,
                            atyp => panic!("unexpected UDP ASSOCIATE address type {atyp}"),
                        };
                        let mut endpoint = [0; 257];
                        control.read_exact(&mut endpoint[..length]).await.unwrap();
                        let response = mihomo_protocol::encode_socks5_reply(
                            0,
                            &Destination::Ip(bound.ip()),
                            bound.port(),
                        )
                        .unwrap();
                        control.write_all(response.as_bytes()).await.unwrap();
                    })
                    .await
                    .expect("local SOCKS5 handshake must complete");
                }
                if sender.send(control).await.is_err() {
                    return;
                }
            }
        });
        Self {
            address,
            udp,
            controls,
            accept,
        }
    }

    async fn control(&mut self) -> TcpStream {
        tokio::time::timeout(WAIT, self.controls.recv())
            .await
            .expect("proxy control must be accepted")
            .expect("fixture accept task must stay alive")
    }
}

impl Drop for FakeProxy {
    fn drop(&mut self) {
        self.accept.abort();
    }
}

fn configuration(proxies: &[(&str, &FakeProxy)], rules: &[String]) -> String {
    let mut yaml = String::from("proxies:\n");
    for (name, proxy) in proxies {
        yaml.push_str(&format!(
            "- {{name: {name}, type: socks5, server: 127.0.0.1, port: {}, udp: true}}\n",
            proxy.address.port()
        ));
    }
    yaml.push_str("rules:\n");
    for rule in rules {
        yaml.push_str(&format!("- {rule}\n"));
    }
    yaml
}

fn assert_envelope(bytes: &[u8], target: SocketAddr, payload: &[u8]) {
    let envelope =
        parse_socks5_udp_datagram(bytes).expect("a SOCKS5 UDP envelope must remain valid");
    assert_eq!(
        socks_address_to_destination(&envelope.address),
        Some(Destination::Ip(target.ip()))
    );
    assert_eq!(envelope.address.port, target.port());
    assert_eq!(envelope.payload, payload);
}

async fn proxy_exchange(
    association: &Association,
    client: &UdpSocket,
    proxy: &FakeProxy,
    target: SocketAddr,
    payload: &[u8],
) -> SocketAddr {
    client
        .send_to(
            &packet(&Destination::Ip(target.ip()), target.port(), payload),
            association.endpoint,
        )
        .await
        .unwrap();
    let (envelope, peer) = receive(&proxy.udp).await;
    assert_envelope(&envelope, target, payload);
    proxy.udp.send_to(&envelope, peer).await.unwrap();
    let (response, sender) = receive(client).await;
    assert_eq!(sender, association.endpoint);
    assert_envelope(&response, target, payload);
    peer
}

async fn closes(mut control: TcpStream) {
    control.shutdown().await.unwrap();
    assert_eq!(
        tokio::time::timeout(WAIT, control.read(&mut [0]))
            .await
            .expect("proxy control EOF must close its cached channel")
            .unwrap(),
        0
    );
}

#[tokio::test]
async fn proxy_envelopes_preserve_large_empty_and_ipv6_payloads_without_direct_fallback() {
    let proxy = FakeProxy::new().await;
    let origin = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let target = origin.local_addr().unwrap();
    let yaml = configuration(&[("proxy", &proxy)], &["MATCH,proxy".into()]);
    let budget = Arc::new(Semaphore::new(1));
    let association = Association::ready(&yaml, budget.clone()).await;
    let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let large: Vec<u8> = (0..9000).map(|index| (index % 251) as u8).collect();
    let first = proxy_exchange(&association, &client, &proxy, target, &large).await;
    assert_eq!(
        proxy_exchange(&association, &client, &proxy, target, b"").await,
        first
    );
    let ipv6 = SocketAddr::new(Ipv6Addr::LOCALHOST.into(), 47001);
    assert_eq!(
        proxy_exchange(&association, &client, &proxy, ipv6, b"IPv6 target").await,
        first
    );
    no_packet(&origin).await;
    association.finish().await;
    assert_eq!(budget.available_permits(), 1);
}

#[tokio::test]
async fn untrusted_proxy_envelopes_and_wrong_bound_sources_are_ignored_then_recover() {
    let proxy = FakeProxy::new().await;
    let target = SocketAddr::from(([127, 0, 0, 1], 48001));
    let yaml = configuration(&[("proxy", &proxy)], &["MATCH,proxy".into()]);
    let association = Association::ready(&yaml, Arc::new(Semaphore::new(1))).await;
    let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let peer = proxy_exchange(&association, &client, &proxy, target, b"register target").await;
    let valid = packet(&Destination::Ip(target.ip()), target.port(), b"valid reply");
    for malformed in [
        {
            let mut bytes = valid.clone();
            bytes[0] = 1;
            bytes
        },
        {
            let mut bytes = valid.clone();
            bytes[2] = 1;
            bytes
        },
        valid[..5].to_vec(),
        packet(
            &Destination::Ip(target.ip()),
            target.port() + 1,
            b"unsent port",
        ),
        packet(
            &Destination::Ip(Ipv4Addr::new(127, 0, 0, 2).into()),
            target.port(),
            b"unsent address",
        ),
    ] {
        proxy.udp.send_to(&malformed, peer).await.unwrap();
        no_packet(&client).await;
    }
    let stranger = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    stranger.send_to(&valid, peer).await.unwrap();
    no_packet(&client).await;
    proxy.udp.send_to(&valid, peer).await.unwrap();
    let (reply, _) = receive(&client).await;
    assert_envelope(&reply, target, b"valid reply");
    proxy_exchange(&association, &client, &proxy, target, b"still usable").await;
    association.finish().await;
}

#[tokio::test]
async fn multiple_proxy_routes_and_direct_can_return_independently() {
    let first = FakeProxy::new().await;
    let second = FakeProxy::new().await;
    let targets = [
        SocketAddr::from(([127, 0, 0, 2], 49001)),
        SocketAddr::from(([127, 0, 0, 3], 49002)),
    ];
    let yaml = configuration(
        &[("first", &first), ("second", &second)],
        &[
            "IP-CIDR,127.0.0.2/32,first".into(),
            "IP-CIDR,127.0.0.3/32,second".into(),
            "MATCH,DIRECT".into(),
        ],
    );
    let association = Association::ready(&yaml, Arc::new(Semaphore::new(1))).await;
    let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    for (target, payload) in targets
        .iter()
        .zip([b"first".as_slice(), b"second".as_slice()])
    {
        client
            .send_to(
                &packet(&Destination::Ip(target.ip()), target.port(), payload),
                association.endpoint,
            )
            .await
            .unwrap();
    }
    let (first_packet, first_peer) = receive(&first.udp).await;
    let (second_packet, second_peer) = receive(&second.udp).await;
    assert_envelope(&first_packet, targets[0], b"first");
    assert_envelope(&second_packet, targets[1], b"second");
    // A target admitted through the first route is not trusted on the second.
    second
        .udp
        .send_to(&first_packet, second_peer)
        .await
        .unwrap();
    no_packet(&client).await;

    let origin = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    exchange(
        &association,
        &client,
        &origin,
        Destination::Ip(origin.local_addr().unwrap().ip()),
        b"direct while proxy replies wait",
    )
    .await;
    second
        .udp
        .send_to(&second_packet, second_peer)
        .await
        .unwrap();
    first.udp.send_to(&first_packet, first_peer).await.unwrap();
    let (one, _) = receive(&client).await;
    let (two, _) = receive(&client).await;
    let one = parse_socks5_udp_datagram(&one).unwrap();
    let two = parse_socks5_udp_datagram(&two).unwrap();
    assert!(
        (one.payload == b"first" && two.payload == b"second")
            || (one.payload == b"second" && two.payload == b"first")
    );
    association.finish().await;
}

#[tokio::test]
async fn proxy_control_eof_evicts_only_that_route_and_the_next_packet_reconnects() {
    let mut first = FakeProxy::new().await;
    let mut second = FakeProxy::new().await;
    let targets = [
        SocketAddr::from(([127, 0, 0, 2], 49101)),
        SocketAddr::from(([127, 0, 0, 3], 49102)),
    ];
    let yaml = configuration(
        &[("first", &first), ("second", &second)],
        &[
            "IP-CIDR,127.0.0.2/32,first".into(),
            "IP-CIDR,127.0.0.3/32,second".into(),
            "MATCH,REJECT".into(),
        ],
    );
    let association = Association::ready(&yaml, Arc::new(Semaphore::new(1))).await;
    let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let old_peer =
        proxy_exchange(&association, &client, &first, targets[0], b"first session").await;
    let second_peer = proxy_exchange(
        &association,
        &client,
        &second,
        targets[1],
        b"unaffected session",
    )
    .await;
    let first_control = first.control().await;
    let _second_control = second.control().await;
    closes(first_control).await;
    let _old_port = UdpSocket::bind(old_peer)
        .await
        .expect("control EOF must close that channel's UDP socket");
    assert_eq!(
        proxy_exchange(
            &association,
            &client,
            &second,
            targets[1],
            b"still connected"
        )
        .await,
        second_peer
    );
    proxy_exchange(&association, &client, &first, targets[0], b"reconnected").await;
    let _replacement = first.control().await;
    assert!(
        second.controls.try_recv().is_err(),
        "closing another route must not reconnect this one"
    );
    association.finish().await;
}

#[tokio::test]
async fn client_eof_cancels_a_stalled_proxy_setup() {
    let mut proxy = FakeProxy::bind(false).await;
    let yaml = configuration(&[("proxy", &proxy)], &["MATCH,proxy".into()]);
    let budget = Arc::new(Semaphore::new(1));
    let mut association = Association::ready(&yaml, budget.clone()).await;
    let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    client
        .send_to(
            &packet(
                &Destination::Ip(Ipv4Addr::LOCALHOST.into()),
                9,
                b"waiting for proxy",
            ),
            association.endpoint,
        )
        .await
        .unwrap();
    let mut stalled = proxy.control().await;
    let mut greeting = [0; 3];
    tokio::time::timeout(WAIT, stalled.read_exact(&mut greeting))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(greeting, [5, 1, 0]);
    drop(association.control.take());
    tokio::time::timeout(WAIT, association.task.take().unwrap())
        .await
        .expect("client EOF must cancel proxy setup rather than wait for its deadline")
        .unwrap()
        .unwrap();
    assert_eq!(
        tokio::time::timeout(WAIT, stalled.read(&mut [0]))
            .await
            .unwrap()
            .unwrap(),
        0
    );
    assert_eq!(budget.available_permits(), 1);
    association.snapshot.shutdown_resolver().await;
}

#[tokio::test]
async fn cancelling_an_association_closes_every_cached_proxy_control_and_udp_socket() {
    assert_eq!(super::super::MAX_PROXY_SESSIONS, 4);
    let mut proxies = Vec::new();
    for _ in 0..4 {
        proxies.push(FakeProxy::new().await);
    }
    let names: Vec<_> = (0..4).map(|index| format!("proxy{index}")).collect();
    let nodes: Vec<_> = names
        .iter()
        .zip(&proxies)
        .map(|(name, proxy)| (name.as_str(), proxy))
        .collect();
    let rules: Vec<_> = (0..4)
        .map(|index| format!("IP-CIDR,127.0.0.{}/32,proxy{index}", index + 10))
        .collect();
    let yaml = configuration(&nodes, &rules);
    let budget = Arc::new(Semaphore::new(1));
    let mut association = Association::ready(&yaml, budget.clone()).await;
    let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let mut controls = Vec::new();
    let mut peers = Vec::new();
    for (index, proxy) in proxies.iter_mut().enumerate() {
        let target = SocketAddr::from(([127, 0, 0, 10 + index as u8], 49200 + index as u16));
        peers.push(proxy_exchange(&association, &client, proxy, target, b"cached").await);
        controls.push(proxy.control().await);
    }
    let task = association.task.take().unwrap();
    task.abort();
    assert!(task.await.unwrap_err().is_cancelled());
    for mut control in controls {
        assert_eq!(
            tokio::time::timeout(WAIT, control.read(&mut [0]))
                .await
                .expect("all proxy controls must close on association cancellation")
                .unwrap(),
            0
        );
    }
    let mut rebound = Vec::new();
    for peer in peers {
        rebound.push(
            UdpSocket::bind(peer)
                .await
                .expect("cancelled proxy UDP sockets must close"),
        );
    }
    assert_eq!(budget.available_permits(), 1);
    association.snapshot.shutdown_resolver().await;
}

#[tokio::test]
async fn four_proxy_channel_lru_evicts_the_oldest_untouched_route_without_direct_fallback() {
    assert_eq!(super::super::MAX_PROXY_SESSIONS, 4);
    let mut proxies = Vec::new();
    for _ in 0..5 {
        proxies.push(FakeProxy::new().await);
    }
    let names: Vec<_> = (0..5).map(|index| format!("proxy{index}")).collect();
    let nodes: Vec<_> = names
        .iter()
        .zip(&proxies)
        .map(|(name, proxy)| (name.as_str(), proxy))
        .collect();
    let rules: Vec<_> = (0..5)
        .map(|index| format!("IP-CIDR,127.0.0.{}/32,proxy{index}", index + 10))
        .collect();
    let yaml = configuration(&nodes, &rules);
    let association = Association::ready(&yaml, Arc::new(Semaphore::new(1))).await;
    let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let target = |index| SocketAddr::from(([127, 0, 0, 10 + index], 49300 + u16::from(index)));
    let mut controls = Vec::new();
    for (index, proxy) in proxies.iter_mut().take(4).enumerate() {
        proxy_exchange(
            &association,
            &client,
            proxy,
            target(index as u8),
            b"fill cache",
        )
        .await;
        controls.push(Some(proxy.control().await));
    }
    proxy_exchange(
        &association,
        &client,
        &proxies[0],
        target(0),
        b"touch first",
    )
    .await;
    assert!(
        proxies[0].controls.try_recv().is_err(),
        "cached route must reuse its existing control"
    );
    proxy_exchange(
        &association,
        &client,
        &proxies[4],
        target(4),
        b"fifth route",
    )
    .await;
    controls.push(Some(proxies[4].control().await));
    let mut evicted = controls[1].take().unwrap();
    assert_eq!(
        tokio::time::timeout(WAIT, evicted.read(&mut [0]))
            .await
            .expect("the fifth route must evict the oldest untouched channel")
            .unwrap(),
        0
    );
    proxy_exchange(
        &association,
        &client,
        &proxies[0],
        target(0),
        b"first still cached",
    )
    .await;
    assert!(proxies[0].controls.try_recv().is_err());
    proxy_exchange(
        &association,
        &client,
        &proxies[1],
        target(1),
        b"reopen evicted route",
    )
    .await;
    let _reopened = proxies[1].control().await;
    association.finish().await;
}

#[tokio::test]
async fn an_idle_proxy_channel_expires_while_direct_keeps_the_association_alive() {
    let mut proxy = FakeProxy::new().await;
    let proxy_target = SocketAddr::from(([127, 0, 0, 2], 49401));
    let origin = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let yaml = configuration(
        &[("proxy", &proxy)],
        &["IP-CIDR,127.0.0.2/32,proxy".into(), "MATCH,DIRECT".into()],
    );
    let budget = Arc::new(Semaphore::new(1));
    let association = Association::ready(&yaml, budget.clone()).await;
    let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    proxy_exchange(
        &association,
        &client,
        &proxy,
        proxy_target,
        b"start proxy idle",
    )
    .await;
    let mut proxy_control = proxy.control().await;

    for _ in 0..2 {
        tokio::time::pause();
        tokio::time::advance(Duration::from_secs(31)).await;
        tokio::time::resume();
        // Keep actual network IO outside the paused clock so it cannot
        // automatically advance past the association's independent deadline.
        exchange(
            &association,
            &client,
            &origin,
            Destination::Ip(origin.local_addr().unwrap().ip()),
            b"keep association alive",
        )
        .await;
    }

    assert_eq!(
        tokio::time::timeout(WAIT, proxy_control.read(&mut [0]))
            .await
            .expect("an idle proxy channel must close without expiring the association")
            .unwrap(),
        0
    );
    assert!(!association.task.as_ref().unwrap().is_finished());
    assert_eq!(budget.available_permits(), 0);
    exchange(
        &association,
        &client,
        &origin,
        Destination::Ip(origin.local_addr().unwrap().ip()),
        b"direct still usable",
    )
    .await;
    proxy_exchange(
        &association,
        &client,
        &proxy,
        proxy_target,
        b"reopen expired proxy",
    )
    .await;
    let _reopened = proxy.control().await;
    association.finish().await;
    assert_eq!(budget.available_permits(), 1);
}

async fn downstream_stream_refreshes_peer_trust(proxied: bool) {
    let proxy = if proxied {
        Some(FakeProxy::new().await)
    } else {
        None
    };
    let origin = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let target = origin.local_addr().unwrap();
    let yaml = match proxy.as_ref() {
        Some(proxy) => configuration(&[("proxy", proxy)], &["MATCH,proxy".into()]),
        None => "rules: ['MATCH,DIRECT']".into(),
    };
    let association = Association::ready(&yaml, Arc::new(Semaphore::new(1))).await;
    let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let upstream = match proxy.as_ref() {
        Some(proxy) => {
            proxy_exchange(
                &association,
                &client,
                proxy,
                target,
                b"single initial upload",
            )
            .await
        }
        None => {
            exchange(
                &association,
                &client,
                &origin,
                Destination::Ip(target.ip()),
                b"single initial upload",
            )
            .await
        }
    };
    // No further client packets are sent. Replies at t=50 and t=100 must both
    // pass; successful downstream forwarding refreshes the admitted peer.
    for _ in 0..2 {
        tokio::time::pause();
        tokio::time::advance(Duration::from_secs(50)).await;
        tokio::time::resume();
        let payload = b"continued downstream stream";
        match proxy.as_ref() {
            Some(proxy) => {
                proxy
                    .udp
                    .send_to(
                        &packet(&Destination::Ip(target.ip()), target.port(), payload),
                        upstream,
                    )
                    .await
                    .unwrap();
            }
            None => {
                origin.send_to(payload, upstream).await.unwrap();
            }
        }
        let (response, sender) = receive(&client).await;
        assert_eq!(sender, association.endpoint);
        assert_envelope(&response, target, payload);
        assert!(!association.task.as_ref().unwrap().is_finished());
    }
    association.finish().await;
}

#[tokio::test]
async fn direct_downstream_success_renews_peer_lifetime_without_new_uploads() {
    downstream_stream_refreshes_peer_trust(false).await;
}

#[tokio::test]
async fn proxy_downstream_success_renews_peer_lifetime_without_new_uploads() {
    downstream_stream_refreshes_peer_trust(true).await;
}

#[tokio::test]
async fn continuous_one_way_proxy_traffic_reopens_without_packet_replay() {
    let mut proxy = FakeProxy::new().await;
    let target = SocketAddr::from(([127, 0, 0, 2], 49501));
    let yaml = configuration(&[("proxy", &proxy)], &["MATCH,proxy".into()]);
    let association = Association::ready(&yaml, Arc::new(Semaphore::new(1))).await;
    let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let mut control = None;
    for (index, payload) in [b"first".as_slice(), b"second", b"third"]
        .into_iter()
        .enumerate()
    {
        if index != 0 {
            tokio::time::pause();
            tokio::time::advance(Duration::from_secs(31)).await;
            tokio::time::resume();
        }
        client
            .send_to(
                &packet(&Destination::Ip(target.ip()), target.port(), payload),
                association.endpoint,
            )
            .await
            .unwrap();
        let (bytes, peer) = receive(&proxy.udp).await;
        assert_envelope(&bytes, target, payload);
        if index == 0 {
            control = Some(proxy.control().await);
        }
        if index == 1 {
            assert!(proxy.controls.try_recv().is_err());
            proxy
                .udp
                .send_to(
                    &packet(
                        &Destination::Ip(target.ip()),
                        target.port() + 1,
                        b"wrong-source",
                    ),
                    peer,
                )
                .await
                .unwrap();
            no_packet(&client).await;
        }
        if index == 2 {
            let _replacement = proxy.control().await;
            assert_eq!(
                tokio::time::timeout(WAIT, control.as_mut().unwrap().read(&mut [0]))
                    .await
                    .unwrap()
                    .unwrap(),
                0
            );
        }
    }
    assert!(!association.task.as_ref().unwrap().is_finished());
    no_packet(&proxy.udp).await;
    association.finish().await;
}
