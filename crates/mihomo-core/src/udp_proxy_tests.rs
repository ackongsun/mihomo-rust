use super::*;
use mihomo_protocol::{encode_socks5_reply, parse_socks5_request, Parse, Socks5Command};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::oneshot;

async fn negotiate(stream: &mut TcpStream, authenticated: bool) {
    let mut greeting = [0; 3];
    stream.read_exact(&mut greeting).await.unwrap();
    let method = if authenticated { 2 } else { 0 };
    assert_eq!(greeting, [5, 1, method]);
    stream.write_all(&[5, method]).await.unwrap();
    if authenticated {
        assert_eq!(stream.read_u8().await.unwrap(), 1);
        let length = stream.read_u8().await.unwrap();
        let mut username = vec![0; usize::from(length)];
        stream.read_exact(&mut username).await.unwrap();
        let length = stream.read_u8().await.unwrap();
        let mut password = vec![0; usize::from(length)];
        stream.read_exact(&mut password).await.unwrap();
        assert_eq!(username, b"synthetic-user");
        assert_eq!(password, b"synthetic-password");
        stream.write_all(&[1, 0]).await.unwrap();
    }
    let mut request = Vec::new();
    loop {
        assert!(request.len() < 262);
        request.push(stream.read_u8().await.unwrap());
        match parse_socks5_request(&request) {
            Parse::NeedMore => {}
            Parse::Ready((request, _)) => {
                assert_eq!(request.command, Socks5Command::UdpAssociate);
                break;
            }
            Parse::Error => panic!("invalid UDP ASSOCIATE request"),
        }
    }
}

fn proxy_snapshot(endpoint: SocketAddr, authenticated: bool) -> RuntimeSnapshot {
    let auth = if authenticated {
        ", username: synthetic-user, password: synthetic-password"
    } else {
        ""
    };
    snapshot(&format!("proxies: [{{name: proxy, type: socks5, server: '{}', port: {}, udp: true{auth}}}]\nrules: ['MATCH,proxy']", endpoint.ip(), endpoint.port()))
}

#[tokio::test]
async fn udp_proxy_literal_and_unspecified_bounds_keep_the_udp_port_and_own_control() {
    tokio::time::timeout(Duration::from_secs(5), async {
        let v4 = IpAddr::V4(Ipv4Addr::LOCALHOST);
        let v6 = IpAddr::V6(Ipv6Addr::LOCALHOST);
        for (ip, advertised, control_ip, authenticated) in [
            (v4, v4, v4, false),
            (v6, v6, v4, false),
            (v4, IpAddr::V4(Ipv4Addr::UNSPECIFIED), v4, true),
            (v6, IpAddr::V6(Ipv6Addr::UNSPECIFIED), v6, false),
            (v4, IpAddr::V6(Ipv6Addr::UNSPECIFIED), v4, false),
        ] {
            let listener = TcpListener::bind(SocketAddr::new(control_ip, 0))
                .await
                .unwrap();
            let endpoint = listener.local_addr().unwrap();
            let mut relay = UdpSocket::bind(SocketAddr::new(ip, 0)).await.unwrap();
            while relay.local_addr().unwrap().port() == endpoint.port() {
                relay = UdpSocket::bind(SocketAddr::new(ip, 0)).await.unwrap();
            }
            let udp_endpoint = relay.local_addr().unwrap();
            let server = tokio::spawn(async move {
                let (mut control, _) = listener.accept().await.unwrap();
                negotiate(&mut control, authenticated).await;
                let reply =
                    encode_socks5_reply(0, &Destination::Ip(advertised), udp_endpoint.port())
                        .unwrap();
                control.write_all(reply.as_bytes()).await.unwrap();
                assert_eq!(control.read(&mut [0]).await.unwrap(), 0);
            });
            let dns = LocalDns::start(DnsReply::Missing).await;
            let state = proxy_snapshot(endpoint, authenticated);
            dns.install(&state);
            let route = state.registry.resolve_name("proxy").unwrap();
            let proxy = state.connect_udp_proxy(route).await.unwrap();
            assert_eq!(proxy.socket.peer_addr().unwrap(), udp_endpoint);
            assert_eq!(proxy.control.peer_addr().unwrap(), endpoint);
            proxy.socket.send(b"probe").await.unwrap();
            let mut buffer = [0; 32];
            let (length, source) = relay.recv_from(&mut buffer).await.unwrap();
            assert_eq!(&buffer[..length], b"probe");
            let stranger = UdpSocket::bind(SocketAddr::new(ip, 0)).await.unwrap();
            stranger.send_to(b"injected", source).await.unwrap();
            relay.send_to(b"accepted", source).await.unwrap();
            let length = proxy.socket.recv(&mut buffer).await.unwrap();
            assert_eq!(&buffer[..length], b"accepted");
            assert!(!server.is_finished(), "UDP proxy must retain its TCP owner");
            assert!(dns.queries.lock().unwrap().is_empty());
            drop(proxy);
            server.await.unwrap();
            let _released = UdpSocket::bind(source)
                .await
                .expect("dropping proxy closes its UDP socket");
            state.shutdown_resolver().await;
        }
    })
    .await
    .expect("local SOCKS5 UDP initialization must complete and release resources");
}

#[tokio::test]
async fn udp_proxy_domain_bound_and_proxy_endpoint_use_the_shared_dns() {
    tokio::time::timeout(Duration::from_secs(3), async {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let endpoint = listener.local_addr().unwrap();
        let relay = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let udp_endpoint = relay.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut control, _) = listener.accept().await.unwrap();
            negotiate(&mut control, false).await;
            let reply = encode_socks5_reply(0, &Destination::Domain("relay.integration.test".into()), udp_endpoint.port()).unwrap();
            control.write_all(reply.as_bytes()).await.unwrap();
            assert_eq!(control.read(&mut [0]).await.unwrap(), 0);
        });
        let dns = LocalDns::start(DnsReply::Address(Ipv4Addr::LOCALHOST)).await;
        let state = snapshot(&format!("proxies: [{{name: proxy, type: socks5, server: proxy.integration.test, port: {}, udp: true}}]\nrules: ['MATCH,proxy']", endpoint.port()));
        dns.install(&state);
        let proxy = state.connect_udp_proxy(state.registry.resolve_name("proxy").unwrap()).await.unwrap();
        assert_eq!(proxy.socket.peer_addr().unwrap(), udp_endpoint);
        assert_eq!(*dns.queries.lock().unwrap(), ["proxy.integration.test.", "relay.integration.test."]);
        drop(proxy);
        server.await.unwrap();
        state.shutdown_resolver().await;
    }).await.expect("BND domain is a bounded shared-resolver extension");
}

#[tokio::test]
async fn udp_proxy_zero_bound_port_fails_without_bound_dns_and_closes_control() {
    tokio::time::timeout(Duration::from_secs(3), async {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let endpoint = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut control, _) = listener.accept().await.unwrap();
            negotiate(&mut control, false).await;
            let reply = encode_socks5_reply(
                0,
                &Destination::Domain("must-not-resolve.integration.test".into()),
                0,
            )
            .unwrap();
            control.write_all(reply.as_bytes()).await.unwrap();
            assert_eq!(control.read(&mut [0]).await.unwrap(), 0);
        });
        let dns = LocalDns::start(DnsReply::Silent).await;
        let state = proxy_snapshot(endpoint, false);
        dns.install(&state);
        let result = state
            .connect_udp_proxy(state.registry.resolve_name("proxy").unwrap())
            .await;
        assert!(matches!(result, Err(error) if error.kind() == io::ErrorKind::InvalidData));
        server.await.unwrap();
        assert!(dns.queries.lock().unwrap().is_empty());
        state.shutdown_resolver().await;
    })
    .await
    .expect("a zero BND port must fail promptly");
}

#[tokio::test]
async fn udp_proxy_bound_dns_failure_closes_the_tcp_owner() {
    tokio::time::timeout(Duration::from_secs(3), async {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let endpoint = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut control, _) = listener.accept().await.unwrap();
            negotiate(&mut control, false).await;
            let reply = encode_socks5_reply(
                0,
                &Destination::Domain("missing-relay.integration.test".into()),
                5353,
            )
            .unwrap();
            control.write_all(reply.as_bytes()).await.unwrap();
            assert_eq!(control.read(&mut [0]).await.unwrap(), 0);
        });
        let dns = LocalDns::start(DnsReply::Missing).await;
        let state = proxy_snapshot(endpoint, false);
        dns.install(&state);
        let result = state
            .connect_udp_proxy(state.registry.resolve_name("proxy").unwrap())
            .await;
        assert!(matches!(result, Err(error) if error.kind() == io::ErrorKind::NotFound));
        server.await.unwrap();
        assert!((1..=2).contains(&dns.queries.lock().unwrap().len()));
        state.shutdown_resolver().await;
    })
    .await
    .expect("negative relay DNS must release the initialized TCP control");
}

#[tokio::test]
async fn udp_proxy_disabled_or_wrong_route_fails_before_dns_or_network() {
    let state = snapshot("proxies: [{name: disabled, type: socks5, server: must-not-resolve.integration.test, port: 1080}, {name: http, type: http, server: must-not-resolve.integration.test, port: 8080, udp: true}]\nproxy-groups: [{name: choice, type: select, proxies: [disabled, DIRECT]}]\nrules: ['MATCH,DIRECT']");
    for route in [
        DIRECT_ROUTE,
        REJECT_ROUTE,
        REJECT_DROP_ROUTE,
        u16::MAX,
        state.routes.lookup("choice").unwrap(),
        state.registry.resolve_name("disabled").unwrap(),
        state.registry.resolve_name("http").unwrap(),
    ] {
        let result = state.connect_udp_proxy(route).await;
        assert!(matches!(result, Err(error) if error.kind() == io::ErrorKind::Unsupported));
    }
    assert!(state.resolver.get().is_none());
}

#[tokio::test]
async fn udp_proxy_authentication_failure_releases_control() {
    tokio::time::timeout(Duration::from_secs(3), async {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let endpoint = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut control, _) = listener.accept().await.unwrap();
            let mut greeting = [0; 3];
            control.read_exact(&mut greeting).await.unwrap();
            assert_eq!(greeting, [5, 1, 2]);
            control.write_all(&[5, 0xff]).await.unwrap();
            assert_eq!(control.read(&mut [0]).await.unwrap(), 0);
        });
        let dns = LocalDns::start(DnsReply::Missing).await;
        let state = proxy_snapshot(endpoint, true);
        dns.install(&state);
        let result = state
            .connect_udp_proxy(state.registry.resolve_name("proxy").unwrap())
            .await;
        assert!(matches!(result, Err(error) if error.kind() == io::ErrorKind::PermissionDenied));
        server.await.unwrap();
        state.shutdown_resolver().await;
    })
    .await
    .expect("denied authentication must not retain control sockets");
}

#[tokio::test]
async fn udp_proxy_cancellation_during_handshake_or_bound_dns_closes_control() {
    for waiting_for_dns in [false, true] {
        tokio::time::timeout(Duration::from_secs(3), async {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let endpoint = listener.local_addr().unwrap();
            let (ready, observed) = oneshot::channel();
            let server = tokio::spawn(async move {
                let (mut control, _) = listener.accept().await.unwrap();
                negotiate(&mut control, false).await;
                if waiting_for_dns {
                    let reply = encode_socks5_reply(
                        0,
                        &Destination::Domain("slow-relay.integration.test".into()),
                        5353,
                    )
                    .unwrap();
                    control.write_all(reply.as_bytes()).await.unwrap();
                }
                ready.send(()).unwrap();
                assert_eq!(control.read(&mut [0]).await.unwrap(), 0);
            });
            let dns = LocalDns::start(DnsReply::Silent).await;
            let state = Arc::new(proxy_snapshot(endpoint, false));
            dns.install(&state);
            let pending = state.clone();
            let route = state.registry.resolve_name("proxy").unwrap();
            let task = tokio::spawn(async move { pending.connect_udp_proxy(route).await });
            observed.await.unwrap();
            if waiting_for_dns {
                dns.observed.notified().await;
            }
            task.abort();
            assert!(task.await.unwrap_err().is_cancelled());
            server.await.unwrap();
            state.shutdown_resolver().await;
        })
        .await
        .expect("cancelled proxy initialization must close its TCP owner");
    }
}

async fn maximum_socks_udp_datagrams(relay_ip: IpAddr, target_ip: IpAddr) {
    use crate::udp_channel::{UdpChannel, DATAGRAM_CAPACITY};
    use mihomo_protocol::{parse_socks5_udp_datagram, socks_address_to_destination};
    tokio::time::timeout(Duration::from_secs(5), async {
        let listener = TcpListener::bind(SocketAddr::new(relay_ip, 0))
            .await
            .unwrap();
        let endpoint = listener.local_addr().unwrap();
        let relay = UdpSocket::bind(SocketAddr::new(relay_ip, 0)).await.unwrap();
        mihomo_transport::configure_udp_buffers(&relay).unwrap();
        let relay_address = relay.local_addr().unwrap();
        let target = SocketAddr::new(target_ip, relay_address.port());
        let state = proxy_snapshot(endpoint, false);
        let route = state.registry.resolve_name("proxy").unwrap();
        // No spawned fixture: cancellation drops both handshake futures and
        // their owned TCP sockets together.
        let (channel, mut control) = tokio::join!(
            UdpChannel::open(&state, UdpRoute::Socks5 { route, target }),
            async {
                let (mut control, _) = listener.accept().await.unwrap();
                negotiate(&mut control, false).await;
                let reply =
                    encode_socks5_reply(0, &Destination::Ip(relay_ip), relay_address.port())
                        .unwrap();
                control.write_all(reply.as_bytes()).await.unwrap();
                control
            }
        );
        let mut channel = channel.unwrap();
        let outer_limit: usize = if relay_ip.is_ipv4() { 65507 } else { 65527 };
        let target_limit: usize = if target_ip.is_ipv4() { 65507 } else { 65527 };
        let header_length = if target_ip.is_ipv4() { 10 } else { 22 };
        let maximum = target_limit.min(outer_limit - header_length);
        let maximum: Vec<u8> = (0..maximum).map(|index| (index % 251) as u8).collect();
        let mut buffer = vec![0; DATAGRAM_CAPACITY];
        let mut wire = vec![0; DATAGRAM_CAPACITY];
        let mut upstream_source = None;
        for payload in [maximum.as_slice(), b"after-maximum\0\xff", b""] {
            buffer[..payload.len()].copy_from_slice(payload);
            assert!(channel
                .send(target, &mut buffer, 0..payload.len())
                .await
                .unwrap());
            let (length, source) = relay.recv_from(&mut wire).await.unwrap();
            assert_eq!(length, header_length + payload.len());
            assert!(length <= outer_limit);
            let packet = parse_socks5_udp_datagram(&wire[..length]).unwrap();
            assert_eq!(
                socks_address_to_destination(&packet.address),
                Some(Destination::Ip(target_ip))
            );
            assert_eq!(packet.address.port, target.port());
            assert_eq!(packet.payload, payload);
            if let Some(previous) = upstream_source {
                assert_eq!(
                    source, previous,
                    "large packets must not reopen the UDP channel"
                );
            }
            upstream_source = Some(source);
            assert_eq!(
                relay.send_to(&wire[..length], source).await.unwrap(),
                length
            );
            let received = channel.recv(&mut buffer).await.unwrap();
            let (reply_source, decoded) = channel.decode(&mut buffer[..received]).unwrap();
            assert_eq!(reply_source, target);
            assert_eq!(&buffer[decoded], payload);
        }
        drop(channel);
        assert_eq!(control.read(&mut [0; 1]).await.unwrap(), 0);
        let _released = UdpSocket::bind(upstream_source.unwrap()).await.unwrap();
        state.shutdown_resolver().await;
    })
    .await
    .expect("maximum SOCKS UDP datagrams must preserve payload and release sockets");
}

#[tokio::test]
async fn socks_udp_ipv4_maximum_datagrams_and_following_small_empty_packets() {
    for target_ip in [Ipv4Addr::LOCALHOST.into(), Ipv6Addr::LOCALHOST.into()] {
        maximum_socks_udp_datagrams(Ipv4Addr::LOCALHOST.into(), target_ip).await;
    }
}

#[tokio::test]
async fn socks_udp_ipv6_maximum_datagrams_and_following_small_empty_packets() {
    for target_ip in [Ipv4Addr::LOCALHOST.into(), Ipv6Addr::LOCALHOST.into()] {
        maximum_socks_udp_datagrams(Ipv6Addr::LOCALHOST.into(), target_ip).await;
    }
}
