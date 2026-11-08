use super::*;

#[test]
fn wildcard_guards_respect_canonical_address_family() {
    let listener = "[::1]:7892".parse().unwrap();
    let local = ["192.0.2.7".parse().unwrap(), "2001:db8::7".parse().unwrap()];
    let v4_dns = "0.0.0.0:1053".parse().unwrap();
    let v6_dns = "[::]:1053".parse().unwrap();
    for address in ["[::1]:1053", "[2001:db8::7]:1053"] {
        assert!(
            !guarded_target(listener, address.parse().unwrap(), &local, &[v4_dns]),
            "{address}"
        );
    }
    for address in [
        "127.0.0.1:1053",
        "192.0.2.7:1053",
        "[::ffff:127.0.0.1]:1053",
    ] {
        assert!(
            !guarded_target(listener, address.parse().unwrap(), &local, &[v6_dns]),
            "{address}"
        );
    }
    // A dual-stack socket contributes both native wildcard endpoints.
    for address in ["127.0.0.1:1053", "[::ffff:127.0.0.1]:1053", "[::1]:1053"] {
        assert!(
            guarded_target(
                listener,
                address.parse().unwrap(),
                &local,
                &[v4_dns, v6_dns]
            ),
            "{address}"
        );
    }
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
async fn transparent_reply_uses_its_bound_source_and_explicit_client() {
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let source = socket.local_addr().unwrap();
    let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let mut sink = TransparentReply(socket);
    sink.send(source, client.local_addr().unwrap(), b"reply")
        .await
        .unwrap();
    let mut payload = [0; 16];
    let (length, reply_source) = tokio::time::timeout(
        std::time::Duration::from_secs(3),
        client.recv_from(&mut payload),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(reply_source, source);
    assert_eq!(&payload[..length], b"reply");
}

#[test]
fn udp_guard_blocks_udp_listeners_but_allows_local_tcp_only_ports() {
    let listener = "127.0.0.1:7892".parse().unwrap();
    let local = ["192.0.2.7".parse().unwrap(), "2001:db8::7".parse().unwrap()];
    let targets = [
        "127.0.0.1:7893".parse().unwrap(), // another redir UDP listener
        "0.0.0.0:7895".parse().unwrap(),   // TPROXY UDP listener
        "[::]:1053".parse().unwrap(),      // DNS UDP listener
    ];
    for destination in [
        "127.0.0.1:7892",
        "127.0.0.1:7893",
        "192.0.2.7:7895",
        "[2001:db8::7]:1053",
        "[::ffff:127.0.0.1]:7893",
    ] {
        assert!(
            guarded_target(listener, destination.parse().unwrap(), &local, &targets),
            "{destination}"
        );
    }
    for destination in [
        "192.0.2.8:7895",
        "[2001:db8::8]:1053",
        "192.0.2.7:443",
        "127.0.0.1:7890",          // mixed/HTTP/SOCKS bind TCP only
        "127.0.0.1:9090",          // controller binds TCP only
        "[::ffff:127.0.0.1]:7890", // same protocol distinction after canonicalization
    ] {
        assert!(
            !guarded_target(listener, destination.parse().unwrap(), &local, &targets),
            "{destination}"
        );
    }
    assert!(guarded_target(listener, listener, &local, &[]));
    assert!(!guarded_target(
        listener,
        "127.0.0.1:7893".parse().unwrap(),
        &local,
        &[]
    ));
}
