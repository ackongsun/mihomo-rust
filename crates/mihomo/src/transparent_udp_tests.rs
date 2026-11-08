use super::*;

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
