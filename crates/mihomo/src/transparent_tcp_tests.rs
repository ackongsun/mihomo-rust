use super::*;
use mihomo_config::parse_config_str;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

#[test]
fn wildcard_guards_respect_canonical_address_family() {
    let local = ["192.0.2.7".parse().unwrap(), "2001:db8::7".parse().unwrap()];
    let v4 = "0.0.0.0:7890".parse().unwrap();
    let v6 = "[::]:7890".parse().unwrap();
    for address in ["[::1]:7890", "[2001:db8::7]:7890"] {
        assert!(
            !self_target(address.parse().unwrap(), v4, &local),
            "{address}"
        );
    }
    for address in [
        "127.0.0.1:7890",
        "192.0.2.7:7890",
        "[::ffff:127.0.0.1]:7890",
    ] {
        let target = address.parse().unwrap();
        assert!(!self_target(target, v6, &local), "{address}");
        assert!(self_target(target, v4, &local), "{address}");
    }
    for address in ["[::1]:7890", "[2001:db8::7]:7890"] {
        assert!(
            self_target(address.parse().unwrap(), v6, &local),
            "{address}"
        );
    }
    for address in ["192.0.2.8:7890", "[2001:db8::8]:7890", "127.0.0.1:7891"] {
        let target = address.parse().unwrap();
        assert!(!self_target(target, v4, &local));
        assert!(!self_target(target, v6, &local));
    }
}

async fn bounded<T>(future: impl std::future::Future<Output = T>) -> T {
    tokio::time::timeout(Duration::from_secs(3), future)
        .await
        .expect("synthetic transparent TCP fixture deadline")
}

fn snapshot(config: &str) -> Arc<RuntimeSnapshot> {
    let state = Arc::new(RuntimeSnapshot::from_config(&parse_config_str(config).unwrap()).unwrap());
    state.initialize_dns(std::path::Path::new(".")).unwrap();
    state.initialize_resolver().unwrap();
    state
}

async fn incoming() -> (TcpStream, TcpStream) {
    let listener = bounded(TcpListener::bind("127.0.0.1:0")).await.unwrap();
    let client = bounded(TcpStream::connect(listener.local_addr().unwrap()))
        .await
        .unwrap();
    let (accepted, _) = bounded(listener.accept()).await.unwrap();
    (client, accepted)
}

#[tokio::test]
async fn raw_tcp_preserves_protocol_looking_prefix_large_data_and_half_close_tail() {
    let state = snapshot("authentication: ['synthetic:credential']\nrules: ['MATCH,DIRECT']");
    let origin = bounded(TcpListener::bind("127.0.0.1:0")).await.unwrap();
    let target = origin.local_addr().unwrap();
    let (mut client, accepted) = incoming().await;
    let mut payload: Vec<_> = (0..70001).map(|i| (i % 251) as u8).collect();
    payload[..4].copy_from_slice(&[5, 1, 0, 4]);
    let expected = payload.clone();
    let origin_task = tokio::spawn(async move {
        let (mut socket, _) = bounded(origin.accept()).await.unwrap();
        socket.write_all(b"server-first").await.unwrap();
        let mut body = Vec::new();
        bounded(socket.read_to_end(&mut body)).await.unwrap();
        assert_eq!(body, expected);
        socket.write_all(&body).await.unwrap();
        socket.write_all(b"tail-after-fin").await.unwrap();
        socket.shutdown().await.unwrap();
    });
    let owner = tokio::spawn(serve_tcp(accepted, target, 7893, "TProxy", state.clone()));
    let mut banner = [0; 12];
    bounded(client.read_exact(&mut banner)).await.unwrap();
    assert_eq!(&banner, b"server-first");
    bounded(client.write_all(&payload)).await.unwrap();
    client.shutdown().await.unwrap();
    let mut response = Vec::new();
    bounded(client.read_to_end(&mut response)).await.unwrap();
    payload.extend_from_slice(b"tail-after-fin");
    assert_eq!(response, payload);
    bounded(owner).await.unwrap().unwrap();
    bounded(origin_task).await.unwrap();
    state.shutdown_resolver().await;
}

#[tokio::test]
async fn source_rules_apply_without_auth_or_waiting_for_a_client_prefix() {
    let state = snapshot(
        "authentication: ['synthetic:credential']\nrules: ['SRC-IP-CIDR,127.0.0.0/8,REJECT','MATCH,DIRECT']",
    );
    let origin = bounded(TcpListener::bind("127.0.0.1:0")).await.unwrap();
    let (mut client, accepted) = incoming().await;
    let owner = tokio::spawn(serve_tcp(
        accepted,
        origin.local_addr().unwrap(),
        7893,
        "TProxy",
        state.clone(),
    ));
    assert_eq!(bounded(client.read(&mut [0])).await.unwrap(), 0);
    bounded(owner).await.unwrap().unwrap();
    assert!(
        tokio::time::timeout(Duration::from_millis(30), origin.accept())
            .await
            .is_err()
    );
    state.shutdown_resolver().await;
}

#[tokio::test]
async fn unknown_fake_target_and_connection_failure_do_not_emit_protocol_replies() {
    let state = snapshot(
        "dns: {enable: true, enhanced-mode: fake-ip, nameserver: ['127.0.0.1:9'], use-hosts: false}\nrules: ['MATCH,DIRECT']",
    );
    let reservation = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let unused = reservation.local_addr().unwrap();
    drop(reservation);
    for target in ["198.18.0.4:443".parse().unwrap(), unused] {
        let (mut client, accepted) = incoming().await;
        let owner = tokio::spawn(serve_tcp(accepted, target, 7893, "TProxy", state.clone()));
        assert_eq!(bounded(client.read(&mut [0])).await.unwrap(), 0);
        bounded(owner).await.unwrap().unwrap();
    }
    state.shutdown_resolver().await;
}

#[tokio::test]
async fn cancellation_closes_both_directions_during_a_server_first_connection() {
    let state = snapshot("rules: ['MATCH,DIRECT']");
    let origin = bounded(TcpListener::bind("127.0.0.1:0")).await.unwrap();
    let (mut client, accepted) = incoming().await;
    let owner = tokio::spawn(serve_tcp(
        accepted,
        origin.local_addr().unwrap(),
        7893,
        "TProxy",
        state.clone(),
    ));
    let (mut upstream, _) = bounded(origin.accept()).await.unwrap();
    owner.abort();
    assert!(owner.await.unwrap_err().is_cancelled());
    assert_eq!(bounded(client.read(&mut [0])).await.unwrap(), 0);
    assert_eq!(bounded(upstream.read(&mut [0])).await.unwrap(), 0);
    state.shutdown_resolver().await;
}

#[test]
fn transparent_metadata_preserves_full_source_and_rejects_unrepresentable_endpoints() {
    let flow = transparent_flow(
        "192.0.2.7:32123".parse().unwrap(),
        "203.0.113.9:443".parse().unwrap(),
        None,
    )
    .unwrap();
    assert_eq!(flow.source_ip, Some("192.0.2.7".parse().unwrap()));
    assert_eq!(flow.source_port, Some(32123));
    assert_eq!(
        flow.destination,
        Destination::Ip("203.0.113.9".parse().unwrap())
    );
    for target in [
        "0.0.0.0:443",
        "224.0.0.1:443",
        "255.255.255.255:443",
        "127.0.0.1:0",
        "[::]:443",
        "[ff02::1]:443",
        "[fe80::1%2]:443",
    ] {
        assert_eq!(
            transparent_flow(
                "127.0.0.1:1234".parse().unwrap(),
                target.parse().unwrap(),
                None
            )
            .unwrap_err()
            .kind(),
            io::ErrorKind::InvalidInput
        );
    }
    assert!(transparent_flow(
        "[fe80::1%2]:1234".parse().unwrap(),
        "[::1]:443".parse().unwrap(),
        None
    )
    .is_err());
}

#[tokio::test]
async fn caller_owned_stream_preserves_explicit_source_and_half_close() {
    let state = snapshot("rules: ['SRC-IP-CIDR,192.0.2.0/24,DIRECT','MATCH,REJECT']");
    let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target = origin.local_addr().unwrap();
    let (mut client, stream) = tokio::io::duplex(3);
    let owner = tokio::spawn(serve_stream(
        stream,
        "192.0.2.7:32123".parse().unwrap(),
        target,
        None,
        state.clone(),
    ));
    let (mut upstream, _) = bounded(origin.accept()).await.unwrap();
    upstream.write_all(b"hi").await.unwrap();
    let mut banner = [0; 2];
    bounded(client.read_exact(&mut banner)).await.unwrap();
    assert_eq!(&banner, b"hi");
    client.write_all(b"abc").await.unwrap();
    client.shutdown().await.unwrap();
    let mut upload = Vec::new();
    bounded(upstream.read_to_end(&mut upload)).await.unwrap();
    assert_eq!(upload, b"abc");
    upstream.write_all(b"tail").await.unwrap();
    upstream.shutdown().await.unwrap();
    let mut download = Vec::new();
    bounded(client.read_to_end(&mut download)).await.unwrap();
    assert_eq!(download, b"tail");
    bounded(owner).await.unwrap().unwrap();
    state.shutdown_resolver().await;
}

#[tokio::test]
async fn caller_owned_stream_cancel_closes_both_directions() {
    let state = snapshot("rules: ['MATCH,DIRECT']");
    let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let (mut client, stream) = tokio::io::duplex(1);
    let owner = tokio::spawn(serve_stream(
        stream,
        "192.0.2.7:32123".parse().unwrap(),
        origin.local_addr().unwrap(),
        None,
        state.clone(),
    ));
    let (mut upstream, _) = bounded(origin.accept()).await.unwrap();
    owner.abort();
    assert!(owner.await.unwrap_err().is_cancelled());
    assert_eq!(bounded(client.read(&mut [0])).await.unwrap(), 0);
    assert_eq!(bounded(upstream.read(&mut [0])).await.unwrap(), 0);
    state.shutdown_resolver().await;
}

#[tokio::test]
async fn caller_owned_stream_drop_wait_is_cancelled_with_its_owner() {
    let state = snapshot("rules: ['MATCH,REJECT-DROP']");
    let (mut client, stream) = tokio::io::duplex(1);
    tokio::time::pause();
    let owner = tokio::spawn(serve_stream(
        stream,
        "192.0.2.7:32123".parse().unwrap(),
        "203.0.113.8:443".parse().unwrap(),
        None,
        state.clone(),
    ));
    tokio::task::yield_now().await;
    tokio::time::advance(Duration::from_secs(59)).await;
    assert!(!owner.is_finished());
    owner.abort();
    assert!(owner.await.unwrap_err().is_cancelled());
    assert_eq!(bounded(client.read(&mut [0])).await.unwrap(), 0);
    state.shutdown_resolver().await;
}

#[tokio::test]
async fn transparent_socket_routes_by_bound_listener_not_original_target_port() {
    let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target = origin.local_addr().unwrap();
    let listener_port = if target.port() == u16::MAX {
        1
    } else {
        target.port() + 1
    };
    let state = snapshot(&format!(
        "rules: ['IN-PORT,{listener_port},DIRECT', 'MATCH,REJECT']"
    ));
    let (mut client, accepted) = incoming().await;
    let owner = tokio::spawn(serve_tcp(accepted, target, listener_port, "TProxy", state.clone()));
    let (mut upstream, _) = bounded(origin.accept()).await.unwrap();
    upstream.write_all(b"metadata").await.unwrap();
    let mut bytes = [0; 8];
    bounded(client.read_exact(&mut bytes)).await.unwrap();
    assert_eq!(&bytes, b"metadata");
    client.shutdown().await.unwrap();
    upstream.shutdown().await.unwrap();
    bounded(owner).await.unwrap().unwrap();
    state.shutdown_resolver().await;
}

#[test]
fn transparent_metadata_separates_listener_from_source_and_destination() {
    let source = "192.0.2.7:32123".parse().unwrap();
    let target = "203.0.113.9:443".parse().unwrap();
    let transparent = transparent_flow(source, target, Some(7893)).unwrap();
    assert_eq!(transparent.inbound_port, Some(7893));
    assert_eq!(transparent.source_port, Some(32123));
    assert_eq!(transparent.destination_port, 443);
    let tun = transparent_flow(source, target, None).unwrap();
    assert_eq!(tun.inbound_port, None);
    assert_eq!(tun.source_port, Some(32123));
    assert_eq!(tun.destination_port, 443);
}


#[tokio::test]
async fn tracked_caller_stream_keeps_half_close_counts_and_accepts_control_close() {
    let state = snapshot("rules: ['MATCH,DIRECT']");
    let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let (mut client, stream) = tokio::io::duplex(3);
    let owner = tokio::spawn(serve_stream(stream, "192.0.2.7:32123".parse().unwrap(), origin.local_addr().unwrap(), None, state.clone()));
    let (mut upstream, _) = bounded(origin.accept()).await.unwrap();
    client.write_all(b"abc").await.unwrap();
    client.shutdown().await.unwrap();
    let mut upload = Vec::new();
    bounded(upstream.read_to_end(&mut upload)).await.unwrap();
    assert_eq!(upload, b"abc");
    upstream.write_all(b"tail").await.unwrap();
    client.read_exact(&mut [0; 4]).await.unwrap();
    let info = state.connections().snapshot().connections.remove(0);
    let metadata = serde_json::to_value(&info.metadata).unwrap();
    assert_eq!(metadata["type"], "Tun");
    assert_eq!(metadata["inboundName"], "DEFAULT-TUN");
    assert_eq!(metadata["sourcePort"], "32123");
    assert_eq!(metadata["inboundPort"], "0");
    assert_eq!(info.upload, 3);
    assert_eq!(info.download, 4);
    state.connections().close(&info.id);
    bounded(owner).await.unwrap().unwrap();
    assert_eq!(bounded(client.read(&mut [0])).await.unwrap(), 0);
    assert_eq!(bounded(upstream.read(&mut [0])).await.unwrap(), 0);
    assert!(state.connections().snapshot().connections.is_empty());
    state.shutdown_resolver().await;
}

#[tokio::test]
async fn tracked_transparent_socket_uses_actual_accepted_local_address() {
    for kind in ["TProxy", "Redir"] {
        let state = snapshot("rules: ['MATCH,DIRECT']");
        let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let (mut client, accepted) = incoming().await;
        let inbound = accepted.local_addr().unwrap();
        let owner = tokio::spawn(serve_tcp(accepted, origin.local_addr().unwrap(), 7893, kind, state.clone()));
        let (mut upstream, _) = bounded(origin.accept()).await.unwrap();
        upstream.write_all(b"ready").await.unwrap();
        client.read_exact(&mut [0; 5]).await.unwrap();
        let info = state.connections().snapshot().connections.remove(0);
        let metadata = serde_json::to_value(&info.metadata).unwrap();
        assert_eq!(metadata["type"], kind);
        assert_eq!(metadata["inboundIP"], inbound.ip().to_string());
        assert_eq!(metadata["inboundPort"], inbound.port().to_string());
        state.connections().close_all();
        bounded(owner).await.unwrap().unwrap();
        assert_eq!(bounded(client.read(&mut [0])).await.unwrap(), 0);
        assert_eq!(bounded(upstream.read(&mut [0])).await.unwrap(), 0);
        state.shutdown_resolver().await;
    }
}


async fn raw_reject_drop_pair(
    inbound_type: &'static str,
) -> (
    TcpStream,
    tokio::net::TcpSocket,
    Arc<RuntimeSnapshot>,
    tokio::task::JoinHandle<io::Result<()>>,
) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let client = TcpStream::connect(address).await.unwrap();
    let (socket, _) = listener.accept().await.unwrap();
    let target = tokio::net::TcpSocket::new_v4().unwrap();
    target.bind("127.0.0.1:0".parse().unwrap()).unwrap();
    let state = snapshot("rules: ['MATCH,REJECT-DROP']");
    let current = state.clone();
    let destination = target.local_addr().unwrap();
    let owner = tokio::spawn(serve_tcp(socket, destination, address.port(), inbound_type, current));
    bounded(async {
        while state.connections().snapshot().connections.is_empty() {
            tokio::task::yield_now().await;
        }
    }).await;
    (client, target, state, owner)
}

#[tokio::test]
async fn raw_reject_drop_rst_releases_transparent_owner_and_tracker() {
    for inbound_type in ["Redir", "TProxy"] {
        let (client, _target, state, owner) = raw_reject_drop_pair(inbound_type).await;
        assert_eq!(state.connections().snapshot().connections.len(), 1);
        client.set_zero_linger().unwrap();
        drop(client);
        bounded(owner).await.unwrap().unwrap();
        let view = state.connections().snapshot();
        assert!(view.connections.is_empty());
        assert_eq!((view.upload_total, view.download_total), (0, 0));
        state.shutdown_resolver().await;
    }
}

#[tokio::test]
async fn raw_reject_drop_fin_keeps_transparent_owner_until_original_deadline() {
    for inbound_type in ["Redir", "TProxy"] {
        let (mut client, _target, state, owner) = raw_reject_drop_pair(inbound_type).await;
        client.shutdown().await.unwrap();
        tokio::task::yield_now().await;
        tokio::time::pause();
        tokio::time::advance(Duration::from_secs(59)).await;
        assert!(!owner.is_finished());
        assert_eq!(state.connections().snapshot().connections.len(), 1);
        tokio::time::advance(Duration::from_secs(1)).await;
        tokio::time::resume();
        bounded(owner).await.unwrap().unwrap();
        assert_eq!(bounded(client.read(&mut [0])).await.unwrap(), 0);
        assert!(state.connections().snapshot().connections.is_empty());
        state.shutdown_resolver().await;
    }
}
