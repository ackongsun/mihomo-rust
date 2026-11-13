//! Real inbound bytes, read-ahead replay, tracking and half-close ownership.
use super::*;

#[path = "sniff_http2_runtime_tests.rs"]
mod http2_tests;
use mihomo_config::parse_config_str;
use tokio::sync::oneshot;

const WAIT: Duration = Duration::from_secs(5);

async fn bounded<T>(future: impl Future<Output = T>) -> T {
    tokio::time::timeout(WAIT, future)
        .await
        .expect("synthetic sniff runtime deadline")
}

fn config(auth: bool) -> Config {
    parse_config_str(&format!(
        "profile: {{store-selected: false, store-fake-ip: false}}\n{}
sniffer: {{enable: true, override-destination: false, sniff: {{HTTP: {{ports: ['0-65535']}}}}}}
rules: ['DOMAIN,localhost,DIRECT', 'MATCH,REJECT']",
        if auth {
            "authentication: ['user:pass']"
        } else {
            ""
        }
    ))
    .unwrap()
}

async fn incoming() -> (TcpStream, TcpStream) {
    let listener = bounded(TcpListener::bind("127.0.0.1:0")).await.unwrap();
    let client = bounded(TcpStream::connect(listener.local_addr().unwrap()))
        .await
        .unwrap();
    let (accepted, _) = bounded(listener.accept()).await.unwrap();
    (client, accepted)
}

async fn head(socket: &mut TcpStream) -> Vec<u8> {
    let mut bytes = Vec::new();
    while !bytes.ends_with(b"\r\n\r\n") {
        bytes.push(bounded(socket.read_u8()).await.unwrap());
        assert!(bytes.len() <= 8192);
    }
    bytes
}

async fn open(socket: &mut TcpStream, protocol: u8, target: SocketAddr, early: &[u8]) {
    let mut request = match protocol {
        4 => {
            let mut bytes = vec![4, 1];
            bytes.extend_from_slice(&target.port().to_be_bytes());
            bytes.extend_from_slice(&[127, 0, 0, 1, 0]);
            bytes
        }
        5 => {
            bounded(socket.write_all(&[5, 1, 2])).await.unwrap();
            let mut method = [0; 2];
            bounded(socket.read_exact(&mut method)).await.unwrap();
            assert_eq!(method, [5, 2]);
            bounded(socket.write_all(b"\x01\x04user\x04pass")).await.unwrap();
            bounded(socket.read_exact(&mut method)).await.unwrap();
            assert_eq!(method, [1, 0]);
            let mut bytes = vec![5, 1, 0, 1, 127, 0, 0, 1];
            bytes.extend_from_slice(&target.port().to_be_bytes());
            bytes
        }
        _ => format!("CONNECT {target} HTTP/1.1\r\nHost: {target}\r\nProxy-Authorization: Basic dXNlcjpwYXNz\r\n\r\n").into_bytes(),
    };
    request.extend_from_slice(early);
    bounded(socket.write_all(&request)).await.unwrap();
    match protocol {
        4 => {
            let mut response = [0; 8];
            bounded(socket.read_exact(&mut response)).await.unwrap();
            assert_eq!(response[1], 90);
        }
        5 => {
            let mut response = [0; 10];
            bounded(socket.read_exact(&mut response)).await.unwrap();
            assert_eq!(&response[..2], &[5, 0]);
        }
        _ => assert!(head(socket).await.starts_with(b"HTTP/1.1 200")),
    }
}

#[tokio::test]
async fn socks4_socks5_and_connect_replay_coalesced_bytes_track_and_keep_half_close_tail() {
    for protocol in [4, 5, 1] {
        let generations = RuntimeGenerations::from_config(&config(protocol != 4)).unwrap();
        let state = generations.pin().unwrap().snapshot().clone();
        state.initialize_dns(std::path::Path::new(".")).unwrap();
        state.initialize_resolver().unwrap();
        let origin = bounded(TcpListener::bind("127.0.0.1:0")).await.unwrap();
        let target = origin.local_addr().unwrap();
        let (mut client, accepted) = incoming().await;
        let task = tokio::spawn(handle_connection(
            accepted,
            ListenerKind::Mixed,
            generations,
            Arc::new(Budget::new(1)),
            Arc::from([]),
            Arc::from([]),
        ));
        let mut payload = b"POST / HTTP/1.1\r\nHost: localhost\r\n\r\n".to_vec();
        payload.extend((0..70001).map(|index| (index % 251) as u8));
        // Coalesce a full HTTP head and body prefix with the inbound handshake.
        open(&mut client, protocol, target, &payload[..128]).await;
        bounded(client.write_all(&payload[128..])).await.unwrap();
        bounded(client.shutdown()).await.unwrap();
        let (mut peer, _) = bounded(origin.accept()).await.unwrap();
        let mut uploaded = Vec::new();
        bounded(peer.read_to_end(&mut uploaded)).await.unwrap();
        assert_eq!(uploaded, payload, "protocol={protocol}");
        let connections = state.connections().snapshot();
        assert_eq!(connections.connections.len(), 1);
        let record = &connections.connections[0];
        assert_eq!(record.metadata.sniff_host, "localhost");
        assert_eq!(record.metadata.host, "");
        assert_eq!(record.metadata.destination_ip, Some(target.ip()));
        assert_eq!(
            record.metadata.inbound_user,
            if protocol == 4 { "" } else { "user" }
        );
        assert_eq!(record.upload, payload.len() as u64);
        bounded(peer.write_all(&uploaded)).await.unwrap();
        bounded(peer.write_all(b"tail-after-fin")).await.unwrap();
        bounded(peer.shutdown()).await.unwrap();
        let mut response = Vec::new();
        bounded(client.read_to_end(&mut response)).await.unwrap();
        uploaded.extend_from_slice(b"tail-after-fin");
        assert_eq!(response, uploaded);
        bounded(task).await.unwrap().unwrap();
        let final_view = state.connections().snapshot();
        assert!(final_view.connections.is_empty());
        assert_eq!(final_view.upload_total, payload.len() as u64);
        assert_eq!(final_view.download_total, uploaded.len() as u64);
        state.shutdown_resolver().await;
    }
}

#[tokio::test]
async fn transparent_and_tun_streams_share_sniff_routing_and_prefix_replay() {
    for tun in [false, true] {
        let state = Arc::new(RuntimeSnapshot::from_config(&config(false)).unwrap());
        state.initialize_dns(std::path::Path::new(".")).unwrap();
        state.initialize_resolver().unwrap();
        let origin = bounded(TcpListener::bind("127.0.0.1:0")).await.unwrap();
        let target = origin.local_addr().unwrap();
        let (mut client, accepted) = incoming().await;
        let source = client.local_addr().unwrap();
        let task_state = state.clone();
        let task = tokio::spawn(async move {
            if tun {
                crate::transparent_tcp::serve_stream(accepted, source, target, None, task_state)
                    .await
            } else {
                crate::transparent_tcp::serve_tcp(accepted, target, 7893, "Redir", task_state).await
            }
        });
        let payload = b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\nraw-data";
        for fragment in payload.chunks(3) {
            bounded(client.write_all(fragment)).await.unwrap();
            tokio::task::yield_now().await;
        }
        bounded(client.shutdown()).await.unwrap();
        let (mut peer, _) = bounded(origin.accept()).await.unwrap();
        let mut received = Vec::new();
        bounded(peer.read_to_end(&mut received)).await.unwrap();
        assert_eq!(received, payload);
        let record = state.connections().snapshot().connections.remove(0);
        assert_eq!(record.metadata.sniff_host, "localhost");
        assert_eq!(
            record.metadata.inbound_type,
            if tun { "Tun" } else { "Redir" }
        );
        bounded(peer.write_all(b"raw-tail")).await.unwrap();
        bounded(peer.shutdown()).await.unwrap();
        let mut tail = Vec::new();
        bounded(client.read_to_end(&mut tail)).await.unwrap();
        assert_eq!(tail, b"raw-tail");
        bounded(task).await.unwrap().unwrap();
        state.shutdown_resolver().await;
    }
}

#[tokio::test]
async fn server_first_survives_sniff_timeout_then_transfers_both_halves() {
    let mut config = config(false);
    config.rules = vec!["MATCH,DIRECT".into()];
    let state = Arc::new(RuntimeSnapshot::from_config(&config).unwrap());
    state.initialize_dns(std::path::Path::new(".")).unwrap();
    state.initialize_resolver().unwrap();
    let origin = bounded(TcpListener::bind("127.0.0.1:0")).await.unwrap();
    let target = origin.local_addr().unwrap();
    let (mut client, accepted) = incoming().await;
    let task = tokio::spawn(crate::transparent_tcp::serve_tcp(
        accepted,
        target,
        7893,
        "TProxy",
        state.clone(),
    ));
    let (mut peer, _) = bounded(origin.accept()).await.unwrap();
    bounded(peer.write_all(b"banner")).await.unwrap();
    let mut banner = [0; 6];
    bounded(client.read_exact(&mut banner)).await.unwrap();
    assert_eq!(&banner, b"banner");
    bounded(client.write_all(b"request-after-banner"))
        .await
        .unwrap();
    bounded(client.shutdown()).await.unwrap();
    let mut received = Vec::new();
    bounded(peer.read_to_end(&mut received)).await.unwrap();
    assert_eq!(received, b"request-after-banner");
    bounded(peer.write_all(b"tail")).await.unwrap();
    bounded(peer.shutdown()).await.unwrap();
    let mut tail = Vec::new();
    bounded(client.read_to_end(&mut tail)).await.unwrap();
    assert_eq!(tail, b"tail");
    bounded(task).await.unwrap().unwrap();
    state.shutdown_resolver().await;
}

#[tokio::test]
async fn process_shutdown_cancels_silent_sniff_before_an_upstream_dial() {
    let origin = bounded(TcpListener::bind("127.0.0.1:0")).await.unwrap();
    let target = origin.local_addr().unwrap();
    let reservation = bounded(TcpListener::bind("127.0.0.1:0")).await.unwrap();
    let address = reservation.local_addr().unwrap();
    drop(reservation);
    let mut config = config(true);
    config.general.mixed_port = Some(address.port());
    config.runtime.tcp_max_connections = 1;
    let server = ProxyServer::bind(&config).await.unwrap();
    let budget = server.tcp_budget.clone();
    let (stop, stopped) = oneshot::channel();
    let task = tokio::spawn(server.serve(async {
        let _ = stopped.await;
    }));
    let mut client = bounded(TcpStream::connect(address)).await.unwrap();
    open(&mut client, 5, target, &[]).await;
    assert_eq!(budget.in_use(), 1);
    stop.send(()).unwrap();
    bounded(task).await.unwrap().unwrap();
    let mut byte = [0];
    match bounded(client.read(&mut byte)).await {
        Ok(0) => {}
        Err(error) if error.kind() == io::ErrorKind::ConnectionReset => {}
        other => panic!("shutdown retained the silent sniff stream: {other:?}"),
    }
    assert_eq!(budget.in_use(), 0);
    assert!(
        tokio::time::timeout(Duration::from_millis(50), origin.accept())
            .await
            .is_err()
    );
    let _released = bounded(TcpListener::bind(address)).await.unwrap();
}
