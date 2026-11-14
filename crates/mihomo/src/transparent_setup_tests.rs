//! Client transport lifetime while a transparent outbound handshake is pending.
use super::*;
use mihomo_config::parse_config_str;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpSocket};
use tokio::task::JoinHandle;

fn reserve_target() -> TcpSocket {
    // Keep this non-listening loopback endpoint reserved for the full case, so
    // a routing regression can never turn fixture metadata into external IO.
    let target = TcpSocket::new_v4().unwrap();
    target.bind("127.0.0.1:0".parse().unwrap()).unwrap();
    target
}

async fn bounded<T>(future: impl Future<Output = T>) -> T {
    tokio::time::timeout(Duration::from_secs(3), future)
        .await
        .expect("transparent setup fixture must finish within three seconds")
}

fn snapshot(proxy: SocketAddr) -> Arc<RuntimeSnapshot> {
    let config = parse_config_str(&format!(
        "proxies: [{{name: owned-http, type: http, server: 127.0.0.1, port: {}}}]\nrules: ['MATCH,owned-http']",
        proxy.port()
    ))
    .unwrap();
    let snapshot = Arc::new(RuntimeSnapshot::from_config(&config).unwrap());
    snapshot.initialize_dns(std::path::Path::new(".")).unwrap();
    snapshot.initialize_resolver().unwrap();
    snapshot
}

async fn incoming() -> (TcpStream, TcpStream) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let client = bounded(TcpStream::connect(listener.local_addr().unwrap()))
        .await
        .unwrap();
    let (accepted, _) = bounded(listener.accept()).await.unwrap();
    (client, accepted)
}

async fn connect_head(upstream: &mut TcpStream, target: SocketAddr) {
    let mut head = Vec::new();
    while !head.ends_with(b"\r\n\r\n") {
        assert!(
            head.len() < 8192,
            "synthetic CONNECT header exceeds its bound"
        );
        let mut byte = [0];
        bounded(upstream.read_exact(&mut byte)).await.unwrap();
        head.push(byte[0]);
    }
    assert!(head.starts_with(format!("CONNECT {target} HTTP/1.1\r\n").as_bytes()));
}

async fn pending_tcp(
    inbound_type: &'static str,
) -> (
    TcpStream,
    TcpStream,
    Arc<RuntimeSnapshot>,
    JoinHandle<io::Result<()>>,
    TcpSocket,
) {
    let backend = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let snapshot = snapshot(backend.local_addr().unwrap());
    let target = reserve_target();
    let destination = target.local_addr().unwrap();
    let (client, accepted) = incoming().await;
    let inbound_port = accepted.local_addr().unwrap().port();
    let owner = tokio::spawn(serve_tcp(
        accepted,
        destination,
        inbound_port,
        inbound_type,
        snapshot.clone(),
    ));
    let (mut upstream, _) = bounded(backend.accept()).await.unwrap();
    connect_head(&mut upstream, destination).await;
    assert!(!owner.is_finished());
    assert!(snapshot.connections().snapshot().connections.is_empty());
    (client, upstream, snapshot, owner, target)
}

#[tokio::test]
async fn client_rst_cancels_pending_transparent_http_setup_and_leaves_no_tracker() {
    for inbound_type in ["Redir", "TProxy"] {
        let (client, mut upstream, snapshot, owner, _target) = pending_tcp(inbound_type).await;
        client.set_zero_linger().unwrap();
        drop(client);
        bounded(async {
            assert_eq!(upstream.read(&mut [0]).await.unwrap(), 0);
            owner.await.unwrap().unwrap();
        })
        .await;
        let view = snapshot.connections().snapshot();
        assert!(view.connections.is_empty());
        assert_eq!((view.upload_total, view.download_total), (0, 0));
        snapshot.shutdown_resolver().await;
    }
}

#[tokio::test]
async fn queued_payload_and_fin_survive_pending_transparent_http_setup() {
    for inbound_type in ["Redir", "TProxy"] {
        let (mut client, mut upstream, snapshot, owner, _target) = pending_tcp(inbound_type).await;
        let payload: Vec<_> = (0..8193).map(|index| (index % 251) as u8).collect();
        bounded(client.write_all(&payload)).await.unwrap();
        client.shutdown().await.unwrap();
        // FIN ends the client's upload, while its queued bytes and response
        // direction remain owned until the HTTP tunnel finishes establishing.
        assert!(
            tokio::time::timeout(Duration::from_millis(40), upstream.read(&mut [0]))
                .await
                .is_err()
        );
        assert!(!owner.is_finished());
        upstream
            .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            .await
            .unwrap();
        let mut upload = Vec::new();
        bounded(upstream.read_to_end(&mut upload)).await.unwrap();
        assert_eq!(upload, payload);
        upstream.write_all(b"tail-after-client-fin").await.unwrap();
        upstream.shutdown().await.unwrap();
        let mut response = Vec::new();
        bounded(client.read_to_end(&mut response)).await.unwrap();
        assert_eq!(response, b"tail-after-client-fin");
        bounded(owner).await.unwrap().unwrap();
        let view = snapshot.connections().snapshot();
        assert!(view.connections.is_empty());
        assert_eq!(view.upload_total, payload.len() as u64);
        assert_eq!(view.download_total, response.len() as u64);
        snapshot.shutdown_resolver().await;
    }
}

#[tokio::test]
async fn aborting_transparent_owner_closes_its_pending_http_setup() {
    for inbound_type in ["Redir", "TProxy"] {
        let (mut client, mut upstream, snapshot, owner, _target) = pending_tcp(inbound_type).await;
        owner.abort();
        assert!(bounded(owner).await.unwrap_err().is_cancelled());
        assert_eq!(bounded(upstream.read(&mut [0])).await.unwrap(), 0);
        assert_eq!(bounded(client.read(&mut [0])).await.unwrap(), 0);
        let view = snapshot.connections().snapshot();
        assert!(view.connections.is_empty());
        assert_eq!((view.upload_total, view.download_total), (0, 0));
        snapshot.shutdown_resolver().await;
    }
}

#[tokio::test]
async fn generic_stream_peer_drop_keeps_pending_setup_until_original_ten_second_deadline() {
    let backend = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let snapshot = snapshot(backend.local_addr().unwrap());
    let target = reserve_target();
    let destination = target.local_addr().unwrap();
    let (client, stream) = tokio::io::duplex(8);
    let owner = tokio::spawn(serve_stream(
        stream,
        "192.0.2.7:32123".parse().unwrap(),
        destination,
        None,
        snapshot.clone(),
    ));
    let (mut upstream, _) = bounded(backend.accept()).await.unwrap();
    connect_head(&mut upstream, destination).await;
    drop(client);
    tokio::time::pause();
    tokio::time::advance(Duration::from_secs(9)).await;
    assert!(!owner.is_finished());
    assert!(snapshot.connections().snapshot().connections.is_empty());
    tokio::time::advance(Duration::from_secs(1)).await;
    tokio::time::resume();
    bounded(owner).await.unwrap().unwrap();
    assert_eq!(bounded(upstream.read(&mut [0])).await.unwrap(), 0);
    let view = snapshot.connections().snapshot();
    assert!(view.connections.is_empty());
    assert_eq!((view.upload_total, view.download_total), (0, 0));
    snapshot.shutdown_resolver().await;
}
