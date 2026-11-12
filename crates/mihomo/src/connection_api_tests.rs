//! Exercise the controller and proxy listener together over actual sockets.

use std::io;
use std::net::SocketAddr;
use std::time::Duration;

use mihomo_config::parse_config_str;
use serde_json::Value;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::oneshot;
use tokio::task::JoinSet;
use tokio::time::{timeout, Instant};

use crate::ProxyServer;

pub(super) async fn api(address: SocketAddr, method: &str, path: &str) -> (u16, Vec<u8>) {
    timeout(Duration::from_secs(3), async {
        let mut socket = TcpStream::connect(address).await.unwrap();
        socket
            .write_all(
                format!(
                    "{method} {path} HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer synthetic-connection-api\r\nConnection: close\r\n\r\n"
                )
                .as_bytes(),
            )
            .await
            .unwrap();
        let mut response = Vec::new();
        socket.take(65537).read_to_end(&mut response).await.unwrap();
        assert!(response.len() <= 65536);
        let end = response.windows(4).position(|part| part == b"\r\n\r\n").unwrap() + 4;
        let status = std::str::from_utf8(&response[..end])
            .unwrap()
            .split_whitespace()
            .nth(1)
            .unwrap()
            .parse()
            .unwrap();
        (status, response[end..].to_vec())
    })
    .await
    .unwrap()
}

#[tokio::test]
async fn connection_api_closes_a_real_tcp_flow_and_preserves_totals() {
    timeout(Duration::from_secs(15), async {
    let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target = origin.local_addr().unwrap();
    let mixed_reservation = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mixed = mixed_reservation.local_addr().unwrap();
    let mut config = parse_config_str(&format!(
        "mixed-port: {}\nprofile: {{store-selected: false}}\nsecret: synthetic-connection-api\nrules: ['MATCH,DIRECT']\n",
        mixed.port()
    ))
    .unwrap();
    config.controller.address = Some("127.0.0.1:0".parse().unwrap());
    drop(mixed_reservation);
    let server = ProxyServer::bind(&config).await.unwrap();
    let controller = server.controller_addr().unwrap().unwrap();
    let (stop, stopped) = oneshot::channel();
    let mut jobs = JoinSet::new();
    jobs.spawn(async move {
        server
            .serve(async { let _ = stopped.await; })
            .await
            .map_err(io::Error::other)
    });
    jobs.spawn(async move {
        let (mut socket, _) = origin.accept().await?;
        let mut request = [0; 6];
        socket.read_exact(&mut request).await?;
        assert_eq!(&request, b"upload");
        socket.write_all(b"reply").await?;
        let mut byte = [0];
        assert_eq!(socket.read(&mut byte).await?, 0, "DELETE did not close the upstream");
        Ok(())
    });

    let mut client = TcpStream::connect(mixed).await.unwrap();
    let source = client.local_addr().unwrap();
    client.write_all(&[5, 1, 0]).await.unwrap();
    let mut greeting = [0; 2];
    timeout(Duration::from_secs(3), client.read_exact(&mut greeting))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(greeting, [5, 0]);
    let mut request = vec![5, 1, 0, 1, 127, 0, 0, 1];
    request.extend_from_slice(&target.port().to_be_bytes());
    request.extend_from_slice(b"upload");
    client.write_all(&request).await.unwrap();
    let mut reply = [0; 15];
    timeout(Duration::from_secs(3), client.read_exact(&mut reply)).await.unwrap().unwrap();
    assert_eq!(&reply[..4], &[5, 0, 0, 1]);
    assert_eq!(&reply[10..], b"reply");

    let (status, body) = api(controller, "GET", "/connections").await;
    assert_eq!(status, 200);
    let snapshot: Value = serde_json::from_slice(&body).unwrap();
    let connections = snapshot["connections"].as_array().unwrap();
    assert_eq!(connections.len(), 1);
    let connection = &connections[0];
    let id = connection["id"].as_str().unwrap();
    assert_eq!(id.as_bytes()[14], b'4');
    assert_eq!(connection["metadata"]["sourcePort"], source.port().to_string());
    assert_eq!(connection["metadata"]["inboundPort"], mixed.port().to_string());
    assert_eq!(connection["metadata"]["destinationPort"], target.port().to_string());
    assert_eq!(connection["metadata"]["type"], "Socks5");
    assert_eq!(connection["metadata"]["inboundName"], "DEFAULT-MIXED");
    assert_eq!(connection["upload"], 6);
    assert_eq!(connection["download"], 5);
    assert_eq!(connection["chains"], serde_json::json!(["DIRECT"]));
    let (status, body) = api(controller, "DELETE", &format!("/connections/{id}")).await;
    assert_eq!(status, 204);
    assert!(body.is_empty());
    let mut byte = [0];
    match timeout(Duration::from_secs(3), client.read(&mut byte)).await.unwrap() {
        Ok(0) => {}
        Err(error) if error.kind() == io::ErrorKind::ConnectionReset => {}
        other => panic!("DELETE did not close the downstream: {other:?}"),
    }
    let deadline = Instant::now() + Duration::from_secs(3);
    loop {
        let (status, body) = api(controller, "GET", "/connections").await;
        assert_eq!(status, 200);
        let snapshot: Value = serde_json::from_slice(&body).unwrap();
        if snapshot["connections"].is_null() {
            assert_eq!(snapshot["uploadTotal"], 6);
            assert_eq!(snapshot["downloadTotal"], 5);
            break;
        }
        assert!(Instant::now() < deadline, "cancelled connection was retained");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    stop.send(()).unwrap();
    timeout(Duration::from_secs(3), async {
        while let Some(result) = jobs.join_next().await {
            result.unwrap().unwrap();
        }
    })
    .await
    .unwrap();
    })
    .await
    .unwrap();
}
