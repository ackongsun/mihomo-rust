//! Real SOCKS UDP and controller sockets share the application's runtime.
use std::net::SocketAddr;
use std::time::Duration;

use mihomo_config::parse_config_str;
use serde_json::Value;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::oneshot;
use tokio::task::JoinSet;
use tokio::time::{timeout, Instant};

use crate::connection_api_tests::api;
use crate::ProxyServer;

async fn exchange(client: &UdpSocket, relay: SocketAddr, origin: &UdpSocket, payload: &[u8]) {
    timeout(Duration::from_secs(3), async {
        let target = origin.local_addr().unwrap();
        let mut frame = vec![0, 0, 0, 1, 127, 0, 0, 1];
        frame.extend_from_slice(&target.port().to_be_bytes());
        frame.extend_from_slice(payload);
        client.send_to(&frame, relay).await.unwrap();
        let mut bytes = [0; 256];
        let (length, peer) = origin.recv_from(&mut bytes).await.unwrap();
        assert_eq!(&bytes[..length], payload);
        origin.send_to(&bytes[..length], peer).await.unwrap();
        let (length, peer) = client.recv_from(&mut bytes).await.unwrap();
        assert_eq!(peer, relay);
        assert_eq!(&bytes[..length], &frame);
    })
    .await
    .unwrap();
}

async fn snapshot(address: SocketAddr) -> Value {
    let (status, body) = api(address, "GET", "/connections").await;
    assert_eq!(status, 200);
    serde_json::from_slice(&body).unwrap()
}

#[tokio::test]
async fn udp_connection_api_closes_the_source_and_keeps_authenticated_control_for_new_packets() {
    timeout(Duration::from_secs(15), async {
        let reservation = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mixed = reservation.local_addr().unwrap();
        let mut config = parse_config_str(&format!(
            "mixed-port: {}\nprofile: {{store-selected: false}}\nsecret: synthetic-connection-api\nauthentication: ['udp-user:synthetic-password']\nrules: ['MATCH,DIRECT']\n",
            mixed.port()
        )).unwrap();
        config.controller.address = Some("127.0.0.1:0".parse().unwrap());
        drop(reservation);
        let server = ProxyServer::bind(&config).await.unwrap();
        let controller = server.controller_addr().unwrap().unwrap();
        let (stop, stopped) = oneshot::channel();
        let mut jobs = JoinSet::new();
        jobs.spawn(server.serve(async { let _ = stopped.await; }));

        let mut control = TcpStream::connect(mixed).await.unwrap();
        control.write_all(&[5, 1, 2]).await.unwrap();
        let mut reply = [0; 2];
        control.read_exact(&mut reply).await.unwrap();
        assert_eq!(reply, [5, 2]);
        let user = b"udp-user";
        let password = b"synthetic-password";
        let mut auth = vec![1, user.len() as u8];
        auth.extend_from_slice(user);
        auth.push(password.len() as u8);
        auth.extend_from_slice(password);
        control.write_all(&auth).await.unwrap();
        control.read_exact(&mut reply).await.unwrap();
        assert_eq!(reply, [1, 0]);
        control.write_all(&[5, 3, 0, 1, 0, 0, 0, 0, 0, 0]).await.unwrap();
        let mut reply = [0; 10];
        control.read_exact(&mut reply).await.unwrap();
        assert_eq!(&reply[..4], &[5, 0, 0, 1]);
        let relay = SocketAddr::from(([reply[4], reply[5], reply[6], reply[7]], u16::from_be_bytes([reply[8], reply[9]])));
        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let first = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let second = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        assert!(snapshot(controller).await["connections"].is_null());

        exchange(&client, relay, &first, b"first").await;
        let before = snapshot(controller).await;
        let entries = before["connections"].as_array().unwrap();
        assert_eq!(entries.len(), 1);
        let entry = &entries[0];
        let id = entry["id"].as_str().unwrap().to_owned();
        assert_eq!(entry["metadata"]["network"], "udp");
        assert_eq!(entry["metadata"]["sourcePort"], client.local_addr().unwrap().port().to_string());
        assert_eq!(entry["metadata"]["inboundPort"], mixed.port().to_string());
        assert_eq!(entry["metadata"]["inboundName"], "DEFAULT-SOCKS");
        assert_eq!(entry["metadata"]["inboundUser"], "udp-user");
        assert_eq!(entry["metadata"]["destinationPort"], first.local_addr().unwrap().port().to_string());
        assert_eq!(entry["upload"], 5);
        assert_eq!(entry["download"], 5);
        exchange(&client, relay, &second, b"other").await;
        let two_targets = snapshot(controller).await;
        let entries = two_targets["connections"].as_array().unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0]["id"], id);
        assert_eq!(entries[0]["metadata"], entry["metadata"]);
        assert_eq!(entries[0]["upload"], 10);
        assert_eq!(entries[0]["download"], 10);

        let (status, body) = api(controller, "DELETE", &format!("/connections/{id}")).await;
        assert_eq!(status, 204);
        assert!(body.is_empty());
        // No sleeps or functional retries: the first new datagram must create
        // a fresh source generation even when the cancelled owner has not run.
        exchange(&client, relay, &second, b"new").await;
        let after = snapshot(controller).await;
        let entries = after["connections"].as_array().unwrap();
        assert_eq!(entries.len(), 1);
        assert_ne!(entries[0]["id"], id);
        assert_eq!(entries[0]["metadata"]["destinationPort"], second.local_addr().unwrap().port().to_string());
        assert_eq!(entries[0]["upload"], 3);
        assert_eq!(entries[0]["download"], 3);
        assert_eq!(after["uploadTotal"], 13);
        assert_eq!(after["downloadTotal"], 13);
        assert_eq!(api(controller, "DELETE", "/connections").await, (204, Vec::new()));
        let deadline = Instant::now() + Duration::from_secs(3);
        loop {
            if snapshot(controller).await["connections"].is_null() { break; }
            assert!(Instant::now() < deadline, "UDP source record was retained");
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(control.try_read(&mut [0]).unwrap_err().kind(), std::io::ErrorKind::WouldBlock);
        control.shutdown().await.unwrap();
        stop.send(()).unwrap();
        timeout(Duration::from_secs(3), async {
            while let Some(result) = jobs.join_next().await { result.unwrap().unwrap(); }
        }).await.unwrap();
    }).await.unwrap();
}
