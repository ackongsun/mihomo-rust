use std::time::Duration;

use mihomo_common::{Destination, FlowMetadata, Network};
use mihomo_config::parse_config_str;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
    time::timeout,
};

use super::*;

fn snapshot(groups: &str) -> Arc<RuntimeSnapshot> {
    let config =
        parse_config_str(&format!("proxy-groups:\n{groups}\nrules: ['MATCH,auto']")).unwrap();
    let snapshot = Arc::new(RuntimeSnapshot::from_config(&config).unwrap());
    snapshot.initialize_resolver().unwrap();
    snapshot
}

#[tokio::test]
async fn prepared_checks_do_not_connect_and_serving_publishes_real_health() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let snapshot = snapshot(&format!(
        "  - {{name: auto, type: url-test, proxies: [REJECT, DIRECT], url: 'http://{address}/health', interval: 300}}"
    ));
    let prepared = Prepared::new(snapshot.clone()).unwrap();
    assert!(timeout(Duration::from_millis(20), listener.accept())
        .await
        .is_err());
    let flow = FlowMetadata::new(Network::Tcp, Destination::Ip(address.ip()), address.port());
    let before = snapshot.tcp_route(&flow).await.unwrap();
    let (stop, stopped) = watch::channel(false);
    let service = tokio::spawn(prepared.serve(stopped));
    let (mut socket, _) = timeout(Duration::from_secs(2), listener.accept())
        .await
        .unwrap()
        .unwrap();
    let mut request = [0; 1024];
    let mut used = 0;
    timeout(Duration::from_secs(2), async {
        while !request[..used].windows(4).any(|part| part == b"\r\n\r\n") {
            let count = socket.read(&mut request[used..]).await.unwrap();
            assert_ne!(count, 0);
            used += count;
        }
    })
    .await
    .unwrap();
    assert!(request[..used].starts_with(b"HEAD /health HTTP/1.1\r\n"));
    socket
        .write_all(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n")
        .await
        .unwrap();
    timeout(Duration::from_secs(2), async {
        while snapshot.proxy_info("auto").unwrap().now != Some("DIRECT") {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    assert_ne!(snapshot.tcp_route(&flow).await.unwrap(), before);
    stop.send(true).unwrap();
    timeout(Duration::from_secs(2), service)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    snapshot.shutdown_resolver().await;
}

#[tokio::test]
async fn scheduler_bounds_inflight_probes_and_shutdown_closes_them() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let groups = (0..12)
        .map(|index| {
            let name = if index == 0 { "auto".to_string() } else { format!("auto{index}") };
            format!("  - {{name: {name}, type: url-test, proxies: [DIRECT], url: 'http://{address}/', interval: 300}}")
        })
        .collect::<Vec<_>>()
        .join("\n");
    let snapshot = snapshot(&groups);
    let prepared = Prepared::new(snapshot.clone()).unwrap();
    let (stop, stopped) = watch::channel(false);
    let service = tokio::spawn(prepared.serve(stopped));
    let mut sockets = Vec::new();
    for _ in 0..MAX_PROBES {
        let (socket, _) = timeout(Duration::from_secs(2), listener.accept())
            .await
            .unwrap()
            .unwrap();
        sockets.push(socket);
    }
    assert!(timeout(Duration::from_millis(20), listener.accept())
        .await
        .is_err());
    stop.send(true).unwrap();
    timeout(Duration::from_secs(2), service)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    for mut socket in sockets {
        timeout(Duration::from_secs(2), async {
            let mut bytes = [0; 1024];
            loop {
                match socket.read(&mut bytes).await {
                    Ok(0) => break,
                    Ok(_) => {}
                    Err(error)
                        if matches!(
                            error.kind(),
                            io::ErrorKind::ConnectionReset | io::ErrorKind::ConnectionAborted
                        ) =>
                    {
                        break
                    }
                    Err(error) => panic!("unexpected probe shutdown error: {error}"),
                }
            }
        })
        .await
        .unwrap();
    }
    snapshot.shutdown_resolver().await;
}
