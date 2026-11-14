use super::*;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

#[tokio::test]
async fn prefixed_stream_empty_read_preserves_prefix_without_waiting_for_socket() {
    for prefix in [Vec::new(), b"early-tunnel-bytes".to_vec()] {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut client = TcpStream::connect(listener.local_addr().unwrap())
            .await
            .unwrap();
        let (socket, _) = listener.accept().await.unwrap();
        let mut stream = PrefixedStream {
            socket,
            prefix: prefix.clone().into(),
            offset: 0,
        };
        std::future::poll_fn(|cx| {
            let mut out = ReadBuf::new(&mut []);
            assert!(matches!(
                Pin::new(&mut stream).poll_read(cx, &mut out),
                Poll::Ready(Ok(()))
            ));
            assert_eq!(stream.offset, 0);
            assert_eq!(&stream.prefix[..], prefix.as_slice());
            Poll::Ready(())
        })
        .await;
        client.write_all(b"tail").await.unwrap();
        client.shutdown().await.unwrap();
        let mut actual = Vec::new();
        tokio::time::timeout(Duration::from_secs(3), stream.read_to_end(&mut actual))
            .await
            .unwrap()
            .unwrap();
        let mut expected = prefix;
        expected.extend_from_slice(b"tail");
        assert_eq!(actual, expected);
        assert!(stream.prefix.is_empty());
    }
}

#[test]
fn fqdn_authorities_normalize_routing_destinations_and_preserve_wire_host() {
    for require_port in [false, true] {
        let (destination, port, wire) = authority("Example.test...:8080", require_port).unwrap();
        assert_eq!(destination, Destination::Domain("Example.test".into()));
        assert_eq!(port, 8080);
        assert_eq!(wire, "Example.test...:8080");
        let (destination, _, _) = authority("127.0.0.1...:8080", require_port).unwrap();
        assert_eq!(destination, Destination::Ip("127.0.0.1".parse().unwrap()));
    }
}

async fn start(auth: Authenticator) -> (SocketAddr, tokio::task::JoinHandle<io::Result<()>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let snapshot =
        Arc::new(RuntimeSnapshot::from_config(&mihomo_config::Config::default()).unwrap());
    let task = tokio::spawn(async move {
        let (socket, _) = listener.accept().await?;
        // Exercise the handoff of a header and possibly early body bytes
        // already read by mixed-port classification.
        let mut prefix = vec![0; 17];
        let mut socket = socket;
        let count = socket.read(&mut prefix).await?;
        prefix.truncate(count);
        serve(socket, prefix, snapshot, Arc::new(auth), "DEFAULT-HTTP").await
    });
    (address, task)
}

async fn head(socket: &mut TcpStream) -> Vec<u8> {
    let mut result = Vec::new();
    while !result.ends_with(b"\r\n\r\n") {
        result.push(socket.read_u8().await.unwrap());
        assert!(result.len() <= 8192);
    }
    result
}

async fn fixed_response(socket: &mut TcpStream) -> (Vec<u8>, Vec<u8>) {
    let header = head(socket).await;
    let text = String::from_utf8_lossy(&header);
    let length: usize = text
        .lines()
        .find_map(|line| {
            let (name, value) = line.split_once(':')?;
            name.eq_ignore_ascii_case("content-length")
                .then(|| value.trim().parse().unwrap())
        })
        .unwrap_or(0);
    let mut body = vec![0; length];
    socket.read_exact(&mut body).await.unwrap();
    (header, body)
}

use std::net::SocketAddr;
use tokio::net::TcpListener;

#[tokio::test]
async fn large_content_length_streams_and_strips_proxy_and_connection_headers() {
    tokio::time::timeout(Duration::from_secs(5), async {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target = listener.local_addr().unwrap();
        let payload = vec![0x5a; 65537];
        let expected = payload.clone();
        let origin = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let received = String::from_utf8(head(&mut socket).await).unwrap();
            assert!(received.starts_with("POST /upload?q=1 HTTP/1.1\r\n"));
            assert!(!received.to_ascii_lowercase().contains("proxy-authorization"));
            assert!(!received.to_ascii_lowercase().contains("x-private"));
            let mut body = vec![0; expected.len()];
            socket.read_exact(&mut body).await.unwrap();
            assert_eq!(body, expected);
            socket.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok").await.unwrap();
        });
        let (address, task) = start(Authenticator::new()).await;
        let mut client = TcpStream::connect(address).await.unwrap();
        client.write_all(format!("POST http://{target}/upload?q=1 HTTP/1.1\r\nHost: {target}\r\nContent-Length: {}\r\nProxy-Authorization: Basic synthetic\r\nConnection: X-Private\r\nX-Private: secret\r\n\r\n", payload.len()).as_bytes()).await.unwrap();
        client.write_all(&payload).await.unwrap();
        let (header, body) = fixed_response(&mut client).await;
        assert!(header.starts_with(b"HTTP/1.1 200"));
        assert_eq!(body, b"ok");
        assert_eq!(client.read(&mut [0]).await.unwrap(), 0);
        origin.await.unwrap();
        task.await.unwrap().unwrap();
    }).await.expect("streaming must remain live beyond the header buffer limit");
}

#[tokio::test]
async fn chunked_upload_and_download_preserve_payload_and_trailers() {
    tokio::time::timeout(Duration::from_secs(5), async {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target = listener.local_addr().unwrap();
        let origin = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let request = String::from_utf8(head(&mut socket).await).unwrap();
            assert!(request.to_ascii_lowercase().contains("transfer-encoding: chunked"));
            let mut body = Vec::new();
            loop {
                body.push(socket.read_u8().await.unwrap());
                if body.ends_with(b"0\r\n\r\n") { break; }
                assert!(body.len() < 512);
            }
            assert!(body.windows(5).any(|part| part == b"hello"));
            socket.write_all(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nTrailer: X-Checksum\r\n\r\n5\r\nworld\r\n0\r\nX-Checksum: valid\r\n\r\n").await.unwrap();
        });
        let (address, task) = start(Authenticator::new()).await;
        let mut client = TcpStream::connect(address).await.unwrap();
        client.write_all(format!("POST http://{target}/ HTTP/1.1\r\nHost: {target}\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n").as_bytes()).await.unwrap();
        let mut received = Vec::new();
        client.read_to_end(&mut received).await.unwrap();
        assert!(received.windows(5).any(|part| part == b"world"));
        assert!(String::from_utf8_lossy(&received).to_ascii_lowercase().contains("x-checksum: valid"));
        origin.await.unwrap();
        task.await.unwrap().unwrap();
    }).await.unwrap();
}

#[tokio::test]
async fn explicit_keep_alive_reuses_trusted_client_connection() {
    tokio::time::timeout(Duration::from_secs(5), async {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target = listener.local_addr().unwrap();
        let origin = tokio::spawn(async move {
            for _ in 0..2 {
                let (mut socket, _) = listener.accept().await.unwrap();
                head(&mut socket).await;
                socket.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok").await.unwrap();
            }
        });
        let auth = Authenticator::from_credentials(["user:pass"]).unwrap();
        let (address, task) = start(auth).await;
        let mut client = TcpStream::connect(address).await.unwrap();
        for index in 0..2 {
            let authorization = if index == 0 { "Proxy-Authorization: Basic dXNlcjpwYXNz\r\n" } else { "" };
            let keep_alive = if index == 0 { "Proxy-Connection: keep-alive\r\n" } else { "" };
            client.write_all(format!("GET http://{target}/{index} HTTP/1.1\r\nHost: {target}\r\n{authorization}{keep_alive}\r\n").as_bytes()).await.unwrap();
            let (header, body) = fixed_response(&mut client).await;
            assert!(header.starts_with(b"HTTP/1.1 200"));
            assert_eq!(body, b"ok");
            if index == 0 {
                assert!(String::from_utf8_lossy(&header).to_ascii_lowercase().contains("proxy-connection: keep-alive"));
            }
        }
        assert_eq!(client.read(&mut [0]).await.unwrap(), 0);
        origin.await.unwrap();
        task.await.unwrap().unwrap();
    }).await.unwrap();
}

#[tokio::test]
async fn authentication_errors_never_dial_the_origin() {
    for (authorization, status) in [
        ("", "407"),
        ("Proxy-Authorization: Basic invalid\r\n", "403"),
    ] {
        let auth = Authenticator::from_credentials(["user:pass"]).unwrap();
        let (address, task) = start(auth).await;
        let mut client = TcpStream::connect(address).await.unwrap();
        client.write_all(format!("GET http://unresolved.invalid/ HTTP/1.1\r\nHost: unresolved.invalid\r\n{authorization}\r\n").as_bytes()).await.unwrap();
        let mut response = Vec::new();
        tokio::time::timeout(Duration::from_secs(2), client.read_to_end(&mut response))
            .await
            .unwrap()
            .unwrap();
        assert!(String::from_utf8_lossy(&response).starts_with(&format!("HTTP/1.1 {status}")));
        if status == "407" {
            assert!(String::from_utf8_lossy(&response)
                .to_ascii_lowercase()
                .contains("proxy-authenticate: basic"));
        }
        task.await.unwrap().unwrap();
    }
}

#[tokio::test]
async fn upgrade_replays_early_bytes_in_both_directions() {
    tokio::time::timeout(Duration::from_secs(5), async {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target = listener.local_addr().unwrap();
        let origin = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let request = String::from_utf8(head(&mut socket).await).unwrap();
            assert!(request.to_ascii_lowercase().contains("upgrade: echo"));
            socket.write_all(b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: echo\r\n\r\nupstream-early").await.unwrap();
            let mut received = [0; 12];
            socket.read_exact(&mut received).await.unwrap();
            assert_eq!(&received, b"client-early");
            socket.shutdown().await.unwrap();
        });
        let (address, task) = start(Authenticator::new()).await;
        let mut client = TcpStream::connect(address).await.unwrap();
        client.write_all(format!("GET http://{target}/ HTTP/1.1\r\nHost: {target}\r\nConnection: Upgrade\r\nUpgrade: echo\r\n\r\nclient-early").as_bytes()).await.unwrap();
        let response = head(&mut client).await;
        assert!(response.starts_with(b"HTTP/1.1 101"));
        client.shutdown().await.unwrap();
        let mut received = Vec::new();
        client.read_to_end(&mut received).await.unwrap();
        assert_eq!(received, b"upstream-early");
        origin.await.unwrap();
        task.await.unwrap().unwrap();
    }).await.expect("upgrade must preserve both parsers' pre-read bytes");
}

#[tokio::test]
async fn cancellation_closes_the_owned_upstream_connection() {
    tokio::time::timeout(Duration::from_secs(5), async {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target = listener.local_addr().unwrap();
        let (connected, accepted) = tokio::sync::oneshot::channel();
        let origin = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            head(&mut socket).await;
            connected.send(()).unwrap();
            assert_eq!(socket.read(&mut [0]).await.unwrap(), 0);
        });
        let (address, task) = start(Authenticator::new()).await;
        let mut client = TcpStream::connect(address).await.unwrap();
        client
            .write_all(
                format!("GET http://{target}/ HTTP/1.1\r\nHost: {target}\r\n\r\n").as_bytes(),
            )
            .await
            .unwrap();
        accepted.await.unwrap();
        task.abort();
        assert!(task.await.unwrap_err().is_cancelled());
        assert_eq!(client.read(&mut [0]).await.unwrap(), 0);
        origin.await.unwrap();
    })
    .await
    .expect("cancelling a forwarder must close its upstream driver");
}

#[tokio::test]
async fn http10_connect_preserves_exact_reply_and_early_payload() {
    tokio::time::timeout(Duration::from_secs(5), async {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target = listener.local_addr().unwrap();
        let origin = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut payload = [0; 7];
            socket.read_exact(&mut payload).await.unwrap();
            assert_eq!(&payload, b"payload");
            socket.write_all(b"answer").await.unwrap();
            socket.shutdown().await.unwrap();
        });
        let (address, task) = start(Authenticator::new()).await;
        let mut client = TcpStream::connect(address).await.unwrap();
        client
            .write_all(format!("CONNECT {target} HTTP/1.0\r\n\r\npayload").as_bytes())
            .await
            .unwrap();
        assert_eq!(
            head(&mut client).await,
            b"HTTP/1.0 200 Connection established\r\n\r\n"
        );
        client.shutdown().await.unwrap();
        let mut response = Vec::new();
        client.read_to_end(&mut response).await.unwrap();
        assert_eq!(response, b"answer");
        origin.await.unwrap();
        task.await.unwrap().unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn http10_authentication_error_preserves_request_version() {
    let auth = Authenticator::from_credentials(["user:pass"]).unwrap();
    let (address, task) = start(auth).await;
    let mut client = TcpStream::connect(address).await.unwrap();
    client
        .write_all(b"CONNECT localhost:80 HTTP/1.0\r\n\r\n")
        .await
        .unwrap();
    let mut response = Vec::new();
    tokio::time::timeout(Duration::from_secs(2), client.read_to_end(&mut response))
        .await
        .unwrap()
        .unwrap();
    assert!(response.starts_with(b"HTTP/1.0 407"));
    task.await.unwrap().unwrap();
}

#[tokio::test]
async fn streaming_upload_can_outlive_the_connection_setup_deadline() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target = listener.local_addr().unwrap();
    let (started, uploading) = tokio::sync::oneshot::channel();
    let origin = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        head(&mut socket).await;
        assert_eq!(socket.read_u8().await.unwrap(), b'a');
        started.send(()).unwrap();
        let mut remaining = [0; 5];
        socket.read_exact(&mut remaining).await.unwrap();
        assert_eq!(&remaining, b"bcdef");
        socket
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
            .await
            .unwrap();
    });
    let (address, task) = start(Authenticator::new()).await;
    let mut client = TcpStream::connect(address).await.unwrap();
    client.write_all(format!("POST http://{target}/slow-upload HTTP/1.1\r\nHost: {target}\r\nContent-Length: 6\r\n\r\na").as_bytes()).await.unwrap();
    tokio::time::timeout(Duration::from_secs(3), uploading)
        .await
        .unwrap()
        .unwrap();

    // Pause only once actual network setup has completed, so Tokio's automatic
    // clock advancement cannot race real loopback connection establishment.
    tokio::time::pause();
    tokio::time::advance(SETUP_TIMEOUT + Duration::from_secs(1)).await;
    tokio::task::yield_now().await;
    tokio::time::resume();

    tokio::time::timeout(Duration::from_secs(3), async {
        client.write_all(b"bcdef").await.unwrap();
        let (header, body) = fixed_response(&mut client).await;
        assert!(header.starts_with(b"HTTP/1.1 200"));
        assert_eq!(body, b"ok");
        assert_eq!(client.read(&mut [0]).await.unwrap(), 0);
        origin.await.unwrap();
        task.await.unwrap().unwrap();
    })
    .await
    .expect("an in-progress streaming upload has no total request deadline");
}

#[tokio::test]
async fn response_trailers_survive_first_and_second_keep_alive_requests_without_te() {
    tokio::time::timeout(Duration::from_secs(5), async {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target = listener.local_addr().unwrap();
        let origin = tokio::spawn(async move {
            for _ in 0..2 {
                let (mut socket, _) = listener.accept().await.unwrap();
                let request = String::from_utf8(head(&mut socket).await).unwrap();
                assert!(!request.lines().any(|line| line.to_ascii_lowercase().starts_with("te:")));
                socket.write_all(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nTrailer: X-Checksum\r\n\r\n2\r\nok\r\n0\r\nX-Checksum: valid\r\n\r\n").await.unwrap();
            }
        });
        let (address, task) = start(Authenticator::new()).await;
        let mut client = TcpStream::connect(address).await.unwrap();
        for index in 0..2 {
            let persistence = if index == 0 { "Proxy-Connection: keep-alive\r\n" } else { "" };
            client.write_all(format!("GET http://{target}/{index} HTTP/1.1\r\nHost: {target}\r\n{persistence}\r\n").as_bytes()).await.unwrap();
            let response = head(&mut client).await;
            assert!(response.starts_with(b"HTTP/1.1 200"));
            let mut body = Vec::new();
            while !body.ends_with(b"\r\n0\r\nx-checksum: valid\r\n\r\n") {
                body.push(client.read_u8().await.unwrap());
                assert!(body.len() < 256);
            }
            assert!(body.windows(2).any(|part| part == b"ok"));
        }
        assert_eq!(client.read(&mut [0]).await.unwrap(), 0);
        origin.await.unwrap();
        task.await.unwrap().unwrap();
    }).await.expect("trailer permission must be injected on every request head");
}

#[tokio::test]
async fn explicitly_invalid_host_never_falls_back_to_the_uri_target() {
    let target = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let (address, task) = start(Authenticator::new()).await;
    let mut client = TcpStream::connect(address).await.unwrap();
    let mut request = format!(
        "GET http://{}/ HTTP/1.1\r\nHost: ",
        target.local_addr().unwrap()
    )
    .into_bytes();
    request.extend_from_slice(b"invalid-\xff-host\r\n\r\n");
    client.write_all(&request).await.unwrap();
    let mut response = Vec::new();
    tokio::time::timeout(Duration::from_secs(2), client.read_to_end(&mut response))
        .await
        .unwrap()
        .unwrap();
    assert!(response.starts_with(b"HTTP/1.1 400"));
    assert!(
        tokio::time::timeout(Duration::from_millis(20), target.accept())
            .await
            .is_err()
    );
    task.await.unwrap().unwrap();
}

#[tokio::test]
async fn declined_upgrade_closes_despite_proxy_keep_alive() {
    tokio::time::timeout(Duration::from_secs(5), async {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target = listener.local_addr().unwrap();
        let origin = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            head(&mut socket).await;
            socket.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok").await.unwrap();
        });
        let (address, task) = start(Authenticator::new()).await;
        let mut client = TcpStream::connect(address).await.unwrap();
        client.write_all(format!("GET http://{target}/ HTTP/1.1\r\nHost: {target}\r\nConnection: Upgrade\r\nUpgrade: echo\r\nProxy-Connection: keep-alive\r\n\r\n").as_bytes()).await.unwrap();
        let (header, body) = fixed_response(&mut client).await;
        assert_eq!(body, b"ok");
        assert!(String::from_utf8_lossy(&header).to_ascii_lowercase().contains("connection: close"));
        assert_eq!(client.read(&mut [0]).await.unwrap(), 0);
        origin.await.unwrap();
        task.await.unwrap().unwrap();
    }).await.unwrap();
}

#[tokio::test]
async fn client_disconnect_cancels_a_wait_for_upstream_response_headers() {
    tokio::time::timeout(Duration::from_secs(5), async {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target = listener.local_addr().unwrap();
        let (connected, accepted) = tokio::sync::oneshot::channel();
        let origin = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            head(&mut socket).await;
            connected.send(()).unwrap();
            // Never send a response. The client's real disconnect must cancel
            // the exchange and release this socket without task.abort.
            assert_eq!(socket.read(&mut [0]).await.unwrap(), 0);
        });
        let (address, task) = start(Authenticator::new()).await;
        let mut client = TcpStream::connect(address).await.unwrap();
        client
            .write_all(
                format!("GET http://{target}/ HTTP/1.1\r\nHost: {target}\r\n\r\n").as_bytes(),
            )
            .await
            .unwrap();
        accepted.await.unwrap();
        drop(client);
        origin.await.unwrap();
        // Hyper may report cancellation of an in-flight response. Both results
        // are valid, but connection ownership must end promptly.
        let _ = task.await.unwrap();
    })
    .await
    .expect("a disconnected client must not retain an upstream or connection permit");
}

async fn start_drop() -> (
    SocketAddr,
    tokio::sync::oneshot::Receiver<()>,
    tokio::task::JoinHandle<io::Result<()>>,
) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let config = mihomo_config::parse_config_str("rules: ['MATCH,REJECT-DROP']").unwrap();
    let snapshot = Arc::new(RuntimeSnapshot::from_config(&config).unwrap());
    let (started, polled) = tokio::sync::oneshot::channel();
    let task = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await?;
        // Preload the complete request. The first owner poll reaches the
        // static REJECT-DROP rule and its timer without DNS or other IO.
        let prefix = head(&mut socket).await;
        let forward = serve(
            socket,
            prefix,
            snapshot,
            Arc::new(Authenticator::new()),
            "DEFAULT-HTTP",
        );
        tokio::pin!(forward);
        let mut started = Some(started);
        std::future::poll_fn(|cx| {
            let result = forward.as_mut().poll(cx);
            if let Some(started) = started.take() {
                let _ = started.send(());
            }
            result
        })
        .await
    });
    (address, polled, task)
}

#[tokio::test]
async fn ordinary_reject_drop_waits_sixty_seconds_before_502() {
    let (address, started, task) = start_drop().await;
    let mut client = TcpStream::connect(address).await.unwrap();
    client
        .write_all(b"GET http://127.0.0.1:9/ HTTP/1.1\r\nHost: 127.0.0.1:9\r\n\r\n")
        .await
        .unwrap();
    tokio::time::timeout(Duration::from_secs(3), started)
        .await
        .unwrap()
        .unwrap();
    tokio::time::pause();
    tokio::time::advance(Duration::from_secs(59)).await;
    assert!(!task.is_finished());
    assert!(
        matches!(client.try_read(&mut [0]), Err(error) if error.kind() == io::ErrorKind::WouldBlock)
    );
    tokio::time::advance(Duration::from_secs(2)).await;
    tokio::time::resume();
    let mut response = Vec::new();
    tokio::time::timeout(Duration::from_secs(3), client.read_to_end(&mut response))
        .await
        .unwrap()
        .unwrap();
    assert!(response.starts_with(b"HTTP/1.1 502"));
    task.await.unwrap().unwrap();
}

#[tokio::test]
async fn ordinary_reject_drop_is_cancelled_by_client_disconnect() {
    let (address, started, task) = start_drop().await;
    let mut client = TcpStream::connect(address).await.unwrap();
    client
        .write_all(b"GET http://127.0.0.1:9/ HTTP/1.1\r\nHost: 127.0.0.1:9\r\n\r\n")
        .await
        .unwrap();
    tokio::time::timeout(Duration::from_secs(3), started)
        .await
        .unwrap()
        .unwrap();
    drop(client);
    tokio::time::timeout(Duration::from_secs(3), task)
        .await
        .expect("disconnect must cancel the 60-second reject-drop wait")
        .unwrap()
        .ok();
}

async fn start_tracked_http(
    config: &str,
) -> (
    SocketAddr,
    Arc<RuntimeSnapshot>,
    tokio::task::JoinHandle<io::Result<()>>,
) {
    let config = mihomo_config::parse_config_str(config).unwrap();
    let snapshot = Arc::new(RuntimeSnapshot::from_config(&config).unwrap());
    let auth = Arc::new(Authenticator::from_credentials(&config.authentication).unwrap());
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let state = snapshot.clone();
    let owner = tokio::spawn(async move {
        let (socket, _) = listener.accept().await?;
        serve(socket, Vec::new(), state, auth, "DEFAULT-MIXED").await
    });
    (address, snapshot, owner)
}

async fn tracked_http_connections(
    state: &RuntimeSnapshot,
    count: usize,
) -> Vec<mihomo_core::ConnectionInfo> {
    tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            let connections = state.connections().snapshot().connections;
            if connections.len() == count {
                return connections;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("HTTP guard must follow its exchange lifetime")
}

#[tokio::test]
async fn tracked_http_close_cancels_waiting_headers_and_closes_both_sockets() {
    tokio::time::timeout(Duration::from_secs(5), async {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target = listener.local_addr().unwrap();
        let (address, state, owner) = start_tracked_http("rules: ['MATCH,DIRECT']").await;
        let mut client = TcpStream::connect(address).await.unwrap();
        client
            .write_all(
                format!("GET http://{target}/wait HTTP/1.1\r\nHost: {target}\r\n\r\n").as_bytes(),
            )
            .await
            .unwrap();
        let (mut upstream, _) = listener.accept().await.unwrap();
        let request = head(&mut upstream).await;
        let info = tracked_http_connections(&state, 1).await.remove(0);
        let metadata = serde_json::to_value(&info.metadata).unwrap();
        assert_eq!(metadata["type"], "HTTP");
        assert_eq!(metadata["inboundName"], "DEFAULT-MIXED");
        assert_eq!(info.upload, request.len() as u64);
        state.connections().close(&info.id);
        assert_eq!(client.read(&mut [0]).await.unwrap(), 0);
        assert_eq!(upstream.read(&mut [0]).await.unwrap(), 0);
        owner.await.unwrap().unwrap();
        tracked_http_connections(&state, 0).await;
    })
    .await
    .expect("control close must cancel a pending response head");
}

#[tokio::test]
async fn tracked_http_guard_survives_response_head_and_slow_response_body() {
    tokio::time::timeout(Duration::from_secs(5), async {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target = listener.local_addr().unwrap();
        let (address, state, owner) = start_tracked_http("rules: ['MATCH,DIRECT']").await;
        let mut client = TcpStream::connect(address).await.unwrap();
        client
            .write_all(
                format!("GET http://{target}/body HTTP/1.1\r\nHost: {target}\r\n\r\n").as_bytes(),
            )
            .await
            .unwrap();
        let (mut upstream, _) = listener.accept().await.unwrap();
        head(&mut upstream).await;
        upstream
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 9999999\r\n\r\nstart")
            .await
            .unwrap();
        assert!(head(&mut client).await.starts_with(b"HTTP/1.1 200"));
        client.read_exact(&mut [0; 5]).await.unwrap();
        let info = tracked_http_connections(&state, 1).await.remove(0);

        assert!(info.download >= 5);
        state.connections().close(&info.id);
        assert_eq!(client.read(&mut [0]).await.unwrap(), 0);
        assert_eq!(upstream.read(&mut [0]).await.unwrap(), 0);
        owner.await.unwrap().unwrap();
        tracked_http_connections(&state, 0).await;
    })
    .await
    .expect("control close must own an unfinished streamed response");
}

#[tokio::test]
async fn tracked_http_keep_alive_has_one_identity_per_authenticated_request() {
    tokio::time::timeout(Duration::from_secs(5), async {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target = listener.local_addr().unwrap();
        let (address, state, owner) = start_tracked_http("authentication: ['synthetic:password']\nrules: ['MATCH,DIRECT']").await;
        let mut client = TcpStream::connect(address).await.unwrap();
        let mut ids = Vec::new();
        for index in 0..2 {
            let auth = if index == 0 { "Proxy-Authorization: Basic c3ludGhldGljOnBhc3N3b3Jk\r\n" } else { "" };
            let keep = if index == 0 { "Proxy-Connection: keep-alive\r\n" } else { "" };
            client.write_all(format!("GET http://{target}/{index} HTTP/1.1\r\nHost: {target}\r\n{auth}{keep}\r\n").as_bytes()).await.unwrap();
            let (mut upstream, _) = listener.accept().await.unwrap();
            let request = head(&mut upstream).await;
            let info = tracked_http_connections(&state, 1).await.remove(0);
            let metadata = serde_json::to_value(&info.metadata).unwrap();
            ids.push(info.id.clone());
            assert_eq!(metadata["inboundUser"], "synthetic");
            assert_eq!(info.upload, request.len() as u64);
            upstream.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok").await.unwrap();
            drop(upstream);
            assert_eq!(fixed_response(&mut client).await.1, b"ok");
            tracked_http_connections(&state, 0).await;
        }
        assert_ne!(ids[0], ids[1]);
        owner.await.unwrap().unwrap();
    }).await.unwrap();
}

#[tokio::test]
async fn tracked_http_connect_and_101_keep_guards_until_raw_tunnels_end() {
    for connect in [true, false] {
        tokio::time::timeout(Duration::from_secs(5), async {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let target = listener.local_addr().unwrap();
            let (address, state, owner) = start_tracked_http("rules: ['MATCH,DIRECT']").await;
            let mut client = TcpStream::connect(address).await.unwrap();
            let request = if connect {
                format!("CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n")
            } else {
                format!("GET http://{target}/ HTTP/1.1\r\nHost: {target}\r\nConnection: Upgrade\r\nUpgrade: echo\r\n\r\n")
            };
            client.write_all(request.as_bytes()).await.unwrap();
            if connect { assert!(head(&mut client).await.starts_with(b"HTTP/1.1 200")); }
            let (mut upstream, _) = listener.accept().await.unwrap();
            if !connect {
                head(&mut upstream).await;
                upstream.write_all(b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: echo\r\n\r\n").await.unwrap();
                assert!(head(&mut client).await.starts_with(b"HTTP/1.1 101"));
            }
            client.write_all(b"early").await.unwrap();
            upstream.read_exact(&mut [0; 5]).await.unwrap();
            let info = tracked_http_connections(&state, 1).await.remove(0);
            let metadata = serde_json::to_value(&info.metadata).unwrap();
            assert_eq!(metadata["type"], if connect { "HTTPS" } else { "HTTP" });
            if connect { assert_eq!(info.upload, 5); }
            state.connections().close_all();
            assert_eq!(client.read(&mut [0]).await.unwrap(), 0);
            assert_eq!(upstream.read(&mut [0]).await.unwrap(), 0);
            owner.await.unwrap().unwrap();
            tracked_http_connections(&state, 0).await;
        }).await.expect("raw HTTP upgrades must retain control-close ownership");
    }
}

#[tokio::test]
async fn tracked_http_reject_drop_is_cancelled_by_control_close() {
    let (address, state, owner) = start_tracked_http("rules: ['MATCH,REJECT-DROP']").await;
    let mut client = TcpStream::connect(address).await.unwrap();
    client
        .write_all(b"GET http://127.0.0.1:9/ HTTP/1.1\r\nHost: 127.0.0.1:9\r\n\r\n")
        .await
        .unwrap();
    let info = tracked_http_connections(&state, 1).await.remove(0);

    assert_eq!(info.upload, 0);
    state.connections().close_all();
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(3), client.read(&mut [0]))
            .await
            .unwrap()
            .unwrap(),
        0
    );
    owner.await.unwrap().unwrap();
    tracked_http_connections(&state, 0).await;
}
