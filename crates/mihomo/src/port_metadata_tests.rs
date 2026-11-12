use super::*;
use tokio::net::TcpSocket;

async fn bounded<T>(future: impl Future<Output = T>) -> T {
    tokio::time::timeout(Duration::from_secs(5), future)
        .await
        .expect("port metadata fixture deadline")
}

async fn header(stream: &mut TcpStream) -> Vec<u8> {
    let mut bytes = Vec::new();
    while !bytes.ends_with(b"\r\n\r\n") {
        bytes.push(stream.read_u8().await.unwrap());
        assert!(bytes.len() <= 8192);
    }
    bytes
}

#[tokio::test]
async fn explicit_tcp_protocols_use_network_source_destination_and_listener_ports() {
    for protocol in ["socks4", "socks5", "http"] {
        let kinds: &[ListenerKind] = match protocol {
            "http" => &[ListenerKind::Mixed, ListenerKind::Http],
            _ => &[ListenerKind::Mixed, ListenerKind::Socks],
        };
        for &kind in kinds {
            for rule in ["NETWORK", "SRC-PORT", "DST-PORT", "IN-PORT"] {
                bounded(async {
                    let (target, echo_task) = echo().await;
                    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
                    let address = listener.local_addr().unwrap();
                    let socket = TcpSocket::new_v4().unwrap();
                    socket.bind("127.0.0.1:0".parse().unwrap()).unwrap();
                    let source = socket.local_addr().unwrap();
                    let payload = match rule {
                        "NETWORK" => "TCP".to_string(),
                        "SRC-PORT" => source.port().to_string(),
                        "DST-PORT" => target.port().to_string(),
                        _ => address.port().to_string(),
                    };
                    let config = parse_config_str(&format!(
                        "rules: ['{rule},{payload},DIRECT', 'MATCH,REJECT']"
                    ))
                    .unwrap();
                    let mut server = ProxyServer::bind(&config).await.unwrap();
                    server.listeners.push((listener, kind));
                    let (stop, stopped) = oneshot::channel();
                    let owner = tokio::spawn(server.serve(async {
                        let _ = stopped.await;
                    }));
                    let mut client = socket.connect(address).await.unwrap();
                    match protocol {
                        "socks4" => {
                            let IpAddr::V4(ip) = target.ip() else {
                                unreachable!()
                            };
                            let mut request = vec![4, 1];
                            request.extend(target.port().to_be_bytes());
                            request.extend(ip.octets());
                            request.push(0);
                            client.write_all(&request).await.unwrap();
                            let mut reply = [0; 8];
                            client.read_exact(&mut reply).await.unwrap();
                            assert_eq!(reply[1], 90);
                        }
                        "socks5" => {
                            let mut request = vec![5, 1, 0];
                            request.extend(socks_request(target));
                            client.write_all(&request).await.unwrap();
                            let mut reply = [0; 12];
                            client.read_exact(&mut reply).await.unwrap();
                            assert_eq!(&reply[..4], &[5, 0, 5, 0]);
                        }
                        _ => {
                            client
                                .write_all(
                                    format!("CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n")
                                        .as_bytes(),
                                )
                                .await
                                .unwrap();
                            assert!(header(&mut client).await.starts_with(b"HTTP/1.1 200"));
                        }
                    }
                    client.write_all(b"metadata").await.unwrap();
                    client.shutdown().await.unwrap();
                    let mut bytes = Vec::new();
                    client.read_to_end(&mut bytes).await.unwrap();
                    assert_eq!(bytes, b"metadata", "{protocol} {rule}");
                    echo_task.await.unwrap();
                    finish(stop, owner).await;
                })
                .await;
            }
        }
    }
}

#[tokio::test]
async fn persistent_http_retains_listener_metadata_for_forward_connect_and_upgrade() {
    for next in ["forward", "connect", "upgrade"] {
        bounded(async {
            let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let target = origin.local_addr().unwrap();
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let address = listener.local_addr().unwrap();
            let config = parse_config_str(&format!("rules: ['IN-PORT,{},DIRECT', 'MATCH,REJECT']", address.port())).unwrap();
            let mut server = ProxyServer::bind(&config).await.unwrap();
            server.listeners.push((listener, ListenerKind::Mixed));
            let (stop, stopped) = oneshot::channel();
            let owner = tokio::spawn(server.serve(async { let _ = stopped.await; }));
            let backend = tokio::spawn(async move {
                let (mut first, _) = origin.accept().await.unwrap();
                assert!(header(&mut first).await.starts_with(b"GET /first "));
                first.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\nConnection: close\r\n\r\none").await.unwrap();
                drop(first);
                let (mut second, _) = origin.accept().await.unwrap();
                if next == "forward" {
                    assert!(header(&mut second).await.starts_with(b"GET /second "));
                    second.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\nConnection: close\r\n\r\ntwo").await.unwrap();
                } else {
                    if next == "upgrade" {
                        let head = header(&mut second).await;
                        assert!(String::from_utf8_lossy(&head).to_ascii_lowercase().contains("upgrade: synthetic"));
                        second.write_all(b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: synthetic\r\n\r\n").await.unwrap();
                    }
                    let mut body = [0; 4];
                    second.read_exact(&mut body).await.unwrap();
                    assert_eq!(&body, b"ping");
                    second.write_all(b"pong").await.unwrap();
                }
                second.shutdown().await.unwrap();
            });
            let mut client = TcpStream::connect(address).await.unwrap();
            client.write_all(format!("GET http://{target}/first HTTP/1.1\r\nHost: {target}\r\nProxy-Connection: keep-alive\r\n\r\n").as_bytes()).await.unwrap();
            let first_header = header(&mut client).await;
            assert!(first_header.starts_with(b"HTTP/1.1 200"));
            assert!(String::from_utf8_lossy(&first_header).to_ascii_lowercase().contains("proxy-connection: keep-alive"));
            let mut first = [0; 3];
            client.read_exact(&mut first).await.unwrap();
            assert_eq!(&first, b"one");
            match next {
                "forward" => client.write_all(format!("GET http://{target}/second HTTP/1.1\r\nHost: {target}\r\n\r\n").as_bytes()).await.unwrap(),
                "connect" => client.write_all(format!("CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n").as_bytes()).await.unwrap(),
                _ => client.write_all(format!("GET http://{target}/second HTTP/1.1\r\nHost: {target}\r\nConnection: Upgrade\r\nUpgrade: synthetic\r\n\r\n").as_bytes()).await.unwrap(),
            }
            let reply = header(&mut client).await;
            if next == "forward" {
                assert!(reply.starts_with(b"HTTP/1.1 200"));
                let mut body = [0; 3];
                client.read_exact(&mut body).await.unwrap();
                assert_eq!(&body, b"two");
            } else {
                assert!(reply.starts_with(if next == "connect" { b"HTTP/1.1 200" } else { b"HTTP/1.1 101" }));
                client.write_all(b"ping").await.unwrap();
                let mut body = [0; 4];
                client.read_exact(&mut body).await.unwrap();
                assert_eq!(&body, b"pong");
            }
            drop(client);
            backend.await.unwrap();
            finish(stop, owner).await;
        }).await;
    }
}
