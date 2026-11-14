use super::*;
use mihomo_config::parse_config_str;
use tokio::sync::oneshot;

#[path = "runtime_fallback_tests.rs"]
mod fallback;

#[path = "port_metadata_tests.rs"]
mod port_metadata;

#[path = "runtime_reader_tests.rs"]
mod readers;

#[path = "reject_drop_runtime_tests.rs"]
mod reject_drop;

#[path = "http_generation_runtime_tests.rs"]
mod http_generation;

#[path = "tcp_setup_runtime_tests.rs"]
mod tcp_setup;

#[path = "http_setup_runtime_tests.rs"]
mod http_setup;

async fn ui_runtime_ports<const N: usize>() -> [SocketAddr; N] {
    let mut reservations = Vec::new();
    for _ in 0..N {
        for attempt in 0..32 {
            let tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let address = tcp.local_addr().unwrap();
            match tokio::net::UdpSocket::bind(address).await {
                Ok(udp) => {
                    reservations.push((tcp, udp));
                    break;
                }
                Err(error) => {
                    assert_eq!(error.kind(), io::ErrorKind::AddrInUse);
                    assert!(attempt < 31, "UI fixture could not reserve both protocols");
                }
            }
        }
    }
    std::array::from_fn(|index| reservations[index].0.local_addr().unwrap())
}

async fn ui_assert_port_released(address: SocketAddr) {
    let _tcp = TcpListener::bind(address).await.unwrap();
    let _udp = tokio::net::UdpSocket::bind(address).await.unwrap();
}

fn ui_runtime_config(mixed: SocketAddr, dns: SocketAddr) -> mihomo_config::Config {
    let mut config = fake_dns_config(Some(dns), false);
    config.general.mixed_port = Some(mixed.port());
    config.profile.store_selected = false;
    config.controller.ui = mihomo_config::UiOptions {
        path: "ui".into(),
        name: String::new(),
        url: "unused://synthetic.invalid/lazy-ui".into(),
    };
    config
}

#[tokio::test]
async fn ui_runtime_validation_is_pure_with_missing_assets_and_an_occupied_port() {
    let directory = DnsDirectory::new();
    let occupied = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mut config = parse_config_str(
        "external-ui: not-installed\nexternal-ui-url: 'unused://synthetic.invalid/lazy-ui'",
    )
    .unwrap();
    config.general.mixed_port = Some(occupied.local_addr().unwrap().port());
    ProxyServer::validate(&config).unwrap();
    assert!(!directory.0.join("not-installed").exists());
    assert_eq!(std::fs::read_dir(&directory.0).unwrap().count(), 0);
}

#[tokio::test]
async fn ui_required_resources_fail_without_a_controller_and_roll_back_earlier_listeners() {
    for controller_enabled in [false, true] {
        for make_empty_directory in [false, true] {
            let directory = DnsDirectory::new();
            if make_empty_directory {
                std::fs::create_dir(directory.0.join("ui")).unwrap();
            }
            let [mixed, dns, controller] = ui_runtime_ports().await;
            let mut config = ui_runtime_config(mixed, dns);
            config.controller.address = controller_enabled.then_some(controller);
            let error = ProxyServer::bind_in_dir(&config, &directory.0)
                .await
                .err()
                .expect("missing/empty required UI must not be silently ignored");
            assert!(error
                .to_string()
                .contains("initializing required controller UI resources"));
            assert!(error.chain().any(|cause| cause
                .downcast_ref::<io::Error>()
                .is_some_and(|error| error.kind() == io::ErrorKind::Unsupported)));
            for address in [mixed, dns, controller] {
                ui_assert_port_released(address).await;
            }
            assert!(!directory.0.join("selected-cache").exists());
        }
    }
}

#[tokio::test]
async fn ui_updater_name_checks_its_own_directory_before_controller_startup() {
    let directory = DnsDirectory::new();
    std::fs::create_dir(directory.0.join("ui")).unwrap();
    std::fs::write(directory.0.join("ui/index.html"), b"base-ui").unwrap();
    std::fs::create_dir(directory.0.join("ui/selected")).unwrap();
    let [mixed, dns, controller] = ui_runtime_ports().await;
    let mut config = ui_runtime_config(mixed, dns);
    config.controller.address = Some(controller);
    config.controller.ui.name = "selected".into();
    let error = ProxyServer::bind_in_dir(&config, &directory.0)
        .await
        .err()
        .expect("a nonempty serving root cannot replace an empty updater root");
    assert!(error
        .to_string()
        .contains("initializing required controller UI resources"));
    assert_eq!(
        std::fs::read(directory.0.join("ui/index.html")).unwrap(),
        b"base-ui"
    );
    assert_eq!(
        std::fs::read_dir(directory.0.join("ui/selected"))
            .unwrap()
            .count(),
        0
    );
    for address in [mixed, dns, controller] {
        ui_assert_port_released(address).await;
    }
}

async fn ui_runtime_get(address: SocketAddr, path: &str) -> Vec<u8> {
    tokio::time::timeout(Duration::from_secs(3), async {
        let mut socket = TcpStream::connect(address).await.unwrap();
        socket
            .write_all(
                format!(
                    "GET {path} HTTP/1.1\r\nHost: synthetic.invalid\r\nConnection: close\r\n\r\n"
                )
                .as_bytes(),
            )
            .await
            .unwrap();
        let mut response = Vec::new();
        socket.take(16384).read_to_end(&mut response).await.unwrap();
        response
    })
    .await
    .unwrap()
}

#[tokio::test]
async fn ui_runtime_serves_the_prepared_base_publicly_while_rest_stays_authenticated() {
    let directory = DnsDirectory::new();
    std::fs::create_dir_all(directory.0.join("ui/selected")).unwrap();
    std::fs::write(directory.0.join("ui/index.html"), b"base-ui").unwrap();
    std::fs::write(directory.0.join("ui/selected/index.html"), b"updater-ui").unwrap();
    let [mixed, _, controller] = ui_runtime_ports().await;
    let config = parse_config_str(&format!("mixed-port: {}\nexternal-controller: '{controller}'\nsecret: synthetic-ui-key\nprofile: {{store-selected: false}}\nexternal-ui: ui\nexternal-ui-name: selected\nexternal-ui-url: 'unused://synthetic.invalid/lazy-ui'", mixed.port())).unwrap();
    let server = ProxyServer::bind_in_dir(&config, &directory.0)
        .await
        .unwrap();
    let (stop, stopped) = oneshot::channel();
    let task = tokio::spawn(server.serve(async {
        let _ = stopped.await;
    }));
    for (path, expected) in [
        ("/ui/", b"base-ui".as_slice()),
        ("/ui/selected/", b"updater-ui".as_slice()),
    ] {
        let response = ui_runtime_get(controller, path).await;
        assert!(response.starts_with(b"HTTP/1.1 200 "));
        let body = response
            .windows(4)
            .position(|part| part == b"\r\n\r\n")
            .unwrap()
            + 4;
        assert_eq!(&response[body..], expected);
    }
    assert!(ui_runtime_get(controller, "/version")
        .await
        .starts_with(b"HTTP/1.1 401 "));
    finish(stop, task).await;
    ui_assert_port_released(mixed).await;
    ui_assert_port_released(controller).await;
}

#[tokio::test]
async fn ui_successful_preparation_still_rolls_back_on_a_busy_controller() {
    let directory = DnsDirectory::new();
    std::fs::create_dir(directory.0.join("ui")).unwrap();
    std::fs::write(directory.0.join("ui/index.html"), b"unchanged-ui").unwrap();
    let [mixed, dns, controller] = ui_runtime_ports().await;
    let occupant = TcpListener::bind(controller).await.unwrap();
    let mut config = ui_runtime_config(mixed, dns);
    config.controller.address = Some(controller);
    let error = ProxyServer::bind_in_dir(&config, &directory.0)
        .await
        .err()
        .unwrap();
    assert!(error
        .to_string()
        .contains("binding the required controller listener"));
    assert!(error.chain().any(|cause| cause
        .downcast_ref::<io::Error>()
        .is_some_and(|error| error.kind() == io::ErrorKind::AddrInUse)));
    assert_eq!(occupant.local_addr().unwrap(), controller);
    ui_assert_port_released(mixed).await;
    ui_assert_port_released(dns).await;
    assert_eq!(
        std::fs::read(directory.0.join("ui/index.html")).unwrap(),
        b"unchanged-ui"
    );
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn ui_resource_failure_releases_both_transparent_modes_and_dns() {
    let directory = DnsDirectory::new();
    let [mixed, dns, controller, redir, tproxy] = ui_runtime_ports().await;
    let mut config = ui_runtime_config(mixed, dns);
    config.controller.address = Some(controller);
    config.general.redir_port = Some(redir.port());
    config.general.tproxy_port = Some(tproxy.port());
    let error = ProxyServer::bind_in_dir(&config, &directory.0)
        .await
        .err()
        .unwrap();
    assert!(error
        .to_string()
        .contains("initializing required controller UI resources"));
    for address in [mixed, dns, controller, redir, tproxy] {
        ui_assert_port_released(address).await;
    }
}

#[tokio::test]
async fn ui_runtime_shutdown_joins_an_active_large_file_and_releases_all_listeners() {
    let directory = DnsDirectory::new();
    std::fs::create_dir(directory.0.join("ui")).unwrap();
    const FILE_BYTES: u64 = 128 * 1024 * 1024;
    let file = std::fs::File::create(directory.0.join("ui/large.bin")).unwrap();
    file.set_len(FILE_BYTES).unwrap();
    drop(file);
    let [mixed, _, controller] = ui_runtime_ports().await;
    let config = parse_config_str(&format!("mixed-port: {}\nexternal-controller: '{controller}'\nprofile: {{store-selected: false}}\nexternal-ui: ui\nexternal-ui-url: 'unused://synthetic.invalid/lazy-ui'", mixed.port())).unwrap();
    let server = ProxyServer::bind_in_dir(&config, &directory.0)
        .await
        .unwrap();
    let (stop, stopped) = oneshot::channel();
    let task = tokio::spawn(server.serve(async {
        let _ = stopped.await;
    }));
    let mut client = TcpStream::connect(controller).await.unwrap();
    client
        .write_all(
            b"GET /ui/large.bin HTTP/1.1\r\nHost: synthetic.invalid\r\nConnection: close\r\n\r\n",
        )
        .await
        .unwrap();
    let mut prefix = Vec::new();
    let mut bytes = [0; 8192];
    tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            let length = client.read(&mut bytes).await.unwrap();
            assert!(
                length > 0,
                "UI file closed before streaming its first bytes"
            );
            prefix.extend_from_slice(&bytes[..length]);
            assert!(
                prefix.len() <= 16384,
                "UI fixture response headers exceed their bound"
            );
            if prefix
                .windows(4)
                .position(|part| part == b"\r\n\r\n")
                .is_some_and(|end| prefix.len() > end + 4)
            {
                break;
            }
        }
    })
    .await
    .unwrap();
    assert!(prefix.starts_with(b"HTTP/1.1 200 "));
    finish(stop, task).await;
    let remaining = tokio::time::timeout(Duration::from_secs(3), async {
        let mut total = 0_u64;
        loop {
            match client.read(&mut bytes).await {
                Ok(0) => break,
                Ok(length) => {
                    total += length as u64;
                    assert!(
                        total < FILE_BYTES,
                        "shutdown kept streaming the entire file"
                    );
                }
                Err(error)
                    if matches!(
                        error.kind(),
                        io::ErrorKind::ConnectionReset | io::ErrorKind::ConnectionAborted
                    ) =>
                {
                    break
                }
                Err(error) => panic!("unexpected UI shutdown read failure: {error}"),
            }
        }
        total
    })
    .await
    .unwrap();
    assert!(remaining + (prefix.len() as u64) < FILE_BYTES);
    ui_assert_port_released(mixed).await;
    ui_assert_port_released(controller).await;
}

async fn start(
    config: &str,
    kind: ListenerKind,
) -> (
    SocketAddr,
    oneshot::Sender<()>,
    tokio::task::JoinHandle<io::Result<()>>,
) {
    let config = parse_config_str(config).unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let mut server = ProxyServer::bind(&config).await.unwrap();
    server.listeners.push((listener, kind));
    let (stop, stopped) = oneshot::channel();
    let task = tokio::spawn(server.serve(async {
        let _ = stopped.await;
    }));
    (address, stop, task)
}

async fn echo() -> (SocketAddr, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let task = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        let mut buffer = vec![0; 1024];
        loop {
            let count = socket.read(&mut buffer).await.unwrap();
            if count == 0 {
                socket.shutdown().await.unwrap();
                return;
            }
            socket.write_all(&buffer[..count]).await.unwrap();
        }
    });
    (address, task)
}

fn socks_request(address: SocketAddr) -> Vec<u8> {
    let IpAddr::V4(ip) = address.ip() else {
        panic!("IPv4 fixture")
    };
    let mut bytes = vec![5, 1, 0, 1];
    bytes.extend_from_slice(&ip.octets());
    bytes.extend_from_slice(&address.port().to_be_bytes());
    bytes
}

async fn finish(stop: oneshot::Sender<()>, task: tokio::task::JoinHandle<io::Result<()>>) {
    stop.send(()).unwrap();
    tokio::time::timeout(Duration::from_secs(3), task)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
}

#[tokio::test]
async fn mixed_socks5_pipelined_payload_and_half_close() {
    let (upstream, echo_task) = echo().await;
    let (address, stop, task) = start("rules: ['MATCH,DIRECT']", ListenerKind::Mixed).await;
    let mut client = TcpStream::connect(address).await.unwrap();
    let mut bytes = vec![5, 1, 0];
    bytes.extend(socks_request(upstream));
    bytes.extend(b"early payload");
    client.write_all(&bytes).await.unwrap();
    let mut reply = [0; 12];
    client.read_exact(&mut reply).await.unwrap();
    assert_eq!(&reply[..2], &[5, 0]);
    assert_eq!(reply[2], 5);
    assert_eq!(reply[3], 0);
    assert_eq!(&reply[6..10], &[127, 0, 0, 1]);
    assert_eq!(u16::from_be_bytes([reply[10], reply[11]]), address.port());
    client.shutdown().await.unwrap();
    let mut received = Vec::new();
    tokio::time::timeout(Duration::from_secs(3), client.read_to_end(&mut received))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(received, b"early payload");
    echo_task.await.unwrap();
    finish(stop, task).await;
}

#[tokio::test]
async fn http_connect_fragments_and_early_payload() {
    let (upstream, echo_task) = echo().await;
    let (address, stop, task) = start("{}", ListenerKind::Mixed).await;
    let mut client = TcpStream::connect(address).await.unwrap();
    let head = format!("CONNECT {upstream} HTTP/1.1\r\nHost: {upstream}\r\n\r\n");
    for byte in head.as_bytes() {
        client.write_all(&[*byte]).await.unwrap();
    }
    client.write_all(b"hello").await.unwrap();
    let mut response = Vec::new();
    while !response.ends_with(b"\r\n\r\n") {
        response.push(client.read_u8().await.unwrap());
        assert!(response.len() < 512);
    }
    assert!(response.starts_with(b"HTTP/1.1 200"));
    client.shutdown().await.unwrap();
    let mut body = Vec::new();
    client.read_to_end(&mut body).await.unwrap();
    assert_eq!(body, b"hello");
    echo_task.await.unwrap();
    finish(stop, task).await;
}

#[tokio::test]
async fn socks4_connect_echoes_endpoint_during_handshake() {
    let (upstream, echo_task) = echo().await;
    let (address, stop, task) = start("{}", ListenerKind::Socks).await;
    let mut client = TcpStream::connect(address).await.unwrap();
    let mut request = vec![4, 1];
    request.extend(upstream.port().to_be_bytes());
    request.extend([127, 0, 0, 1, 0]);
    request.extend(b"hello");
    client.write_all(&request).await.unwrap();
    let mut reply = [0; 8];
    client.read_exact(&mut reply).await.unwrap();
    assert_eq!(reply[1], 90);
    client.shutdown().await.unwrap();
    let mut body = Vec::new();
    client.read_to_end(&mut body).await.unwrap();
    assert_eq!(body, b"hello");
    echo_task.await.unwrap();
    finish(stop, task).await;
}

#[tokio::test]
async fn authentication_is_enforced_for_both_protocols() {
    let (address, stop, task) =
        start("authentication: ['alice:secret']", ListenerKind::Mixed).await;
    let mut socks = TcpStream::connect(address).await.unwrap();
    socks.write_all(&[5, 1, 0]).await.unwrap();
    let mut denied = [0; 2];
    socks.read_exact(&mut denied).await.unwrap();
    assert_eq!(denied, [5, 255]);
    let mut http = TcpStream::connect(address).await.unwrap();
    http.write_all(b"CONNECT localhost:80 HTTP/1.1\r\n\r\n")
        .await
        .unwrap();
    let mut response = Vec::new();
    http.read_to_end(&mut response).await.unwrap();
    assert!(response.starts_with(b"HTTP/1.1 407"));
    let (upstream, echo_task) = echo().await;
    let mut socks = TcpStream::connect(address).await.unwrap();
    let mut request = vec![5, 1, 2, 1, 5];
    request.extend(b"alice");
    request.push(6);
    request.extend(b"secret");
    request.extend(socks_request(upstream));
    request.extend(b"authenticated");
    socks.write_all(&request).await.unwrap();
    let mut reply = [0; 14];
    socks.read_exact(&mut reply).await.unwrap();
    assert_eq!(&reply[..4], &[5, 2, 1, 0]);
    assert_eq!(reply[5], 0);
    socks.shutdown().await.unwrap();
    let mut body = Vec::new();
    socks.read_to_end(&mut body).await.unwrap();
    assert_eq!(body, b"authenticated");
    echo_task.await.unwrap();
    finish(stop, task).await;
}

#[tokio::test]
async fn reject_completes_tcp_handshake_before_closing() {
    let (address, stop, task) = start("rules: ['MATCH,REJECT']", ListenerKind::Mixed).await;
    let mut client = TcpStream::connect(address).await.unwrap();
    let mut request = vec![5, 1, 0];
    request.extend(socks_request("127.0.0.1:9".parse().unwrap()));
    client.write_all(&request).await.unwrap();
    let mut response = Vec::new();
    client.read_to_end(&mut response).await.unwrap();
    assert_eq!(&response[..2], &[5, 0]);
    assert_eq!(response.len(), 12);
    assert_eq!(response[3], 0);
    finish(stop, task).await;
}

#[tokio::test]
async fn authenticated_udp_is_wired_on_mixed_and_socks_and_stops_with_server() {
    use mihomo_protocol::{encode_socks5_udp_header, parse_socks5_udp_datagram};
    use tokio::net::UdpSocket;

    for kind in [ListenerKind::Mixed, ListenerKind::Socks] {
        let (address, stop, task) = start("authentication: ['alice:secret']", kind).await;
        let origin = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let target = origin.local_addr().unwrap();
        let mut control = TcpStream::connect(address).await.unwrap();
        let mut request = vec![5, 1, 2, 1, 5];
        request.extend(b"alice");
        request.push(6);
        request.extend(b"secret");
        // The ASSOCIATE hint is not a UDP destination and needs no DNS.
        request.extend([5, 3, 0, 3, 7]);
        request.extend(b"invalid");
        request.extend([0, 0]);
        request.extend(b"pipelined control bytes");
        control.write_all(&request).await.unwrap();
        let mut reply = [0; 14];
        tokio::time::timeout(Duration::from_secs(3), control.read_exact(&mut reply))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&reply[..8], &[5, 2, 1, 0, 5, 0, 0, 1]);
        let endpoint = SocketAddr::from((
            [reply[8], reply[9], reply[10], reply[11]],
            u16::from_be_bytes([reply[12], reply[13]]),
        ));
        assert_ne!(endpoint.port(), 0);
        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut packet = encode_socks5_udp_header(&Destination::Ip(target.ip()), target.port())
            .unwrap()
            .as_bytes()
            .to_vec();
        packet.extend(b"udp echo");
        client.send_to(&packet, endpoint).await.unwrap();
        let mut bytes = [0; 512];
        let (length, upstream) =
            tokio::time::timeout(Duration::from_secs(3), origin.recv_from(&mut bytes))
                .await
                .unwrap()
                .unwrap();
        assert_eq!(&bytes[..length], b"udp echo");
        origin.send_to(&bytes[..length], upstream).await.unwrap();
        let (length, _) =
            tokio::time::timeout(Duration::from_secs(3), client.recv_from(&mut bytes))
                .await
                .unwrap()
                .unwrap();
        assert_eq!(
            parse_socks5_udp_datagram(&bytes[..length]).unwrap().payload,
            b"udp echo"
        );
        finish(stop, task).await;
        assert_eq!(control.read(&mut [0]).await.unwrap(), 0);
        let _rebound = UdpSocket::bind(endpoint).await.unwrap();
    }
}

#[tokio::test]
async fn dedicated_listeners_refuse_other_protocols() {
    for (kind, bytes) in [
        (ListenerKind::Http, b"\x05\x01\x00".as_slice()),
        (
            ListenerKind::Socks,
            b"CONNECT localhost:80 HTTP/1.1\r\n\r\n".as_slice(),
        ),
    ] {
        let (address, stop, task) = start("{}", kind).await;
        let mut client = TcpStream::connect(address).await.unwrap();
        client.write_all(bytes).await.unwrap();
        let mut response = Vec::new();
        if let Err(error) = client.read_to_end(&mut response).await {
            assert_eq!(error.kind(), io::ErrorKind::ConnectionReset);
        }
        assert!(response.is_empty());
        finish(stop, task).await;
    }
}

#[tokio::test]
async fn shutdown_closes_incomplete_handshakes() {
    let (address, stop, task) = start("{}", ListenerKind::Mixed).await;
    let mut client = TcpStream::connect(address).await.unwrap();
    client.write_all(&[5, 1, 0]).await.unwrap();
    let mut reply = [0; 2];
    client.read_exact(&mut reply).await.unwrap();
    finish(stop, task).await;
    let mut byte = [0];
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(3), client.read(&mut byte))
            .await
            .unwrap()
            .unwrap(),
        0
    );
    assert!(TcpStream::connect(address).await.is_err());
}

#[tokio::test]
async fn startup_rejects_busy_ports_and_invalid_dns_options() {
    let reserved = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = reserved.local_addr().unwrap().port();
    let config = parse_config_str(&format!("mixed-port: {port}")).unwrap();
    assert!(ProxyServer::bind(&config).await.is_err());
    assert!(parse_config_str("dns: {enable: true}").is_err());
    let config = parse_config_str("mixed-port: 0\nport: 0\nsocks-port: 0").unwrap();
    assert!(ProxyServer::bind(&config)
        .await
        .unwrap()
        .local_addrs()
        .unwrap()
        .is_empty());
}

#[tokio::test]
async fn setup_timeout_closes_slow_inbound() {
    let (address, stop, task) = start("{}", ListenerKind::Mixed).await;
    let mut client = TcpStream::connect(address).await.unwrap();
    client.write_all(&[5, 1, 0]).await.unwrap();
    let mut reply = [0; 2];
    client.read_exact(&mut reply).await.unwrap();
    tokio::time::pause();
    tokio::time::advance(HANDSHAKE_TIMEOUT + Duration::from_secs(1)).await;
    assert_eq!(client.read(&mut [0]).await.unwrap(), 0);
    finish(stop, task).await;
}

#[tokio::test]
async fn rejected_routes_complete_handshake_then_close_like_go() {
    for kind in [ListenerKind::Http, ListenerKind::Socks] {
        let (address, stop, task) = start("rules: ['MATCH,REJECT']", kind).await;
        let mut client = TcpStream::connect(address).await.unwrap();
        if matches!(kind, ListenerKind::Http) {
            client
                .write_all(b"CONNECT localhost:80 HTTP/1.1\r\n\r\n")
                .await
                .unwrap();
            let mut response = Vec::new();
            client.read_to_end(&mut response).await.unwrap();
            assert_eq!(response, b"HTTP/1.1 200 Connection established\r\n\r\n");
        } else {
            client
                .write_all(&[4, 1, 0, 80, 127, 0, 0, 1, 0])
                .await
                .unwrap();
            let mut response = Vec::new();
            client.read_to_end(&mut response).await.unwrap();
            assert_eq!(response.len(), 8);
            assert_eq!(response[1], 90);
        }
        finish(stop, task).await;
    }
}

#[tokio::test]
async fn reject_drop_completes_handshake_and_delays_eof() {
    let (address, stop, task) = start("rules: ['MATCH,REJECT-DROP']", ListenerKind::Mixed).await;
    let mut client = TcpStream::connect(address).await.unwrap();
    let mut request = vec![5, 1, 0];
    request.extend(socks_request("127.0.0.1:9".parse().unwrap()));
    client.write_all(&request).await.unwrap();
    let mut response = [0; 12];
    client.read_exact(&mut response).await.unwrap();
    assert_eq!(&response[..4], &[5, 0, 5, 0]);
    // Wait until the connection has entered the reject path before advancing
    // the virtual clock. The stream must stay open for the Go default 60s.
    tokio::task::yield_now().await;
    tokio::time::pause();
    tokio::time::advance(Duration::from_secs(59)).await;
    assert!(
        matches!(client.try_read(&mut [0]), Err(error) if error.kind() == io::ErrorKind::WouldBlock)
    );
    tokio::time::advance(Duration::from_secs(2)).await;
    assert_eq!(client.read(&mut [0]).await.unwrap(), 0);
    finish(stop, task).await;
}

#[tokio::test]
async fn handshake_buffer_limit_closes_oversized_http_head() {
    let (address, stop, task) = start("{}", ListenerKind::Mixed).await;
    let mut client = TcpStream::connect(address).await.unwrap();
    let mut request = b"CONNECT localhost:80 HTTP/1.1\r\nLarge: ".to_vec();
    request.resize(HANDSHAKE_CAPACITY, b'x');
    client.write_all(&request).await.unwrap();
    let mut response = Vec::new();
    client.read_to_end(&mut response).await.unwrap();
    assert!(response.starts_with(b"HTTP/1.1 431 "));
    finish(stop, task).await;
}

#[tokio::test]
async fn shutdown_closes_active_relays_and_upstream() {
    let (upstream, echo_task) = echo().await;
    let (address, stop, task) = start("{}", ListenerKind::Mixed).await;
    let mut client = TcpStream::connect(address).await.unwrap();
    let mut request = vec![5, 1, 0];
    request.extend(socks_request(upstream));
    client.write_all(&request).await.unwrap();
    let mut reply = [0; 12];
    client.read_exact(&mut reply).await.unwrap();
    assert_eq!(reply[3], 0);
    client.write_all(b"ready").await.unwrap();
    let mut echoed = [0; 5];
    client.read_exact(&mut echoed).await.unwrap();
    assert_eq!(&echoed, b"ready");
    finish(stop, task).await;
    assert_eq!(client.read(&mut [0]).await.unwrap(), 0);
    tokio::time::timeout(Duration::from_secs(3), echo_task)
        .await
        .unwrap()
        .unwrap();
}

#[tokio::test]
async fn real_inbound_and_proxy_outbound_form_a_complete_chain() {
    for (kind, proxy_type) in [
        (ListenerKind::Socks, "socks5"),
        (ListenerKind::Http, "http"),
    ] {
        let (upstream, echo_task) = echo().await;
        let (proxy, proxy_stop, proxy_task) = start("authentication: ['alice:secret']", kind).await;
        let config=format!("proxies:\n- {{name: hop, type: {proxy_type}, server: 127.0.0.1, port: {}, username: alice, password: secret}}\nproxy-groups:\n- {{name: chosen, type: select, proxies: [hop]}}\nrules: ['MATCH,chosen']",proxy.port());
        let (address, stop, task) = start(&config, ListenerKind::Mixed).await;
        let mut client = TcpStream::connect(address).await.unwrap();
        let mut request = vec![5, 1, 0, 5, 1, 0, 3, 9];
        request.extend(b"localhost");
        request.extend(upstream.port().to_be_bytes());
        request.extend(b"two hops");
        client.write_all(&request).await.unwrap();
        let mut reply = [0; 12];
        client.read_exact(&mut reply).await.unwrap();
        assert_eq!(reply[3], 0);
        client.shutdown().await.unwrap();
        let mut body = Vec::new();
        client.read_to_end(&mut body).await.unwrap();
        assert_eq!(body, b"two hops");
        echo_task.await.unwrap();
        finish(stop, task).await;
        finish(proxy_stop, proxy_task).await;
    }
}

#[tokio::test]
async fn connect_reply_precedes_upstream_negotiation_and_timeout_only_closes() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let (ready, started) = oneshot::channel();
    let proxy_task = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        let mut greeting = [0; 3];
        socket.read_exact(&mut greeting).await.unwrap();
        ready.send(()).unwrap();
        let _ = socket.read(&mut [0]).await;
    });
    let config=format!("proxies: [{{name: stalled, type: socks5, server: 127.0.0.1, port: {port}}}]\nrules: ['MATCH,stalled']");
    let (address, stop, task) = start(&config, ListenerKind::Mixed).await;
    let mut client = TcpStream::connect(address).await.unwrap();
    let mut request = vec![5, 1, 0];
    request.extend(socks_request("127.0.0.1:9".parse().unwrap()));
    client.write_all(&request).await.unwrap();
    // The upstream has not sent any method selection; the local client must
    // already see Go's complete success reply with the listener BND address.
    let mut reply = [0; 12];
    tokio::time::timeout(Duration::from_secs(1), client.read_exact(&mut reply))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&reply[..4], &[5, 0, 5, 0]);
    assert_eq!(u16::from_be_bytes([reply[10], reply[11]]), address.port());
    started.await.unwrap();
    tokio::time::pause();
    tokio::time::advance(CONNECT_TIMEOUT + Duration::from_secs(1)).await;
    let mut response = Vec::new();
    client.read_to_end(&mut response).await.unwrap();
    assert!(response.is_empty());
    proxy_task.await.unwrap();
    finish(stop, task).await;
}

#[tokio::test]
async fn http_connect_preserves_request_version_before_dial() {
    for version in ["1.0", "1.1"] {
        let (address, stop, task) = start("rules: ['MATCH,REJECT']", ListenerKind::Http).await;
        let mut client = TcpStream::connect(address).await.unwrap();
        client
            .write_all(format!("CONNECT localhost:80 HTTP/{version}\r\n\r\n").as_bytes())
            .await
            .unwrap();
        let mut response = Vec::new();
        client.read_to_end(&mut response).await.unwrap();
        assert_eq!(
            response,
            format!("HTTP/{version} 200 Connection established\r\n\r\n").as_bytes()
        );
        finish(stop, task).await;
    }
}

#[tokio::test]
async fn shutdown_cancels_reject_drop_delay() {
    let (address, stop, task) = start("rules: ['MATCH,REJECT-DROP']", ListenerKind::Mixed).await;
    let mut client = TcpStream::connect(address).await.unwrap();
    let mut request = vec![5, 1, 0];
    request.extend(socks_request("127.0.0.1:9".parse().unwrap()));
    client.write_all(&request).await.unwrap();
    client.read_exact(&mut [0; 12]).await.unwrap();
    finish(stop, task).await;
    assert_eq!(client.read(&mut [0]).await.unwrap(), 0);
}

#[tokio::test]
async fn geoip_resources_are_loaded_from_explicit_directory_and_shared_by_runtime() {
    use std::sync::atomic::{AtomicU64, Ordering};
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let directory = std::env::temp_dir().join(format!(
        "mihomo-geoip-runtime-{}-{}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    ));
    std::fs::create_dir(&directory).unwrap();
    std::fs::write(
        directory.join("geoip.metadb"),
        include_bytes!("../../mihomo-geodata/tests/data/meta.mmdb"),
    )
    .unwrap();
    let config = parse_config_str("rules: ['GEOIP,zz,REJECT', 'MATCH,DIRECT']").unwrap();
    let server = ProxyServer::bind_in_dir(&config, &directory).await.unwrap();
    std::fs::remove_file(directory.join("geoip.metadb")).unwrap();
    let flow = FlowMetadata::new(
        Network::Tcp,
        Destination::Ip(Ipv4Addr::LOCALHOST.into()),
        443,
    );
    assert_eq!(
        server.snapshot.resolve_route(&flow, None, None).unwrap(),
        Some("REJECT")
    );
    assert_eq!(
        server.snapshot.connect_tcp(&flow).await.unwrap_err().kind(),
        io::ErrorKind::PermissionDenied
    );
    assert!(server.local_addrs().unwrap().is_empty());
    drop(server);
    std::fs::remove_dir(directory).unwrap();
}

struct DnsDirectory(std::path::PathBuf);

impl DnsDirectory {
    fn new() -> Self {
        use std::sync::atomic::{AtomicU64, Ordering};
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let path = std::env::temp_dir().join(format!(
            "mihomo-dns-runtime-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir(&path).unwrap();
        Self(path)
    }
}

impl Drop for DnsDirectory {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn fake_dns_config(listen: Option<SocketAddr>, persist: bool) -> mihomo_config::Config {
    let mut config = parse_config_str(
        "dns:\n  enable: true\n  enhanced-mode: fake-ip\n  use-hosts: false\n  use-system-hosts: false\n  nameserver: ['127.0.0.1:9']",
    )
    .unwrap();
    config.dns.listen = listen.map_or_else(String::new, |address| address.to_string());
    config.profile.store_fake_ip = persist;
    config
}

fn fake_dns_question(host: &str) -> hickory_resolver::proto::op::Message {
    use hickory_resolver::proto::op::{Message, Query};
    use hickory_resolver::proto::rr::{Name, RecordType};
    let mut query = Message::query();
    query.metadata.id = 0x7412;
    query.add_query(Query::query(Name::from_ascii(host).unwrap(), RecordType::A));
    query
}

async fn fake_dns_query(address: SocketAddr, host: &str) -> Ipv4Addr {
    use hickory_resolver::proto::op::{Message, ResponseCode};
    use hickory_resolver::proto::rr::RData;
    use tokio::net::UdpSocket;
    tokio::time::timeout(Duration::from_secs(2), async {
        let query = fake_dns_question(host);
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        socket
            .send_to(&query.to_vec().unwrap(), address)
            .await
            .unwrap();
        let mut bytes = [0; 512];
        let (length, source) = socket.recv_from(&mut bytes).await.unwrap();
        assert_eq!(source, address);
        let response = Message::from_vec(&bytes[..length]).unwrap();
        assert_eq!(response.id, query.id);
        assert_eq!(response.queries, query.queries);
        assert_eq!(response.response_code, ResponseCode::NoError);
        assert_eq!(response.answers.len(), 1);
        assert_eq!(response.answers[0].ttl, 1);
        let RData::A(address) = &response.answers[0].data else {
            panic!("expected a Fake-IP A answer");
        };
        address.0
    })
    .await
    .unwrap()
}

#[tokio::test]
async fn dns_bind_failure_rolls_back_required_proxy_and_dns_sockets() {
    use tokio::net::UdpSocket;
    for busy_tcp in [false, true] {
        let tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let dns_address = tcp.local_addr().unwrap();
        let udp = UdpSocket::bind(dns_address).await.unwrap();
        let (tcp, udp) = if busy_tcp {
            drop(udp);
            (Some(tcp), None)
        } else {
            drop(tcp);
            (None, Some(udp))
        };
        let proxy = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_address = proxy.local_addr().unwrap();
        let mut config = fake_dns_config(Some(dns_address), false);
        config.general.mixed_port = Some(proxy_address.port());
        drop(proxy);
        let error = ProxyServer::bind(&config).await.err().unwrap();
        assert!(error.to_string().contains("binding required DNS listeners"));
        let _proxy = TcpListener::bind(proxy_address).await.unwrap();
        if busy_tcp {
            // A failed second (TCP) bind also releases the first (UDP) socket.
            let _udp = UdpSocket::bind(dns_address).await.unwrap();
        } else {
            let _tcp = TcpListener::bind(dns_address).await.unwrap();
        }
        drop((tcp, udp));
    }
}

#[tokio::test]
async fn enabled_fake_dns_without_listener_is_initialized_and_shut_down() {
    let config = fake_dns_config(None, false);
    let server = ProxyServer::bind(&config).await.unwrap();
    assert!(server.local_addrs().unwrap().is_empty());
    assert!(server.dns_addr().unwrap().is_none());
    let runtime = server.snapshot.dns_runtime().unwrap().unwrap().clone();
    assert!(runtime.pool().is_some());
    assert_eq!(
        runtime
            .answer(fake_dns_question("listenerless.synthetic.test."))
            .await
            .unwrap()
            .answers
            .len(),
        1
    );
    tokio::time::timeout(Duration::from_secs(2), server.serve(async {}))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        runtime
            .answer(fake_dns_question("after-stop.synthetic.test."))
            .await
            .unwrap_err()
            .kind(),
        io::ErrorKind::NotConnected
    );
}

#[tokio::test]
async fn fake_dns_cache_format_and_filesystem_failures_reach_startup_caller() {
    let directory = DnsDirectory::new();
    let cache = directory.0.join("fake-ip-cache");
    let config = fake_dns_config(None, true);
    std::fs::write(&cache, b"invalid synthetic cache").unwrap();
    let error = ProxyServer::bind_in_dir(&config, &directory.0)
        .await
        .err()
        .unwrap();
    assert!(error.to_string().contains("initializing DNS resources"));
    assert_eq!(
        error.downcast_ref::<io::Error>().unwrap().kind(),
        io::ErrorKind::InvalidData
    );
    assert_eq!(std::fs::read(&cache).unwrap(), b"invalid synthetic cache");
    std::fs::remove_file(&cache).unwrap();
    std::fs::create_dir(&cache).unwrap();
    assert!(ProxyServer::bind_in_dir(&config, &directory.0)
        .await
        .is_err());
    // A regular file used as the run directory cannot store a cache. This
    // remains an IO failure even when tests run with elevated permissions.
    let file = directory.0.join("not-a-directory");
    std::fs::write(&file, b"synthetic file").unwrap();
    assert!(ProxyServer::bind_in_dir(&config, &file).await.is_err());
}

#[tokio::test]
async fn dns_shutdown_flushes_mapping_and_cursor_before_restart_and_closes_clients() {
    use tokio::net::UdpSocket;
    let directory = DnsDirectory::new();
    let reservation = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = reservation.local_addr().unwrap();
    let udp = UdpSocket::bind(address).await.unwrap();
    let config = fake_dns_config(Some(address), true);
    drop((reservation, udp));
    let server = ProxyServer::bind_in_dir(&config, &directory.0)
        .await
        .unwrap();
    assert_eq!(server.dns_addr().unwrap(), Some(address));
    let (stop, stopped) = oneshot::channel();
    let task = tokio::spawn(server.serve(async {
        let _ = stopped.await;
    }));
    assert_eq!(
        fake_dns_query(address, "first.synthetic.test.").await,
        Ipv4Addr::new(198, 18, 0, 4)
    );
    assert_eq!(
        fake_dns_query(address, "second.synthetic.test.").await,
        Ipv4Addr::new(198, 18, 0, 5)
    );
    let mut partial = TcpStream::connect(address).await.unwrap();
    partial.write_all(&[0]).await.unwrap();
    finish(stop, task).await;
    let closed = tokio::time::timeout(Duration::from_secs(2), partial.read(&mut [0]))
        .await
        .unwrap();
    assert!(matches!(closed, Ok(0)) || closed.is_err());
    let tcp = TcpListener::bind(address).await.unwrap();
    let udp = UdpSocket::bind(address).await.unwrap();
    drop((tcp, udp));
    let server = ProxyServer::bind_in_dir(&config, &directory.0)
        .await
        .unwrap();
    let (stop, stopped) = oneshot::channel();
    let task = tokio::spawn(server.serve(async {
        let _ = stopped.await;
    }));
    assert_eq!(
        fake_dns_query(address, "FIRST.synthetic.test.").await,
        Ipv4Addr::new(198, 18, 0, 4)
    );
    assert_eq!(
        fake_dns_query(address, "second.synthetic.test.").await,
        Ipv4Addr::new(198, 18, 0, 5)
    );
    assert_eq!(
        fake_dns_query(address, "third.synthetic.test.").await,
        Ipv4Addr::new(198, 18, 0, 6)
    );
    finish(stop, task).await;
}

#[tokio::test]
async fn dns_final_cache_failure_is_returned_and_runtime_still_shuts_down() {
    let directory = DnsDirectory::new();
    let config = fake_dns_config(None, true);
    let server = ProxyServer::bind_in_dir(&config, &directory.0)
        .await
        .unwrap();
    let runtime = server.snapshot.dns_runtime().unwrap().unwrap().clone();
    runtime
        .answer(fake_dns_question("unsaved.synthetic.test."))
        .await
        .unwrap();
    let cache = directory.0.join("fake-ip-cache");
    std::fs::remove_file(&cache).unwrap();
    std::fs::create_dir(&cache).unwrap();
    let result = tokio::time::timeout(Duration::from_secs(2), server.serve(async {}))
        .await
        .unwrap();
    assert!(result.is_err());
    assert_eq!(
        runtime
            .answer(fake_dns_question("after-error.synthetic.test."))
            .await
            .unwrap_err()
            .kind(),
        io::ErrorKind::NotConnected
    );
}

#[tokio::test]
async fn transparent_dispatch_rejects_before_any_client_prefix_or_proxy_auth() {
    let (address, stop, task) = start(
        "authentication: ['synthetic:credential']\nrules: ['MATCH,REJECT']",
        ListenerKind::Tproxy("127.0.0.1:1".parse().unwrap()),
    )
    .await;
    let mut client = TcpStream::connect(address).await.unwrap();
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(2), client.read(&mut [0]))
            .await
            .unwrap()
            .unwrap(),
        0
    );
    finish(stop, task).await;
}

#[test]
fn transparent_self_guard_distinguishes_bound_addresses_from_foreign_targets() {
    let local = ["192.0.2.1".parse().unwrap(), "2001:db8::1".parse().unwrap()];
    for listen in ["0.0.0.0:7895", "[::]:7895"] {
        for target in ["127.0.0.1:7895", "192.0.2.1:7895", "[2001:db8::1]:7895"] {
            let target: SocketAddr = target.parse().unwrap();
            let listen: SocketAddr = listen.parse().unwrap();
            assert_eq!(
                crate::transparent_tcp::self_target(target, listen, &local),
                target.is_ipv4() == listen.is_ipv4()
            );
        }
        for target in ["203.0.113.2:7895", "192.0.2.1:443", "[2001:db8::2]:7895"] {
            assert!(!crate::transparent_tcp::self_target(
                target.parse().unwrap(),
                listen.parse().unwrap(),
                &local
            ));
        }
    }
    assert!(crate::transparent_tcp::self_target(
        "192.0.2.1:7895".parse().unwrap(),
        "192.0.2.1:7895".parse().unwrap(),
        &local
    ));
    assert!(!crate::transparent_tcp::self_target(
        "2001:db8::1"
            .parse::<std::net::IpAddr>()
            .map(|ip| SocketAddr::new(ip, 7895))
            .unwrap(),
        "192.0.2.1:7895".parse().unwrap(),
        &local
    ));
}

#[tokio::test]
async fn zero_redir_port_stays_disabled_without_creating_either_protocol() {
    let config = parse_config_str("redir-port: 0\ntproxy-port: 0").unwrap();
    ProxyServer::validate(&config).unwrap();
    let server = ProxyServer::bind(&config).await.unwrap();
    assert!(server.local_addrs().unwrap().is_empty());
    assert!(server.tproxy_udp_addrs().unwrap().is_empty());
    assert!(server.redir_udp_addrs().unwrap().is_empty());
    assert_eq!(server.tcp_budget.available_permits(), MAX_CONNECTIONS);
    assert_eq!(server.udp_budget.available_permits(), MAX_UDP_ASSOCIATIONS);
    server.serve(async {}).await.unwrap();
}

#[cfg(not(target_os = "linux"))]
#[test]
fn redir_validation_has_fixed_non_linux_error_without_consuming_resources() {
    let mut config = Config::default();
    config.general.redir_port = Some(7892);
    let error = ProxyServer::validate(&config).unwrap_err();
    assert_eq!(
        error.to_string(),
        "invalid configuration: redir-port requires Linux"
    );
}

#[cfg(target_os = "linux")]
async fn free_redir_address(ip: IpAddr) -> SocketAddr {
    let tcp = TcpListener::bind((ip, 0)).await.unwrap();
    let address = tcp.local_addr().unwrap();
    let udp = tokio::net::UdpSocket::bind(address).await.unwrap();
    drop((tcp, udp));
    address
}

#[cfg(target_os = "linux")]
async fn assert_redir_address_released(address: SocketAddr) {
    let _tcp = TcpListener::bind(address).await.unwrap();
    let _udp = tokio::net::UdpSocket::bind(address).await.unwrap();
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn redir_validate_is_pure_even_when_both_required_ports_are_occupied() {
    let tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = tcp.local_addr().unwrap();
    let udp = tokio::net::UdpSocket::bind(address).await.unwrap();
    let config = parse_config_str(&format!("redir-port: {}", address.port())).unwrap();
    ProxyServer::validate(&config).unwrap();
    assert_eq!(tcp.local_addr().unwrap(), address);
    assert_eq!(udp.local_addr().unwrap(), address);
    assert_eq!(config.general.redir_port, Some(address.port()));
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn redir_local_only_binds_tcp_and_udp_and_preserves_tproxy_accessor_identity() {
    let address = free_redir_address(Ipv4Addr::LOCALHOST.into()).await;
    let config = parse_config_str(&format!(
        "redir-port: {}\nallow-lan: false\nbind-address: '::'",
        address.port()
    ))
    .unwrap();
    let server = ProxyServer::bind(&config).await.unwrap();
    assert_eq!(server.local_addrs().unwrap(), [address]);
    assert!(server.tproxy_udp_addrs().unwrap().is_empty());
    assert_eq!(server.redir_udp_addrs().unwrap(), [address]);
    assert!(TcpListener::bind(address).await.is_err());
    assert!(tokio::net::UdpSocket::bind(address).await.is_err());
    drop(server);
    assert_redir_address_released(address).await;
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn redir_explicit_address_binds_only_its_selected_family() {
    for ip in [
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        IpAddr::V6(Ipv6Addr::LOCALHOST),
    ] {
        let address = free_redir_address(ip).await;
        let config = parse_config_str(&format!(
            "redir-port: {}\nallow-lan: true\nbind-address: '{ip}'",
            address.port()
        ))
        .unwrap();
        let server = ProxyServer::bind(&config).await.unwrap();
        assert_eq!(server.local_addrs().unwrap(), [address]);
        assert!(server.tproxy_udp_addrs().unwrap().is_empty());
        assert_eq!(server.redir_udp_addrs().unwrap(), [address]);
        assert!(tokio::net::UdpSocket::bind(address).await.is_err());
        drop(server);
        assert_redir_address_released(address).await;
    }
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn redir_busy_tcp_releases_earlier_listener_and_leaves_occupant_untouched() {
    let tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = tcp.local_addr().unwrap();
    let mixed = free_redir_address(Ipv4Addr::LOCALHOST.into()).await;
    let config = parse_config_str(&format!(
        "mixed-port: {}\nredir-port: {}",
        mixed.port(),
        address.port()
    ))
    .unwrap();
    let error = ProxyServer::bind(&config).await.err().unwrap();
    assert_eq!(
        error.downcast_ref::<io::Error>().unwrap().kind(),
        io::ErrorKind::AddrInUse
    );
    assert_eq!(tcp.local_addr().unwrap(), address);
    assert_redir_address_released(mixed).await;
    let _udp = tokio::net::UdpSocket::bind(address).await.unwrap();
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn redir_busy_udp_rolls_back_same_port_tcp_and_earlier_listener_for_both_families() {
    for ip in [
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        IpAddr::V6(Ipv6Addr::LOCALHOST),
    ] {
        let udp = tokio::net::UdpSocket::bind((ip, 0)).await.unwrap();
        let address = udp.local_addr().unwrap();
        let mixed = free_redir_address(ip).await;
        let config = parse_config_str(&format!(
            "allow-lan: true\nbind-address: '{ip}'\nmixed-port: {}\nredir-port: {}",
            mixed.port(),
            address.port()
        ))
        .unwrap();
        let error = ProxyServer::bind(&config).await.err().unwrap();
        assert_eq!(
            error.downcast_ref::<io::Error>().unwrap().kind(),
            io::ErrorKind::AddrInUse
        );
        assert_eq!(udp.local_addr().unwrap(), address);
        assert_redir_address_released(mixed).await;
        let _tcp = TcpListener::bind(address).await.unwrap();
    }
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn redir_and_mixed_or_tproxy_port_collisions_fail_atomically() {
    for other in ["mixed-port", "tproxy-port"] {
        let address = free_redir_address(Ipv4Addr::LOCALHOST.into()).await;
        let config = parse_config_str(&format!(
            "{other}: {}\nredir-port: {}",
            address.port(),
            address.port()
        ))
        .unwrap();
        let error = ProxyServer::bind(&config).await.err().unwrap();
        assert_eq!(
            error.downcast_ref::<io::Error>().unwrap().kind(),
            io::ErrorKind::AddrInUse
        );
        assert_redir_address_released(address).await;
    }
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn later_dns_failure_releases_all_redir_sockets_and_earlier_mixed_listener() {
    for busy_tcp in [false, true] {
        let tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let dns = tcp.local_addr().unwrap();
        let udp = tokio::net::UdpSocket::bind(dns).await.unwrap();
        let occupied = if busy_tcp {
            drop(udp);
            (Some(tcp), None)
        } else {
            drop(tcp);
            (None, Some(udp))
        };
        let redir = free_redir_address(Ipv4Addr::LOCALHOST.into()).await;
        let mixed = free_redir_address(Ipv4Addr::LOCALHOST.into()).await;
        let mut config = fake_dns_config(Some(dns), false);
        config.general.redir_port = Some(redir.port());
        config.general.mixed_port = Some(mixed.port());
        let error = ProxyServer::bind(&config).await.err().unwrap();
        assert!(error.to_string().contains("binding required DNS listeners"));
        assert_redir_address_released(redir).await;
        assert_redir_address_released(mixed).await;
        if busy_tcp {
            let _udp = tokio::net::UdpSocket::bind(dns).await.unwrap();
        } else {
            let _tcp = TcpListener::bind(dns).await.unwrap();
        }
        drop(occupied);
    }
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn later_controller_failure_releases_redir_tcp_and_udp() {
    let controller = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let control_address = controller.local_addr().unwrap();
    let redir = free_redir_address(Ipv4Addr::LOCALHOST.into()).await;
    let config = parse_config_str(&format!(
        "redir-port: {}\nexternal-controller: '{control_address}'",
        redir.port()
    ))
    .unwrap();
    let error = ProxyServer::bind(&config).await.err().unwrap();
    assert!(error
        .to_string()
        .contains("binding the required controller listener"));
    assert_eq!(controller.local_addr().unwrap(), control_address);
    assert_redir_address_released(redir).await;
}

#[tokio::test]
async fn redir_dispatch_cannot_emit_proxy_handshakes_or_consume_payload_on_target_failure() {
    for payload in [
        b"".as_slice(),
        b"\x05\x01\x00".as_slice(),
        b"CONNECT 192.0.2.1:443 HTTP/1.1\r\nHost: example.test\r\n\r\n".as_slice(),
    ] {
        let config = parse_config_str("authentication: ['synthetic:credential']").unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let mut server = ProxyServer::bind(&config).await.unwrap();
        server
            .listeners
            .push((listener, ListenerKind::Redir(address)));
        let (stop, stopped) = oneshot::channel();
        let task = tokio::spawn(server.serve(async {
            let _ = stopped.await;
        }));
        let mut client = TcpStream::connect(address).await.unwrap();
        client.write_all(payload).await.unwrap();
        let mut received = Vec::new();
        let closed =
            tokio::time::timeout(Duration::from_secs(2), client.read_to_end(&mut received))
                .await
                .unwrap();
        assert!(
            closed.is_ok()
                || matches!(closed, Err(error) if error.kind() == io::ErrorKind::ConnectionReset)
        );
        assert!(received.is_empty());
        finish(stop, task).await;
    }
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn redir_shutdown_releases_both_protocols_and_cancels_shared_listener_tasks() {
    let address = free_redir_address(Ipv4Addr::LOCALHOST.into()).await;
    let config = parse_config_str(&format!("redir-port: {}", address.port())).unwrap();
    let server = ProxyServer::bind(&config).await.unwrap();
    let tcp_budget = server.tcp_budget.clone();
    let udp_budget = server.udp_budget.clone();
    let (stop, stopped) = oneshot::channel();
    let task = tokio::spawn(server.serve(async {
        let _ = stopped.await;
    }));
    finish(stop, task).await;
    assert_eq!(tcp_budget.available_permits(), MAX_CONNECTIONS);
    assert_eq!(udp_budget.available_permits(), MAX_UDP_ASSOCIATIONS);
    assert_redir_address_released(address).await;
}

#[test]
fn transparent_tcp_shared_guard_covers_other_bound_listener_kinds() {
    let listen = "127.0.0.1:7892".parse().unwrap();
    let local = ["192.0.2.7".parse().unwrap(), "2001:db8::7".parse().unwrap()];
    let targets = [
        "127.0.0.1:7890".parse().unwrap(),
        "0.0.0.0:7895".parse().unwrap(),
        "[::]:1053".parse().unwrap(),
        "127.0.0.1:9090".parse().unwrap(),
    ];
    for destination in [
        "127.0.0.1:7892",
        "127.0.0.1:7890",
        "192.0.2.7:7895",
        "[2001:db8::7]:1053",
        "127.0.0.1:9090",
    ] {
        assert!(transparent_self_target(
            destination.parse().unwrap(),
            listen,
            &local,
            &targets
        ));
    }
    for destination in [
        "192.0.2.8:7895",
        "[2001:db8::8]:1053",
        "192.0.2.7:443",
        "192.0.2.7:9090",
    ] {
        assert!(!transparent_self_target(
            destination.parse().unwrap(),
            listen,
            &local,
            &targets
        ));
    }
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn redir_wildcard_binds_both_families_with_distinct_udp_endpoints() {
    let ipv4 = TcpListener::bind("0.0.0.0:0").await.unwrap();
    let port = ipv4.local_addr().unwrap().port();
    let ipv6 = mihomo_transport::transparent::bind_redir_tcp(SocketAddr::new(
        Ipv6Addr::UNSPECIFIED.into(),
        port,
    ))
    .unwrap();
    let udp4 = tokio::net::UdpSocket::bind((Ipv4Addr::UNSPECIFIED, port))
        .await
        .unwrap();
    let udp6 = mihomo_transport::transparent::TransparentUdpSocket::bind(SocketAddr::new(
        Ipv6Addr::UNSPECIFIED.into(),
        port,
    ))
    .unwrap();
    drop((ipv4, ipv6, udp4, udp6));
    let config = parse_config_str(&format!(
        "allow-lan: true\nbind-address: '*'\nredir-port: {port}"
    ))
    .unwrap();
    let server = ProxyServer::bind(&config).await.unwrap();
    let addresses = server.local_addrs().unwrap();
    assert_eq!(
        addresses,
        [
            SocketAddr::new(Ipv4Addr::UNSPECIFIED.into(), port),
            SocketAddr::new(Ipv6Addr::UNSPECIFIED.into(), port)
        ]
    );
    assert!(server.tproxy_udp_addrs().unwrap().is_empty());
    assert_eq!(server.redir_udp_addrs().unwrap(), addresses);
    assert!(TcpListener::bind((Ipv4Addr::UNSPECIFIED, port))
        .await
        .is_err());
    assert!(TcpListener::bind((Ipv6Addr::UNSPECIFIED, port))
        .await
        .is_err());
    assert!(tokio::net::UdpSocket::bind((Ipv4Addr::UNSPECIFIED, port))
        .await
        .is_err());
    assert!(tokio::net::UdpSocket::bind((Ipv6Addr::UNSPECIFIED, port))
        .await
        .is_err());
    drop(server);
    assert_redir_address_released(SocketAddr::new(Ipv4Addr::UNSPECIFIED.into(), port)).await;
    assert_redir_address_released(SocketAddr::new(Ipv6Addr::UNSPECIFIED.into(), port)).await;
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn redir_wildcard_second_family_udp_failure_unwinds_first_family() {
    let occupied = tokio::net::UdpSocket::bind((Ipv6Addr::LOCALHOST, 0))
        .await
        .unwrap();
    let address = occupied.local_addr().unwrap();
    let mixed = free_redir_address(Ipv4Addr::LOCALHOST.into()).await;
    let config = parse_config_str(&format!(
        "allow-lan: true\nbind-address: '*'\nmixed-port: {}\nredir-port: {}",
        mixed.port(),
        address.port()
    ))
    .unwrap();
    let error = ProxyServer::bind(&config).await.err().unwrap();
    assert_eq!(
        error.downcast_ref::<io::Error>().unwrap().kind(),
        io::ErrorKind::AddrInUse
    );
    assert_eq!(occupied.local_addr().unwrap(), address);
    assert_redir_address_released(SocketAddr::new(
        Ipv4Addr::UNSPECIFIED.into(),
        address.port(),
    ))
    .await;
    let _tcp6 = TcpListener::bind((Ipv6Addr::UNSPECIFIED, address.port()))
        .await
        .unwrap();
    assert_redir_address_released(SocketAddr::new(Ipv4Addr::UNSPECIFIED.into(), mixed.port()))
        .await;
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn selected_persistence_failure_after_binding_releases_all_redir_and_controller_sockets() {
    let directory = DnsDirectory::new();
    let invalid_directory = directory.0.join("synthetic-file");
    std::fs::write(&invalid_directory, b"unchanged synthetic file").unwrap();
    let redir = free_redir_address(Ipv4Addr::LOCALHOST.into()).await;
    let controller = free_redir_address(Ipv4Addr::LOCALHOST.into()).await;
    let config = parse_config_str(&format!(
        "redir-port: {}\nexternal-controller: '{controller}'\nprofile: {{store-selected: true}}",
        redir.port()
    ))
    .unwrap();
    let error = ProxyServer::bind_in_dir(&config, &invalid_directory)
        .await
        .err()
        .unwrap();
    assert!(error
        .to_string()
        .contains("initializing selected-group persistence"));
    assert_eq!(
        std::fs::read(&invalid_directory).unwrap(),
        b"unchanged synthetic file"
    );
    assert_redir_address_released(redir).await;
    assert_redir_address_released(controller).await;
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn redir_and_tproxy_keep_distinct_udp_accessors_and_share_runtime_limits() {
    let redir = free_redir_address(Ipv4Addr::LOCALHOST.into()).await;
    let tproxy = free_redir_address(Ipv4Addr::LOCALHOST.into()).await;
    let config = parse_config_str(&format!(
        "redir-port: {}\ntproxy-port: {}",
        redir.port(),
        tproxy.port()
    ))
    .unwrap();
    let server = ProxyServer::bind(&config).await.unwrap();
    assert_eq!(server.local_addrs().unwrap(), [tproxy, redir]);
    assert_eq!(server.tproxy_udp_addrs().unwrap(), [tproxy]);
    assert_eq!(server.redir_udp_addrs().unwrap(), [redir]);
    assert_eq!(server.tcp_budget.available_permits(), MAX_CONNECTIONS);
    assert_eq!(server.udp_budget.available_permits(), MAX_UDP_ASSOCIATIONS);
    drop(server);
    assert_redir_address_released(tproxy).await;
    assert_redir_address_released(redir).await;
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn transparent_udp_target_snapshot_excludes_tcp_only_listeners() {
    let mut reserved = Vec::new();
    let mut addresses = Vec::new();
    for _ in 0..7 {
        let tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = tcp.local_addr().unwrap();
        let udp = tokio::net::UdpSocket::bind(address).await.unwrap();
        addresses.push(address);
        reserved.push((tcp, udp));
    }
    let [mixed, http, socks, tproxy, redir, dns, controller] = addresses.as_slice() else {
        unreachable!()
    };
    let mut config = fake_dns_config(Some(*dns), false);
    config.general.mixed_port = Some(mixed.port());
    config.general.port = Some(http.port());
    config.general.socks_port = Some(socks.port());
    config.general.tproxy_port = Some(tproxy.port());
    config.general.redir_port = Some(redir.port());
    config.controller.address = Some(*controller);
    drop(reserved);
    let server = ProxyServer::bind(&config).await.unwrap();
    for tcp in &addresses {
        assert!(server.transparent_targets.contains(tcp));
    }
    assert_eq!(server.tproxy_udp.len(), 1);
    assert_eq!(server.redir_udp.len(), 1);
    for udp in server.tproxy_udp.iter().chain(server.redir_udp.iter()) {
        assert_eq!(udp.guarded_targets(), [*tproxy, *redir, *dns]);
        for tcp_only in [mixed, http, socks, controller] {
            assert!(!udp.guarded_targets().contains(tcp_only));
        }
    }
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn transparent_target_snapshot_allows_other_family_services_on_ipv4_listener_ports() {
    let origin_tcp = TcpListener::bind("[::1]:0").await.unwrap();
    let origin_udp = tokio::net::UdpSocket::bind("[::1]:0").await.unwrap();
    let tcp_target = origin_tcp.local_addr().unwrap();
    let udp_target = origin_udp.local_addr().unwrap();
    let dns = SocketAddr::new(Ipv4Addr::UNSPECIFIED.into(), udp_target.port());
    let redir = free_redir_address(Ipv4Addr::UNSPECIFIED.into()).await;
    let mut config = fake_dns_config(Some(dns), false);
    config.general.mixed_port = Some(tcp_target.port());
    config.general.redir_port = Some(redir.port());
    config.general.allow_lan = true;
    config.general.bind_address = "*".to_owned();
    let server = ProxyServer::bind(&config).await.unwrap();
    let mixed = server.local_addrs().unwrap()[0];
    assert_eq!(
        mixed,
        SocketAddr::new(Ipv4Addr::UNSPECIFIED.into(), tcp_target.port())
    );
    assert_eq!(server.dns_addr().unwrap(), Some(dns));
    assert!(server.transparent_targets.contains(&mixed));
    assert!(!transparent_self_target(
        tcp_target,
        redir,
        &server.transparent_local_ips,
        &server.transparent_targets
    ));
    assert!(transparent_self_target(
        SocketAddr::new(Ipv4Addr::LOCALHOST.into(), mixed.port()),
        redir,
        &server.transparent_local_ips,
        &server.transparent_targets
    ));
    for udp in &server.redir_udp {
        assert!(!crate::transparent_udp::guarded_target(
            udp.local_addr().unwrap(),
            udp_target,
            &server.transparent_local_ips,
            udp.guarded_targets()
        ));
        assert!(crate::transparent_udp::guarded_target(
            udp.local_addr().unwrap(),
            SocketAddr::new(Ipv4Addr::LOCALHOST.into(), dns.port()),
            &server.transparent_local_ips,
            udp.guarded_targets()
        ));
    }
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn transparent_target_snapshot_preserves_actual_ipv6_socket_coverage() {
    let mut reserved = Vec::new();
    let mut addresses = Vec::new();
    for _ in 0..4 {
        let tcp = TcpListener::bind("[::]:0").await.unwrap();
        let address = tcp.local_addr().unwrap();
        let udp = tokio::net::UdpSocket::bind(address).await.unwrap();
        addresses.push(address);
        reserved.push((tcp, udp));
    }
    let [mixed, dns, controller, redir] = addresses.as_slice() else {
        unreachable!()
    };
    let mut config = fake_dns_config(Some(*dns), false);
    config.general.mixed_port = Some(mixed.port());
    config.general.redir_port = Some(redir.port());
    config.general.allow_lan = true;
    config.general.bind_address = "::".to_owned();
    config.controller.address = Some(*controller);
    drop(reserved);
    let server = ProxyServer::bind(&config).await.unwrap();
    let mut mixed_coverage = server.tcp_control.test_listener_coverage().unwrap();
    assert_eq!(mixed_coverage.len(), 1);
    let dns_server = &server.dns_control;
    let controller_server = server.controller.as_ref().unwrap();
    for coverage in [
        mixed_coverage.remove(0),
        dns_server.tcp_listener_addresses().unwrap(),
        controller_server.tcp_listener_addresses().unwrap(),
    ] {
        let v4 = SocketAddr::new(Ipv4Addr::UNSPECIFIED.into(), coverage[0].port());
        let v4_target = SocketAddr::new(Ipv4Addr::LOCALHOST.into(), coverage[0].port());
        for address in &coverage {
            assert!(server.transparent_targets.contains(address));
        }
        assert_eq!(
            transparent_self_target(
                v4_target,
                *redir,
                &server.transparent_local_ips,
                &server.transparent_targets
            ),
            coverage.contains(&v4)
        );
    }
    let dns_coverage = dns_server.udp_listener_addresses().unwrap();
    for udp in &server.redir_udp {
        for address in &dns_coverage {
            assert!(udp.guarded_targets().contains(address));
        }
        assert_eq!(
            crate::transparent_udp::guarded_target(
                udp.local_addr().unwrap(),
                SocketAddr::new(Ipv4Addr::LOCALHOST.into(), dns.port()),
                &server.transparent_local_ips,
                udp.guarded_targets()
            ),
            dns_coverage.contains(&SocketAddr::new(Ipv4Addr::UNSPECIFIED.into(), dns.port()))
        );
    }
}

#[tokio::test]
async fn configured_runtime_budgets_reach_shared_admission() {
    let config = parse_config_str(
        "runtime: {tcp-max-connections: 7, udp-max-connections: 3, health-check-concurrency: 2}",
    )
    .unwrap();
    let server = ProxyServer::bind(&config).await.unwrap();
    assert_eq!(server.tcp_budget.available_permits(), 7);
    assert_eq!(server.udp_budget.available_permits(), 3);
    assert_eq!(server.snapshot.health_probe_concurrency(), 2);
    server.serve(async {}).await.unwrap();
}

async fn tracking_runtime(
    config: &str,
) -> (
    SocketAddr,
    Arc<RuntimeSnapshot>,
    oneshot::Sender<()>,
    tokio::task::JoinHandle<io::Result<()>>,
) {
    let mut server = ProxyServer::bind(&parse_config_str(config).unwrap())
        .await
        .unwrap();
    let snapshot = server.snapshot.clone();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    server.listeners.push((listener, ListenerKind::Mixed));
    let (stop, stopped) = oneshot::channel();
    let owner = tokio::spawn(server.serve(async {
        let _ = stopped.await;
    }));
    (address, snapshot, stop, owner)
}

async fn tracked_runtime_connections(
    snapshot: &RuntimeSnapshot,
    count: usize,
) -> Vec<mihomo_core::ConnectionInfo> {
    tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            let connections = snapshot.connections().snapshot().connections;
            if connections.len() == count {
                return connections;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("connection owner must update the registry")
}

#[tokio::test]
async fn tracked_socks_preserves_context_counts_early_data_and_closes_both_sockets() {
    for version in [4, 5] {
        tokio::time::timeout(Duration::from_secs(5), async {
            let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let target = origin.local_addr().unwrap();
            let credentials = if version == 4 {
                "synthetic:"
            } else {
                "synthetic:password"
            };
            let (address, snapshot, stop, owner) = tracking_runtime(&format!(
                "authentication: ['{credentials}']\nrules: ['MATCH,DIRECT']"
            ))
            .await;
            let mut client = TcpStream::connect(address).await.unwrap();
            let source = client.local_addr().unwrap();
            if version == 4 {
                let mut request = vec![4, 1];
                request.extend(target.port().to_be_bytes());
                request.extend([127, 0, 0, 1]);
                request.extend(b"synthetic\0early");
                client.write_all(&request).await.unwrap();
                client.read_exact(&mut [0; 8]).await.unwrap();
            } else {
                client.write_all(&[5, 1, 2]).await.unwrap();
                client.read_exact(&mut [0; 2]).await.unwrap();
                client
                    .write_all(b"\x01\x09synthetic\x08password")
                    .await
                    .unwrap();
                client.read_exact(&mut [0; 2]).await.unwrap();
                let mut request = socks_request(target);
                request.extend(b"early");
                client.write_all(&request).await.unwrap();
                client.read_exact(&mut [0; 10]).await.unwrap();
            }
            let (mut upstream, _) = origin.accept().await.unwrap();
            let mut early = [0; 5];
            upstream.read_exact(&mut early).await.unwrap();
            assert_eq!(&early, b"early");
            upstream.write_all(b"reply").await.unwrap();
            client.read_exact(&mut [0; 5]).await.unwrap();
            let info = tracked_runtime_connections(&snapshot, 1).await.remove(0);
            let metadata = serde_json::to_value(&info.metadata).unwrap();
            assert_eq!(
                metadata["type"],
                if version == 4 { "Socks4" } else { "Socks5" }
            );
            assert_eq!(metadata["sourceIP"], source.ip().to_string());
            assert_eq!(metadata["sourcePort"], source.port().to_string());
            assert_eq!(metadata["inboundIP"], address.ip().to_string());
            assert_eq!(metadata["inboundPort"], address.port().to_string());
            assert_eq!(metadata["inboundName"], "DEFAULT-MIXED");
            assert_eq!(metadata["inboundUser"], "synthetic");
            assert_eq!(info.upload, 5);
            assert_eq!(info.download, 5);
            assert_eq!(info.chains, ["DIRECT"]);
            snapshot.connections().close(&info.id);
            assert_eq!(client.read(&mut [0]).await.unwrap(), 0);
            assert_eq!(upstream.read(&mut [0]).await.unwrap(), 0);
            tracked_runtime_connections(&snapshot, 0).await;
            finish(stop, owner).await;
        })
        .await
        .expect("tracked SOCKS cancellation must release both directions");
    }
}

#[tokio::test]
async fn tracked_socks_reject_drop_can_be_closed_without_waiting_sixty_seconds() {
    let (address, snapshot, stop, owner) = tracking_runtime("rules: ['MATCH,REJECT-DROP']").await;
    let mut client = TcpStream::connect(address).await.unwrap();
    let mut request = vec![5, 1, 0];
    request.extend(socks_request("127.0.0.1:9".parse().unwrap()));
    client.write_all(&request).await.unwrap();
    client.read_exact(&mut [0; 12]).await.unwrap();
    let info = tracked_runtime_connections(&snapshot, 1).await.remove(0);

    assert_eq!(info.upload, 0);
    assert_eq!(info.download, 0);
    snapshot.connections().close_all();
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(3), client.read(&mut [0]))
            .await
            .unwrap()
            .unwrap(),
        0
    );
    tracked_runtime_connections(&snapshot, 0).await;
    finish(stop, owner).await;
}
