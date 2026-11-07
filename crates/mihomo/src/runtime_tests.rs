use super::*;
use mihomo_config::parse_config_str;
use tokio::sync::oneshot;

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
            assert!(crate::transparent_tcp::self_target(
                target.parse().unwrap(),
                listen.parse().unwrap(),
                &local
            ));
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
