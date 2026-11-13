use super::*;
use mihomo_transport::transparent::tcp_listener_addresses;

#[cfg(target_os = "linux")]
fn state() -> ApiState {
    let config = Config::default();
    let snapshot = Arc::new(RuntimeSnapshot::from_config(&config).unwrap());
    ApiState::new(snapshot, &config, crate::PreparedUi::disabled()).unwrap()
}

fn assert_addresses(server: &ApiServer, mut expected: Vec<SocketAddr>) {
    assert_eq!(
        server.tcp_listener_addresses().unwrap(),
        tcp_listener_addresses(&server.listener).unwrap()
    );
    let mut actual = server.tcp_listener_addresses().unwrap();
    actual.sort_unstable();
    expected.sort_unstable();
    assert_eq!(actual, expected);
}

#[tokio::test]
async fn ordinary_ipv4_controller_reports_its_listener_on_every_platform() {
    let config = Config::default();
    let snapshot = Arc::new(RuntimeSnapshot::from_config(&config).unwrap());
    let server = ApiServer::bind(
        "127.0.0.1:0".parse().unwrap(),
        snapshot,
        &config,
        crate::PreparedUi::disabled(),
    )
    .unwrap();
    assert_addresses(&server, vec![server.local_addr().unwrap()]);
}

#[tokio::test]
async fn authenticated_provider_put_can_finish_after_the_ordinary_connection_deadline() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpStream;
    use tokio::sync::{mpsc, oneshot};
    use tokio::task::JoinSet;
    use tokio::time::{advance, pause, resume, timeout};

    for path in ["/providers/rules/p", "/providers/rules/p/"] {
        let config = mihomo_config::parse_config_str(
            "secret: synthetic-controller-only\nrule-providers: {p: {type: inline, behavior: domain, payload: []}}\nrules: ['RULE-SET,p,REJECT', 'MATCH,DIRECT']",
        )
        .unwrap();
        let snapshot = Arc::new(RuntimeSnapshot::from_config(&config).unwrap());
        let (sender, mut updates) = mpsc::channel(1);
        snapshot.install_rule_provider_updates(sender).unwrap();
        let server = ApiServer::bind(
            "127.0.0.1:0".parse().unwrap(),
            snapshot,
            &config,
            crate::PreparedUi::disabled(),
        )
        .unwrap();
        let budget = server.state.output_budget();
        let address = server.local_addr().unwrap();
        let (stop, stopped) = oneshot::channel();
        let mut jobs = JoinSet::new();
        jobs.spawn(server.serve(async {
            let _ = stopped.await;
        }));
        let mut client = timeout(Duration::from_secs(3), TcpStream::connect(address))
            .await
            .unwrap()
            .unwrap();
        client
            .write_all(
                format!(
                    "PUT {path} HTTP/1.1\r\nHost: synthetic.test\r\nAuthorization: Bearer synthetic-controller-only\r\nContent-Length: 1\r\nConnection: close\r\n\r\n"
                )
                .as_bytes(),
            )
            .await
            .unwrap();
        // Observe the authenticated boundary before advancing time. Keep time
        // running during real socket I/O so Tokio cannot auto-advance deadlines.
        timeout(Duration::from_secs(3), async {
            while budget.available_permits() != crate::OUTPUT_BUDGET - crate::RESPONSE_LIMIT {
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        })
        .await
        .unwrap();
        pause();
        advance(Duration::from_secs(3)).await;
        resume();
        client.write_all(b"x").await.unwrap();
        let pending = timeout(Duration::from_secs(3), updates.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(pending.index, 0);
        pause();
        advance(Duration::from_millis(27_500)).await;
        for _ in 0..8 {
            tokio::task::yield_now().await;
        }
        // Connection age is over 30 seconds, but the boundary operation is
        // under 31 seconds and the provider owner has waited only 27.5 seconds.
        assert!(
            !pending.response.is_closed(),
            "the connection cancelled a provider update before its deadline: {path}"
        );
        pending.response.send(Ok(())).unwrap();
        resume();
        let mut response = Vec::new();
        timeout(Duration::from_secs(3), client.read_to_end(&mut response))
            .await
            .unwrap()
            .unwrap();
        assert!(
            response.starts_with(b"HTTP/1.1 204 No Content\r\n"),
            "{path}: {}",
            String::from_utf8_lossy(&response)
        );
        assert!(response.ends_with(b"\r\n\r\n"));
        stop.send(()).unwrap();
        jobs.join_next().await.unwrap().unwrap().unwrap();
        assert_eq!(budget.available_permits(), crate::OUTPUT_BUDGET);
    }
}

#[cfg(target_os = "linux")]
fn linux_server(ip: std::net::IpAddr, only_v6: bool) -> ApiServer {
    use socket2::{Domain, Protocol, Socket, Type};

    let address = SocketAddr::new(ip, 0);
    let socket = Socket::new(
        Domain::for_address(address),
        Type::STREAM,
        Some(Protocol::TCP),
    )
    .unwrap();
    socket.set_nonblocking(true).unwrap();
    if ip.is_ipv6() {
        socket.set_only_v6(only_v6).unwrap();
    }
    socket.bind(&address.into()).unwrap();
    socket.listen(1).unwrap();
    ApiServer {
        listener: TcpListener::from_std(socket.into()).unwrap(),
        state: ApiSource::Static(state()),
    }
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn controller_wildcard_v6only_is_read_from_its_actual_socket() {
    let server = linux_server(std::net::Ipv6Addr::UNSPECIFIED.into(), true);
    assert_addresses(&server, vec![server.local_addr().unwrap()]);
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn controller_wildcard_dualstack_reports_both_covered_families() {
    let server = linux_server(std::net::Ipv6Addr::UNSPECIFIED.into(), false);
    let address = server.local_addr().unwrap();
    assert_addresses(
        &server,
        vec![address, SocketAddr::from(([0, 0, 0, 0], address.port()))],
    );
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn controller_specific_ipv6_never_expands_to_ipv4_wildcard() {
    let server = linux_server(std::net::Ipv6Addr::LOCALHOST.into(), false);
    assert_addresses(&server, vec![server.local_addr().unwrap()]);
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn controller_ipv4_wildcard_remains_one_endpoint() {
    let server = linux_server(std::net::Ipv4Addr::UNSPECIFIED.into(), false);
    assert_addresses(&server, vec![server.local_addr().unwrap()]);
}
