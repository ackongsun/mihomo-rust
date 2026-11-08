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
        state: state(),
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
