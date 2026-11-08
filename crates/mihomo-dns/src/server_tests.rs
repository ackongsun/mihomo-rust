use super::*;
use hickory_resolver::proto::op::{Edns, Message, Query, ResponseCode};
use hickory_resolver::proto::rr::{DNSClass, Name, RecordType};
use mihomo_config::{Dns, Profile};
use std::path::Path;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::oneshot;

const WAIT: Duration = Duration::from_secs(3);

async fn bounded<T>(future: impl Future<Output = T>) -> T {
    tokio::time::timeout(WAIT, future)
        .await
        .expect("local DNS fixture must finish within three seconds")
}

mod listener_address_tests {
    use super::*;
    use mihomo_transport::transparent::{tcp_listener_addresses, udp_listener_addresses};

    fn with_sockets(tcp: TcpListener, udp: UdpSocket) -> DnsServer {
        DnsServer {
            tcp,
            udp,
            runtime: runtime(),
            work: Arc::new(Semaphore::new(REQUESTS)),
            clients: Arc::new(Semaphore::new(TCP_CLIENTS)),
        }
    }

    fn assert_addresses(server: &DnsServer, tcp: Vec<SocketAddr>, udp: Vec<SocketAddr>) {
        assert_eq!(
            server.tcp_listener_addresses().unwrap(),
            tcp_listener_addresses(&server.tcp).unwrap()
        );
        assert_eq!(
            server.udp_listener_addresses().unwrap(),
            udp_listener_addresses(&server.udp).unwrap()
        );
        let mut actual_tcp = server.tcp_listener_addresses().unwrap();
        let mut actual_udp = server.udp_listener_addresses().unwrap();
        let (mut tcp, mut udp) = (tcp, udp);
        actual_tcp.sort_unstable();
        actual_udp.sort_unstable();
        tcp.sort_unstable();
        udp.sort_unstable();
        assert_eq!(actual_tcp, tcp);
        assert_eq!(actual_udp, udp);
    }

    #[tokio::test]
    async fn ordinary_ipv4_dns_sockets_report_both_protocols_on_every_platform() {
        let (tcp, udp) = reserve_both_protocols().await;
        let address = udp.local_addr().unwrap();
        let server = with_sockets(tcp, udp);
        assert_eq!(server.local_addr().unwrap(), address);
        assert_addresses(&server, vec![address], vec![address]);
    }

    #[cfg(target_os = "linux")]
    fn linux_server(ip: std::net::IpAddr, tcp_only_v6: bool, udp_only_v6: bool) -> DnsServer {
        use socket2::{Domain, Protocol, Socket, Type};

        for _ in 0..32 {
            let udp = Socket::new(
                Domain::for_address(SocketAddr::new(ip, 0)),
                Type::DGRAM,
                Some(Protocol::UDP),
            )
            .unwrap();
            udp.set_nonblocking(true).unwrap();
            if ip.is_ipv6() {
                udp.set_only_v6(udp_only_v6).unwrap();
            }
            udp.bind(&SocketAddr::new(ip, 0).into()).unwrap();
            let address = udp.local_addr().unwrap().as_socket().unwrap();
            let tcp = Socket::new(
                Domain::for_address(address),
                Type::STREAM,
                Some(Protocol::TCP),
            )
            .unwrap();
            tcp.set_nonblocking(true).unwrap();
            if ip.is_ipv6() {
                tcp.set_only_v6(tcp_only_v6).unwrap();
            }
            match tcp.bind(&address.into()) {
                Ok(()) => {}
                Err(error) if error.kind() == io::ErrorKind::AddrInUse => continue,
                Err(error) => panic!("DNS fixture TCP bind at {address}: {error}"),
            }
            tcp.listen(1).unwrap();
            return with_sockets(
                TcpListener::from_std(tcp.into()).unwrap(),
                UdpSocket::from_std(udp.into()).unwrap(),
            );
        }
        panic!("DNS dual-protocol fixture allocation exhausted");
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn dns_tcp_v6only_does_not_hide_the_udp_dualstack_listener() {
        let server = linux_server(std::net::Ipv6Addr::UNSPECIFIED.into(), true, false);
        let address = server.local_addr().unwrap();
        let ipv4 = SocketAddr::from(([0, 0, 0, 0], address.port()));
        assert_addresses(&server, vec![address], vec![address, ipv4]);
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn dns_udp_v6only_does_not_hide_the_tcp_dualstack_listener() {
        let server = linux_server(std::net::Ipv6Addr::UNSPECIFIED.into(), false, true);
        let address = server.local_addr().unwrap();
        let ipv4 = SocketAddr::from(([0, 0, 0, 0], address.port()));
        assert_addresses(&server, vec![address, ipv4], vec![address]);
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn dns_specific_ipv6_address_never_expands_to_ipv4_wildcard() {
        let server = linux_server(std::net::Ipv6Addr::LOCALHOST.into(), false, false);
        let address = server.local_addr().unwrap();
        assert_addresses(&server, vec![address], vec![address]);
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn dns_ipv4_wildcard_and_specific_addresses_remain_one_endpoint() {
        for ip in [
            std::net::Ipv4Addr::UNSPECIFIED,
            std::net::Ipv4Addr::LOCALHOST,
        ] {
            let server = linux_server(ip.into(), false, false);
            let address = server.local_addr().unwrap();
            assert_addresses(&server, vec![address], vec![address]);
        }
    }
}

async fn reserve_both_protocols() -> (TcpListener, UdpSocket) {
    bounded(async {
        let mut last_collision = None;
        for _ in 0..32 {
            let udp = UdpSocket::bind("127.0.0.1:0").await?;
            let address = udp.local_addr()?;
            match TcpListener::bind(address).await {
                Ok(tcp) => return Ok((tcp, udp)),
                Err(error) if error.kind() == io::ErrorKind::AddrInUse => {
                    last_collision = Some((address, error));
                }
                Err(error) => return Err(error),
            }
        }
        let (address, error) = last_collision.expect("all 32 candidates collided");
        Err(io::Error::new(
            io::ErrorKind::AddrInUse,
            format!("DNS fixture allocation exhausted; last candidate {address}: {error}"),
        ))
    })
    .await
    .unwrap()
}

fn query_message() -> Message {
    let mut message = Message::query();
    message.metadata.id = 0x5678;
    message.metadata.recursion_desired = true;
    message.metadata.checking_disabled = true;
    message.add_query(Query::query(
        Name::from_ascii("dns.test.").unwrap(),
        RecordType::A,
    ));
    message
}
fn query() -> Vec<u8> {
    query_message().to_vec().unwrap()
}
fn runtime() -> Arc<DnsRuntime> {
    let options = Dns {
        enable: true,
        enhanced_mode: Some("fake-ip".into()),
        use_hosts: false,
        use_system_hosts: false,
        nameserver: vec!["127.0.0.1:9".into()],
        ..Dns::default()
    };
    DnsRuntime::from_config(&options, &Profile::default(), Path::new(".")).unwrap()
}

struct Running {
    address: SocketAddr,
    stop: Option<oneshot::Sender<()>>,
    task: Option<tokio::task::JoinHandle<io::Result<()>>>,
    runtime: Arc<DnsRuntime>,
}
impl Running {
    async fn start() -> Self {
        Self::start_with_budget(Arc::new(Semaphore::new(REQUESTS))).await
    }
    async fn start_with_budget(work: Arc<Semaphore>) -> Self {
        Self::start_with_limits(work, Arc::new(Semaphore::new(TCP_CLIENTS))).await
    }
    async fn start_with_limits(work: Arc<Semaphore>, clients: Arc<Semaphore>) -> Self {
        let runtime = runtime();
        // UDP port zero can select a port already used by a TCP fixture.
        // Retry only allocation before serving or sending any request.
        let server = bounded(async {
            for _ in 0..32 {
                match DnsServer::bind_with_limits(
                    "127.0.0.1:0".parse().unwrap(),
                    runtime.clone(),
                    work.clone(),
                    clients.clone(),
                )
                .await
                {
                    Ok(server) => return Ok(server),
                    Err(error) if error.kind() == io::ErrorKind::AddrInUse => continue,
                    Err(error) => return Err(error),
                }
            }
            Err(io::Error::new(
                io::ErrorKind::AddrInUse,
                "DNS fixture port allocation exhausted",
            ))
        })
        .await
        .unwrap();
        let address = server.local_addr().unwrap();
        let (stop, stopped) = oneshot::channel();
        let task = tokio::spawn(server.serve(async {
            let _ = stopped.await;
        }));
        Self {
            address,
            stop: Some(stop),
            task: Some(task),
            runtime,
        }
    }
    async fn shutdown(mut self) {
        self.stop.take().unwrap().send(()).unwrap();
        // Keep the handle in self while waiting: timeout/panic still reaches
        // Drop and aborts it, rather than detaching a live fixture server.
        bounded(self.task.as_mut().unwrap()).await.unwrap().unwrap();
        let _ = self.task.take();
        bounded(self.runtime.shutdown()).await;
    }
}
impl Drop for Running {
    fn drop(&mut self) {
        if let Some(stop) = self.stop.take() {
            let _ = stop.send(());
        }
        if let Some(task) = &self.task {
            task.abort();
        }
    }
}

async fn udp_exchange(socket: &UdpSocket, address: SocketAddr, bytes: &[u8]) -> Message {
    bounded(socket.send_to(bytes, address)).await.unwrap();
    let mut response = [0; 2048];
    let (length, source) = bounded(socket.recv_from(&mut response)).await.unwrap();
    assert_eq!(source, address);
    Message::from_vec(&response[..length]).unwrap()
}
async fn write_frame(socket: &mut TcpStream, bytes: &[u8]) {
    bounded(socket.write_u16(bytes.len() as u16)).await.unwrap();
    bounded(socket.write_all(bytes)).await.unwrap();
}
async fn read_frame(socket: &mut TcpStream) -> Message {
    let length = bounded(socket.read_u16()).await.unwrap();
    let mut response = vec![0; usize::from(length)];
    bounded(socket.read_exact(&mut response)).await.unwrap();
    Message::from_vec(&response).unwrap()
}
fn assert_rejected(reply: &Message, code: ResponseCode) {
    assert_eq!(reply.id, 0x5678);
    assert_eq!(reply.response_code, code);
    assert!(reply.recursion_desired);
    assert!(reply.checking_disabled);
    assert!(reply.answers.is_empty());
}

#[tokio::test]
async fn udp_and_fragmented_pipelined_tcp_share_one_fakeip_pool_and_half_close() {
    let server = Running::start().await;
    let socket = bounded(UdpSocket::bind("127.0.0.1:0")).await.unwrap();
    let udp = udp_exchange(&socket, server.address, &query()).await;
    let mut tcp = bounded(TcpStream::connect(server.address)).await.unwrap();
    let query = query();
    let mut wire = Vec::new();
    wire.extend_from_slice(&(query.len() as u16).to_be_bytes());
    wire.extend_from_slice(&query);
    wire.extend_from_within(..);
    for byte in &wire {
        bounded(tcp.write_all(&[*byte])).await.unwrap();
    }
    bounded(tcp.shutdown()).await.unwrap();
    for _ in 0..2 {
        assert_eq!(read_frame(&mut tcp).await.answers, udp.answers);
    }
    assert_eq!(bounded(tcp.read(&mut [0; 2048])).await.unwrap(), 0);
    server.shutdown().await;
}

#[tokio::test]
async fn non_in_questions_are_notimp_on_udp_and_tcp_without_fakeip_allocations() {
    let server = Running::start().await;
    let initial_generation = server.runtime.pool().unwrap().generation();
    let udp = bounded(UdpSocket::bind("127.0.0.1:0")).await.unwrap();
    let mut tcp = bounded(TcpStream::connect(server.address)).await.unwrap();
    for class in [DNSClass::CH, DNSClass::HS, DNSClass::ANY] {
        let mut message = query_message();
        message.queries[0].set_query_class(class);
        let mut edns = Edns::new();
        edns.set_max_payload(1232);
        message.edns = Some(edns);
        let bytes = message.to_vec().unwrap();
        let reply = udp_exchange(&udp, server.address, &bytes).await;
        assert_rejected(&reply, ResponseCode::NotImp);
        assert_eq!(reply.queries, message.queries);
        assert!(reply.edns.is_some());
        write_frame(&mut tcp, &bytes).await;
        let reply = read_frame(&mut tcp).await;
        assert_rejected(&reply, ResponseCode::NotImp);
        assert_eq!(reply.queries, message.queries);
        assert!(reply.edns.is_some());
    }
    assert_eq!(
        server.runtime.pool().unwrap().generation(),
        initial_generation
    );
    server.shutdown().await;
}

fn malformed_requests() -> Vec<Vec<u8>> {
    let query = query();
    let mut packets = Vec::new();
    for (offset, count) in [
        (4, 0u16),
        (4, 2),
        (4, u16::MAX),
        (6, 1),
        (6, u16::MAX),
        (8, 1),
        (8, u16::MAX),
        (10, 2),
        (10, u16::MAX),
    ] {
        let mut malformed = query[..12].to_vec();
        malformed[offset..offset + 2].copy_from_slice(&count.to_be_bytes());
        packets.push(malformed);
    }
    // One declared question but no question bytes.
    packets.push(query[..12].to_vec());
    for name in [
        &[0xc0, 0x0c][..], // Compression pointer to itself.
        &[0xc0, 0xff][..], // Compression pointer outside the packet.
        &[0x3f, b'x'][..], // Declared label extends past the frame.
    ] {
        let mut malformed = query[..12].to_vec();
        malformed.extend_from_slice(name);
        malformed.extend_from_slice(&[0, 1, 0, 1]);
        packets.push(malformed);
    }
    packets
}

#[tokio::test]
async fn malformed_counts_and_compression_are_formerr_and_both_listeners_remain_live() {
    let server = Running::start().await;
    let udp = bounded(UdpSocket::bind("127.0.0.1:0")).await.unwrap();
    let mut tcp = bounded(TcpStream::connect(server.address)).await.unwrap();
    let generation = server.runtime.pool().unwrap().generation();
    for malformed in malformed_requests() {
        assert_rejected(
            &udp_exchange(&udp, server.address, &malformed).await,
            ResponseCode::FormErr,
        );
        write_frame(&mut tcp, &malformed).await;
        assert_rejected(&read_frame(&mut tcp).await, ResponseCode::FormErr);
    }
    assert_eq!(server.runtime.pool().unwrap().generation(), generation);
    assert_eq!(
        udp_exchange(&udp, server.address, &query())
            .await
            .answers
            .len(),
        1
    );
    write_frame(&mut tcp, &query()).await;
    assert_eq!(read_frame(&mut tcp).await.answers.len(), 1);
    server.shutdown().await;
}

#[tokio::test]
async fn tcp_bind_failure_rolls_back_udp() {
    let runtime = runtime();
    let (reserved, udp_reservation) = reserve_both_protocols().await;
    let address = reserved.local_addr().unwrap();
    // Allocation proved that UDP was available, rather than assuming that
    // TCP's independently selected port was free for both protocols.
    drop(udp_reservation);
    let error = bounded(DnsServer::bind(address, runtime.clone()))
        .await
        .err()
        .unwrap_or_else(|| panic!("TCP reservation at {address} did not reject DNS bind"));
    assert_eq!(error.kind(), io::ErrorKind::AddrInUse, "{address}: {error}");
    // TCP remains deliberately occupied; only a rolled-back UDP socket can bind.
    let udp = bounded(UdpSocket::bind(address))
        .await
        .unwrap_or_else(|rebind| {
            panic!("UDP rollback at {address}: initial bind error {error}; rebind error {rebind}")
        });
    drop(udp);
    drop(reserved);
    let server = bounded(DnsServer::bind(address, runtime.clone()))
        .await
        .unwrap_or_else(|rebind| {
            panic!("DNS rebind at {address}: initial bind error {error}; rebind error {rebind}")
        });
    drop(server);
    bounded(runtime.shutdown()).await;
}

#[tokio::test]
async fn udp_bind_failure_does_not_leave_a_tcp_listener() {
    let runtime = runtime();
    let (tcp_reservation, reserved) = reserve_both_protocols().await;
    let address = reserved.local_addr().unwrap();
    drop(tcp_reservation);
    let error = bounded(DnsServer::bind(address, runtime.clone()))
        .await
        .err()
        .unwrap_or_else(|| panic!("UDP reservation at {address} did not reject DNS bind"));
    assert_eq!(error.kind(), io::ErrorKind::AddrInUse, "{address}: {error}");
    let tcp = bounded(TcpListener::bind(address))
        .await
        .unwrap_or_else(|rebind| {
            panic!("TCP rollback at {address}: initial bind error {error}; rebind error {rebind}")
        });
    drop(tcp);
    drop(reserved);
    let server = bounded(DnsServer::bind(address, runtime.clone()))
        .await
        .unwrap_or_else(|rebind| {
            panic!("DNS rebind at {address}: initial bind error {error}; rebind error {rebind}")
        });
    drop(server);
    bounded(runtime.shutdown()).await;
}

#[tokio::test]
async fn preexisting_udp_conflict_is_not_evidence_of_tcp_bind_rollback() {
    let runtime = runtime();
    // UDP is reserved first, then TCP at the same numeric port. The first
    // operation in DnsServer::bind must fail, before TCP rollback is exercised.
    let (tcp, udp) = reserve_both_protocols().await;
    let address = udp.local_addr().unwrap();
    assert_eq!(tcp.local_addr().unwrap(), address);
    let error = bounded(DnsServer::bind(address, runtime.clone()))
        .await
        .err()
        .unwrap_or_else(|| panic!("UDP reservation at {address} did not reject DNS bind"));
    assert_eq!(error.kind(), io::ErrorKind::AddrInUse, "{address}: {error}");
    let occupied = bounded(UdpSocket::bind(address))
        .await
        .err()
        .unwrap_or_else(|| panic!("UDP reservation at {address} was lost after {error}"));
    assert_eq!(
        occupied.kind(),
        io::ErrorKind::AddrInUse,
        "{address}: initial bind error {error}; occupied probe error {occupied}"
    );
    drop(udp);
    let rebound = bounded(UdpSocket::bind(address))
        .await
        .unwrap_or_else(|rebind| {
            panic!(
                "UDP guard release at {address}: initial bind error {error}; rebind error {rebind}"
            )
        });
    drop(rebound);
    drop(tcp);
    bounded(runtime.shutdown()).await;
}

#[tokio::test]
async fn dropping_an_unserved_server_releases_both_udp_and_tcp_sockets() {
    let runtime = runtime();
    let server = bounded(DnsServer::bind(
        "127.0.0.1:0".parse().unwrap(),
        runtime.clone(),
    ))
    .await
    .unwrap();
    let address = server.local_addr().unwrap();
    assert_eq!(
        bounded(UdpSocket::bind(address))
            .await
            .err()
            .unwrap()
            .kind(),
        io::ErrorKind::AddrInUse
    );
    assert_eq!(
        bounded(TcpListener::bind(address))
            .await
            .err()
            .unwrap()
            .kind(),
        io::ErrorKind::AddrInUse
    );
    drop(server);
    let udp = bounded(UdpSocket::bind(address)).await.unwrap();
    let tcp = bounded(TcpListener::bind(address)).await.unwrap();
    drop((udp, tcp));
    bounded(runtime.shutdown()).await;
}

#[tokio::test]
async fn listener_shares_external_query_budget_and_shutdown_leaves_it_open() {
    let work = Arc::new(Semaphore::new(1));
    let occupied = work.clone().acquire_owned().await.unwrap();
    let server = Running::start_with_budget(work.clone()).await;
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    socket.send_to(&query(), server.address).await.unwrap();
    assert!(
        tokio::time::timeout(Duration::from_millis(30), socket.recv_from(&mut [0; 2048]))
            .await
            .is_err()
    );
    drop(occupied);
    assert_eq!(
        udp_exchange(&socket, server.address, &query())
            .await
            .answers
            .len(),
        1
    );
    server.shutdown().await;
    assert!(!work.is_closed());
    assert_eq!(work.available_permits(), 1);
    let permit = work.try_acquire().unwrap();
    drop(permit);
}

#[tokio::test]
async fn listener_shares_external_tcp_client_budget_without_blocking_udp() {
    let work = Arc::new(Semaphore::new(1));
    let clients = Arc::new(Semaphore::new(1));
    let occupied = clients.clone().acquire_owned().await.unwrap();
    let server = Running::start_with_limits(work.clone(), clients.clone()).await;
    let mut denied = bounded(TcpStream::connect(server.address)).await.unwrap();
    assert_eq!(bounded(denied.read(&mut [0])).await.unwrap(), 0);
    let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    assert_eq!(
        udp_exchange(&udp, server.address, &query())
            .await
            .answers
            .len(),
        1
    );
    drop(occupied);
    let mut accepted = bounded(TcpStream::connect(server.address)).await.unwrap();
    write_frame(&mut accepted, &query()).await;
    assert_eq!(read_frame(&mut accepted).await.answers.len(), 1);
    server.shutdown().await;
    assert_eq!(bounded(accepted.read(&mut [0])).await.unwrap(), 0);
    assert!(!work.is_closed());
    assert!(!clients.is_closed());
    assert_eq!(work.available_permits(), 1);
    assert_eq!(clients.available_permits(), 1);
}
