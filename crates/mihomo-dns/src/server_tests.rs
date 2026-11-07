use super::*;
use hickory_resolver::proto::op::{Edns, Message, Query, ResponseCode};
use hickory_resolver::proto::rr::{DNSClass, Name, RecordType};
use mihomo_config::{Dns, Profile};
use std::path::Path;
use tokio::sync::oneshot;

const WAIT: Duration = Duration::from_secs(3);

async fn bounded<T>(future: impl Future<Output = T>) -> T {
    tokio::time::timeout(WAIT, future)
        .await
        .expect("local DNS fixture must finish within three seconds")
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
        let runtime = runtime();
        // UDP port zero can select a port already used by a TCP fixture.
        // Retry only allocation before serving or sending any request.
        let server = bounded(async {
            for _ in 0..32 {
                match DnsServer::bind("127.0.0.1:0".parse().unwrap(), runtime.clone()).await {
                    Ok(server) => return Ok(server),
                    Err(error) if error.kind() == io::ErrorKind::AddrInUse => continue,
                    Err(error) => return Err(error),
                }
            }
            Err(io::Error::new(io::ErrorKind::AddrInUse, "DNS fixture port allocation exhausted"))
        }).await.unwrap();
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
    let reserved = bounded(TcpListener::bind("127.0.0.1:0")).await.unwrap();
    let address = reserved.local_addr().unwrap();
    let error = bounded(DnsServer::bind(address, runtime.clone()))
        .await
        .err()
        .unwrap();
    assert_eq!(error.kind(), io::ErrorKind::AddrInUse);
    // TCP remains deliberately occupied; only a rolled-back UDP socket can bind.
    let udp = bounded(UdpSocket::bind(address)).await.unwrap();
    drop(udp);
    drop(reserved);
    let server = bounded(DnsServer::bind(address, runtime.clone()))
        .await
        .unwrap();
    drop(server);
    bounded(runtime.shutdown()).await;
}

#[tokio::test]
async fn udp_bind_failure_does_not_leave_a_tcp_listener() {
    let runtime = runtime();
    let reserved = bounded(UdpSocket::bind("127.0.0.1:0")).await.unwrap();
    let address = reserved.local_addr().unwrap();
    let error = bounded(DnsServer::bind(address, runtime.clone()))
        .await
        .err()
        .unwrap();
    assert_eq!(error.kind(), io::ErrorKind::AddrInUse);
    let tcp = bounded(TcpListener::bind(address)).await.unwrap();
    drop(tcp);
    drop(reserved);
    let server = bounded(DnsServer::bind(address, runtime.clone()))
        .await
        .unwrap();
    drop(server);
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

#[test]
fn truncated_wire_ends_at_the_last_complete_record_without_stale_tail_bytes() {
    use hickory_resolver::proto::rr::{rdata::TXT, RData, Record};
    for size in [5, 37, 220] {
        for edns in [false, true] {
            let request = query_message();
            let mut response = empty_answer(&request);
            if edns {
                response.edns = Some(Edns::new());
            }
            for _ in 0..100 {
                response.add_answer(Record::from_rdata(
                    request.queries[0].name().clone(), 30,
                    RData::TXT(TXT::new(vec!["x".repeat(size)])),
                ));
            }
            for limit in [512, 1232, 4096, u16::MAX] {
                let wire = encode(&response, limit).unwrap();
                assert!(wire.len() <= usize::from(limit));
                let mut decoder = BinDecoder::new(&wire);
                let decoded = Message::read(&mut decoder).unwrap();
                assert!(decoder.is_empty(), "stale tail: size={size}, EDNS={edns}, limit={limit}");
                assert_eq!(decoded.truncation, decoded.answers.len() < 100);
                if limit == u16::MAX { assert_eq!(decoded.answers, response.answers); }
            }
        }
    }
}
