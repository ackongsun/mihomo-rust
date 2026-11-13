use std::cell::Cell;
use std::io;
use std::net::Ipv4Addr;
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use hickory_resolver::proto::op::{Message, Query, ResponseCode};
use hickory_resolver::proto::rr::{rdata::A, Name, RData, Record, RecordType};
use mihomo_config::{Dns, Profile};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};
use tokio::sync::{oneshot, Notify, Semaphore};

use crate::{wire, DnsRuntime, DnsRuntimeSource, DnsServer};

const WAIT: Duration = Duration::from_secs(4);

async fn bounded<T>(future: impl std::future::Future<Output = T>) -> T {
    tokio::time::timeout(WAIT, future)
        .await
        .expect("local DNS source fixture deadline")
}

async fn server(
    source: Source,
    work: Arc<Semaphore>,
    clients: Arc<Semaphore>,
) -> DnsServer<Source> {
    // Retry allocation collisions only, before a server starts or a request
    // is sent. Functional queries below are each transmitted exactly once.
    for _ in 0..32 {
        match DnsServer::bind_with_source_limits(
            "127.0.0.1:0".parse().unwrap(),
            source.clone(),
            work.clone(),
            clients.clone(),
        )
        .await
        {
            Ok(server) => return server,
            Err(error) if error.kind() == io::ErrorKind::AddrInUse => {}
            Err(error) => panic!("cannot bind synthetic DNS source server: {error}"),
        }
    }
    panic!("synthetic DNS source port allocation exhausted")
}

struct SourceState {
    current: Mutex<Option<Arc<DnsRuntime>>>,
    pins: AtomicUsize,
    leases: AtomicUsize,
    pinned: Notify,
}

#[derive(Clone)]
struct Source(Arc<SourceState>);

impl Source {
    fn new(current: Option<Arc<DnsRuntime>>) -> Self {
        Self(Arc::new(SourceState {
            current: Mutex::new(current),
            pins: AtomicUsize::new(0),
            leases: AtomicUsize::new(0),
            pinned: Notify::new(),
        }))
    }
    fn publish(&self, current: Option<Arc<DnsRuntime>>) {
        *self.0.current.lock().unwrap() = current;
    }
}

struct Lease {
    runtime: Arc<DnsRuntime>,
    source: Arc<SourceState>,
    // The public source contract requires Send, not Sync, for owned leases.
    _not_sync: Cell<()>,
}

impl AsRef<DnsRuntime> for Lease {
    fn as_ref(&self) -> &DnsRuntime {
        &self.runtime
    }
}

impl Drop for Lease {
    fn drop(&mut self) {
        self.source.leases.fetch_sub(1, Ordering::SeqCst);
    }
}

impl DnsRuntimeSource for Source {
    type Lease = Lease;
    fn pin(&self) -> io::Result<Self::Lease> {
        self.0.pins.fetch_add(1, Ordering::SeqCst);
        let runtime = self.0.current.lock().unwrap().clone();
        let lease = runtime.map(|runtime| {
            self.0.leases.fetch_add(1, Ordering::SeqCst);
            Lease {
                runtime,
                source: self.0.clone(),
                _not_sync: Cell::new(()),
            }
        });
        self.0.pinned.notify_one();
        lease.ok_or_else(|| {
            io::Error::new(io::ErrorKind::NotConnected, "synthetic source unavailable")
        })
    }
}

fn runtime(range: Option<&str>, upstream: &str) -> Arc<DnsRuntime> {
    DnsRuntime::from_config(
        &Dns {
            enable: true,
            enhanced_mode: range.map(|_| "fake-ip".into()),
            fake_ip_range: range.map(Into::into),
            use_hosts: false,
            use_system_hosts: false,
            nameserver: vec![upstream.into()],
            ..Dns::default()
        },
        &Profile::default(),
        Path::new("."),
    )
    .unwrap()
}

fn query() -> Vec<u8> {
    let mut query = Message::query();
    query.metadata.id = 0x1234;
    query.add_query(Query::query(
        Name::from_ascii("source.test.").unwrap(),
        RecordType::A,
    ));
    query.to_vec().unwrap()
}

async fn send_tcp(socket: &mut (impl AsyncWriteExt + Unpin)) {
    let bytes = query();
    bounded(async {
        socket.write_u16(bytes.len() as u16).await.unwrap();
        socket.write_all(&bytes).await.unwrap();
    })
    .await;
}

async fn read_tcp(socket: &mut (impl AsyncReadExt + Unpin)) -> Message {
    bounded(async {
        let mut bytes = vec![0; usize::from(socket.read_u16().await.unwrap())];
        socket.read_exact(&mut bytes).await.unwrap();
        Message::from_vec(&bytes).unwrap()
    })
    .await
}

fn address(message: &Message) -> Ipv4Addr {
    match &message.answers[0].data {
        RData::A(A(address)) => *address,
        _ => panic!("expected synthetic A answer"),
    }
}

#[tokio::test]
async fn same_tcp_connection_pins_each_query_and_never_pins_an_idle_session() {
    let old = runtime(Some("198.18.0.1/16"), "127.0.0.1:9");
    let new = runtime(Some("198.19.0.1/16"), "127.0.0.1:9");
    let source = Source::new(Some(old.clone()));
    let budget = Arc::new(Semaphore::new(1));
    let (mut client, socket) = tokio::io::duplex(128);
    let owner = tokio::spawn(wire::serve_tcp_with_source(
        socket,
        source.clone(),
        budget.clone(),
    ));
    assert_eq!(source.0.pins.load(Ordering::SeqCst), 0);
    send_tcp(&mut client).await;
    assert_eq!(
        address(&read_tcp(&mut client).await).octets()[..2],
        [198, 18]
    );
    assert_eq!(source.0.leases.load(Ordering::SeqCst), 0);
    source.publish(Some(new.clone()));
    send_tcp(&mut client).await;
    assert_eq!(
        address(&read_tcp(&mut client).await).octets()[..2],
        [198, 19]
    );
    assert_eq!(source.0.pins.load(Ordering::SeqCst), 2);
    assert_eq!(source.0.leases.load(Ordering::SeqCst), 0);
    client.shutdown().await.unwrap();
    bounded(owner).await.unwrap().unwrap();
    assert_eq!(budget.available_permits(), 1);
    old.shutdown().await;
    new.shutdown().await;
}

#[tokio::test]
async fn in_flight_tcp_query_finishes_with_its_old_lease_after_publication() {
    let upstream = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let old = runtime(None, &upstream.local_addr().unwrap().to_string());
    let new = runtime(Some("198.19.0.1/16"), "127.0.0.1:9");
    let source = Source::new(Some(old.clone()));
    let (mut client, socket) = tokio::io::duplex(128);
    let owner = tokio::spawn(wire::serve_tcp_with_source(
        socket,
        source.clone(),
        Arc::new(Semaphore::new(1)),
    ));
    send_tcp(&mut client).await;
    let mut bytes = [0; 512];
    let (length, peer) = bounded(upstream.recv_from(&mut bytes)).await.unwrap();
    let request = Message::from_vec(&bytes[..length]).unwrap();
    assert_eq!(source.0.leases.load(Ordering::SeqCst), 1);
    source.publish(Some(new.clone()));
    let mut reply = Message::response(request.id, request.op_code);
    reply.queries = request.queries.clone();
    reply.add_answer(Record::from_rdata(
        request.queries[0].name().clone(),
        30,
        RData::A(A(Ipv4Addr::new(127, 0, 0, 2))),
    ));
    upstream
        .send_to(&reply.to_vec().unwrap(), peer)
        .await
        .unwrap();
    assert_eq!(
        address(&read_tcp(&mut client).await),
        Ipv4Addr::new(127, 0, 0, 2)
    );
    send_tcp(&mut client).await;
    assert_eq!(
        address(&read_tcp(&mut client).await).octets()[..2],
        [198, 19]
    );
    client.shutdown().await.unwrap();
    bounded(owner).await.unwrap().unwrap();
    assert_eq!(source.0.leases.load(Ordering::SeqCst), 0);
    old.shutdown().await;
    new.shutdown().await;
}

#[tokio::test]
async fn tcp_response_backpressure_retains_lease_until_cancel_and_releases_work() {
    let runtime = runtime(Some("198.18.0.1/16"), "127.0.0.1:9");
    let source = Source::new(Some(runtime.clone()));
    let budget = Arc::new(Semaphore::new(1));
    let (mut client, socket) = tokio::io::duplex(1);
    let owner = tokio::spawn(wire::serve_tcp_with_source(
        socket,
        source.clone(),
        budget.clone(),
    ));
    send_tcp(&mut client).await;
    bounded(source.0.pinned.notified()).await;
    assert_eq!(source.0.leases.load(Ordering::SeqCst), 1);
    assert_eq!(budget.available_permits(), 0);
    owner.abort();
    assert!(bounded(owner).await.unwrap_err().is_cancelled());
    assert_eq!(source.0.leases.load(Ordering::SeqCst), 0);
    assert_eq!(budget.available_permits(), 1);
    runtime.shutdown().await;
}

#[tokio::test(start_paused = true)]
async fn tcp_response_timeout_releases_the_query_lease() {
    let runtime = runtime(Some("198.18.0.1/16"), "127.0.0.1:9");
    let source = Source::new(Some(runtime.clone()));
    let budget = Arc::new(Semaphore::new(1));
    let (mut client, socket) = tokio::io::duplex(1);
    let owner = tokio::spawn(wire::serve_tcp_with_source(
        socket,
        source.clone(),
        budget.clone(),
    ));
    send_tcp(&mut client).await;
    source.0.pinned.notified().await;
    tokio::time::advance(Duration::from_secs(5)).await;
    assert_eq!(
        owner.await.unwrap().unwrap_err().kind(),
        io::ErrorKind::TimedOut
    );
    assert_eq!(source.0.leases.load(Ordering::SeqCst), 0);
    assert_eq!(budget.available_permits(), 1);
    runtime.shutdown().await;
}

#[tokio::test]
async fn unavailable_source_rejects_valid_tcp_without_direct_upstream_fallback() {
    let upstream = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let runtime = runtime(None, &upstream.local_addr().unwrap().to_string());
    let source = Source::new(Some(runtime.clone()));
    source.publish(None);
    let budget = Arc::new(Semaphore::new(1));
    let (mut client, socket) = tokio::io::duplex(128);
    let owner = tokio::spawn(wire::serve_tcp_with_source(
        socket,
        source.clone(),
        budget.clone(),
    ));
    let mut malformed = query()[..12].to_vec();
    malformed[4..6].copy_from_slice(&2_u16.to_be_bytes());
    client.write_u16(malformed.len() as u16).await.unwrap();
    client.write_all(&malformed).await.unwrap();
    assert_eq!(
        read_tcp(&mut client).await.response_code,
        ResponseCode::FormErr
    );
    assert_eq!(source.0.pins.load(Ordering::SeqCst), 0);
    send_tcp(&mut client).await;
    assert_eq!(
        bounded(owner).await.unwrap().unwrap_err().kind(),
        io::ErrorKind::NotConnected
    );
    assert_eq!(source.0.pins.load(Ordering::SeqCst), 1);
    assert_eq!(source.0.leases.load(Ordering::SeqCst), 0);
    assert_eq!(budget.available_permits(), 1);
    assert!(
        tokio::time::timeout(Duration::from_millis(50), upstream.recv_from(&mut [0; 512]))
            .await
            .is_err()
    );
    runtime.shutdown().await;
}

#[tokio::test]
async fn udp_server_pins_each_valid_query_and_preserves_protocol_rejection_without_a_source() {
    let old = runtime(Some("198.18.0.1/16"), "127.0.0.1:9");
    let new = runtime(Some("198.19.0.1/16"), "127.0.0.1:9");
    let source = Source::new(Some(old.clone()));
    let work = Arc::new(Semaphore::new(1));
    let server = server(source.clone(), work.clone(), Arc::new(Semaphore::new(1))).await;
    let destination = server.local_addr().unwrap();
    let (stop, stopped) = oneshot::channel();
    let owner = tokio::spawn(server.serve(async {
        let _ = stopped.await;
    }));
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let mut bytes = [0; 512];
    for (range, current) in [(18, old.clone()), (19, new.clone())] {
        source.publish(Some(current));
        socket.send_to(&query(), destination).await.unwrap();
        let (length, _) = bounded(socket.recv_from(&mut bytes)).await.unwrap();
        assert_eq!(
            address(&Message::from_vec(&bytes[..length]).unwrap()).octets()[..2],
            [198, range]
        );
    }
    assert_eq!(source.0.pins.load(Ordering::SeqCst), 2);
    source.publish(None);
    let mut malformed = query()[..12].to_vec();
    malformed[4..6].copy_from_slice(&2_u16.to_be_bytes());
    socket.send_to(&malformed, destination).await.unwrap();
    let (length, _) = bounded(socket.recv_from(&mut bytes)).await.unwrap();
    assert_eq!(
        Message::from_vec(&bytes[..length]).unwrap().response_code,
        ResponseCode::FormErr
    );
    assert_eq!(source.0.pins.load(Ordering::SeqCst), 2);
    socket.send_to(&query(), destination).await.unwrap();
    // A stored pin notification from the two successful queries is irrelevant;
    // the response timeout also lets the listener process this final packet.
    assert!(
        tokio::time::timeout(Duration::from_millis(50), socket.recv_from(&mut bytes))
            .await
            .is_err()
    );
    stop.send(()).unwrap();
    bounded(owner).await.unwrap().unwrap();
    assert_eq!(source.0.pins.load(Ordering::SeqCst), 3);
    assert_eq!(source.0.leases.load(Ordering::SeqCst), 0);
    assert_eq!(work.available_permits(), 1);
    old.shutdown().await;
    new.shutdown().await;
}

#[tokio::test]
async fn server_shutdown_releases_in_flight_udp_lease_and_idle_tcp_admission() {
    let upstream = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let runtime = runtime(None, &upstream.local_addr().unwrap().to_string());
    let source = Source::new(Some(runtime.clone()));
    let work = Arc::new(Semaphore::new(1));
    let clients = Arc::new(Semaphore::new(1));
    let server = server(source.clone(), work.clone(), clients.clone()).await;
    let destination = server.local_addr().unwrap();
    let (stop, stopped) = oneshot::channel();
    let owner = tokio::spawn(server.serve(async {
        let _ = stopped.await;
    }));
    let mut tcp = TcpStream::connect(destination).await.unwrap();
    bounded(async {
        while clients.available_permits() != 0 {
            tokio::task::yield_now().await;
        }
    })
    .await;
    let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    udp.send_to(&query(), destination).await.unwrap();
    bounded(upstream.recv_from(&mut [0; 512])).await.unwrap();
    assert_eq!(source.0.leases.load(Ordering::SeqCst), 1);
    stop.send(()).unwrap();
    bounded(owner).await.unwrap().unwrap();
    assert_eq!(source.0.leases.load(Ordering::SeqCst), 0);
    assert_eq!(work.available_permits(), 1);
    assert_eq!(clients.available_permits(), 1);
    assert_eq!(bounded(tcp.read(&mut [0])).await.unwrap(), 0);
    runtime.shutdown().await;
}
