use super::*;
use std::path::Path;

use hickory_resolver::proto::op::{Message, Query};
use hickory_resolver::proto::rr::{rdata::A, Name, RData, Record, RecordType};
use mihomo_config::{Dns, Profile};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::oneshot;

const WAIT: Duration = Duration::from_secs(4);

async fn bounded<T>(future: impl Future<Output = T>) -> T {
    tokio::time::timeout(WAIT, future)
        .await
        .expect("DNS listener fixture deadline")
}

#[derive(Clone)]
struct Source(Arc<Mutex<Arc<crate::DnsRuntime>>>);
impl DnsRuntimeSource for Source {
    type Lease = Arc<crate::DnsRuntime>;
    fn pin(&self) -> io::Result<Self::Lease> {
        Ok(self.0.lock().unwrap().clone())
    }
}
fn runtime(range: Option<&str>, upstream: &str) -> Arc<crate::DnsRuntime> {
    crate::DnsRuntime::from_config(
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
    let mut message = Message::query();
    message.metadata.id = 0x1234;
    message.add_query(Query::query(
        Name::from_ascii("manager.test.").unwrap(),
        RecordType::A,
    ));
    message.to_vec().unwrap()
}
fn answer_address(message: &Message) -> std::net::Ipv4Addr {
    match &message.answers[0].data {
        RData::A(A(address)) => *address,
        _ => panic!("expected synthetic A answer"),
    }
}
async fn udp_query(address: SocketAddr) -> Message {
    let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    client.send_to(&query(), address).await.unwrap();
    let mut bytes = [0; 512];
    let (length, peer) = bounded(client.recv_from(&mut bytes)).await.unwrap();
    assert_eq!(peer, address);
    Message::from_vec(&bytes[..length]).unwrap()
}
async fn tcp_query(client: &mut TcpStream) -> Message {
    let bytes = query();
    bounded(async {
        client.write_u16(bytes.len() as u16).await.unwrap();
        client.write_all(&bytes).await.unwrap();
        let mut bytes = vec![0; usize::from(client.read_u16().await.unwrap())];
        client.read_exact(&mut bytes).await.unwrap();
        Message::from_vec(&bytes).unwrap()
    })
    .await
}
async fn assert_closed(client: &mut TcpStream) {
    match bounded(client.read(&mut [0; 1])).await {
        Ok(0) => {}
        Err(error) if error.kind() == io::ErrorKind::ConnectionReset => {}
        result => panic!("retired DNS TCP session remained readable: {result:?}"),
    }
}
async fn assert_pending(receipt: &mut DnsListenerReceipt) {
    assert!(
        std::future::poll_fn(|context| Poll::Ready(
            Pin::new(&mut *receipt).poll(context).is_pending()
        ))
        .await
    );
}
async fn wait_address(control: &DnsListenerControl, address: Option<SocketAddr>) {
    bounded(async {
        while control.local_addr().unwrap() != address {
            tokio::task::yield_now().await;
        }
    })
    .await;
}
async fn bind(
    source: Source,
    work: Arc<Semaphore>,
    clients: Arc<Semaphore>,
) -> (DnsListenerControl, DnsListenerManager<Source>) {
    // Retry only initial dual-protocol ephemeral allocation collisions.
    for _ in 0..32 {
        match DnsListenerManager::bind(
            Some("127.0.0.1:0".parse().unwrap()),
            source.clone(),
            work.clone(),
            clients.clone(),
        )
        .await
        {
            Ok(value) => return value,
            Err(error) if error.kind() == io::ErrorKind::AddrInUse => {}
            Err(error) => panic!("DNS manager bind failed: {error}"),
        }
    }
    panic!("DNS manager fixture allocation exhausted")
}
async fn fixture() -> (
    Arc<crate::DnsRuntime>,
    DnsListenerControl,
    DnsListenerManager<Source>,
) {
    let runtime = runtime(Some("198.18.0.1/16"), "127.0.0.1:9");
    let (control, manager) = bind(
        Source(Arc::new(Mutex::new(runtime.clone()))),
        Arc::new(Semaphore::new(32)),
        Arc::new(Semaphore::new(16)),
    )
    .await;
    (runtime, control, manager)
}
async fn prepare_fresh(control: &DnsListenerControl) -> PreparedDnsListeners {
    for _ in 0..32 {
        match control.prepare(Some("127.0.0.1:0".parse().unwrap())).await {
            Ok(value) => return value,
            Err(error) if error.kind() == io::ErrorKind::AddrInUse => {}
            Err(error) => panic!("DNS manager preparation failed: {error}"),
        }
    }
    panic!("DNS preparation fixture allocation exhausted")
}
async fn permits(semaphore: &Semaphore, expected: usize) {
    bounded(async {
        while semaphore.available_permits() != expected {
            tokio::task::yield_now().await;
        }
    })
    .await;
}

#[tokio::test]
async fn preparation_reuses_current_sockets_and_drop_releases_private_sockets() {
    let (runtime, control, manager) = fixture().await;
    let address = control.local_addr().unwrap().unwrap();
    let same = control.prepare(Some(address)).await.unwrap();
    let current = manager.binding.as_ref().unwrap();
    let prepared = same.binding.as_ref().unwrap();
    assert!(Arc::ptr_eq(&current.udp, &prepared.udp));
    assert!(Arc::ptr_eq(&current.tcp, &prepared.tcp));
    assert_eq!(control.tcp_listener_addresses().unwrap(), vec![address]);
    assert_eq!(control.udp_listener_addresses().unwrap(), vec![address]);
    let private = prepare_fresh(&control).await;
    let new_address = private.binding.as_ref().unwrap().address;
    assert_ne!(address, new_address);
    drop(private);
    let udp = UdpSocket::bind(new_address).await.unwrap();
    let tcp = TcpListener::bind(new_address).await.unwrap();
    drop((udp, tcp, same, manager));
    assert_eq!(
        control.local_addr().unwrap_err().kind(),
        io::ErrorKind::NotConnected
    );
    runtime.shutdown().await;
}

#[tokio::test]
async fn either_protocol_bind_failure_keeps_old_plan_and_releases_partial_bind() {
    let (runtime, control, manager) = fixture().await;
    let address = control.local_addr().unwrap();
    let tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let occupied = tcp.local_addr().unwrap();
    assert!(control.prepare(Some(occupied)).await.is_err());
    let udp_probe = UdpSocket::bind(occupied).await.unwrap();
    assert_eq!(control.local_addr().unwrap(), address);
    drop((tcp, udp_probe));
    let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    assert!(control
        .prepare(Some(udp.local_addr().unwrap()))
        .await
        .is_err());
    assert_eq!(control.local_addr().unwrap(), address);
    drop((udp, manager));
    runtime.shutdown().await;
}

#[tokio::test]
async fn same_address_preserves_tcp_and_migration_can_disable_and_reenable() {
    let old = runtime(Some("198.18.0.1/16"), "127.0.0.1:9");
    let new = runtime(Some("198.19.0.1/16"), "127.0.0.1:9");
    let source = Source(Arc::new(Mutex::new(old.clone())));
    let (control, manager) = bind(
        source.clone(),
        Arc::new(Semaphore::new(32)),
        Arc::new(Semaphore::new(16)),
    )
    .await;
    let address = control.local_addr().unwrap().unwrap();
    let (stop, stopped) = oneshot::channel();
    let owner = tokio::spawn(manager.serve(async {
        let _ = stopped.await;
    }));
    let mut client = bounded(TcpStream::connect(address)).await.unwrap();
    assert_eq!(
        answer_address(&tcp_query(&mut client).await).octets()[..2],
        [198, 18]
    );
    *source.0.lock().unwrap() = new.clone();
    bounded(
        control
            .install(control.prepare(Some(address)).await.unwrap())
            .unwrap(),
    )
    .await
    .unwrap();
    assert_eq!(
        answer_address(&tcp_query(&mut client).await).octets()[..2],
        [198, 19]
    );
    let prepared = prepare_fresh(&control).await;
    let migrated = prepared.binding.as_ref().unwrap().address;
    bounded(control.install(prepared).unwrap()).await.unwrap();
    assert_eq!(control.local_addr().unwrap(), Some(migrated));
    assert_closed(&mut client).await;
    assert_eq!(
        answer_address(&udp_query(migrated).await).octets()[..2],
        [198, 19]
    );
    assert!(TcpStream::connect(address).await.is_err());
    bounded(
        control
            .install(control.prepare(None).await.unwrap())
            .unwrap(),
    )
    .await
    .unwrap();
    assert_eq!(control.local_addr().unwrap(), None);
    let prepared = prepare_fresh(&control).await;
    let restarted = prepared.binding.as_ref().unwrap().address;
    bounded(control.install(prepared).unwrap()).await.unwrap();
    assert_eq!(
        answer_address(&udp_query(restarted).await).octets()[..2],
        [198, 19]
    );
    stop.send(()).unwrap();
    bounded(owner).await.unwrap().unwrap();
    old.shutdown().await;
    new.shutdown().await;
}

#[tokio::test]
async fn disable_closes_idle_and_partial_tcp_frames_without_waiting_for_frame_timeout() {
    let (runtime, control, manager) = fixture().await;
    let clients = manager.clients.clone();
    let address = control.local_addr().unwrap().unwrap();
    let (stop, stopped) = oneshot::channel();
    let owner = tokio::spawn(manager.serve(async {
        let _ = stopped.await;
    }));
    let mut idle = TcpStream::connect(address).await.unwrap();
    let mut partial = TcpStream::connect(address).await.unwrap();
    partial.write_all(&[0]).await.unwrap();
    permits(&clients, 14).await;
    bounded(
        control
            .install(control.prepare(None).await.unwrap())
            .unwrap(),
    )
    .await
    .unwrap();
    assert_closed(&mut idle).await;
    assert_closed(&mut partial).await;
    permits(&clients, 16).await;
    stop.send(()).unwrap();
    bounded(owner).await.unwrap().unwrap();
    runtime.shutdown().await;
}

#[tokio::test]
async fn retiring_tcp_finishes_admitted_query_then_closes_and_releases_permits() {
    let upstream = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let runtime = runtime(None, &upstream.local_addr().unwrap().to_string());
    let work = Arc::new(Semaphore::new(1));
    let clients = Arc::new(Semaphore::new(1));
    let (control, manager) = bind(
        Source(Arc::new(Mutex::new(runtime.clone()))),
        work.clone(),
        clients.clone(),
    )
    .await;
    let address = control.local_addr().unwrap().unwrap();
    let (stop, stopped) = oneshot::channel();
    let owner = tokio::spawn(manager.serve(async {
        let _ = stopped.await;
    }));
    let mut client = TcpStream::connect(address).await.unwrap();
    let bytes = query();
    client.write_u16(bytes.len() as u16).await.unwrap();
    client.write_all(&bytes).await.unwrap();
    let mut bytes = [0; 512];
    let (length, peer) = bounded(upstream.recv_from(&mut bytes)).await.unwrap();
    let request = Message::from_vec(&bytes[..length]).unwrap();
    assert_eq!(work.available_permits(), 0);
    let prepared = prepare_fresh(&control).await;
    let migrated = prepared.binding.as_ref().unwrap().address;
    let mut receipt = control.install(prepared).unwrap();
    wait_address(&control, Some(migrated)).await;
    assert_pending(&mut receipt).await;
    assert_eq!(clients.available_permits(), 0);
    let mut excess = TcpStream::connect(migrated).await.unwrap();
    assert_eq!(bounded(excess.read(&mut [0; 1])).await.unwrap(), 0);
    let mut response = Message::response(request.id, request.op_code);
    response.queries = request.queries.clone();
    response.add_answer(Record::from_rdata(
        request.queries[0].name().clone(),
        30,
        RData::A(A("127.0.0.3".parse().unwrap())),
    ));
    upstream
        .send_to(&response.to_vec().unwrap(), peer)
        .await
        .unwrap();
    let length = bounded(client.read_u16()).await.unwrap();
    client
        .read_exact(&mut bytes[..usize::from(length)])
        .await
        .unwrap();
    assert_eq!(
        answer_address(&Message::from_vec(&bytes[..usize::from(length)]).unwrap()),
        "127.0.0.3".parse::<std::net::Ipv4Addr>().unwrap()
    );
    assert_eq!(bounded(client.read(&mut [0; 1])).await.unwrap(), 0);
    bounded(receipt).await.unwrap();
    let _udp = UdpSocket::bind(address).await.unwrap();
    let _tcp = TcpListener::bind(address).await.unwrap();
    permits(&clients, 1).await;
    assert_eq!(work.available_permits(), 1);
    stop.send(()).unwrap();
    bounded(owner).await.unwrap().unwrap();
    runtime.shutdown().await;
}

#[tokio::test]
async fn shutdown_cancels_inflight_udp_and_reclaims_work_and_old_socket() {
    let upstream = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let runtime = runtime(None, &upstream.local_addr().unwrap().to_string());
    let work = Arc::new(Semaphore::new(1));
    let clients = Arc::new(Semaphore::new(1));
    let (control, manager) = bind(
        Source(Arc::new(Mutex::new(runtime.clone()))),
        work.clone(),
        clients.clone(),
    )
    .await;
    let address = control.local_addr().unwrap().unwrap();
    let (stop, stopped) = oneshot::channel();
    let owner = tokio::spawn(manager.serve(async {
        let _ = stopped.await;
    }));
    let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    client.send_to(&query(), address).await.unwrap();
    bounded(upstream.recv_from(&mut [0; 512])).await.unwrap();
    assert_eq!(work.available_permits(), 0);
    let mut receipt = control
        .install(control.prepare(None).await.unwrap())
        .unwrap();
    wait_address(&control, None).await;
    assert_pending(&mut receipt).await;
    assert!(UdpSocket::bind(address).await.is_err());
    stop.send(()).unwrap();
    bounded(owner).await.unwrap().unwrap();
    assert_eq!(
        bounded(receipt).await.unwrap_err().kind(),
        io::ErrorKind::NotConnected
    );
    assert_eq!(work.available_permits(), 1);
    assert_eq!(clients.available_permits(), 1);
    assert!(!work.is_closed() && !clients.is_closed());
    let _socket = UdpSocket::bind(address).await.unwrap();
    runtime.shutdown().await;
}

#[tokio::test]
async fn inflight_udp_keeps_original_socket_through_migration_and_reply() {
    let upstream = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let runtime = runtime(None, &upstream.local_addr().unwrap().to_string());
    let (control, manager) = bind(
        Source(Arc::new(Mutex::new(runtime.clone()))),
        Arc::new(Semaphore::new(32)),
        Arc::new(Semaphore::new(16)),
    )
    .await;
    let work = manager.work.clone();
    let old = control.local_addr().unwrap().unwrap();
    let (stop, stopped) = oneshot::channel();
    let owner = tokio::spawn(manager.serve(async {
        let _ = stopped.await;
    }));
    let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    client.send_to(&query(), old).await.unwrap();
    let mut bytes = [0; 512];
    let (length, peer) = bounded(upstream.recv_from(&mut bytes)).await.unwrap();
    let request = Message::from_vec(&bytes[..length]).unwrap();
    let prepared = prepare_fresh(&control).await;
    let migrated = prepared.binding.as_ref().unwrap().address;
    let mut receipt = control.install(prepared).unwrap();
    wait_address(&control, Some(migrated)).await;
    assert_pending(&mut receipt).await;
    let extra = control
        .install(control.prepare(None).await.unwrap())
        .unwrap();
    assert_eq!(
        bounded(extra).await.unwrap_err().kind(),
        io::ErrorKind::WouldBlock
    );
    let mut response = Message::response(request.id, request.op_code);
    response.queries = request.queries.clone();
    response.add_answer(Record::from_rdata(
        request.queries[0].name().clone(),
        30,
        RData::A(A("127.0.0.2".parse().unwrap())),
    ));
    upstream
        .send_to(&response.to_vec().unwrap(), peer)
        .await
        .unwrap();
    let (length, peer) = bounded(client.recv_from(&mut bytes)).await.unwrap();
    assert_eq!(peer, old);
    assert_eq!(
        answer_address(&Message::from_vec(&bytes[..length]).unwrap()),
        "127.0.0.2".parse::<std::net::Ipv4Addr>().unwrap()
    );
    bounded(receipt).await.unwrap();
    let _udp = UdpSocket::bind(old).await.unwrap();
    let _tcp = TcpListener::bind(old).await.unwrap();
    let mut detached = Message::from_vec(&query()).unwrap();
    detached.queries[0] = Query::query(
        Name::from_ascii("detached.manager.test.").unwrap(),
        RecordType::A,
    );
    client
        .send_to(&detached.to_vec().unwrap(), migrated)
        .await
        .unwrap();
    let (length, peer) = bounded(upstream.recv_from(&mut bytes)).await.unwrap();
    let request = Message::from_vec(&bytes[..length]).unwrap();
    let mut abandoned = control
        .install(control.prepare(None).await.unwrap())
        .unwrap();
    wait_address(&control, None).await;
    assert_pending(&mut abandoned).await;
    drop(abandoned);
    let mut response = Message::response(request.id, request.op_code);
    response.queries = request.queries.clone();
    response.add_answer(Record::from_rdata(
        request.queries[0].name().clone(),
        30,
        RData::A(A("127.0.0.4".parse().unwrap())),
    ));
    upstream
        .send_to(&response.to_vec().unwrap(), peer)
        .await
        .unwrap();
    let (length, peer) = bounded(client.recv_from(&mut bytes)).await.unwrap();
    assert_eq!(peer, migrated);
    assert_eq!(
        answer_address(&Message::from_vec(&bytes[..length]).unwrap()),
        "127.0.0.4".parse::<std::net::Ipv4Addr>().unwrap()
    );
    permits(&work, 32).await;
    let _detached_udp = UdpSocket::bind(migrated).await.unwrap();
    let _detached_tcp = TcpListener::bind(migrated).await.unwrap();
    stop.send(()).unwrap();
    bounded(owner).await.unwrap().unwrap();
    runtime.shutdown().await;
}

#[tokio::test]
async fn queue_is_bounded_receipt_drop_does_not_cancel_and_stale_owner_is_rejected() {
    let (runtime, control, manager) = fixture().await;
    let other = DnsListenerManager::bind(
        None,
        Source(Arc::new(Mutex::new(runtime.clone()))),
        Arc::new(Semaphore::new(32)),
        Arc::new(Semaphore::new(16)),
    )
    .await
    .unwrap();
    assert_eq!(
        other
            .0
            .install(control.prepare(None).await.unwrap())
            .err()
            .unwrap()
            .kind(),
        io::ErrorKind::InvalidInput
    );
    let stale = control.prepare(None).await.unwrap();
    drop(
        control
            .install(control.prepare(None).await.unwrap())
            .unwrap(),
    );
    assert_eq!(
        control
            .install(control.prepare(None).await.unwrap())
            .err()
            .unwrap()
            .kind(),
        io::ErrorKind::WouldBlock
    );
    let (stop, stopped) = oneshot::channel();
    let owner = tokio::spawn(manager.serve(async {
        let _ = stopped.await;
    }));
    bounded(async {
        while control.local_addr().unwrap().is_some() {
            tokio::task::yield_now().await;
        }
    })
    .await;
    assert_eq!(
        control.install(stale).err().unwrap().kind(),
        io::ErrorKind::Interrupted
    );
    stop.send(()).unwrap();
    bounded(owner).await.unwrap().unwrap();
    drop(other);
    runtime.shutdown().await;
}

#[tokio::test]
async fn stop_rejects_queued_update_and_returns_shared_budgets_without_closing_them() {
    let runtime = runtime(Some("198.18.0.1/16"), "127.0.0.1:9");
    let work = Arc::new(Semaphore::new(1));
    let clients = Arc::new(Semaphore::new(1));
    let (control, manager) = bind(
        Source(Arc::new(Mutex::new(runtime.clone()))),
        work.clone(),
        clients.clone(),
    )
    .await;
    let address = control.local_addr().unwrap().unwrap();
    let (stop, stopped) = oneshot::channel();
    let owner = tokio::spawn(manager.serve(async {
        let _ = stopped.await;
    }));
    let _client = TcpStream::connect(address).await.unwrap();
    permits(&clients, 0).await;
    stop.send(()).unwrap();
    bounded(owner).await.unwrap().unwrap();
    assert!(control.prepare(None).await.is_err());
    assert_eq!(work.available_permits(), 1);
    assert_eq!(clients.available_permits(), 1);
    assert!(!work.is_closed() && !clients.is_closed());
    let (control, manager) = DnsListenerManager::bind(
        None,
        Source(Arc::new(Mutex::new(runtime.clone()))),
        work,
        clients,
    )
    .await
    .unwrap();
    let receipt = control
        .install(control.prepare(None).await.unwrap())
        .unwrap();
    manager.serve(async {}).await.unwrap();
    assert_eq!(
        bounded(receipt).await.unwrap_err().kind(),
        io::ErrorKind::NotConnected
    );
    runtime.shutdown().await;
}

#[tokio::test]
async fn dropping_all_controls_preserves_serving_and_stop_releases_active_ports() {
    let (runtime, control, manager) = fixture().await;
    let address = control.local_addr().unwrap().unwrap();
    let (stop, stopped) = oneshot::channel();
    let owner = tokio::spawn(manager.serve(async {
        let _ = stopped.await;
    }));
    drop(control);
    assert_eq!(
        answer_address(&udp_query(address).await).octets()[..2],
        [198, 18]
    );
    stop.send(()).unwrap();
    bounded(owner).await.unwrap().unwrap();
    let _udp = UdpSocket::bind(address).await.unwrap();
    let _tcp = TcpListener::bind(address).await.unwrap();
    runtime.shutdown().await;
}

#[tokio::test]
async fn one_task_limit_survives_plan_revisions_and_does_not_grow_with_client_budget() {
    let runtime = runtime(Some("198.18.0.1/16"), "127.0.0.1:9");
    let clients = Arc::new(Semaphore::new(100));
    let (control, manager) = bind(
        Source(Arc::new(Mutex::new(runtime.clone()))),
        Arc::new(Semaphore::new(32)),
        clients.clone(),
    )
    .await;
    let address = control.local_addr().unwrap().unwrap();
    let (stop, stopped) = oneshot::channel();
    let owner = tokio::spawn(manager.serve(async {
        let _ = stopped.await;
    }));
    let mut sessions = Vec::new();
    for index in 0..TASK_LIMIT {
        sessions.push(TcpStream::connect(address).await.unwrap());
        permits(&clients, 99 - index).await;
    }
    bounded(
        control
            .install(control.prepare(Some(address)).await.unwrap())
            .unwrap(),
    )
    .await
    .unwrap();
    let mut excess = TcpStream::connect(address).await.unwrap();
    assert_eq!(bounded(excess.read(&mut [0; 1])).await.unwrap(), 0);
    assert_eq!(clients.available_permits(), 100 - TASK_LIMIT);
    stop.send(()).unwrap();
    bounded(owner).await.unwrap().unwrap();
    assert_eq!(clients.available_permits(), 100);
    drop(sessions);
    runtime.shutdown().await;
}

#[tokio::test]
async fn tcp_handler_panic_stops_manager_and_reclaims_caller_budgets() {
    #[derive(Clone)]
    struct PanickingSource;
    impl DnsRuntimeSource for PanickingSource {
        type Lease = Arc<crate::DnsRuntime>;
        fn pin(&self) -> io::Result<Self::Lease> {
            panic!("synthetic DNS query handler panic")
        }
    }
    let work = Arc::new(Semaphore::new(1));
    let clients = Arc::new(Semaphore::new(1));
    let (control, manager) =
        DnsListenerManager::bind(None, PanickingSource, work.clone(), clients.clone())
            .await
            .unwrap();
    let prepared = prepare_fresh(&control).await;
    let address = prepared.binding.as_ref().unwrap().address;
    let receipt = control.install(prepared).unwrap();
    let owner = tokio::spawn(manager.serve(std::future::pending()));
    bounded(receipt).await.unwrap();
    let mut client = TcpStream::connect(address).await.unwrap();
    let bytes = query();
    client.write_u16(bytes.len() as u16).await.unwrap();
    client.write_all(&bytes).await.unwrap();
    assert_eq!(
        bounded(owner).await.unwrap().unwrap_err().to_string(),
        "DNS request task failed"
    );
    assert!(control.local_addr().is_err());
    assert_eq!(work.available_permits(), 1);
    assert_eq!(clients.available_permits(), 1);
    assert!(!work.is_closed() && !clients.is_closed());
}
