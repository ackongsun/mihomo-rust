use super::*;

use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::oneshot;
use tokio::time::timeout;

const WAIT: Duration = Duration::from_secs(5);

fn general(
    mixed: Option<SocketAddr>,
    http: Option<SocketAddr>,
    socks: Option<SocketAddr>,
) -> General {
    General {
        mixed_port: mixed.map(|address| address.port()),
        port: http.map(|address| address.port()),
        socks_port: socks.map(|address| address.port()),
        ..General::default()
    }
}
async fn free_address() -> SocketAddr {
    TcpListener::bind("127.0.0.1:0")
        .await
        .unwrap()
        .local_addr()
        .unwrap()
}
fn marker(kind: Kind) -> u8 {
    match kind {
        Kind::Mixed => b'm',
        Kind::Http => b'h',
        Kind::Socks => b's',
    }
}
async fn peer(address: SocketAddr, kind: Kind) -> TcpStream {
    let mut stream = TcpStream::connect(address).await.unwrap();
    assert_eq!(stream.read_u8().await.unwrap(), marker(kind));
    stream
}
async fn echo(stream: &mut TcpStream, bytes: &[u8]) {
    stream.write_all(bytes).await.unwrap();
    let mut received = vec![0; bytes.len()];
    stream.read_exact(&mut received).await.unwrap();
    assert_eq!(received, bytes);
}
fn address(control: &Control, kind: Kind) -> SocketAddr {
    control.shared.current.lock().unwrap().bindings[kind.index()]
        .as_ref()
        .unwrap()
        .address
}

struct Active(Arc<AtomicUsize>);
impl Active {
    fn new(active: Arc<AtomicUsize>) -> Self {
        active.fetch_add(1, Ordering::AcqRel);
        Self(active)
    }
}
impl Drop for Active {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}
struct Fixture {
    control: Control,
    stop: oneshot::Sender<()>,
    jobs: JoinSet<io::Result<()>>,
    budget: Arc<Budget>,
    active: Arc<AtomicUsize>,
    capacity: usize,
}
impl Fixture {
    async fn new(kinds: &[Kind], capacity: usize) -> Self {
        let mut listeners = Vec::new();
        for kind in kinds {
            listeners.push((TcpListener::bind("127.0.0.1:0").await.unwrap(), *kind));
        }
        let (control, manager) = Manager::new(listeners).unwrap();
        let (stop, stopped) = oneshot::channel();
        let budget = Arc::new(Budget::new(capacity));
        let active = Arc::new(AtomicUsize::new(0));
        let count = active.clone();
        let mut jobs = JoinSet::new();
        jobs.spawn(manager.serve(
            budget.clone(),
            async {
                let _ = stopped.await;
            },
            move |mut stream, kind| {
                let active = count.clone();
                async move {
                    let _active = Active::new(active);
                    stream.write_all(&[marker(kind)]).await.unwrap();
                    let mut bytes = [0; 32];
                    while let Ok(count) = stream.read(&mut bytes).await {
                        if count == 0 {
                            break;
                        }
                        if stream.write_all(&bytes[..count]).await.is_err() {
                            break;
                        }
                    }
                }
            },
        ));
        Self {
            control,
            stop,
            jobs,
            budget,
            active,
            capacity,
        }
    }
    async fn finish(mut self) {
        self.stop.send(()).unwrap();
        self.jobs.join_next().await.unwrap().unwrap().unwrap();
        assert_eq!(self.active.load(Ordering::Acquire), 0);
        assert_eq!(self.budget.available_permits(), self.capacity);
        assert!(self.control.local_addrs().is_err());
    }
}

#[tokio::test]
async fn resize_connection_budget_preserves_handlers_across_listener_kinds() {
    timeout(WAIT, async {
        let fixture = Fixture::new(&[Kind::Mixed, Kind::Http, Kind::Socks], 2).await;
        let mixed = address(&fixture.control, Kind::Mixed);
        let http = address(&fixture.control, Kind::Http);
        let socks = address(&fixture.control, Kind::Socks);
        let mut first = peer(mixed, Kind::Mixed).await;
        let second = peer(http, Kind::Http).await;
        fixture.budget.set_limit(1);
        assert_eq!(fixture.budget.in_use(), 2);
        echo(&mut first, b"retained-above-limit").await;
        let mut rejected = TcpStream::connect(socks).await.unwrap();
        assert!(matches!(rejected.read(&mut [0]).await, Ok(0) | Err(_)));
        drop(second);
        while fixture.budget.in_use() != 1 {
            tokio::task::yield_now().await;
        }
        let mut still_full = TcpStream::connect(socks).await.unwrap();
        assert!(matches!(still_full.read(&mut [0]).await, Ok(0) | Err(_)));
        echo(&mut first, b"retained-at-limit").await;
        fixture.budget.set_limit(2);
        let mut admitted = peer(socks, Kind::Socks).await;
        echo(&mut admitted, b"expanded-admission").await;
        assert_eq!(fixture.budget.in_use(), 2);
        fixture.finish().await;
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn dropped_or_failed_preparation_releases_new_sockets_and_preserves_current_listener() {
    timeout(WAIT, async {
        let fixture = Fixture::new(&[Kind::Mixed], 4).await;
        let old = address(&fixture.control, Kind::Mixed);
        let next = free_address().await;
        let prepared = fixture
            .control
            .prepare(&general(Some(next), None, None))
            .await
            .unwrap();
        assert_eq!(
            TcpListener::bind(next).await.err().unwrap().kind(),
            io::ErrorKind::AddrInUse
        );
        drop(prepared);
        drop(TcpListener::bind(next).await.unwrap());
        let occupied = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let failed = fixture
            .control
            .prepare(&general(
                Some(next),
                Some(occupied.local_addr().unwrap()),
                None,
            ))
            .await;
        assert_eq!(failed.err().unwrap().kind(), io::ErrorKind::AddrInUse);
        drop(TcpListener::bind(next).await.unwrap());
        assert_eq!(fixture.control.local_addrs().unwrap(), vec![old]);
        let mut stream = peer(old, Kind::Mixed).await;
        echo(&mut stream, b"current").await;
        fixture.finish().await;
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn installation_ack_publishes_new_port_and_closes_old_listener_without_closing_old_tcp() {
    timeout(WAIT, async {
        let fixture = Fixture::new(&[Kind::Mixed], 4).await;
        let old = address(&fixture.control, Kind::Mixed);
        let mut retained = peer(old, Kind::Mixed).await;
        let next = free_address().await;
        let prepared = fixture
            .control
            .prepare(&general(Some(next), None, None))
            .await
            .unwrap();
        fixture.control.install(prepared).unwrap().await.unwrap();
        assert_eq!(fixture.control.local_addrs().unwrap(), vec![next]);
        assert!(TcpStream::connect(old).await.is_err());
        let mut fresh = peer(next, Kind::Mixed).await;
        echo(&mut retained, b"retained").await;
        echo(&mut fresh, b"new").await;
        fixture.finish().await;
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn same_address_protocol_swap_reuses_both_socket_arcs_and_keeps_old_handlers() {
    timeout(WAIT, async {
        let fixture = Fixture::new(&[Kind::Mixed, Kind::Http], 4).await;
        let mixed = address(&fixture.control, Kind::Mixed);
        let http = address(&fixture.control, Kind::Http);
        let mut old_mixed = peer(mixed, Kind::Mixed).await;
        let mut old_http = peer(http, Kind::Http).await;
        let (mixed_socket, http_socket) = {
            let current = fixture.control.shared.current.lock().unwrap();
            (
                current.bindings[Kind::Mixed.index()]
                    .as_ref()
                    .unwrap()
                    .listener
                    .clone(),
                current.bindings[Kind::Http.index()]
                    .as_ref()
                    .unwrap()
                    .listener
                    .clone(),
            )
        };
        let prepared = fixture
            .control
            .prepare(&general(Some(http), Some(mixed), None))
            .await
            .unwrap();
        assert!(Arc::ptr_eq(
            &prepared.bindings[Kind::Mixed.index()]
                .as_ref()
                .unwrap()
                .listener,
            &http_socket
        ));
        assert!(Arc::ptr_eq(
            &prepared.bindings[Kind::Http.index()]
                .as_ref()
                .unwrap()
                .listener,
            &mixed_socket
        ));
        fixture.control.install(prepared).unwrap().await.unwrap();
        let mut new_http = peer(mixed, Kind::Http).await;
        let mut new_mixed = peer(http, Kind::Mixed).await;
        echo(&mut old_mixed, b"old mixed").await;
        echo(&mut old_http, b"old http").await;
        echo(&mut new_http, b"new http").await;
        echo(&mut new_mixed, b"new mixed").await;
        drop(mixed_socket);
        drop(http_socket);
        fixture.finish().await;
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn disable_all_applies_after_receipt_drop_and_can_reenable_while_old_tcp_continues() {
    timeout(WAIT, async {
        let fixture = Fixture::new(&[Kind::Mixed], 2).await;
        let old = address(&fixture.control, Kind::Mixed);
        let mut retained = peer(old, Kind::Mixed).await;
        let prepared = fixture.control.prepare(&General::default()).await.unwrap();
        drop(fixture.control.install(prepared).unwrap());
        while !fixture.control.local_addrs().unwrap().is_empty() {
            tokio::task::yield_now().await;
        }
        assert!(TcpStream::connect(old).await.is_err());
        echo(&mut retained, b"disabled").await;
        let prepared = fixture
            .control
            .prepare(&general(None, None, Some(old)))
            .await
            .unwrap();
        fixture.control.install(prepared).unwrap().await.unwrap();
        let mut enabled = peer(old, Kind::Socks).await;
        echo(&mut retained, b"still old").await;
        echo(&mut enabled, b"enabled").await;
        fixture.finish().await;
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn shared_capacity_is_reclaimed_and_shutdown_joins_all_handler_drops() {
    timeout(WAIT, async {
        let fixture = Fixture::new(&[Kind::Mixed, Kind::Http], 1).await;
        let mixed = address(&fixture.control, Kind::Mixed);
        let http = address(&fixture.control, Kind::Http);
        let first = peer(mixed, Kind::Mixed).await;
        assert_eq!(fixture.budget.available_permits(), 0);
        // A full handler budget must not prevent installing another accept
        // plan; the original connection keeps the same global permit.
        let moved = free_address().await;
        let prepared = fixture
            .control
            .prepare(&general(Some(moved), Some(http), None))
            .await
            .unwrap();
        fixture.control.install(prepared).unwrap().await.unwrap();
        assert_eq!(fixture.control.local_addrs().unwrap(), vec![moved, http]);
        let mut rejected = TcpStream::connect(http).await.unwrap();
        assert!(matches!(rejected.read(&mut [0]).await, Ok(0) | Err(_)));
        assert_eq!(fixture.active.load(Ordering::Acquire), 1);
        drop(first);
        let permit = fixture.budget.clone().acquire_owned().await.unwrap();
        drop(permit);
        let mut final_peer = peer(http, Kind::Http).await;
        fixture.finish().await;
        assert!(matches!(final_peer.read(&mut [0]).await, Ok(0) | Err(_)));
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn one_queued_update_is_bounded_and_dropping_all_controls_does_not_stop_accepts() {
    timeout(WAIT, async {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let old = listener.local_addr().unwrap();
        let (control, manager) = Manager::new(vec![(listener, Kind::Mixed)]).unwrap();
        let first = control
            .prepare(&general(Some(old), None, None))
            .await
            .unwrap();
        let receipt = control.install(first).unwrap();
        let queued = control
            .prepare(&general(Some(old), None, None))
            .await
            .unwrap();
        assert_eq!(
            control.install(queued).err().unwrap().kind(),
            io::ErrorKind::WouldBlock
        );
        let (stop, stopped) = oneshot::channel();
        let budget = Arc::new(Budget::new(1));
        let mut tasks = JoinSet::new();
        tasks.spawn(manager.serve(
            budget.clone(),
            async {
                let _ = stopped.await;
            },
            |mut stream, kind| async move {
                stream.write_all(&[marker(kind)]).await.unwrap();
            },
        ));
        receipt.await.unwrap();
        drop(control);
        let _peer = peer(old, Kind::Mixed).await;
        stop.send(()).unwrap();
        tasks.join_next().await.unwrap().unwrap().unwrap();
        assert_eq!(budget.available_permits(), 1);
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn stale_or_foreign_preparations_cannot_overwrite_the_active_binding_plan() {
    timeout(WAIT, async {
        let fixture = Fixture::new(&[Kind::Mixed], 2).await;
        let old = address(&fixture.control, Kind::Mixed);
        let stale = fixture
            .control
            .prepare(&general(Some(old), None, None))
            .await
            .unwrap();
        let fresh = fixture
            .control
            .prepare(&general(None, Some(old), None))
            .await
            .unwrap();
        fixture.control.install(fresh).unwrap().await.unwrap();
        assert_eq!(
            fixture.control.install(stale).err().unwrap().kind(),
            io::ErrorKind::Interrupted
        );
        let (other, other_manager) = Manager::new(Vec::new()).unwrap();
        let foreign = other.prepare(&General::default()).await.unwrap();
        assert_eq!(
            fixture.control.install(foreign).err().unwrap().kind(),
            io::ErrorKind::InvalidInput
        );
        let mut stream = peer(old, Kind::Http).await;
        echo(&mut stream, b"unchanged").await;
        drop(other_manager);
        fixture.finish().await;
    })
    .await
    .unwrap();
}

#[test]
fn requested_addresses_follow_the_runtime_ip_rules_and_reject_duplicate_roles() {
    let mut requested = General {
        mixed_port: Some(17890),
        port: Some(0),
        ..General::default()
    };
    assert_eq!(
        Plan::from_general(&requested).unwrap().addresses,
        [Some("127.0.0.1:17890".parse().unwrap()), None, None]
    );
    requested.allow_lan = true;
    assert_eq!(
        Plan::from_general(&requested).unwrap().addresses[0],
        Some("0.0.0.0:17890".parse().unwrap())
    );
    requested.bind_address = "::1".into();
    assert_eq!(
        Plan::from_general(&requested).unwrap().addresses[0],
        Some("[::1]:17890".parse().unwrap())
    );
    requested.port = Some(17890);
    assert_eq!(
        Plan::from_general(&requested).unwrap_err().kind(),
        io::ErrorKind::InvalidInput
    );
    requested.port = None;
    requested.bind_address = "private-invalid-address".into();
    assert_eq!(
        Plan::from_general(&requested).unwrap_err().kind(),
        io::ErrorKind::InvalidInput
    );
    requested.allow_lan = false;
    assert_eq!(
        Plan::from_general(&requested).unwrap().addresses[0],
        Some("127.0.0.1:17890".parse().unwrap())
    );
}

#[tokio::test]
async fn handler_panic_releases_capacity_and_does_not_stop_the_manager() {
    timeout(WAIT, async {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let (_control, manager) = Manager::new(vec![(listener, Kind::Mixed)]).unwrap();
        let budget = Arc::new(Budget::new(1));
        let calls = Arc::new(AtomicUsize::new(0));
        let handler_calls = calls.clone();
        let (started, mut starts) = mpsc::channel(1);
        let (stop, stopped) = oneshot::channel();
        let mut tasks = JoinSet::new();
        tasks.spawn(manager.serve(
            budget.clone(),
            async {
                let _ = stopped.await;
            },
            move |mut stream, kind| {
                let calls = handler_calls.clone();
                let started = started.clone();
                async move {
                    if calls.fetch_add(1, Ordering::AcqRel) == 0 {
                        started.send(()).await.unwrap();
                        panic!("synthetic TCP handler panic");
                    }
                    stream.write_all(&[marker(kind)]).await.unwrap();
                }
            },
        ));
        let _first = TcpStream::connect(address).await.unwrap();
        starts.recv().await.unwrap();
        let released = budget.clone().acquire_owned().await.unwrap();
        drop(released);
        let _second = peer(address, Kind::Mixed).await;
        assert_eq!(calls.load(Ordering::Acquire), 2);
        stop.send(()).unwrap();
        tasks.join_next().await.unwrap().unwrap().unwrap();
        assert_eq!(budget.available_permits(), 1);
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn shutdown_rejects_an_already_queued_install_and_releases_all_staged_sockets() {
    timeout(WAIT, async {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let old = listener.local_addr().unwrap();
        let (control, manager) = Manager::new(vec![(listener, Kind::Mixed)]).unwrap();
        let next = free_address().await;
        let prepared = control
            .prepare(&general(Some(next), None, None))
            .await
            .unwrap();
        let receipt = control.install(prepared).unwrap();
        let budget = Arc::new(Budget::new(1));
        manager
            .serve(budget.clone(), std::future::ready(()), |_, _| async {
                panic!("shutdown must win before accept or install");
            })
            .await
            .unwrap();
        assert_eq!(
            receipt.await.unwrap_err().kind(),
            io::ErrorKind::NotConnected
        );
        assert!(control.local_addrs().is_err());
        assert_eq!(budget.available_permits(), 1);
        drop(TcpListener::bind(old).await.unwrap());
        drop(TcpListener::bind(next).await.unwrap());
    })
    .await
    .unwrap();
}
