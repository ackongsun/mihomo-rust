use super::*;
use std::sync::atomic::{AtomicUsize, Ordering};
use tokio::net::TcpSocket;

#[derive(Clone, Copy, Debug)]
enum Protocol {
    Socks4,
    Socks5,
    Connect,
}

const PROTOCOLS: [Protocol; 3] = [Protocol::Socks4, Protocol::Socks5, Protocol::Connect];

struct DropRuntime {
    address: SocketAddr,
    target: TcpSocket,
    snapshot: Arc<RuntimeSnapshot>,
    budget: Arc<Budget>,
    stop: Option<oneshot::Sender<()>>,
    owner: Option<tokio::task::JoinHandle<io::Result<()>>>,
}

impl DropRuntime {
    async fn start() -> Self {
        let config = parse_config_str(
            "runtime: {tcp-max-connections: 1}\nprofile: {store-selected: false}\nrules: ['MATCH,REJECT-DROP']",
        )
        .unwrap();
        let mut server = ProxyServer::bind(&config).await.unwrap();
        let snapshot = server.snapshot.clone();
        let budget = server.tcp_budget.clone();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        server.listeners.push((listener, ListenerKind::Mixed));
        // A held, non-listening target prevents a routing regression from
        // reaching another service or relying on a supposedly unused port.
        let target = TcpSocket::new_v4().unwrap();
        target.bind("127.0.0.1:0".parse().unwrap()).unwrap();
        let (stop, stopped) = oneshot::channel();
        let owner = tokio::spawn(server.serve(async {
            let _ = stopped.await;
        }));
        Self {
            address,
            target,
            snapshot,
            budget,
            stop: Some(stop),
            owner: Some(owner),
        }
    }

    async fn connect(&self, protocol: Protocol) -> TcpStream {
        tokio::time::timeout(Duration::from_secs(3), async {
            let mut client = TcpStream::connect(self.address).await.unwrap();
            let target = self.target.local_addr().unwrap();
            match protocol {
                Protocol::Socks4 => {
                    let mut request = vec![4, 1];
                    request.extend_from_slice(&target.port().to_be_bytes());
                    request.extend_from_slice(&[127, 0, 0, 1, 0]);
                    client.write_all(&request).await.unwrap();
                    let mut reply = [0; 8];
                    client.read_exact(&mut reply).await.unwrap();
                    assert_eq!(&reply[..2], &[0, 90]);
                }
                Protocol::Socks5 => {
                    client.write_all(&[5, 1, 0]).await.unwrap();
                    let mut method = [0; 2];
                    client.read_exact(&mut method).await.unwrap();
                    assert_eq!(method, [5, 0]);
                    client.write_all(&socks_request(target)).await.unwrap();
                    let mut reply = [0; 10];
                    client.read_exact(&mut reply).await.unwrap();
                    assert_eq!(&reply[..4], &[5, 0, 0, 1]);
                }
                Protocol::Connect => {
                    client
                        .write_all(
                            format!("CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n")
                                .as_bytes(),
                        )
                        .await
                        .unwrap();
                    let mut reply = Vec::new();
                    while !reply.ends_with(b"\r\n\r\n") {
                        assert!(reply.len() < 256);
                        reply.push(client.read_u8().await.unwrap());
                    }
                    assert_eq!(reply, b"HTTP/1.1 200 Connection established\r\n\r\n");
                }
            }
            tracked_runtime_connections(&self.snapshot, 1).await;
            self.assert_held();
            client
        })
        .await
        .expect("one-slot DROP fixture must complete its actual inbound handshake")
    }

    fn assert_held(&self) {
        assert_eq!(self.budget.available_permits(), 0);
        let view = self.snapshot.connections().snapshot();
        assert_eq!(view.connections.len(), 1);
        assert_eq!((view.upload_total, view.download_total), (0, 0));
        assert_eq!(
            (view.connections[0].upload, view.connections[0].download),
            (0, 0)
        );
    }

    async fn finish(mut self) {
        finish(self.stop.take().unwrap(), self.owner.take().unwrap()).await;
        released(&self.snapshot, &self.budget).await;
    }
}

impl Drop for DropRuntime {
    fn drop(&mut self) {
        if let Some(stop) = self.stop.take() {
            let _ = stop.send(());
        }
        if let Some(owner) = self.owner.take() {
            owner.abort();
        }
    }
}

async fn released(snapshot: &RuntimeSnapshot, budget: &Budget) {
    tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            let view = snapshot.connections().snapshot();
            assert_eq!((view.upload_total, view.download_total), (0, 0));
            if view.connections.is_empty() && budget.available_permits() == 1 {
                return;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("DROP must release both its tracker and single TCP permit")
}

fn reset(client: TcpStream) {
    client.set_zero_linger().unwrap();
    assert_eq!(client.linger().unwrap(), Some(Duration::ZERO));
    drop(client);
}

async fn closed(client: &mut (impl tokio::io::AsyncRead + Unpin)) {
    let result = tokio::time::timeout(Duration::from_secs(3), client.read(&mut [0]))
        .await
        .expect("cancelled DROP must close its client transport");
    match result {
        Ok(length) => assert_eq!(length, 0),
        Err(error) => assert!(matches!(
            error.kind(),
            io::ErrorKind::ConnectionReset | io::ErrorKind::ConnectionAborted
        )),
    }
}

async fn rst_releases_and_readmits(protocol: Protocol) {
    let runtime = DropRuntime::start().await;
    let client = runtime.connect(protocol).await;
    // Keep real time running: a wall-clock observation deadline must not
    // auto-advance the sixty-second virtual DROP deadline.
    reset(client);
    released(&runtime.snapshot, &runtime.budget).await;
    let mut replacement = runtime.connect(protocol).await;
    runtime.snapshot.connections().close_all();
    closed(&mut replacement).await;
    released(&runtime.snapshot, &runtime.budget).await;
    runtime.finish().await;
}

#[tokio::test]
async fn reject_drop_socks4_rst_releases_tracker_and_single_slot() {
    rst_releases_and_readmits(Protocol::Socks4).await;
}

#[tokio::test]
async fn reject_drop_socks5_rst_releases_tracker_and_single_slot() {
    rst_releases_and_readmits(Protocol::Socks5).await;
}

#[tokio::test]
async fn reject_drop_connect_rst_releases_tracker_and_single_slot() {
    rst_releases_and_readmits(Protocol::Connect).await;
}

#[tokio::test]
async fn reject_drop_unread_payload_then_rst_does_not_retain_single_slot() {
    for protocol in PROTOCOLS {
        let runtime = DropRuntime::start().await;
        let mut client = runtime.connect(protocol).await;
        client.write_all(&[0x71; 4096]).await.unwrap();
        runtime.assert_held();
        reset(client);
        released(&runtime.snapshot, &runtime.budget).await;
        let mut replacement = runtime.connect(protocol).await;
        runtime.snapshot.connections().close_all();
        closed(&mut replacement).await;
        runtime.finish().await;
    }
}

#[tokio::test]
async fn reject_drop_payload_and_fin_preserve_zero_counts_and_absolute_deadline() {
    for protocol in PROTOCOLS {
        let runtime = DropRuntime::start().await;
        let mut client = runtime.connect(protocol).await;
        tokio::task::yield_now().await;
        tokio::time::pause();
        tokio::time::advance(Duration::from_secs(30)).await;
        client
            .write_all(b"still-not-application-traffic")
            .await
            .unwrap();
        client.shutdown().await.unwrap();
        tokio::time::advance(Duration::from_secs(29)).await;
        runtime.assert_held();
        assert!(
            matches!(client.try_read(&mut [0]), Err(error) if error.kind() == io::ErrorKind::WouldBlock)
        );
        tokio::time::advance(Duration::from_secs(1)).await;
        tokio::time::resume();
        released(&runtime.snapshot, &runtime.budget).await;
        closed(&mut client).await;
        runtime.finish().await;
    }
}

#[tokio::test]
async fn reject_drop_fin_keeps_control_close_available() {
    for protocol in PROTOCOLS {
        let runtime = DropRuntime::start().await;
        let mut client = runtime.connect(protocol).await;
        client.shutdown().await.unwrap();
        // FIN is an allowed half-close; the control boundary still owns the
        // delayed connection and must be able to cancel it.
        runtime.assert_held();
        runtime.snapshot.connections().close_all();
        closed(&mut client).await;
        released(&runtime.snapshot, &runtime.budget).await;
        runtime.finish().await;
    }
}

#[tokio::test]
async fn reject_drop_payload_pressure_cannot_block_control_close_or_shutdown() {
    for protocol in PROTOCOLS {
        for shutdown in [false, true] {
            let runtime = DropRuntime::start().await;
            let client = runtime.connect(protocol).await;
            let (mut reader, mut writer) = client.into_split();
            let written = Arc::new(AtomicUsize::new(0));
            let observed = written.clone();
            let mut writes = JoinSet::new();
            writes.spawn(async move {
                for _ in 0..4096 {
                    if writer.write_all(&[0x73; 4096]).await.is_err() {
                        break;
                    }
                    observed.fetch_add(4096, Ordering::Relaxed);
                }
            });
            tokio::time::timeout(Duration::from_secs(3), async {
                while written.load(Ordering::Relaxed) == 0 {
                    tokio::task::yield_now().await;
                }
            })
            .await
            .expect("pressure fixture must send actual bytes before cancellation");
            runtime.assert_held();
            let snapshot = runtime.snapshot.clone();
            let budget = runtime.budget.clone();
            if shutdown {
                runtime.finish().await;
            } else {
                runtime.snapshot.connections().close_all();
                released(&snapshot, &budget).await;
                runtime.finish().await;
            }
            closed(&mut reader).await;
            released(&snapshot, &budget).await;
            writes.shutdown().await;
        }
    }
}
