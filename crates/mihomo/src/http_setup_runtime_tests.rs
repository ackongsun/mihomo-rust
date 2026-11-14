//! Real CONNECT owners must release a pending upstream handshake after RST.
use super::*;
use tokio::net::TcpSocket;
use tokio::time::timeout;

const WAIT: Duration = Duration::from_secs(3);
const EARLY: &[u8] = b"owned-connect-queued\x00\xff";
const BANNER: &[u8] = b"owned-backend-early";
const TAIL: &[u8] = b"owned-tail-after-fin";

async fn bounded<T>(future: impl std::future::Future<Output = T>) -> T {
    timeout(WAIT, future)
        .await
        .expect("owned HTTP setup fixture deadline")
}

struct Fixture {
    address: SocketAddr,
    backend: TcpListener,
    target: TcpSocket,
    budget: Arc<Budget>,
    snapshot: Arc<RuntimeSnapshot>,
    stop: Option<oneshot::Sender<()>>,
    owner: Option<tokio::task::JoinHandle<io::Result<()>>>,
    _directory: DnsDirectory,
}

impl Fixture {
    async fn start() -> Self {
        let backend = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let upstream_port = backend.local_addr().unwrap().port();
        let config = parse_config_str(&format!(
            "runtime: {{tcp-max-connections: 1}}\nprofile: {{store-selected: false, store-fake-ip: false}}\nproxies:\n  - {{name: pending, type: http, server: 127.0.0.1, port: {upstream_port}}}\nrules: ['MATCH,pending']\n"
        )).unwrap();
        let directory = DnsDirectory::new();
        let mut server = ProxyServer::bind_in_dir(&config, &directory.0)
            .await
            .unwrap();
        let snapshot = server.snapshot.clone();
        let budget = server.tcp_budget.clone();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        server.listeners.push((listener, ListenerKind::Mixed));
        // Keep the metadata target owned and non-listening. A routing mistake
        // cannot reach an unrelated local service or an external destination.
        let target = TcpSocket::new_v4().unwrap();
        target.bind("127.0.0.1:0".parse().unwrap()).unwrap();
        let (stop, stopped) = oneshot::channel();
        let owner = tokio::spawn(server.serve(async {
            let _ = stopped.await;
        }));
        Self {
            address,
            backend,
            target,
            budget,
            snapshot,
            stop: Some(stop),
            owner: Some(owner),
            _directory: directory,
        }
    }

    async fn pending(&self, early: &[u8]) -> (TcpStream, TcpStream) {
        let mut client = bounded(TcpStream::connect(self.address)).await.unwrap();
        let target = self.target.local_addr().unwrap();
        let mut request =
            format!("CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n").into_bytes();
        request.extend_from_slice(early);
        bounded(client.write_all(&request)).await.unwrap();
        assert_eq!(
            head(&mut client).await,
            b"HTTP/1.1 200 Connection established\r\n\r\n"
        );
        let (mut backend, _) = bounded(self.backend.accept()).await.unwrap();
        let request = head(&mut backend).await;
        assert_eq!(
            request.split(|byte| *byte == b'\r').next().unwrap(),
            format!("CONNECT {target} HTTP/1.1").as_bytes()
        );
        assert_eq!(self.budget.available_permits(), 0);
        assert!(self
            .snapshot
            .connections()
            .snapshot()
            .connections
            .is_empty());
        (client, backend)
    }

    async fn finish(mut self) {
        self.stop.take().unwrap().send(()).unwrap();
        bounded(self.owner.take().unwrap()).await.unwrap().unwrap();
        released(&self.snapshot, &self.budget).await;
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        if let Some(stop) = self.stop.take() {
            let _ = stop.send(());
        }
        if let Some(owner) = self.owner.take() {
            owner.abort();
        }
    }
}

async fn head(socket: &mut TcpStream) -> Vec<u8> {
    bounded(async {
        let mut result = Vec::new();
        while !result.ends_with(b"\r\n\r\n") {
            assert!(
                result.len() < 8192,
                "synthetic CONNECT head exceeded its bound"
            );
            result.push(socket.read_u8().await.unwrap());
        }
        result
    })
    .await
}

async fn closed(socket: &mut TcpStream) {
    match bounded(socket.read(&mut [0; 1])).await {
        Ok(count) => assert_eq!(
            count, 0,
            "pending handshake forwarded unexpected application data"
        ),
        Err(error) => assert!(matches!(
            error.kind(),
            io::ErrorKind::ConnectionReset | io::ErrorKind::ConnectionAborted
        )),
    }
}

async fn released(snapshot: &RuntimeSnapshot, budget: &Budget) {
    bounded(async {
        loop {
            if budget.available_permits() == 1
                && snapshot.connections().snapshot().connections.is_empty()
            {
                return;
            }
            tokio::task::yield_now().await;
        }
    })
    .await;
}

async fn finish_tunnel(
    client: &mut TcpStream,
    backend: &mut TcpStream,
    queued: &[u8],
    already_half_closed: bool,
) {
    let mut response = b"HTTP/1.1 200 OK\r\n\r\n".to_vec();
    response.extend_from_slice(BANNER);
    bounded(backend.write_all(&response)).await.unwrap();
    let mut banner = vec![0; BANNER.len()];
    bounded(client.read_exact(&mut banner)).await.unwrap();
    assert_eq!(banner, BANNER);
    let mut payload = vec![0; queued.len()];
    bounded(backend.read_exact(&mut payload)).await.unwrap();
    assert_eq!(payload, queued);
    if !already_half_closed {
        bounded(client.shutdown()).await.unwrap();
    }
    closed(backend).await;
    bounded(backend.write_all(TAIL)).await.unwrap();
    bounded(backend.shutdown()).await.unwrap();
    let mut tail = Vec::new();
    bounded(client.read_to_end(&mut tail)).await.unwrap();
    assert_eq!(tail, TAIL);
}

#[tokio::test]
async fn http_setup_connect_rst_cancels_backend_and_readmits_single_tcp_slot() {
    for queued in [b"".as_slice(), EARLY] {
        let fixture = Fixture::start().await;
        let (client, mut backend) = fixture.pending(queued).await;
        client.set_zero_linger().unwrap();
        assert_eq!(client.linger().unwrap(), Some(Duration::ZERO));
        drop(client);
        // Real time remains running: the three-second failure boundary cannot
        // auto-advance the existing ten-second outbound setup deadline.
        bounded(async {
            closed(&mut backend).await;
            released(&fixture.snapshot, &fixture.budget).await;
        })
        .await;
        let (mut replacement, mut next_backend) = fixture.pending(EARLY).await;
        finish_tunnel(&mut replacement, &mut next_backend, EARLY, false).await;
        released(&fixture.snapshot, &fixture.budget).await;
        fixture.finish().await;
    }
}

#[tokio::test]
async fn http_setup_pending_connect_preserves_fin_queued_bytes_and_server_tail() {
    for (queued, fin) in [(b"".as_slice(), true), (EARLY, false), (EARLY, true)] {
        let fixture = Fixture::start().await;
        let (mut client, mut backend) = fixture.pending(queued).await;
        if fin {
            bounded(client.shutdown()).await.unwrap();
        }
        assert!(
            timeout(Duration::from_millis(50), backend.read(&mut [0; 1]))
                .await
                .is_err(),
            "legal FIN or queued data cancelled/advanced pending CONNECT setup"
        );
        assert_eq!(fixture.budget.available_permits(), 0);
        finish_tunnel(&mut client, &mut backend, queued, fin).await;
        released(&fixture.snapshot, &fixture.budget).await;
        fixture.finish().await;
    }
}

#[tokio::test]
async fn http_setup_shutdown_cancels_pending_connect_handshake_and_releases_slot() {
    let fixture = Fixture::start().await;
    let (mut client, mut backend) = fixture.pending(EARLY).await;
    let snapshot = fixture.snapshot.clone();
    let budget = fixture.budget.clone();
    fixture.finish().await;
    closed(&mut backend).await;
    closed(&mut client).await;
    released(&snapshot, &budget).await;
}
