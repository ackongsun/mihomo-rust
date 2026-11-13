//! Internal generation publication over real TCP. Public reload stays gated
//! until all listener, DNS and resource owners participate in the transaction.
use super::*;
use mihomo_config::parse_config_str;
use mihomo_core::{RuntimeGeneration, RuntimeGenerations};
use tokio::sync::oneshot;
use tokio::time::{timeout, Instant};

const WAIT: Duration = Duration::from_secs(3);

struct Fixture {
    address: SocketAddr,
    generations: RuntimeGenerations,
    budget: Arc<Semaphore>,
    stop: oneshot::Sender<()>,
    task: tokio::task::JoinHandle<io::Result<()>>,
}

fn config(text: &str, address: SocketAddr) -> Config {
    let mut config = parse_config_str(text).unwrap();
    config.general.mixed_port = Some(address.port());
    config.profile.store_selected = false;
    config.runtime.tcp_max_connections = 4;
    config
}

impl Fixture {
    async fn start(text: &str) -> Self {
        let reservation = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = reservation.local_addr().unwrap();
        drop(reservation);
        let server = ProxyServer::bind(&config(text, address)).await.unwrap();
        assert_eq!(server.local_addrs().unwrap(), [address]);
        let generations = server.generations.clone();
        let budget = server.tcp_budget.clone();
        let (stop, stopped) = oneshot::channel();
        let task = tokio::spawn(server.serve(async {
            let _ = stopped.await;
        }));
        Self {
            address,
            generations,
            budget,
            stop,
            task,
        }
    }

    fn commit(&self, text: &str) -> Arc<RuntimeGeneration> {
        let previous = self.generations.pin().unwrap();
        let candidate = self
            .generations
            .compile_candidate(&config(text, self.address))
            .unwrap();
        // These synthetic plans have no DNS listener, providers, TUN, TLS or
        // GeoIP resources. Initialize the only required lazy runtime resource.
        candidate.snapshot().initialize_resolver().unwrap();
        let retired = self
            .generations
            .try_commit(&previous, candidate.clone())
            .unwrap();
        assert!(Arc::ptr_eq(&previous, &retired));
        candidate
    }

    async fn finish(self) {
        let current = self.generations.pin().unwrap();
        self.stop.send(()).unwrap();
        timeout(WAIT, self.task).await.unwrap().unwrap().unwrap();
        // The full reload resource coordinator is not connected in this batch.
        current.snapshot().shutdown_resolver().await;
    }
}

fn connect_request(target: SocketAddr) -> Vec<u8> {
    let IpAddr::V4(ip) = target.ip() else {
        panic!("IPv4 loopback fixture")
    };
    let mut bytes = vec![5, 1, 0, 1];
    bytes.extend_from_slice(&ip.octets());
    bytes.extend_from_slice(&target.port().to_be_bytes());
    bytes
}

async fn greeting(client: &mut TcpStream, method: u8) {
    client.write_all(&[5, 1, method]).await.unwrap();
    let mut reply = [0; 2];
    client.read_exact(&mut reply).await.unwrap();
    assert_eq!(reply, [5, method]);
}

async fn credentials(client: &mut TcpStream, user: &[u8], password: &[u8], accepted: bool) {
    let mut bytes = vec![1, user.len() as u8];
    bytes.extend_from_slice(user);
    bytes.push(password.len() as u8);
    bytes.extend_from_slice(password);
    client.write_all(&bytes).await.unwrap();
    let mut reply = [0; 2];
    client.read_exact(&mut reply).await.unwrap();
    assert_eq!(reply, [1, u8::from(!accepted)]);
}

async fn request(client: &mut TcpStream, target: SocketAddr) {
    client.write_all(&connect_request(target)).await.unwrap();
    let mut reply = [0; 10];
    client.read_exact(&mut reply).await.unwrap();
    // As in Go, a successful inbound handshake precedes final route/dial.
    assert_eq!(&reply[..4], &[5, 0, 0, 1]);
}

async fn anonymous(address: SocketAddr, target: SocketAddr) -> TcpStream {
    let mut client = TcpStream::connect(address).await.unwrap();
    greeting(&mut client, 0).await;
    request(&mut client, target).await;
    client
}

async fn exchange(client: &mut TcpStream, origin: &mut TcpStream, upload: &[u8], download: &[u8]) {
    client.write_all(upload).await.unwrap();
    let mut bytes = vec![0; upload.len()];
    origin.read_exact(&mut bytes).await.unwrap();
    assert_eq!(bytes, upload);
    origin.write_all(download).await.unwrap();
    let mut bytes = vec![0; download.len()];
    client.read_exact(&mut bytes).await.unwrap();
    assert_eq!(bytes, download);
}

async fn closed(client: &mut TcpStream) {
    match client.read(&mut [0; 1]).await {
        Ok(0) => {}
        Err(error) if error.kind() == io::ErrorKind::ConnectionReset => {}
        other => panic!("generation close did not end its socket: {other:?}"),
    }
}

#[tokio::test]
async fn published_rules_change_new_connections_while_old_tunnel_and_half_close_survive() {
    timeout(Duration::from_secs(10), async {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target = listener.local_addr().unwrap();
        let fixture = Fixture::start("rules: ['MATCH,DIRECT']").await;
        let mut old = anonymous(fixture.address, target).await;
        let (mut origin, _) = listener.accept().await.unwrap();
        exchange(&mut old, &mut origin, b"before", b"first-reply").await;

        let replacement = fixture.commit("rules: ['MATCH,REJECT']");
        exchange(&mut old, &mut origin, b"after", b"second-reply").await;
        let mut rejected = anonymous(fixture.address, target).await;
        closed(&mut rejected).await;
        assert!(timeout(Duration::from_millis(100), listener.accept())
            .await
            .is_err());

        old.shutdown().await.unwrap();
        assert_eq!(origin.read(&mut [0; 1]).await.unwrap(), 0);
        origin.write_all(b"tail-after-fin").await.unwrap();
        origin.shutdown().await.unwrap();
        let mut tail = Vec::new();
        old.read_to_end(&mut tail).await.unwrap();
        assert_eq!(tail, b"tail-after-fin");
        let totals = replacement.snapshot().connections().traffic_totals();
        assert_eq!(totals, (11, 37));
        fixture.finish().await;
    })
    .await
    .expect("generation routing and half-close deadline");
}

#[tokio::test]
async fn replacement_registry_observes_and_closes_old_tunnel_without_resetting_totals() {
    timeout(Duration::from_secs(10), async {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let fixture = Fixture::start("rules: ['MATCH,DIRECT']").await;
        let mut client = anonymous(fixture.address, listener.local_addr().unwrap()).await;
        let (mut origin, _) = listener.accept().await.unwrap();
        exchange(&mut client, &mut origin, b"upload", b"reply").await;
        let previous = fixture.generations.pin().unwrap();
        let before = previous.snapshot().connections().snapshot();
        assert_eq!(before.connections.len(), 1);
        let id = before.connections[0].id.clone();

        let replacement = fixture.commit("rules: ['MATCH,REJECT']");
        let registry = replacement.snapshot().connections();
        let after = registry.snapshot();
        assert_eq!(after.connections.len(), 1);
        assert_eq!(after.connections[0].id, id);
        assert_eq!(after.connections[0].chains, ["DIRECT"]);
        assert_eq!((after.upload_total, after.download_total), (6, 5));
        assert!(registry.close(&id));
        closed(&mut client).await;
        closed(&mut origin).await;
        let deadline = Instant::now() + WAIT;
        while !registry.snapshot().connections.is_empty() {
            assert!(
                Instant::now() < deadline,
                "closed old generation tracker remained visible"
            );
            tokio::task::yield_now().await;
        }
        assert_eq!(registry.traffic_totals(), (6, 5));
        assert_eq!(previous.snapshot().connections().traffic_totals(), (6, 5));
        fixture.finish().await;
    })
    .await
    .expect("generation tracker cancellation deadline");
}

#[tokio::test]
async fn accepted_socket_without_a_protocol_byte_uses_new_authentication() {
    timeout(Duration::from_secs(10), async {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let fixture =
            Fixture::start("authentication: ['old-user:old-password']\nrules: ['MATCH,DIRECT']")
                .await;
        let mut client = TcpStream::connect(fixture.address).await.unwrap();
        let deadline = Instant::now() + WAIT;
        while fixture.budget.available_permits() != 3 {
            assert!(
                Instant::now() < deadline,
                "socket was not accepted before publication"
            );
            tokio::task::yield_now().await;
        }
        fixture.commit("authentication: ['new-user:new-password']\nrules: ['MATCH,DIRECT']");

        greeting(&mut client, 2).await;
        credentials(&mut client, b"new-user", b"new-password", true).await;
        request(&mut client, listener.local_addr().unwrap()).await;
        let (mut origin, _) = listener.accept().await.unwrap();
        exchange(&mut client, &mut origin, b"authorized", b"new-credentials").await;

        let mut rejected = TcpStream::connect(fixture.address).await.unwrap();
        greeting(&mut rejected, 2).await;
        credentials(&mut rejected, b"old-user", b"old-password", false).await;
        closed(&mut rejected).await;
        client.shutdown().await.unwrap();
        assert_eq!(origin.read(&mut [0; 1]).await.unwrap(), 0);
        origin.shutdown().await.unwrap();
        closed(&mut client).await;
        fixture.finish().await;
    })
    .await
    .expect("generation authentication capture deadline");
}

#[tokio::test]
async fn socks_route_is_acquired_after_a_handshake_that_spans_publication() {
    timeout(Duration::from_secs(10), async {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let fixture = Fixture::start("rules: ['MATCH,REJECT']").await;
        let mut client = TcpStream::connect(fixture.address).await.unwrap();
        greeting(&mut client, 0).await;
        fixture.commit("rules: ['MATCH,DIRECT']");
        request(&mut client, listener.local_addr().unwrap()).await;
        let (mut origin, _) = listener.accept().await.unwrap();
        exchange(&mut client, &mut origin, b"late-route", b"new-direct").await;
        client.shutdown().await.unwrap();
        assert_eq!(origin.read(&mut [0; 1]).await.unwrap(), 0);
        origin.shutdown().await.unwrap();
        closed(&mut client).await;
        fixture.finish().await;
    })
    .await
    .expect("generation route capture deadline");
}
