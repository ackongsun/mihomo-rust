//! Real controller transport errors must cancel probes while legal FIN survives.
use super::*;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::oneshot;
use tokio::task::JoinHandle;
use tokio::time::timeout;

const WAIT: Duration = Duration::from_secs(3);
const SECRET: &str = "owned-controller-error-secret";

async fn bounded<T>(future: impl Future<Output = T>) -> T {
    timeout(WAIT, future)
        .await
        .expect("owned controller error fixture must finish within three seconds")
}

struct Fixture {
    address: SocketAddr,
    snapshot: Arc<RuntimeSnapshot>,
    health: Arc<crate::health::HealthState>,
    network: Arc<Budget>,
    output: Arc<Semaphore>,
    stop: Option<oneshot::Sender<()>>,
    owner: Option<JoinHandle<io::Result<()>>>,
}

impl Fixture {
    async fn new() -> Self {
        let config = mihomo_config::parse_config_str(&format!(
            "secret: {SECRET}\nprofile: {{store-selected: false, store-fake-ip: false}}\nruntime: {{health-check-concurrency: 8}}\nrules: ['MATCH,REJECT']"
        ))
        .unwrap();
        let snapshot = Arc::new(RuntimeSnapshot::from_config(&config).unwrap());
        snapshot.initialize_resolver().unwrap();
        let server = ApiServer::bind(
            "127.0.0.1:0".parse().unwrap(),
            snapshot.clone(),
            &config,
            PreparedUi::disabled(),
        )
        .unwrap();
        let address = server.local_addr().unwrap();
        let health = server.state.request_state().unwrap().health;
        let network = snapshot.health_probe_budget();
        let output = server.state.output_budget();
        let (stop, stopped) = oneshot::channel();
        let owner = tokio::spawn(server.serve(async {
            let _ = stopped.await;
        }));
        Self {
            address,
            snapshot,
            health,
            network,
            output,
            stop: Some(stop),
            owner: Some(owner),
        }
    }

    async fn request(&self, origin: &TcpListener, identity: &str) -> TcpStream {
        let query = form_urlencoded::Serializer::new(String::new())
            .append_pair(
                "url",
                &format!(
                    "http://{}/controller-{identity}",
                    origin.local_addr().unwrap()
                ),
            )
            .append_pair("timeout", "5000")
            .finish();
        let mut client = bounded(TcpStream::connect(self.address)).await.unwrap();
        bounded(client.write_all(format!(
            "GET /proxies/DIRECT/delay?{query} HTTP/1.1\r\nHost: owned.test\r\nAuthorization: Bearer {SECRET}\r\nConnection: close\r\n\r\n"
        ).as_bytes())).await.unwrap();
        client
    }

    fn assert_probe_held(&self) {
        assert_eq!(self.network.in_use(), 1);
        assert_eq!(self.network.available_permits(), 7);
        assert_eq!(
            self.output.available_permits(),
            crate::OUTPUT_BUDGET - crate::health::PROXY_DELAY_RESPONSE_LIMIT
        );
    }

    async fn restored(&self) {
        bounded(async {
            loop {
                if self.network.in_use() == 0
                    && self.network.available_permits() == 8
                    && self.output.available_permits() == crate::OUTPUT_BUDGET
                {
                    break;
                }
                tokio::task::yield_now().await;
            }
        })
        .await;
    }

    async fn finish(mut self) {
        self.stop.take().unwrap().send(()).unwrap();
        bounded(self.owner.as_mut().unwrap())
            .await
            .unwrap()
            .unwrap();
        drop(self.owner.take());
        self.restored().await;
        self.snapshot.shutdown_resolver().await;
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

async fn head(origin: &TcpListener, identity: &str) -> TcpStream {
    bounded(async {
        let (mut socket, peer) = origin.accept().await.unwrap();
        assert!(peer.ip().is_loopback());
        let mut bytes = Vec::new();
        while !bytes.ends_with(b"\r\n\r\n") {
            assert!(bytes.len() < 8192);
            bytes.push(socket.read_u8().await.unwrap());
        }
        assert!(bytes.starts_with(format!("HEAD /controller-{identity} HTTP/1.1\r\n").as_bytes()));
        socket
    })
    .await
}

async fn delay_response(client: &mut TcpStream) {
    let mut wire = Vec::new();
    bounded(client.take(8193).read_to_end(&mut wire))
        .await
        .unwrap();
    assert!(wire.len() <= 8192);
    let mut headers = [httparse::EMPTY_HEADER; 64];
    let mut response = httparse::Response::new(&mut headers);
    let httparse::Status::Complete(offset) = response.parse(&wire).unwrap() else {
        panic!("controller closed before a complete HTTP response");
    };
    assert_eq!(response.code, Some(200));
    let length = response
        .headers
        .iter()
        .find(|header| header.name.eq_ignore_ascii_case("content-length"))
        .map(|header| {
            std::str::from_utf8(header.value)
                .unwrap()
                .parse::<usize>()
                .unwrap()
        })
        .expect("finite delay response must have its exact content length");
    assert_eq!(wire.len() - offset, length);
    let body: serde_json::Value = serde_json::from_slice(&wire[offset..]).unwrap();
    assert!(body["delay"].as_u64().is_some_and(|delay| delay > 0));
}

#[tokio::test]
async fn controller_client_rst_cancels_a_running_probe_and_restores_real_request_capacity() {
    let fixture = Fixture::new().await;
    let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let client = fixture.request(&origin, "abandoned").await;
    let mut abandoned = head(&origin, "abandoned").await;
    fixture.assert_probe_held();
    client.set_zero_linger().unwrap();
    assert_eq!(client.linger().unwrap(), Some(Duration::ZERO));
    drop(client);
    // Both the upstream EOF and budget recovery share this real three-second
    // window, shorter than the request's five-second network timeout.
    bounded(async {
        assert_eq!(abandoned.read(&mut [0; 1]).await.unwrap(), 0);
        fixture.restored().await;
    })
    .await;
    let mut view = serde_json::json!({});
    fixture.health.overlay_proxy("DIRECT", &mut view);
    assert_eq!(view["history"], serde_json::json!([]));
    let mut replacement = fixture.request(&origin, "replacement").await;
    let mut backend = head(&origin, "replacement").await;
    fixture.assert_probe_held();
    tokio::time::sleep(Duration::from_millis(5)).await;
    bounded(backend.write_all(b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n"))
        .await
        .unwrap();
    delay_response(&mut replacement).await;
    fixture.restored().await;
    fixture.finish().await;
}

#[tokio::test]
async fn controller_legal_fin_keeps_a_running_probe_until_its_real_json_response() {
    let fixture = Fixture::new().await;
    let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mut client = fixture.request(&origin, "legal-fin").await;
    let mut backend = head(&origin, "legal-fin").await;
    fixture.assert_probe_held();
    bounded(client.shutdown()).await.unwrap();
    assert!(
        timeout(Duration::from_millis(30), backend.read(&mut [0; 1]))
            .await
            .is_err()
    );
    fixture.assert_probe_held();
    bounded(backend.write_all(b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n"))
        .await
        .unwrap();
    delay_response(&mut client).await;
    fixture.restored().await;
    let mut view = serde_json::json!({});
    fixture.health.overlay_proxy("DIRECT", &mut view);
    assert_eq!(view["history"].as_array().unwrap().len(), 1);
    assert_eq!(view["alive"], true);
    fixture.finish().await;
}
