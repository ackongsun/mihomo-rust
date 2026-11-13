use super::*;
use mihomo_config::parse_config_str;
use mihomo_core::{RoutingMode, RuntimeGenerations};
use serde_json::Value;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;
use tokio::sync::{mpsc, oneshot};
use tokio::time::timeout;

const WAIT: Duration = Duration::from_secs(5);
const SECRET: &str = "startup-synthetic-secret";

fn config(replacement: bool) -> Config {
    parse_config_str(if replacement {
        "secret: replacement-synthetic-secret\nexternal-controller: 127.0.0.1:9876\nexternal-controller-cors: {allow-origins: ['https://new.synthetic.test']}\nprofile: {store-selected: false}\nmixed-port: 17890\nmode: direct\nlog: {log-level: debug}\nruntime: {tcp-max-connections: 129, health-check-concurrency: 2}\nproxy-groups: [{name: chosen, type: select, proxies: [REJECT]}, {name: added, type: select, proxies: [DIRECT, REJECT]}]\nrules: ['MATCH,REJECT']"
    } else {
        "secret: startup-synthetic-secret\nexternal-controller: 127.0.0.1:0\nexternal-controller-cors: {allow-origins: ['https://old.synthetic.test']}\nprofile: {store-selected: false}\nmixed-port: 7890\nmode: rule\nlog: {log-level: warning}\nruntime: {tcp-max-connections: 128, health-check-concurrency: 2}\nproxy-groups: [{name: chosen, type: select, proxies: [DIRECT, REJECT]}]\nrules: ['MATCH,DIRECT']"
    }).unwrap()
}

struct Fixture {
    address: SocketAddr,
    stop: oneshot::Sender<()>,
    budget: Arc<Semaphore>,
    jobs: JoinSet<io::Result<()>>,
}
impl Fixture {
    async fn new(generations: RuntimeGenerations, config: &Config) -> Self {
        let server = ApiServer::bind_with_generations(
            "127.0.0.1:0".parse().unwrap(),
            generations,
            config,
            PreparedUi::disabled(),
        )
        .unwrap();
        let address = server.local_addr().unwrap();
        let budget = server.state.output_budget();
        let (stop, stopped) = oneshot::channel();
        let mut jobs = JoinSet::new();
        jobs.spawn(server.serve(async {
            let _ = stopped.await;
        }));
        Self {
            address,
            stop,
            budget,
            jobs,
        }
    }
    async fn finish(mut self) {
        self.stop.send(()).unwrap();
        timeout(WAIT, self.jobs.join_next())
            .await
            .unwrap()
            .unwrap()
            .unwrap()
            .unwrap();
        assert_eq!(self.budget.available_permits(), crate::OUTPUT_BUDGET);
    }
}

struct Client(BufReader<TcpStream>);
struct Reply {
    status: u16,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}
impl Reply {
    fn json(&self) -> Value {
        serde_json::from_slice(&self.body).unwrap()
    }
}
impl Client {
    async fn connect(address: SocketAddr) -> Self {
        Self(BufReader::new(
            timeout(WAIT, TcpStream::connect(address))
                .await
                .unwrap()
                .unwrap(),
        ))
    }
    async fn request(&mut self, method: &str, path: &str, body: &str, secret: &str) -> Reply {
        timeout(WAIT, async {
            self.0.get_mut().write_all(format!(
                "{method} {path} HTTP/1.1\r\nHost: synthetic.test\r\nAuthorization: Bearer {secret}\r\nOrigin: https://old.synthetic.test\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: keep-alive\r\n\r\n{body}", body.len()
            ).as_bytes()).await.unwrap();
            let mut line = String::new();
            self.0.read_line(&mut line).await.unwrap();
            let status = line.split_whitespace().nth(1).unwrap().parse().unwrap();
            let mut headers = Vec::new();
            let mut length = 0;
            loop {
                line.clear();
                assert!(self.0.read_line(&mut line).await.unwrap() > 0);
                if line == "\r\n" { break; }
                let (key, value) = line.split_once(':').unwrap();
                if key.eq_ignore_ascii_case("content-length") { length = value.trim().parse().unwrap(); }
                assert!(!key.eq_ignore_ascii_case("transfer-encoding"), "finite test response must have a known length");
                headers.push((key.to_ascii_lowercase(), value.trim().to_owned()));
            }
            let mut body = vec![0; length];
            self.0.read_exact(&mut body).await.unwrap();
            Reply { status, headers, body }
        }).await.unwrap()
    }
}

#[tokio::test]
async fn keepalive_requests_pin_new_generation_views_and_mutations_without_changing_old_graph() {
    let original = config(false);
    let generations = RuntimeGenerations::from_config(&original).unwrap();
    let old = generations.pin().unwrap();
    let fixture = Fixture::new(generations.clone(), &original).await;
    let mut client = Client::connect(fixture.address).await;
    let before = client.request("GET", "/configs", "", SECRET).await;
    assert_eq!(before.status, 200);
    assert_eq!(before.json()["mixed-port"], 7890);
    assert_eq!(before.json()["log-level"], "warning");
    let candidate = generations.compile_candidate(&config(true)).unwrap();
    drop(generations.try_commit(&old, candidate.clone()).unwrap());
    let after = client.request("GET", "/configs", "", SECRET).await;
    assert_eq!(after.status, 200);
    assert_eq!(after.json()["mixed-port"], 17890);
    assert_eq!(after.json()["mode"], "direct");
    assert_eq!(after.json()["log-level"], "debug");
    assert_eq!(after.json()["runtime"]["tcp-max-connections"], 129);
    let proxies = client.request("GET", "/proxies", "", SECRET).await.json();
    assert_eq!(proxies["proxies"]["chosen"]["now"], "REJECT");
    assert!(proxies["proxies"].get("added").is_some());
    assert_eq!(
        client.request("GET", "/rules", "", SECRET).await.json()["rules"][0]["proxy"],
        "REJECT"
    );
    assert_eq!(
        client
            .request("PUT", "/proxies/added", "{\"name\":\"REJECT\"}", SECRET)
            .await
            .status,
        204
    );
    assert_eq!(
        candidate.snapshot().proxy_info("added").unwrap().now,
        Some("REJECT")
    );
    assert!(old.snapshot().proxy_info("added").is_none());
    assert_eq!(
        old.snapshot().proxy_info("chosen").unwrap().now,
        Some("DIRECT")
    );
    assert_eq!(
        client
            .request("PATCH", "/configs", "{\"mode\":\"global\"}", SECRET)
            .await
            .status,
        204
    );
    assert_eq!(candidate.snapshot().mode(), RoutingMode::Global);
    assert_eq!(old.snapshot().mode(), RoutingMode::Rule);
    assert_eq!(
        client
            .request("PUT", "/configs", "{\"payload\":\"mode: rule\"}", SECRET)
            .await
            .status,
        501
    );
    fixture.finish().await;
}

#[tokio::test]
async fn controller_secret_and_cors_stay_static_after_generation_publication() {
    let original = config(false);
    let generations = RuntimeGenerations::from_config(&original).unwrap();
    let fixture = Fixture::new(generations.clone(), &original).await;
    let old = generations.pin().unwrap();
    let candidate = generations.compile_candidate(&config(true)).unwrap();
    drop(generations.try_commit(&old, candidate).unwrap());
    let mut client = Client::connect(fixture.address).await;
    let reply = client.request("GET", "/configs", "", SECRET).await;
    assert_eq!(reply.status, 200);
    assert!(reply
        .headers
        .iter()
        .any(|(key, value)| key == "access-control-allow-origin"
            && value == "https://old.synthetic.test"));
    let mut wrong = Client::connect(fixture.address).await;
    assert_eq!(
        wrong
            .request("GET", "/configs", "", "replacement-synthetic-secret")
            .await
            .status,
        401
    );
    fixture.finish().await;
}

#[tokio::test]
async fn idle_listener_keepalive_and_health_cache_do_not_retain_retired_snapshots() {
    let original = config(false);
    let generations = RuntimeGenerations::from_config(&original).unwrap();
    let old = generations.pin().unwrap();
    let weak = Arc::downgrade(old.snapshot());
    let fixture = Fixture::new(generations.clone(), &original).await;
    let mut client = Client::connect(fixture.address).await;
    assert_eq!(
        client.request("GET", "/proxies", "", SECRET).await.status,
        200
    );
    let candidate = generations.compile_candidate(&config(true)).unwrap();
    drop(generations.try_commit(&old, candidate).unwrap());
    drop(old);
    timeout(WAIT, async {
        while weak.upgrade().is_some() {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    assert_eq!(
        client
            .request("GET", "/proxies/added", "", SECRET)
            .await
            .status,
        200
    );
    fixture.finish().await;
}

#[tokio::test]
async fn in_flight_health_keeps_old_graph_but_new_requests_use_new_graph_and_history() {
    let original = config(false);
    let generations = RuntimeGenerations::from_config(&original).unwrap();
    let old = generations.pin().unwrap();
    let weak = Arc::downgrade(old.snapshot());
    let fixture = Fixture::new(generations.clone(), &original).await;
    let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = origin.local_addr().unwrap();
    let (entered, inside) = oneshot::channel();
    let (release, released) = oneshot::channel();
    let mut jobs = JoinSet::new();
    jobs.spawn(async move {
        let (mut socket, _) = origin.accept().await.unwrap();
        let mut head = Vec::new();
        while !head.ends_with(b"\r\n\r\n") {
            head.push(socket.read_u8().await.unwrap());
        }
        assert!(head.starts_with(b"HEAD /generation HTTP/1.1\r\n"));
        entered.send(()).unwrap();
        released.await.unwrap();
        tokio::time::sleep(Duration::from_millis(5)).await;
        socket
            .write_all(b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
    });
    let query = form_urlencoded::Serializer::new(String::new())
        .append_pair("url", &format!("http://{address}/generation"))
        .append_pair("timeout", "4000")
        .finish();
    let path = format!("/proxies/chosen/delay?{query}");
    let mut old_client = Client::connect(fixture.address).await;
    let old_path = path.clone();
    jobs.spawn(async move {
        assert_eq!(
            old_client
                .request("GET", &old_path, "", SECRET)
                .await
                .status,
            200
        );
    });
    timeout(WAIT, inside).await.unwrap().unwrap();
    let candidate = generations.compile_candidate(&config(true)).unwrap();
    drop(generations.try_commit(&old, candidate).unwrap());
    drop(old);
    assert!(weak.upgrade().is_some());
    let mut next_client = Client::connect(fixture.address).await;
    assert_eq!(
        next_client.request("GET", &path, "", SECRET).await.status,
        503
    );
    release.send(()).unwrap();
    while let Some(result) = timeout(WAIT, jobs.join_next()).await.unwrap() {
        result.unwrap();
    }
    let view = next_client
        .request("GET", "/proxies/chosen", "", SECRET)
        .await
        .json();
    assert_eq!(view["history"].as_array().unwrap().len(), 1);
    assert_eq!(view["history"][0]["delay"], 0);
    timeout(WAIT, async {
        while weak.upgrade().is_some() {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    fixture.finish().await;
}

#[tokio::test]
async fn provider_updates_are_dispatched_to_the_request_generation() {
    let original = parse_config_str("secret: startup-synthetic-secret\nprofile: {store-selected: false}\nrule-providers: {p: {type: inline, behavior: domain, payload: []}}\nrules: ['RULE-SET,p,REJECT', 'MATCH,DIRECT']").unwrap();
    let next = parse_config_str("secret: startup-synthetic-secret\nprofile: {store-selected: false}\nrule-providers: {p: {type: inline, behavior: domain, payload: []}, q: {type: inline, behavior: domain, payload: []}}\nrules: ['RULE-SET,q,REJECT', 'MATCH,DIRECT']").unwrap();
    let generations = RuntimeGenerations::from_config(&original).unwrap();
    let old = generations.pin().unwrap();
    let (old_sender, mut old_updates) = mpsc::channel(1);
    old.snapshot()
        .install_rule_provider_updates(old_sender)
        .unwrap();
    let candidate = generations.compile_candidate(&next).unwrap();
    let (new_sender, mut new_updates) = mpsc::channel(1);
    candidate
        .snapshot()
        .install_rule_provider_updates(new_sender)
        .unwrap();
    let fixture = Fixture::new(generations.clone(), &original).await;
    let mut jobs = JoinSet::new();
    let mut old_client = Client::connect(fixture.address).await;
    jobs.spawn(async move {
        assert_eq!(
            old_client
                .request("PUT", "/providers/rules/p", "", SECRET)
                .await
                .status,
            204
        );
    });
    let old_update = timeout(WAIT, old_updates.recv()).await.unwrap().unwrap();
    drop(generations.try_commit(&old, candidate).unwrap());
    let mut new_client = Client::connect(fixture.address).await;
    assert!(new_client
        .request("GET", "/providers/rules", "", SECRET)
        .await
        .json()["providers"]
        .get("q")
        .is_some());
    jobs.spawn(async move {
        assert_eq!(
            new_client
                .request("PUT", "/providers/rules/q", "", SECRET)
                .await
                .status,
            204
        );
    });
    let new_update = timeout(WAIT, new_updates.recv()).await.unwrap().unwrap();
    assert_eq!(old_update.index, 0);
    assert_eq!(new_update.index, 1);
    assert!(old_updates.try_recv().is_err());
    old_update.response.send(Ok(())).unwrap();
    new_update.response.send(Ok(())).unwrap();
    while let Some(result) = timeout(WAIT, jobs.join_next()).await.unwrap() {
        result.unwrap();
    }
    fixture.finish().await;
}

#[tokio::test]
async fn request_states_share_process_capacity_and_sampling_with_a_bounded_weak_health_cache() {
    let original = config(false);
    let generations = RuntimeGenerations::from_config(&original).unwrap();
    let source =
        ApiSource::with_generations(generations.clone(), &original, PreparedUi::disabled())
            .unwrap();
    let first = source.request_state().unwrap();
    let second = source.request_state().unwrap();
    assert!(Arc::ptr_eq(&first.output_budget, &second.output_budget));
    assert!(Arc::ptr_eq(&first.statistics, &second.statistics));
    let permit = first
        .output_budget
        .clone()
        .try_acquire_many_owned(123)
        .unwrap();
    assert_eq!(
        second.output_budget.available_permits(),
        crate::OUTPUT_BUDGET - 123
    );
    let mut leases = vec![first, second];
    for _ in 0..4 {
        let old = generations.pin().unwrap();
        let candidate = generations.compile_candidate(&config(true)).unwrap();
        drop(generations.try_commit(&old, candidate).unwrap());
        let state = source.request_state().unwrap();
        assert!(Arc::ptr_eq(&leases[0].output_budget, &state.output_budget));
        assert!(Arc::ptr_eq(&leases[0].statistics, &state.statistics));
        assert_eq!(
            state.output_budget.available_permits(),
            crate::OUTPUT_BUDGET - 123
        );
        leases.push(state);
    }
    let ApiSource::Generations(shared) = &source else {
        panic!("dynamic fixture");
    };
    assert_eq!(
        shared.health.lock().unwrap().len(),
        crate::HEALTH_GENERATIONS
    );
    drop(leases);
    drop(permit);
    let current = source.request_state().unwrap();
    assert_eq!(shared.health.lock().unwrap().len(), 1);
    assert_eq!(
        current.output_budget.available_permits(),
        crate::OUTPUT_BUDGET
    );
}

#[tokio::test]
async fn a_live_traffic_subscription_retains_shared_statistics_without_retaining_its_generation() {
    let original = config(false);
    let generations = RuntimeGenerations::from_config(&original).unwrap();
    let old = generations.pin().unwrap();
    let weak = Arc::downgrade(old.snapshot());
    let fixture = Fixture::new(generations.clone(), &original).await;
    let mut stream = BufReader::new(TcpStream::connect(fixture.address).await.unwrap());
    stream.get_mut().write_all(format!("GET /traffic HTTP/1.1\r\nHost: synthetic.test\r\nAuthorization: Bearer {SECRET}\r\n\r\n").as_bytes()).await.unwrap();
    let mut line = String::new();
    timeout(WAIT, stream.read_line(&mut line))
        .await
        .unwrap()
        .unwrap();
    assert!(line.starts_with("HTTP/1.1 200 "));
    loop {
        line.clear();
        assert!(
            timeout(WAIT, stream.read_line(&mut line))
                .await
                .unwrap()
                .unwrap()
                > 0
        );
        if line == "\r\n" {
            break;
        }
    }
    let before = fixture.budget.available_permits();
    assert_eq!(
        before,
        crate::OUTPUT_BUDGET - crate::streaming::SMALL_RESERVATION
    );
    let candidate = generations.compile_candidate(&config(true)).unwrap();
    drop(generations.try_commit(&old, candidate).unwrap());
    drop(old);
    timeout(WAIT, async {
        while weak.upgrade().is_some() {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    line.clear();
    timeout(WAIT, stream.read_line(&mut line))
        .await
        .unwrap()
        .unwrap();
    let length = usize::from_str_radix(line.trim(), 16).unwrap();
    assert!(length > 0 && length <= 1024);
    let mut frame = vec![0; length + 2];
    timeout(WAIT, stream.read_exact(&mut frame))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&frame[length..], b"\r\n");
    assert!(serde_json::from_slice::<Value>(&frame[..length])
        .unwrap()
        .get("upTotal")
        .is_some());
    assert_eq!(fixture.budget.available_permits(), before);
    fixture.finish().await;
}
