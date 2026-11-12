use super::*;

use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::Mutex;

use mihomo_config::{parse_config_str, Config};
use mihomo_core::RuntimeSnapshot;
use tokio::sync::{oneshot, Notify};
use tokio::time::{sleep, timeout};

const REQUEST: Duration = Duration::from_secs(4);
const TEST: Duration = Duration::from_secs(12);

struct Directory(PathBuf);
impl Directory {
    fn new() -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let path = std::env::temp_dir().join(format!(
            "mihomo-provider-runtime-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir(&path).unwrap();
        Self(path)
    }
}
impl Drop for Directory {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

async fn free_port() -> SocketAddr {
    TcpListener::bind("127.0.0.1:0")
        .await
        .unwrap()
        .local_addr()
        .unwrap()
}

fn config(mixed: SocketAddr, rules: &str, providers: &str) -> Config {
    let mut config = parse_config_str(&format!(
        "mixed-port: {}\nexternal-controller: '127.0.0.1:0'\nprofile: {{store-selected: false}}\nrules: {rules}", mixed.port()
    )).unwrap();
    config.rule_providers = serde_yaml::from_str(providers).unwrap();
    config
}

fn domain(name: &str) -> FlowMetadata {
    FlowMetadata::new(Network::Tcp, Destination::Domain(name.into()), 443)
}

fn literal(address: SocketAddr) -> FlowMetadata {
    FlowMetadata::new(Network::Tcp, Destination::Ip(address.ip()), address.port())
}

fn target(snapshot: &RuntimeSnapshot, flow: &FlowMetadata) -> String {
    snapshot
        .resolve_route(flow, None, None)
        .unwrap()
        .unwrap()
        .to_string()
}

async fn wait_target(snapshot: &RuntimeSnapshot, flow: &FlowMetadata, expected: &str) {
    timeout(REQUEST, async {
        for _ in 0..80 {
            if target(snapshot, flow) == expected {
                return;
            }
            sleep(Duration::from_millis(50)).await;
        }
        panic!("provider route did not reach {expected}");
    })
    .await
    .unwrap();
}

struct Running {
    mixed: SocketAddr,
    controller: SocketAddr,
    snapshot: Arc<RuntimeSnapshot>,
    stop: Option<oneshot::Sender<()>>,
    jobs: JoinSet<io::Result<()>>,
}
impl Running {
    fn start(server: ProxyServer) -> Self {
        let mixed = server.local_addrs().unwrap()[0];
        let controller = server.controller_addr().unwrap().unwrap();
        let snapshot = server.snapshot.clone();
        let (stop, stopped) = oneshot::channel();
        let mut jobs = JoinSet::new();
        jobs.spawn(server.serve(async move {
            let _ = stopped.await;
        }));
        Self {
            mixed,
            controller,
            snapshot,
            stop: Some(stop),
            jobs,
        }
    }
    async fn finish(mut self) {
        self.stop.take().unwrap().send(()).unwrap();
        timeout(Duration::from_secs(3), self.jobs.join_next())
            .await
            .unwrap()
            .unwrap()
            .unwrap()
            .unwrap();
        assert!(self.jobs.is_empty());
    }
}
impl Drop for Running {
    fn drop(&mut self) {
        if let Some(stop) = self.stop.take() {
            let _ = stop.send(());
        }
        // JoinSet owns and aborts the serving future on assertion failure.
    }
}

async fn read_head(socket: &mut TcpStream) -> io::Result<Vec<u8>> {
    let mut head = Vec::new();
    for _ in 0..8192 {
        let mut byte = [0];
        socket.read_exact(&mut byte).await?;
        head.push(byte[0]);
        if head.ends_with(b"\r\n\r\n") {
            return Ok(head);
        }
    }
    Err(io::Error::new(
        io::ErrorKind::InvalidData,
        "fixture header limit",
    ))
}

struct Reply {
    status: u16,
    body: Vec<u8>,
}
fn response(head: &[u8], mut body: Vec<u8>) -> io::Result<Reply> {
    let head = std::str::from_utf8(head).map_err(|_| io::ErrorKind::InvalidData)?;
    let status = head
        .lines()
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .and_then(|status| status.parse().ok())
        .ok_or(io::ErrorKind::InvalidData)?;
    if head
        .lines()
        .any(|line| line.eq_ignore_ascii_case("transfer-encoding: chunked"))
    {
        let mut decoded = Vec::new();
        let mut offset = 0usize;
        let mut complete = false;
        for _ in 0..1024 {
            let tail = body.get(offset..).ok_or(io::ErrorKind::InvalidData)?;
            let end = tail
                .windows(2)
                .position(|part| part == b"\r\n")
                .ok_or(io::ErrorKind::InvalidData)?;
            let length = std::str::from_utf8(&tail[..end])
                .ok()
                .and_then(|text| text.split(';').next())
                .and_then(|text| usize::from_str_radix(text, 16).ok())
                .ok_or(io::ErrorKind::InvalidData)?;
            offset = offset
                .checked_add(end + 2)
                .ok_or(io::ErrorKind::InvalidData)?;
            if length == 0 {
                body = decoded;
                complete = true;
                break;
            }
            let end = offset
                .checked_add(length)
                .ok_or(io::ErrorKind::InvalidData)?;
            decoded.extend_from_slice(body.get(offset..end).ok_or(io::ErrorKind::InvalidData)?);
            if body.get(end..end + 2) != Some(b"\r\n") {
                return Err(io::ErrorKind::InvalidData.into());
            }
            offset = end + 2;
        }
        if !complete {
            return Err(io::ErrorKind::InvalidData.into());
        }
    }
    Ok(Reply { status, body })
}

async fn api(address: SocketAddr, method: &str, path: &str) -> io::Result<Reply> {
    timeout(REQUEST, async {
        let mut socket = TcpStream::connect(address).await?;
        socket.write_all(format!("{method} {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").as_bytes()).await?;
        let head = read_head(&mut socket).await?;
        let mut body = Vec::new();
        socket.take(64 * 1024).read_to_end(&mut body).await?;
        response(&head, body)
    }).await.map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "fixture API timeout"))?
}

async fn inventory(running: &Running) -> serde_json::Value {
    let reply = api(running.controller, "GET", "/providers/rules")
        .await
        .unwrap();
    assert_eq!(reply.status, 200);
    serde_json::from_slice(&reply.body).unwrap()
}

#[derive(Clone)]
enum OriginReply {
    Body(u16, Arc<[u8]>),
    SlowBody,
}
struct Origin {
    address: SocketAddr,
    reply: Arc<Mutex<OriginReply>>,
    hits: Arc<AtomicUsize>,
    closed: Arc<AtomicUsize>,
    changed: Arc<Notify>,
    stop: Option<oneshot::Sender<()>>,
    jobs: JoinSet<()>,
}
impl Origin {
    async fn start(body: &[u8]) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let reply = Arc::new(Mutex::new(OriginReply::Body(200, Arc::from(body))));
        let hits = Arc::new(AtomicUsize::new(0));
        let closed = Arc::new(AtomicUsize::new(0));
        let changed = Arc::new(Notify::new());
        let (stop, stopped) = oneshot::channel();
        let mut jobs = JoinSet::new();
        let (mode, count, endings, notify) =
            (reply.clone(), hits.clone(), closed.clone(), changed.clone());
        jobs.spawn(async move {
            tokio::pin!(stopped);
            for _ in 0..128 {
                let (mut socket, _) = tokio::select! {
                    _ = &mut stopped => return,
                    accepted = listener.accept() => match accepted { Ok(value) => value, Err(_) => return },
                };
                let exchange = async {
                    if !matches!(timeout(REQUEST, read_head(&mut socket)).await, Ok(Ok(_))) { return; }
                    count.fetch_add(1, Ordering::SeqCst);
                    notify.notify_one();
                    let response = mode.lock().unwrap().clone();
                    match response {
                        OriginReply::Body(status, body) => {
                            let header = format!("HTTP/1.1 {status} Synthetic\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", body.len());
                            let _ = timeout(REQUEST, async { socket.write_all(header.as_bytes()).await?; socket.write_all(&body).await }).await;
                        }
                        OriginReply::SlowBody => {
                            if socket.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 1024\r\nConnection: close\r\n\r\n").await.is_err() {
                                endings.fetch_add(1, Ordering::SeqCst);
                                notify.notify_one();
                                return;
                            }
                            if matches!(timeout(REQUEST, socket.read(&mut [0])).await, Ok(Ok(0)) | Ok(Err(_))) {
                                endings.fetch_add(1, Ordering::SeqCst);
                                notify.notify_one();
                            }
                        }
                    }
                };
                tokio::select! { _ = &mut stopped => return, _ = exchange => {} }
            }
        });
        Self {
            address,
            reply,
            hits,
            closed,
            changed,
            stop: Some(stop),
            jobs,
        }
    }
    fn set(&self, status: u16, body: &[u8]) {
        *self.reply.lock().unwrap() = OriginReply::Body(status, Arc::from(body));
    }
    fn slow(&self) {
        *self.reply.lock().unwrap() = OriginReply::SlowBody;
    }
    fn count(&self) -> usize {
        self.hits.load(Ordering::SeqCst)
    }
    async fn wait_count(&self, expected: usize) {
        timeout(REQUEST, async {
            for _ in 0..128 {
                if self.count() >= expected {
                    return;
                }
                self.changed.notified().await;
            }
            panic!("fixture request budget exceeded");
        })
        .await
        .unwrap();
    }
    async fn wait_closed(&self) {
        timeout(REQUEST, async {
            for _ in 0..128 {
                if self.closed.load(Ordering::SeqCst) > 0 {
                    return;
                }
                self.changed.notified().await;
            }
            panic!("fixture close budget exceeded");
        })
        .await
        .unwrap();
    }
}
impl Drop for Origin {
    fn drop(&mut self) {
        if let Some(stop) = self.stop.take() {
            let _ = stop.send(());
        }
        self.jobs.abort_all();
    }
}

struct Echo {
    address: SocketAddr,
    hits: Arc<AtomicUsize>,
    jobs: JoinSet<()>,
}
impl Echo {
    async fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let hits = Arc::new(AtomicUsize::new(0));
        let count = hits.clone();
        let mut jobs = JoinSet::new();
        jobs.spawn(async move {
            for _ in 0..16 {
                let Ok(Ok((mut socket, _))) = timeout(REQUEST, listener.accept()).await else {
                    return;
                };
                count.fetch_add(1, Ordering::SeqCst);
                let _ = timeout(REQUEST, async {
                    let mut bytes = [0; 4];
                    socket.read_exact(&mut bytes).await?;
                    if bytes != *b"ping" {
                        return Err(io::ErrorKind::InvalidData.into());
                    }
                    socket.write_all(b"pong").await?;
                    socket.shutdown().await
                })
                .await;
            }
        });
        Self {
            address,
            hits,
            jobs,
        }
    }
}
impl Drop for Echo {
    fn drop(&mut self) {
        self.jobs.abort_all();
    }
}

async fn connect(running: &Running, address: SocketAddr, send: bool) -> Reply {
    timeout(REQUEST, async {
        let mut socket = TcpStream::connect(running.mixed).await.unwrap();
        socket
            .write_all(format!("CONNECT {address} HTTP/1.1\r\nHost: {address}\r\n\r\n").as_bytes())
            .await
            .unwrap();
        let head = read_head(&mut socket).await.unwrap();
        if send {
            socket.write_all(b"ping").await.unwrap();
        }
        let mut body = Vec::new();
        socket.take(1024).read_to_end(&mut body).await.unwrap();
        response(&head, body).unwrap()
    })
    .await
    .unwrap()
}

fn http_provider(origin: &Origin, interval: u64, fallback: &str) -> String {
    format!("p: {{type: http, behavior: domain, format: text, path: cache.rules, url: 'http://{}/rules?token=synthetic', interval: {interval}{fallback}}}", origin.address)
}

fn fixture_hex(hex: &str) -> Vec<u8> {
    let hex = hex.trim();
    assert_eq!(hex.len() % 2, 0);
    hex.as_bytes()
        .as_chunks::<2>().0.iter()
        .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
        .collect()
}

fn replace_source(path: &std::path::Path, bytes: &[u8]) {
    let temporary = path.with_extension("next");
    std::fs::write(&temporary, bytes).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&temporary, std::fs::Permissions::from_mode(0o444)).unwrap();
    }
    std::fs::rename(temporary, path).unwrap();
}

#[tokio::test]
async fn provider_validate_is_pure_with_missing_file_bad_cache_and_an_occupied_listener() {
    timeout(TEST, async {
        let directory = Directory::new();
        std::fs::write(directory.0.join("bad-cache"), b"invalid synthetic cached content").unwrap();
        let origin = Origin::start(b"unused.test\n").await;
        let occupied = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let providers = format!("file: {{type: file, behavior: domain, path: missing.yaml}}\nhttp: {{type: http, behavior: domain, path: bad-cache, url: 'http://{}/rules', interval: 0}}", origin.address);
        let config = config(occupied.local_addr().unwrap(), "['RULE-SET,file,REJECT', 'RULE-SET,http,REJECT', 'MATCH,DIRECT']", &providers);
        ProxyServer::validate(&config).unwrap();
        assert_eq!(origin.count(), 0);
        assert!(!directory.0.join("missing.yaml").exists());
        assert_eq!(std::fs::read(directory.0.join("bad-cache")).unwrap(), b"invalid synthetic cached content");
        assert_eq!(std::fs::read_dir(&directory.0).unwrap().count(), 1);
    }).await.unwrap();
}

#[tokio::test]
async fn mandatory_missing_file_and_invalid_http_content_fail_before_leaving_listeners() {
    timeout(TEST, async {
        let origin = Origin::start(b"private-sentinel/invalid\n").await;
        for providers in [
            "p: {type: file, behavior: domain, path: missing.yaml}".to_string(),
            format!("p: {{type: http, behavior: ipcidr, format: text, path: cache.rules, url: 'http://{}/private?token=private-sentinel', interval: 0}}", origin.address),
        ] {
            let directory = Directory::new();
            let mixed = free_port().await;
            let config = config(mixed, "['RULE-SET,p,REJECT', 'MATCH,DIRECT']", &providers);
            let error = ProxyServer::bind_in_dir(&config, &directory.0).await.err().expect("mandatory provider resource must reject startup");
            assert!(!format!("{error:#}").contains("private-sentinel"));
            let _released = TcpListener::bind(mixed).await.unwrap();
            assert!(!directory.0.join("cache.rules").exists());
        }
        let oversized = vec![b'x'; 4 * 1024 * 1024 + 1];
        origin.set(200, &oversized);
        let directory = Directory::new();
        let mixed = free_port().await;
        let config = config(mixed, "['RULE-SET,p,REJECT', 'MATCH,DIRECT']", &http_provider(&origin, 0, ""));
        assert!(ProxyServer::bind_in_dir(&config, &directory.0).await.is_err());
        let _released = TcpListener::bind(mixed).await.unwrap();
        assert!(!directory.0.join("cache.rules").exists());
        assert_eq!(origin.count(), 2);
    }).await.unwrap();
}

#[tokio::test]
async fn inline_file_yaml_text_mrs_and_http_sources_publish_real_inventory() {
    timeout(TEST, async {
        let directory = Directory::new();
        std::fs::write(directory.0.join("yaml.rules"), b"payload: ['yaml.test']\n").unwrap();
        std::fs::write(directory.0.join("text.rules"), b"192.0.2.0/24\n").unwrap();
        let mrs = fixture_hex(include_str!("../../mihomo-rule-provider/fixtures/domain.mrs.hex"));
        std::fs::write(directory.0.join("domain.mrs"), &mrs).unwrap();
        let origin = Origin::start(&mrs).await;
        let providers = format!("inline: {{type: inline, behavior: classical, payload: ['DST-PORT,8443']}}\nyaml: {{type: file, behavior: domain, path: yaml.rules}}\ntext: {{type: file, behavior: ipcidr, format: text, path: text.rules}}\nmrs: {{type: file, behavior: domain, format: mrs, path: domain.mrs}}\nhttp: {{type: http, behavior: domain, format: mrs, path: cache.rules, url: 'http://{}/rules', interval: 0}}", origin.address);
        let config = config(free_port().await, "['RULE-SET,inline,REJECT', 'RULE-SET,yaml,REJECT', 'RULE-SET,text,REJECT', 'RULE-SET,mrs,REJECT', 'RULE-SET,http,REJECT', 'MATCH,DIRECT']", &providers);
        let running = Running::start(ProxyServer::bind_in_dir(&config, &directory.0).await.unwrap());
        for host in ["yaml.test", "example.test", "www.only.test"] { assert_eq!(target(&running.snapshot, &domain(host)), "REJECT"); }
        assert_eq!(target(&running.snapshot, &literal("192.0.2.1:443".parse().unwrap())), "REJECT");
        assert_eq!(target(&running.snapshot, &literal("198.51.100.1:8443".parse().unwrap())), "REJECT");
        let view = inventory(&running).await;
        assert_eq!(view["providers"].as_object().unwrap().len(), 5);
        for (name, vehicle, format) in [("yaml", "File", "YamlRule"), ("text", "File", "TextRule"), ("mrs", "File", "MrsRule"), ("http", "HTTP", "MrsRule")] {
            let item = &view["providers"][name];
            assert_eq!(item["name"], name);
            assert_eq!(item["type"], "Rule");
            assert_eq!(item["vehicleType"], vehicle);
            assert_eq!(item["format"], format);
            assert!(item["ruleCount"].as_u64().unwrap() > 0);
            assert!(item["updatedAt"].as_str().unwrap().ends_with('Z'));
        }
        assert_eq!(view["providers"]["inline"]["vehicleType"], "Inline");
        assert_eq!(origin.count(), 1);
        assert_eq!(std::fs::read(directory.0.join("domain.mrs")).unwrap(), mrs);
        assert_eq!(std::fs::read(directory.0.join("cache.rules")).unwrap(), mrs);
        running.finish().await;
    }).await.unwrap();
}

#[tokio::test]
async fn valid_cache_with_interval_zero_is_used_without_contacting_origin() {
    timeout(TEST, async {
        let directory = Directory::new();
        std::fs::write(directory.0.join("cache.rules"), b"cached.test\n").unwrap();
        let origin = Origin::start(b"never-used.test\n").await;
        origin.slow();
        let config = config(
            free_port().await,
            "['RULE-SET,p,REJECT', 'MATCH,DIRECT']",
            &http_provider(&origin, 0, ""),
        );
        let running = Running::start(
            ProxyServer::bind_in_dir(&config, &directory.0)
                .await
                .unwrap(),
        );
        assert_eq!(target(&running.snapshot, &domain("cached.test")), "REJECT");
        assert_eq!(inventory(&running).await["providers"]["p"]["ruleCount"], 1);
        sleep(Duration::from_millis(1200)).await;
        assert_eq!(origin.count(), 0);
        assert_eq!(
            std::fs::read(directory.0.join("cache.rules")).unwrap(),
            b"cached.test\n"
        );
        running.finish().await;
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn file_and_http_failures_can_start_only_with_explicit_compiled_fallback() {
    timeout(TEST, async {
        let origin = Origin::start(b"unavailable").await;
        origin.set(503, b"unavailable");
        for providers in [
            "p: {type: file, behavior: domain, path: missing.rules, payload: ['fallback.test']}"
                .to_string(),
            http_provider(&origin, 0, ", payload: ['fallback.test']"),
        ] {
            let directory = Directory::new();
            let config = config(
                free_port().await,
                "['RULE-SET,p,REJECT', 'MATCH,DIRECT']",
                &providers,
            );
            let running = Running::start(
                ProxyServer::bind_in_dir(&config, &directory.0)
                    .await
                    .unwrap(),
            );
            assert_eq!(
                target(&running.snapshot, &domain("fallback.test")),
                "REJECT"
            );
            assert_eq!(inventory(&running).await["providers"]["p"]["ruleCount"], 1);
            assert!(!directory.0.join("cache.rules").exists());
            assert!(!directory.0.join("missing.rules").exists());
            running.finish().await;
        }
        assert_eq!(origin.count(), 1);
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn initial_http_bootstrap_loads_unready_rule_set_then_real_connect_uses_it() {
    timeout(TEST, async {
        let directory = Directory::new();
        let origin = Origin::start(b"127.0.0.0/8\n").await;
        let echo = Echo::start().await;
        let providers = format!("p: {{type: http, behavior: ipcidr, format: text, path: cache.rules, url: 'http://{}/rules', interval: 0}}", origin.address);
        let config = config(free_port().await, "['RULE-SET,p,REJECT', 'MATCH,DIRECT']", &providers);
        let running = Running::start(ProxyServer::bind_in_dir(&config, &directory.0).await.unwrap());
        assert_eq!(origin.count(), 1);
        assert_eq!(target(&running.snapshot, &literal(echo.address)), "REJECT");
        let reply = connect(&running, echo.address, false).await;
        assert_eq!(reply.status, 200);
        assert!(reply.body.is_empty());
        assert_eq!(echo.hits.load(Ordering::SeqCst), 0);
        running.finish().await;
    }).await.unwrap();
}

#[tokio::test]
async fn manual_http_refresh_updates_catalog_timestamp_and_cache_or_preserves_all_three() {
    timeout(TEST, async {
        let directory = Directory::new();
        let origin = Origin::start(b"old.test\n").await;
        let config = config(
            free_port().await,
            "['RULE-SET,p,REJECT', 'MATCH,DIRECT']",
            &http_provider(&origin, 0, ""),
        );
        let running = Running::start(
            ProxyServer::bind_in_dir(&config, &directory.0)
                .await
                .unwrap(),
        );
        let before = inventory(&running).await;
        origin.set(200, b"new.test\n");
        assert_eq!(
            api(running.controller, "PUT", "/providers/rules/p")
                .await
                .unwrap()
                .status,
            204
        );
        assert_eq!(target(&running.snapshot, &domain("old.test")), "DIRECT");
        assert_eq!(target(&running.snapshot, &domain("new.test")), "REJECT");
        let changed = inventory(&running).await;
        assert_ne!(
            changed["providers"]["p"]["updatedAt"],
            before["providers"]["p"]["updatedAt"]
        );
        assert_eq!(
            std::fs::read(directory.0.join("cache.rules")).unwrap(),
            b"new.test\n"
        );
        let old_pin = running
            .snapshot
            .rule_provider_reader()
            .pin_serving()
            .unwrap();
        origin.set(200, b"invalid/provider/pattern\n");
        assert_eq!(
            api(running.controller, "PUT", "/providers/rules/p")
                .await
                .unwrap()
                .status,
            503
        );
        assert!(Arc::ptr_eq(
            &old_pin,
            &running
                .snapshot
                .rule_provider_reader()
                .pin_serving()
                .unwrap()
        ));
        assert_eq!(
            inventory(&running).await["providers"]["p"]["updatedAt"],
            changed["providers"]["p"]["updatedAt"]
        );
        assert_eq!(
            std::fs::read(directory.0.join("cache.rules")).unwrap(),
            b"new.test\n"
        );
        assert_eq!(origin.count(), 3);
        running.finish().await;
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn file_polling_changes_real_connect_routes_and_bad_sources_are_never_rewritten() {
    timeout(TEST, async {
        let directory = Directory::new();
        let echo = Echo::start().await;
        let source = directory.0.join("file.rules");
        let initial = format!("DST-PORT,{}\n", echo.address.port());
        std::fs::write(&source, initial.as_bytes()).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&source, std::fs::Permissions::from_mode(0o444)).unwrap();
        }
        let metadata = std::fs::metadata(&source).unwrap();
        let config = config(
            free_port().await,
            "['RULE-SET,p,REJECT', 'MATCH,DIRECT']",
            "p: {type: file, behavior: classical, format: text, path: file.rules}",
        );
        let running = Running::start(
            ProxyServer::bind_in_dir(&config, &directory.0)
                .await
                .unwrap(),
        );
        assert_eq!(std::fs::read(&source).unwrap(), initial.as_bytes());
        assert_eq!(
            std::fs::metadata(&source).unwrap().modified().unwrap(),
            metadata.modified().unwrap()
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                std::fs::metadata(&source).unwrap().permissions().mode() & 0o777,
                0o444
            );
        }
        let rejected = connect(&running, echo.address, false).await;
        assert_eq!(rejected.status, 200);
        assert!(rejected.body.is_empty());
        assert_eq!(echo.hits.load(Ordering::SeqCst), 0);
        replace_source(&source, b"DST-PORT,1\n");
        wait_target(&running.snapshot, &literal(echo.address), "DIRECT").await;
        let connected = connect(&running, echo.address, true).await;
        assert_eq!(connected.status, 200);
        assert_eq!(connected.body, b"pong");
        assert_eq!(echo.hits.load(Ordering::SeqCst), 1);
        let before_bad = running
            .snapshot
            .rule_provider_reader()
            .pin_serving()
            .unwrap();
        replace_source(&source, b"DST-PORT,-1\n");
        assert_eq!(
            api(running.controller, "PUT", "/providers/rules/p")
                .await
                .unwrap()
                .status,
            503
        );
        sleep(Duration::from_millis(1200)).await;
        assert!(Arc::ptr_eq(
            &before_bad,
            &running
                .snapshot
                .rule_provider_reader()
                .pin_serving()
                .unwrap()
        ));
        assert_eq!(std::fs::read(&source).unwrap(), b"DST-PORT,-1\n");
        assert_eq!(std::fs::read_dir(&directory.0).unwrap().count(), 1);
        running.finish().await;
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn nonzero_http_interval_refreshes_and_shutdown_cancels_slow_download_without_publication() {
    timeout(TEST, async {
        let directory = Directory::new();
        let origin = Origin::start(b"initial.test\n").await;
        let config = config(
            free_port().await,
            "['RULE-SET,p,REJECT', 'MATCH,DIRECT']",
            &http_provider(&origin, 1, ""),
        );
        let running = Running::start(
            ProxyServer::bind_in_dir(&config, &directory.0)
                .await
                .unwrap(),
        );
        origin.set(200, b"periodic.test\n");
        wait_target(&running.snapshot, &domain("periodic.test"), "REJECT").await;
        assert!(origin.count() >= 2);
        let snapshot = running.snapshot.clone();
        let pin = snapshot.rule_provider_reader().pin_serving().unwrap();
        let cache = std::fs::read(directory.0.join("cache.rules")).unwrap();
        origin.slow();
        let next = origin.count() + 1;
        let controller = running.controller;
        let mut requests = JoinSet::new();
        requests.spawn(async move { api(controller, "PUT", "/providers/rules/p").await });
        origin.wait_count(next).await;
        running.finish().await;
        origin.wait_closed().await;
        let _closed_request = timeout(REQUEST, requests.join_next())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert!(Arc::ptr_eq(
            &pin,
            &snapshot.rule_provider_reader().pin_serving().unwrap()
        ));
        assert_eq!(
            std::fs::read(directory.0.join("cache.rules")).unwrap(),
            cache
        );
        assert_eq!(std::fs::read_dir(&directory.0).unwrap().count(), 1);
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn later_listener_failure_releases_mixed_and_does_not_start_provider_scheduler() {
    timeout(TEST, async {
        let directory = Directory::new();
        let origin = Origin::start(b"ready.test\n").await;
        let mixed = free_port().await;
        let occupied = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut config = config(
            mixed,
            "['RULE-SET,p,REJECT', 'MATCH,DIRECT']",
            &http_provider(&origin, 1, ""),
        );
        config.controller.address = Some(occupied.local_addr().unwrap());
        assert!(ProxyServer::bind_in_dir(&config, &directory.0)
            .await
            .is_err());
        let _released = TcpListener::bind(mixed).await.unwrap();
        assert_eq!(origin.count(), 1);
        sleep(Duration::from_millis(1200)).await;
        assert_eq!(origin.count(), 1);
        assert_eq!(
            std::fs::read(directory.0.join("cache.rules")).unwrap(),
            b"ready.test\n"
        );
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn effective_provider_content_replaces_obsolete_geoip_fallback_before_resource_preflight() {
    timeout(TEST, async {
        let origin = Origin::start(b"DOMAIN,fresh.test\n").await;
        for (kind, cached) in [("file", true), ("http", true), ("http", false)] {
            let directory = Directory::new();
            let path = directory.0.join("effective.rules");
            if cached { std::fs::write(&path, b"DOMAIN,fresh.test\n").unwrap(); }
            let fields = if kind == "http" { format!(", url: 'http://{}/rules', proxy: DIRECT", origin.address) } else { String::new() };
            let providers = format!("p: {{type: {kind}, behavior: classical, format: text, path: effective.rules, payload: ['GEOIP,zz']{fields}}}");
            let config = config(free_port().await, "['RULE-SET,p,REJECT', 'MATCH,DIRECT']", &providers);
            let before = origin.count();
            let server = ProxyServer::bind_in_dir(&config, &directory.0).await.unwrap();
            assert_eq!(target(&server.snapshot, &domain("fresh.test")), "REJECT");
            assert_eq!(origin.count(), before + usize::from(kind == "http" && !cached));
            assert!(!directory.0.join("geoip.metadb").exists());
            drop(server);
        }
        // When the download fails, the effective fallback really needs MMDB;
        // it must still prevent startup instead of silently becoming a miss.
        origin.set(503, b"unavailable");
        let directory = Directory::new();
        let providers = format!("p: {{type: http, behavior: classical, format: text, path: effective.rules, payload: ['GEOIP,zz'], url: 'http://{}/rules', proxy: DIRECT}}", origin.address);
        let config = config(free_port().await, "['RULE-SET,p,REJECT']", &providers);
        assert!(ProxyServer::bind_in_dir(&config, &directory.0).await.is_err());
    }).await.unwrap();
}

#[tokio::test]
async fn conditional_refresh_requires_the_cache_to_match_the_published_generation() {
    timeout(TEST, async {
        let directory = Directory::new();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let mut peers = JoinSet::new();
        peers.spawn(async move {
            for attempt in 0..3 {
                let (mut socket, _) = timeout(REQUEST, listener.accept()).await.unwrap().unwrap();
                let head = String::from_utf8(read_head(&mut socket).await.unwrap()).unwrap().to_ascii_lowercase();
                let response = if attempt == 0 {
                    assert!(!head.contains("if-none-match:"));
                    b"HTTP/1.1 200 OK\r\nContent-Length: 12\r\nETag: \"v1\"\r\nConnection: close\r\n\r\ncached.test\n".as_slice()
                } else {
                    assert!(head.contains("if-none-match: \"v1\""));
                    b"HTTP/1.1 304 Not Modified\r\nConnection: close\r\n\r\n".as_slice()
                };
                timeout(REQUEST, socket.write_all(response)).await.unwrap().unwrap();
            }
        });
        let providers = format!("p: {{type: http, behavior: domain, format: text, url: 'http://{address}/rules', path: cache.rules, interval: 0}}");
        let config = config(free_port().await, "['RULE-SET,p,REJECT', 'MATCH,DIRECT']", &providers);
        let running = Running::start(ProxyServer::bind_in_dir(&config, &directory.0).await.unwrap());
        let before = inventory(&running).await;
        assert_eq!(api(running.controller, "PUT", "/providers/rules/p").await.unwrap().status, 204);
        let refreshed = inventory(&running).await;
        assert_ne!(before["providers"]["p"]["updatedAt"], refreshed["providers"]["p"]["updatedAt"]);
        assert_eq!(std::fs::read(directory.0.join("cache.rules")).unwrap(), b"cached.test\n");
        let pin = running.snapshot.rule_provider_reader().pin_serving().unwrap();
        std::fs::write(directory.0.join("cache.rules"), b"tampered.test\n").unwrap();
        assert_eq!(api(running.controller, "PUT", "/providers/rules/p").await.unwrap().status, 503);
        assert!(Arc::ptr_eq(&pin, &running.snapshot.rule_provider_reader().pin_serving().unwrap()));
        assert_eq!(inventory(&running).await["providers"]["p"]["updatedAt"], refreshed["providers"]["p"]["updatedAt"]);
        assert_eq!(std::fs::read(directory.0.join("cache.rules")).unwrap(), b"tampered.test\n");
        assert_eq!(target(&running.snapshot, &domain("cached.test")), "REJECT");
        assert_eq!(target(&running.snapshot, &domain("tampered.test")), "DIRECT");
        running.finish().await;
        peers.join_next().await.unwrap().unwrap();
    }).await.unwrap();
}

#[cfg(unix)]
#[tokio::test]
async fn cache_cannot_replace_the_configured_log_through_a_runtime_directory_alias() {
    timeout(TEST, async {
        let directory = Directory::new();
        let aliases = Directory::new();
        let alias = aliases.0.join("run");
        std::os::unix::fs::symlink(&directory.0, &alias).unwrap();
        let origin = Origin::start(b"valid.test\n").await;
        let providers = format!("p: {{type: http, behavior: domain, format: text, path: private-core.log, url: 'http://{}/rules'}}", origin.address);
        let mut config = config(free_port().await, "['RULE-SET,p,REJECT']", &providers);
        config.log.log_file = Some("private-core.log".into());
        std::fs::write(directory.0.join("private-core.log"), b"private-log-sentinel\n").unwrap();
        assert!(ProxyServer::bind_in_dir(&config, &alias).await.is_err());
        assert_eq!(std::fs::read(directory.0.join("private-core.log")).unwrap(), b"private-log-sentinel\n");
        assert_eq!(origin.count(), 0);
    }).await.unwrap();
}

#[tokio::test]
async fn cold_provider_download_uses_saved_selector_before_committing_selection_storage() {
    timeout(TEST, async {
        let directory = Directory::new();
        let origin = Origin::start(b"saved-choice.test\n").await;
        let providers = format!("p: {{type: http, behavior: domain, format: text, path: cache.rules, proxy: download-choice, url: 'http://{}/rules'}}", origin.address);
        let mut config = config(free_port().await, "['RULE-SET,p,REJECT', 'MATCH,DIRECT']", &providers);
        config.proxy_groups = serde_yaml::from_str("- {name: download-choice, type: select, proxies: [REJECT, DIRECT]}").unwrap();
        config.profile.store_selected = true;
        let seed = RuntimeSnapshot::from_config(&config).unwrap();
        seed.initialize_selected(&directory.0).unwrap();
        seed.try_select_group("download-choice", "DIRECT").unwrap();
        seed.flush_selected().unwrap();
        let server = ProxyServer::bind_in_dir(&config, &directory.0).await.unwrap();
        assert_eq!(target(&server.snapshot, &domain("saved-choice.test")), "REJECT");
        assert_eq!(origin.count(), 1);
        drop(server);
        let before = std::fs::read(directory.0.join("selected-cache")).unwrap();
        let occupied = TcpListener::bind("127.0.0.1:0").await.unwrap();
        config.controller.address = Some(occupied.local_addr().unwrap());
        assert!(ProxyServer::bind_in_dir(&config, &directory.0).await.is_err());
        assert_eq!(std::fs::read(directory.0.join("selected-cache")).unwrap(), before);
        assert_eq!(origin.count(), 1, "warm cache must not require another download");
    }).await.unwrap();
}
