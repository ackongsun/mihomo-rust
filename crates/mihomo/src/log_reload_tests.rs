//! File log filter changes share the supervised configuration transaction.

use std::{fs, io, net::SocketAddr, path::PathBuf, sync::Arc, time::Duration};

use mihomo_common::{Destination, FlowMetadata, Network};
use mihomo_config::{parse_config_str, Config};
use mihomo_core::{RoutingMode, RuntimeGenerations, RuntimeSnapshot};
use serde_json::{json, Value};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::{oneshot, watch},
    task::JoinSet,
};

use crate::{
    generation_resources::GenerationResources,
    logging::{self, Control},
    reload::{channel, Supervisor, SupervisorExit},
    ProxyServer, ReloadError, ReloadHandle,
};

const WAIT: Duration = Duration::from_secs(10);
const PROVIDER: &str =
    "rule-providers: {p: {type: inline, behavior: domain, payload: [old.synthetic.test]}}";

async fn bounded<T>(future: impl std::future::Future<Output = T>) -> T {
    tokio::time::timeout(WAIT, future)
        .await
        .expect("local log reload fixture deadline")
}
struct Directory(PathBuf);
impl Directory {
    fn new() -> Self {
        Self(nix::unistd::mkdtemp(&std::env::temp_dir().join("mihomo-log-reload-XXXXXX")).unwrap())
    }
}
impl Drop for Directory {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}
fn yaml(mode: &str, route: &str, level: Option<&str>, provider: &str) -> String {
    let log = level
        .map(|level| format!("log: {{log-level: {level}}}\n"))
        .unwrap_or_default();
    format!("mode: {mode}\nprofile: {{store-selected: false, store-fake-ip: false}}\n{log}{provider}\nrules: ['MATCH,{route}']\n")
}
fn config(mode: &str, route: &str, level: Option<&str>) -> Config {
    parse_config_str(&yaml(mode, route, level, PROVIDER)).unwrap()
}
fn route(snapshot: &RuntimeSnapshot) -> Option<&str> {
    let flow = FlowMetadata::new(
        Network::Tcp,
        Destination::Domain("route.synthetic.test".into()),
        443,
    );
    snapshot.resolve_route(&flow, None, None).unwrap()
}

struct Fixture {
    directory: Directory,
    generations: RuntimeGenerations,
    handle: ReloadHandle,
    stop: watch::Sender<bool>,
    _stopped: watch::Receiver<bool>,
    jobs: JoinSet<SupervisorExit>,
}
impl Fixture {
    async fn new(control: Option<Control>, initial: Config) -> Self {
        let directory = Directory::new();
        let generations = RuntimeGenerations::from_config(&initial).unwrap();
        let generation = generations.pin().unwrap();
        let resources = GenerationResources::prepare(
            &initial,
            &directory.0,
            generation.snapshot().clone(),
            None,
        )
        .await
        .unwrap();
        resources.initialize_selected(&directory.0).unwrap();
        let current = resources.start(None).await.unwrap();
        drop(generation);
        let (handle, requests) = channel();
        let (stop, stopped) = watch::channel(false);
        let supervisor =
            Supervisor::new(current, generations.clone(), initial, directory.0.clone());
        let supervisor = match control {
            Some(control) => supervisor.with_logging(control),
            None => supervisor,
        };
        let mut jobs = JoinSet::new();
        jobs.spawn(supervisor.run(requests, stop.clone()));
        Self {
            directory,
            generations,
            handle,
            stop,
            _stopped: stopped,
            jobs,
        }
    }
    async fn finish(mut self) {
        self.stop.send(true).unwrap();
        bounded(self.jobs.join_next())
            .await
            .unwrap()
            .unwrap()
            .finish()
            .await
            .unwrap();
    }
}

async fn api(address: SocketAddr, method: &str, path: &str, body: Value) -> (u16, Value) {
    bounded(async {
        let body = body.to_string();
        let mut socket = TcpStream::connect(address).await.unwrap();
        socket.write_all(format!("{method} {path} HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len()).as_bytes()).await.unwrap();
        let mut bytes = Vec::new();
        socket.take(262_145).read_to_end(&mut bytes).await.unwrap();
        assert!(bytes.len() <= 262_144);
        let end = bytes.windows(4).position(|part| part == b"\r\n\r\n").unwrap() + 4;
        let status = std::str::from_utf8(&bytes[..end]).unwrap().split_whitespace().nth(1).unwrap().parse().unwrap();
        let body = if bytes.len() == end { Value::Null } else { serde_json::from_slice(&bytes[end..]).unwrap() };
        (status, body)
    }).await
}
async fn tunnel(proxy: SocketAddr, destination: SocketAddr) -> TcpStream {
    bounded(async {
        let mut client = TcpStream::connect(proxy).await.unwrap();
        client.write_all(&[5, 1, 0]).await.unwrap();
        let mut greeting = [0; 2];
        client.read_exact(&mut greeting).await.unwrap();
        assert_eq!(greeting, [5, 0]);
        let std::net::IpAddr::V4(ip) = destination.ip() else {
            panic!("IPv4 fixture required")
        };
        let mut request = vec![5, 1, 0, 1];
        request.extend_from_slice(&ip.octets());
        request.extend_from_slice(&destination.port().to_be_bytes());
        client.write_all(&request).await.unwrap();
        let mut reply = [0; 10];
        client.read_exact(&mut reply).await.unwrap();
        assert_eq!(&reply[..4], &[5, 0, 0, 1]);
        client
    })
    .await
}
async fn closed(client: &mut TcpStream) {
    match bounded(client.read(&mut [0; 1])).await {
        Ok(0) => {}
        Err(error) if error.kind() == io::ErrorKind::ConnectionReset => {}
        other => panic!("rejected synthetic connection was not closed: {other:?}"),
    }
}

#[tokio::test]
async fn real_server_level_reload_updates_filter_api_mode_and_new_data_flow() {
    let directory = Directory::new();
    let reservation = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = reservation.local_addr().unwrap().port();
    let initial = format!(
        "mixed-port: {port}\nexternal-controller: 127.0.0.1:0\n{}",
        yaml("direct", "DIRECT", Some("info"), "")
    );
    let (control, _dispatch) = logging::test_control(Some("info"));
    assert_eq!(
        control.test_level(),
        tracing::level_filters::LevelFilter::INFO
    );
    drop(reservation);
    let server = ProxyServer::bind_in_dir(&parse_config_str(&initial).unwrap(), &directory.0)
        .await
        .unwrap()
        .with_logging(control.clone());
    let proxy = server.local_addrs().unwrap()[0];
    let controller = server.controller_addr().unwrap().unwrap();
    let handle = server.reload_handle();
    let (stop, stopped) = oneshot::channel();
    let owner = tokio::spawn(server.serve(async {
        let _ = stopped.await;
    }));
    let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mut old = tunnel(proxy, origin.local_addr().unwrap()).await;
    let (mut peer, _) = bounded(origin.accept()).await.unwrap();
    old.write_all(b"before").await.unwrap();
    let mut bytes = [0; 6];
    bounded(peer.read_exact(&mut bytes)).await.unwrap();
    assert_eq!(&bytes, b"before");
    let replacement = initial
        .replace("mode: direct", "mode: rule")
        .replace("log-level: info", "log-level: debug")
        .replace("MATCH,DIRECT", "MATCH,REJECT");
    bounded(
        handle
            .reload(parse_config_str(&replacement).unwrap())
            .unwrap(),
    )
    .await
    .unwrap();
    assert_eq!(
        control.test_level(),
        tracing::level_filters::LevelFilter::DEBUG
    );
    let (status, view) = api(controller, "GET", "/configs", Value::Null).await;
    assert_eq!(status, 200);
    assert_eq!(view["log-level"], "debug");
    assert!(view["mode"].as_str().unwrap().eq_ignore_ascii_case("rule"));
    let mut rejected = tunnel(proxy, origin.local_addr().unwrap()).await;
    closed(&mut rejected).await;
    assert!(
        tokio::time::timeout(Duration::from_millis(20), origin.accept())
            .await
            .is_err()
    );
    old.write_all(b"old").await.unwrap();
    let mut bytes = [0; 3];
    bounded(peer.read_exact(&mut bytes)).await.unwrap();
    assert_eq!(&bytes, b"old");
    let warning = replacement.replace("log-level: debug", "log-level: warning");
    assert_eq!(
        api(controller, "PUT", "/configs", json!({"payload": warning}))
            .await
            .0,
        204
    );
    assert_eq!(
        control.test_level(),
        tracing::level_filters::LevelFilter::WARN
    );
    assert_eq!(
        api(controller, "GET", "/configs", Value::Null).await.1["log-level"],
        "warning"
    );
    stop.send(()).unwrap();
    bounded(owner).await.unwrap().unwrap();
}

#[tokio::test]
async fn changed_level_without_process_control_requires_restart_and_keeps_generation() {
    let fixture = Fixture::new(None, config("direct", "DIRECT", Some("info"))).await;
    let old = fixture.generations.pin().unwrap();
    assert_eq!(
        bounded(
            fixture
                .handle
                .reload(config("rule", "REJECT", Some("debug")))
                .unwrap()
        )
        .await
        .unwrap_err(),
        ReloadError::RequiresRestart
    );
    assert!(Arc::ptr_eq(&old, &fixture.generations.pin().unwrap()));
    assert_eq!(route(old.snapshot()), Some("DIRECT"));
    fixture.finish().await;
}

#[tokio::test]
async fn unavailable_logger_rolls_back_downloaded_cache_and_preserves_old_generation() {
    #[cfg(unix)]
    use std::os::unix::fs::MetadataExt;
    let control = logging::test_disconnected_control();
    let fixture = Fixture::new(
        Some(control.clone()),
        config("direct", "DIRECT", Some("info")),
    )
    .await;
    let old = fixture.generations.pin().unwrap();
    let cache = fixture.directory.0.join("downloaded.txt");
    let original = [0xff, 0xfe];
    fs::write(&cache, original).unwrap();
    #[cfg(unix)]
    let old_inode = fs::metadata(&cache).unwrap().ino();
    let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let providers = format!("rule-providers: {{p: {{type: http, behavior: domain, format: text, path: downloaded.txt, url: 'http://{}/rules', interval: 0, proxy: DIRECT}}}}", origin.local_addr().unwrap());
    let candidate = parse_config_str(&yaml("rule", "REJECT", Some("debug"), &providers)).unwrap();
    let receipt = fixture.handle.reload(candidate).unwrap();
    let (mut socket, _) = bounded(origin.accept()).await.unwrap();
    let mut head = Vec::new();
    while !head.ends_with(b"\r\n\r\n") {
        assert!(head.len() < 8192);
        head.push(bounded(socket.read_u8()).await.unwrap());
    }
    assert!(head.starts_with(b"GET /rules HTTP/1.1\r\n"));
    // Reaching the download proves that a missing subscriber is handled in
    // activation, rather than bypassing the normal candidate resource plan.
    let body = b"new.synthetic.test\n";
    socket
        .write_all(
            format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            )
            .as_bytes(),
        )
        .await
        .unwrap();
    socket.write_all(body).await.unwrap();
    socket.shutdown().await.unwrap();
    assert_eq!(
        bounded(receipt).await.unwrap_err(),
        ReloadError::CommitFailed
    );
    assert!(Arc::ptr_eq(&old, &fixture.generations.pin().unwrap()));
    assert_eq!(old.snapshot().mode(), RoutingMode::Direct);
    assert_eq!(route(old.snapshot()), Some("DIRECT"));
    assert_eq!(fs::read(&cache).unwrap(), original);
    #[cfg(unix)]
    assert_eq!(fs::metadata(&cache).unwrap().ino(), old_inode);
    assert_eq!(old.log_config().log_level.as_deref(), Some("info"));
    assert!(fs::read_dir(&fixture.directory.0)
        .unwrap()
        .all(|entry| entry.unwrap().file_name() == "downloaded.txt"));
    fixture.finish().await;
}

#[tokio::test]
async fn changing_level_with_path_or_rotation_requires_restart_and_keeps_filter() {
    let (control, _dispatch) = logging::test_control(Some("info"));
    let fixture = Fixture::new(
        Some(control.clone()),
        config("direct", "DIRECT", Some("info")),
    )
    .await;
    let old = fixture.generations.pin().unwrap();
    for change in 0..3 {
        let mut candidate = config("rule", "REJECT", Some("debug"));
        match change {
            0 => candidate.log.log_file = Some("other.log".into()),
            1 => candidate.log.log_max_size = Some(65536),
            _ => candidate.log.log_max_backups = Some(0),
        }
        assert_eq!(
            bounded(fixture.handle.reload(candidate).unwrap())
                .await
                .unwrap_err(),
            ReloadError::RequiresRestart
        );
        assert!(Arc::ptr_eq(&old, &fixture.generations.pin().unwrap()));
        assert_eq!(
            control.test_level(),
            tracing::level_filters::LevelFilter::INFO
        );
    }
    fixture.finish().await;
}

#[tokio::test]
async fn failed_provider_preparation_keeps_the_file_filter_and_runtime() {
    let (control, _dispatch) = logging::test_control(Some("warning"));
    let fixture = Fixture::new(
        Some(control.clone()),
        config("direct", "DIRECT", Some("warning")),
    )
    .await;
    let old = fixture.generations.pin().unwrap();
    let providers =
        "rule-providers: {p: {type: file, behavior: domain, format: text, path: missing.txt}}";
    let candidate = parse_config_str(&yaml("rule", "REJECT", Some("debug"), providers)).unwrap();
    assert_eq!(
        bounded(fixture.handle.reload(candidate).unwrap()).await,
        Err(ReloadError::PreparationFailed)
    );
    assert!(Arc::ptr_eq(&old, &fixture.generations.pin().unwrap()));
    assert_eq!(
        control.test_level(),
        tracing::level_filters::LevelFilter::WARN
    );
    assert_eq!(route(old.snapshot()), Some("DIRECT"));
    assert!(fs::read_dir(&fixture.directory.0).unwrap().next().is_none());
    fixture.finish().await;
}

#[tokio::test]
async fn invalid_candidate_does_not_change_filter_or_runtime() {
    let (control, _dispatch) = logging::test_control(Some("info"));
    let fixture = Fixture::new(
        Some(control.clone()),
        config("direct", "DIRECT", Some("info")),
    )
    .await;
    let old = fixture.generations.pin().unwrap();
    let mut candidate = config("rule", "REJECT", Some("debug"));
    candidate.authentication = vec!["malformed-synthetic-authentication".into()];
    assert_eq!(
        bounded(fixture.handle.reload(candidate).unwrap())
            .await
            .unwrap_err(),
        ReloadError::InvalidConfig
    );
    assert!(Arc::ptr_eq(&old, &fixture.generations.pin().unwrap()));
    assert_eq!(
        control.test_level(),
        tracing::level_filters::LevelFilter::INFO
    );
    assert_eq!(route(old.snapshot()), Some("DIRECT"));
    fixture.finish().await;
}

#[tokio::test]
async fn absent_and_explicit_info_are_equivalent_without_process_control() {
    let fixture = Fixture::new(None, config("direct", "DIRECT", None)).await;
    for (level, mode, target) in [(Some("info"), "rule", "REJECT"), (None, "direct", "DIRECT")] {
        let previous = fixture.generations.pin().unwrap();
        bounded(fixture.handle.reload(config(mode, target, level)).unwrap())
            .await
            .unwrap();
        let current = fixture.generations.pin().unwrap();
        assert!(!Arc::ptr_eq(&previous, &current));
        assert_eq!(
            current.log_config().log_level.as_deref().unwrap_or("info"),
            "info"
        );
        assert_eq!(route(current.snapshot()), Some(target));
    }
    fixture.finish().await;
}
