//! Lightweight patches must keep actual logging, public views and future reloads aligned.
use std::{fs, path::PathBuf, sync::Arc, time::Duration};

use mihomo_api::ConfigPatchRequest;
use mihomo_config::{parse_config_str, Config, LogLevel};
use mihomo_core::{RoutingMode, RuntimeGenerations};
use serde_json::{json, Value};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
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
async fn bounded<T>(future: impl std::future::Future<Output = T>) -> T {
    tokio::time::timeout(WAIT, future)
        .await
        .expect("local PATCH fixture deadline")
}
struct Directory(PathBuf);
impl Directory {
    fn new() -> Self {
        Self(nix::unistd::mkdtemp(&std::env::temp_dir().join("mihomo-log-patch-XXXXXX")).unwrap())
    }
}
impl Drop for Directory {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}
fn yaml(level: &str) -> String {
    format!("mode: rule\nlog: {{log-level: {level}}}\nprofile: {{store-selected: false, store-fake-ip: false}}\ndns: {{enable: true, enhanced-mode: normal, nameserver: ['127.0.0.1:9'], use-hosts: false, use-system-hosts: false}}\nrule-providers: {{p: {{type: file, behavior: domain, format: text, path: rules.txt}}}}\nrules: ['MATCH,DIRECT']")
}
fn config(level: &str) -> Config {
    parse_config_str(&yaml(level)).unwrap()
}
fn patch(mode: Option<RoutingMode>, log_level: Option<LogLevel>) -> ConfigPatchRequest {
    ConfigPatchRequest { mode, log_level }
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
    async fn prepare(
        control: Option<Control>,
    ) -> (Self, Supervisor, crate::reload::ReloadRequests) {
        let directory = Directory::new();
        fs::write(directory.0.join("rules.txt"), "old.synthetic.test\n").unwrap();
        let initial = config("info");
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
        let (handle, requests) = channel();
        let (stop, stopped) = watch::channel(false);
        let mut supervisor =
            Supervisor::new(current, generations.clone(), initial, directory.0.clone());
        if let Some(control) = control {
            supervisor = supervisor.with_logging(control);
        }
        (
            Self {
                directory,
                generations,
                handle,
                stop,
                _stopped: stopped,
                jobs: JoinSet::new(),
            },
            supervisor,
            requests,
        )
    }
    async fn new(control: Option<Control>) -> Self {
        let (mut fixture, supervisor, requests) = Self::prepare(control).await;
        fixture
            .jobs
            .spawn(supervisor.run(requests, fixture.stop.clone()));
        fixture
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

#[tokio::test]
async fn patches_update_all_levels_without_new_generation_dns_or_provider_io() {
    let (control, _dispatch) = logging::test_control(Some("info"));
    let fixture = Fixture::new(Some(control.clone())).await;
    let old = fixture.generations.pin().unwrap();
    let old_dns = old.snapshot().dns_runtime().unwrap().unwrap().clone();
    // Any attempted provider reinitialization would now fail. A patch must
    // leave the already loaded resources available and not create log files.
    fs::remove_file(fixture.directory.0.join("rules.txt")).unwrap();
    for (level, expected) in [
        (LogLevel::Debug, tracing::level_filters::LevelFilter::DEBUG),
        (LogLevel::Silent, tracing::level_filters::LevelFilter::OFF),
        (LogLevel::Warning, tracing::level_filters::LevelFilter::WARN),
        (LogLevel::Error, tracing::level_filters::LevelFilter::ERROR),
        (LogLevel::Info, tracing::level_filters::LevelFilter::INFO),
    ] {
        bounded(
            fixture
                .handle
                .patch_request(patch(Some(RoutingMode::Direct), Some(level)))
                .unwrap(),
        )
        .await
        .unwrap();
        let current = fixture.generations.pin().unwrap();
        assert!(Arc::ptr_eq(&old, &current));
        assert!(Arc::ptr_eq(
            &old_dns,
            current.snapshot().dns_runtime().unwrap().unwrap()
        ));
        assert_eq!(current.snapshot().control_state().log_level, level);
        assert_eq!(current.snapshot().mode(), RoutingMode::Direct);
        assert_eq!(control.test_level(), expected);
        assert!(fs::read_dir(&fixture.directory.0).unwrap().next().is_none());
    }
    fixture.finish().await;
}

#[tokio::test]
async fn patched_level_is_the_baseline_for_following_full_reloads_and_file_reloads() {
    let (control, _dispatch) = logging::test_control(Some("info"));
    let fixture = Fixture::new(Some(control.clone())).await;
    bounded(
        fixture
            .handle
            .patch_request(patch(None, Some(LogLevel::Debug)))
            .unwrap(),
    )
    .await
    .unwrap();
    // A stale CurrentConfig(info) would incorrectly skip restoring INFO.
    bounded(fixture.handle.reload(config("info")).unwrap())
        .await
        .unwrap();
    assert_eq!(
        control.test_level(),
        tracing::level_filters::LevelFilter::INFO
    );
    bounded(
        fixture
            .handle
            .patch_request(patch(None, Some(LogLevel::Silent)))
            .unwrap(),
    )
    .await
    .unwrap();
    fs::write(fixture.directory.0.join("config.yaml"), yaml("warning")).unwrap();
    bounded(fixture.handle.reload_from_file().unwrap())
        .await
        .unwrap();
    assert_eq!(
        control.test_level(),
        tracing::level_filters::LevelFilter::WARN
    );
    assert_eq!(
        fixture
            .generations
            .pin()
            .unwrap()
            .snapshot()
            .control_state()
            .log_level,
        LogLevel::Warning
    );
    fixture.finish().await;
}

#[tokio::test]
async fn dead_filter_rejects_combined_patch_without_changing_mode_level_or_reload_baseline() {
    let fixture = Fixture::new(Some(logging::test_disconnected_control())).await;
    let old = fixture.generations.pin().unwrap();
    assert_eq!(
        bounded(
            fixture
                .handle
                .patch_request(patch(Some(RoutingMode::Direct), Some(LogLevel::Debug)))
                .unwrap()
        )
        .await,
        Err(ReloadError::CommitFailed)
    );
    assert!(Arc::ptr_eq(&old, &fixture.generations.pin().unwrap()));
    assert_eq!(old.snapshot().mode(), RoutingMode::Rule);
    assert_eq!(old.snapshot().control_state().log_level, LogLevel::Info);
    // An unsuccessful patch must not leave debug in the config baseline:
    // restoring the unchanged info config needs no dead filter operation.
    bounded(fixture.handle.reload(config("info")).unwrap())
        .await
        .unwrap();
    bounded(
        fixture
            .handle
            .patch_request(patch(Some(RoutingMode::Direct), None))
            .unwrap(),
    )
    .await
    .unwrap();
    assert_eq!(
        fixture.generations.pin().unwrap().snapshot().mode(),
        RoutingMode::Direct
    );
    fixture.finish().await;
}

#[tokio::test]
async fn missing_control_rejects_level_even_when_equal_but_allows_mode_and_empty_patch() {
    let fixture = Fixture::new(None).await;
    for level in [LogLevel::Info, LogLevel::Debug] {
        assert_eq!(
            bounded(
                fixture
                    .handle
                    .patch_request(patch(Some(RoutingMode::Direct), Some(level)))
                    .unwrap()
            )
            .await,
            Err(ReloadError::NotImplemented)
        );
        assert_eq!(
            fixture.generations.pin().unwrap().snapshot().mode(),
            RoutingMode::Rule
        );
    }
    bounded(fixture.handle.patch_request(patch(None, None)).unwrap())
        .await
        .unwrap();
    bounded(
        fixture
            .handle
            .patch_request(patch(Some(RoutingMode::Global), None))
            .unwrap(),
    )
    .await
    .unwrap();
    assert_eq!(
        fixture.generations.pin().unwrap().snapshot().mode(),
        RoutingMode::Global
    );
    fixture.finish().await;
}

#[tokio::test]
async fn dropped_receipt_still_applies_once_and_shared_admission_and_shutdown_are_enforced() {
    let (control, _dispatch) = logging::test_control(Some("info"));
    let (mut fixture, supervisor, requests) = Fixture::prepare(Some(control.clone())).await;
    drop(
        fixture
            .handle
            .patch_request(patch(Some(RoutingMode::Direct), Some(LogLevel::Debug)))
            .unwrap(),
    );
    assert!(matches!(
        fixture.handle.reload(config("info")),
        Err(ReloadError::Busy)
    ));
    assert!(matches!(
        fixture.handle.patch_request(patch(None, None)),
        Err(ReloadError::Busy)
    ));
    fixture
        .jobs
        .spawn(supervisor.run(requests, fixture.stop.clone()));
    bounded(async {
        loop {
            if fixture
                .generations
                .pin()
                .unwrap()
                .snapshot()
                .control_state()
                .log_level
                == LogLevel::Debug
            {
                break;
            }
            tokio::task::yield_now().await;
        }
    })
    .await;
    assert_eq!(
        control.test_level(),
        tracing::level_filters::LevelFilter::DEBUG
    );
    fixture.handle.close();
    assert!(matches!(
        fixture
            .handle
            .patch_request(patch(None, Some(LogLevel::Info))),
        Err(ReloadError::Stopped)
    ));
    fixture.finish().await;
}

#[tokio::test]
async fn queued_patch_loses_shutdown_gate_without_publishing_any_change() {
    let (control, _dispatch) = logging::test_control(Some("info"));
    let (mut fixture, supervisor, requests) = Fixture::prepare(Some(control.clone())).await;
    let receipt = fixture
        .handle
        .patch_request(patch(Some(RoutingMode::Direct), Some(LogLevel::Debug)))
        .unwrap();
    fixture.handle.close();
    fixture
        .jobs
        .spawn(supervisor.run(requests, fixture.stop.clone()));
    assert_eq!(bounded(receipt).await, Err(ReloadError::Stopped));
    assert_eq!(
        control.test_level(),
        tracing::level_filters::LevelFilter::INFO
    );
    assert_eq!(
        fixture.generations.pin().unwrap().snapshot().mode(),
        RoutingMode::Rule
    );
    fixture.finish().await;
}

#[tokio::test]
async fn patch_works_when_all_four_retired_generations_are_pinned() {
    let (control, _dispatch) = logging::test_control(Some("info"));
    let fixture = Fixture::new(Some(control.clone())).await;
    let mut held = Vec::new();
    for level in ["debug", "warning", "error", "info"] {
        held.push(fixture.generations.pin().unwrap());
        bounded(fixture.handle.reload(config(level)).unwrap())
            .await
            .unwrap();
    }
    assert_eq!(
        bounded(fixture.handle.reload(config("debug")).unwrap()).await,
        Err(ReloadError::RetainedLimit)
    );
    let old = fixture.generations.pin().unwrap();
    bounded(
        fixture
            .handle
            .patch_request(patch(Some(RoutingMode::Direct), Some(LogLevel::Debug)))
            .unwrap(),
    )
    .await
    .unwrap();
    assert!(Arc::ptr_eq(&old, &fixture.generations.pin().unwrap()));
    assert_eq!(
        control.test_level(),
        tracing::level_filters::LevelFilter::DEBUG
    );
    drop(held);
    fixture.finish().await;
}

#[tokio::test]
async fn preparing_full_reload_rejects_patch_without_touching_old_controls() {
    let (control, _dispatch) = logging::test_control(Some("info"));
    let fixture = Fixture::new(Some(control.clone())).await;
    let origin = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let yaml = format!("mode: direct\nlog: {{log-level: warning}}\nprofile: {{store-selected: false}}\nrule-providers: {{p: {{type: http, behavior: domain, format: text, path: downloaded.txt, url: 'http://{}/rules', interval: 0, proxy: DIRECT}}}}\nrules: ['MATCH,DIRECT']", origin.local_addr().unwrap());
    let receipt = fixture
        .handle
        .reload(parse_config_str(&yaml).unwrap())
        .unwrap();
    let (mut peer, _) = bounded(origin.accept()).await.unwrap();
    let mut head = Vec::new();
    while !head.ends_with(b"\r\n\r\n") {
        assert!(head.len() < 8192);
        head.push(bounded(peer.read_u8()).await.unwrap());
    }
    assert!(matches!(
        fixture
            .handle
            .patch_request(patch(Some(RoutingMode::Global), Some(LogLevel::Silent))),
        Err(ReloadError::Busy)
    ));
    assert_eq!(
        control.test_level(),
        tracing::level_filters::LevelFilter::INFO
    );
    assert_eq!(
        fixture.generations.pin().unwrap().snapshot().mode(),
        RoutingMode::Rule
    );
    let content = b"new.synthetic.test\n";
    peer.write_all(
        format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            content.len()
        )
        .as_bytes(),
    )
    .await
    .unwrap();
    peer.write_all(content).await.unwrap();
    peer.shutdown().await.unwrap();
    bounded(receipt).await.unwrap();
    bounded(
        fixture
            .handle
            .patch_request(patch(Some(RoutingMode::Global), Some(LogLevel::Silent)))
            .unwrap(),
    )
    .await
    .unwrap();
    assert_eq!(
        control.test_level(),
        tracing::level_filters::LevelFilter::OFF
    );
    assert_eq!(
        fixture.generations.pin().unwrap().snapshot().mode(),
        RoutingMode::Global
    );
    fixture.finish().await;
}

#[tokio::test]
async fn unchanged_level_does_not_reload_a_disconnected_filter() {
    let fixture = Fixture::new(Some(logging::test_disconnected_control())).await;
    bounded(
        fixture
            .handle
            .patch_request(patch(Some(RoutingMode::Direct), Some(LogLevel::Info)))
            .unwrap(),
    )
    .await
    .unwrap();
    let generation = fixture.generations.pin().unwrap();
    assert_eq!(generation.snapshot().mode(), RoutingMode::Direct);
    assert_eq!(
        generation.snapshot().control_state().log_level,
        LogLevel::Info
    );
    fixture.finish().await;
}

async fn api(address: std::net::SocketAddr, method: &str, body: Value) -> (u16, Value) {
    bounded(async {
        let body = body.to_string();
        let mut client = TcpStream::connect(address).await.unwrap();
        client.write_all(format!("{method} /configs HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len()).as_bytes()).await.unwrap();
        let mut reply = Vec::new(); client.take(262_145).read_to_end(&mut reply).await.unwrap();
        assert!(reply.len() <= 262_144);
        let end = reply.windows(4).position(|b| b == b"\r\n\r\n").unwrap() + 4;
        let status = std::str::from_utf8(&reply[..end]).unwrap().split_whitespace().nth(1).unwrap().parse().unwrap();
        let value = if reply.len() == end { Value::Null } else { serde_json::from_slice(&reply[end..]).unwrap() };
        (status, value)
    }).await
}

#[tokio::test]
async fn real_server_patch_get_and_full_put_report_actual_filter_and_keep_failure_atomic() {
    let directory = Directory::new();
    let initial = parse_config_str("external-controller: 127.0.0.1:0\nprofile: {store-selected: false}\nrules: ['MATCH,DIRECT']").unwrap();
    let (control, _dispatch) = logging::test_control(Some("info"));
    let server = ProxyServer::bind_in_dir(&initial, &directory.0)
        .await
        .unwrap()
        .with_logging(control.clone());
    let address = server.controller_addr().unwrap().unwrap();
    let (stop, stopped) = oneshot::channel();
    let owner = tokio::spawn(server.serve(async {
        let _ = stopped.await;
    }));
    assert_eq!(
        api(
            address,
            "PATCH",
            json!({"mode":"DIRECT", "log-level":"DeBuG"})
        )
        .await
        .0,
        204
    );
    let (_, view) = api(address, "GET", Value::Null).await;
    assert_eq!(view["mode"], "direct");
    assert_eq!(view["log-level"], "debug");
    assert_eq!(
        control.test_level(),
        tracing::level_filters::LevelFilter::DEBUG
    );
    assert_eq!(
        api(
            address,
            "PATCH",
            json!({"mode":"global", "log-level":"bad-synthetic-level"})
        )
        .await
        .0,
        400
    );
    let (_, view) = api(address, "GET", Value::Null).await;
    assert_eq!(view["mode"], "direct");
    assert_eq!(view["log-level"], "debug");
    assert_eq!(api(address, "PUT", json!({"payload":"mode: rule\nprofile: {store-selected: false}\nlog: {log-level: info}\nrules: ['MATCH,DIRECT']"})).await.0, 204);
    assert_eq!(
        control.test_level(),
        tracing::level_filters::LevelFilter::INFO
    );
    assert_eq!(
        api(address, "GET", Value::Null).await.1["log-level"],
        "info"
    );
    stop.send(()).unwrap();
    bounded(owner).await.unwrap().unwrap();
}

#[tokio::test]
async fn patch_filters_real_file_events_at_all_five_thresholds_after_worker_drain() {
    let logs = Directory::new();
    let path = logs.0.join("thresholds.log");
    let (control, dispatch, guard) =
        logging::test_file_control(path.clone(), 65536, 0, Some("info")).unwrap();
    // This current-thread runtime must keep the logger installed while the
    // supervisor reloads it, matching the CLI's permanent global subscriber.
    // tracing's single-dispatch interest rebuild reads the thread default.
    let _entered = tracing::dispatcher::set_default(&dispatch);
    let fixture = Fixture::new(Some(control)).await;
    for level in [
        LogLevel::Debug,
        LogLevel::Info,
        LogLevel::Warning,
        LogLevel::Error,
        LogLevel::Silent,
    ] {
        bounded(
            fixture
                .handle
                .patch_request(patch(None, Some(level)))
                .unwrap(),
        )
        .await
        .unwrap();
        tracing::dispatcher::with_default(&dispatch, || {
            tracing::debug!(stage = level.as_str(), "PATCH debug threshold marker");
            tracing::info!(stage = level.as_str(), "PATCH info threshold marker");
            tracing::warn!(stage = level.as_str(), "PATCH warning threshold marker");
            tracing::error!(stage = level.as_str(), "PATCH error threshold marker");
        });
    }
    fixture.finish().await;
    drop(guard);
    let text = fs::read_to_string(path).unwrap();
    let lines: Vec<_> = text
        .lines()
        .filter(|line| line.contains("threshold marker"))
        .collect();
    assert_eq!(lines.len(), 10, "{text}");
    for (stage, allowed) in [
        ("debug", [true, true, true, true]),
        ("info", [false, true, true, true]),
        ("warning", [false, false, true, true]),
        ("error", [false, false, false, true]),
        ("silent", [false, false, false, false]),
    ] {
        for (severity, expected) in ["debug", "info", "warning", "error"]
            .into_iter()
            .zip(allowed)
        {
            let matching = lines
                .iter()
                .filter(|line| {
                    line.contains(&format!("PATCH {severity} threshold marker"))
                        && line.contains(&format!("stage=\"{stage}\""))
                })
                .count();
            assert_eq!(
                matching,
                usize::from(expected),
                "{stage}/{severity}: {text}"
            );
        }
    }
}
