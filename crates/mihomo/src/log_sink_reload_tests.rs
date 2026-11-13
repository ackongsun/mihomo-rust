//! File sink replacement follows the supervised resource activation transaction.
#![cfg(unix)]

use std::{
    fs, net::SocketAddr, os::unix::fs::MetadataExt, path::PathBuf, sync::Arc, time::Duration,
};

use mihomo_config::{parse_config_str, Config};
use mihomo_core::{RoutingMode, RuntimeGenerations};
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
const LARGE: u64 = 1024 * 1024;
const SMALL: u64 = 65536;

async fn bounded<T>(future: impl std::future::Future<Output = T>) -> T {
    tokio::time::timeout(WAIT, future)
        .await
        .expect("local sink reload fixture deadline")
}
struct Directory(PathBuf);
impl Directory {
    fn new() -> Self {
        let path =
            nix::unistd::mkdtemp(&std::env::temp_dir().join("mihomo-sink-reload-XXXXXX")).unwrap();
        Self(path.canonicalize().unwrap())
    }
}
impl Drop for Directory {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}
fn yaml(log: &str, providers: &str, selected: bool) -> String {
    format!("external-controller: 127.0.0.1:0\nmode: direct\nprofile: {{store-selected: {selected}, store-fake-ip: false}}\ndns: {{enable: true, enhanced-mode: normal, nameserver: ['127.0.0.1:9'], use-hosts: false, use-system-hosts: false}}\nlog: {{{log}}}\nproxy-groups: [{{name: choice, type: select, proxies: [DIRECT, REJECT]}}]\n{providers}\nrules: ['MATCH,DIRECT']\n")
}
fn config(log: &str, providers: &str, selected: bool) -> Config {
    parse_config_str(&yaml(log, providers, selected)).unwrap()
}
fn initial(selected: bool) -> Config {
    config("log-file: old.log, log-level: info", "", selected)
}
fn assert_level(control: &Control) {
    assert_eq!(
        control.test_level(),
        tracing::level_filters::LevelFilter::INFO
    );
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
    async fn new(
        directory: Directory,
        initial: Config,
        control: Option<Control>,
        hook: Option<Box<dyn FnOnce() + Send>>,
    ) -> Self {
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
        // These fixtures isolate activation. No periodic writer may flush a
        // deliberately dirty selected-cache while the failure hook is staged.
        // The real ProxyServer test below covers the complete serving path.
        let (_stop_background, stopped_background) = watch::channel(true);
        let current = resources
            .with_background_stop(stopped_background)
            .start(None)
            .await
            .unwrap();
        drop(generation);
        let (handle, requests) = channel();
        let (stop, stopped) = watch::channel(false);
        let supervisor =
            Supervisor::new(current, generations.clone(), initial, directory.0.clone());
        let supervisor = match control {
            Some(control) => supervisor.with_logging(control),
            None => supervisor,
        };
        let supervisor = match hook {
            Some(hook) => supervisor.with_commit_hook(hook),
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
async fn api(address: SocketAddr, method: &str, payload: Value) -> (u16, Value) {
    bounded(async {
        let body = payload.to_string();
        let mut socket = TcpStream::connect(address).await.unwrap();
        socket.write_all(format!("{method} /configs HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len()).as_bytes()).await.unwrap();
        let mut bytes = Vec::new();
        socket.take(262_145).read_to_end(&mut bytes).await.unwrap();
        assert!(bytes.len() <= 262_144);
        let end = bytes.windows(4).position(|part| part == b"\r\n\r\n").unwrap() + 4;
        let status = std::str::from_utf8(&bytes[..end]).unwrap().split_whitespace().nth(1).unwrap().parse().unwrap();
        let body = if end == bytes.len() { Value::Null } else { serde_json::from_slice(&bytes[end..]).unwrap() };
        (status, body)
    }).await
}
async fn reply_provider(listener: &TcpListener) {
    let (mut socket, _) = bounded(listener.accept()).await.unwrap();
    let mut head = Vec::new();
    while !head.ends_with(b"\r\n\r\n") {
        assert!(head.len() < 8192);
        head.push(bounded(socket.read_u8()).await.unwrap());
    }
    assert!(head.starts_with(b"GET /rules HTTP/1.1\r\n"));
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
}

#[tokio::test]
async fn full_put_replaces_actual_file_destination_before_success_ack() {
    let directory = Directory::new();
    let old_path = directory.0.join("old.log");
    let new_path = directory.0.join("new.log");
    let (control, _dispatch, guard) =
        logging::test_file_control(old_path.clone(), LARGE, 2, Some("info")).unwrap();
    let server = ProxyServer::bind_in_dir(&initial(false), &directory.0)
        .await
        .unwrap()
        .with_logging(control.clone());
    let controller = server.controller_addr().unwrap().unwrap();
    let (stop, stopped) = oneshot::channel();
    let owner = tokio::spawn(server.serve(async {
        let _ = stopped.await;
    }));
    control.test_write(b"old-before\n").unwrap();
    let replacement = yaml("log-file: new.log, log-level: debug", "", false)
        .replace("mode: direct", "mode: rule");
    assert_eq!(
        api(controller, "PUT", json!({"payload": replacement}))
            .await
            .0,
        204
    );
    control.test_write(b"new-after\n").unwrap();
    assert_eq!(fs::read(&old_path).unwrap(), b"old-before\n");
    assert_eq!(fs::read(&new_path).unwrap(), b"new-after\n");
    let (status, view) = api(controller, "GET", Value::Null).await;
    assert_eq!(status, 200);
    assert_eq!(view["log-level"], "debug");
    assert!(view["mode"].as_str().unwrap().eq_ignore_ascii_case("rule"));
    assert_eq!(
        control.test_level(),
        tracing::level_filters::LevelFilter::DEBUG
    );
    stop.send(()).unwrap();
    bounded(owner).await.unwrap().unwrap();
    drop(guard);
}

#[tokio::test]
async fn same_destination_size_and_backup_changes_rotate_real_bytes_at_new_limit() {
    let directory = Directory::new();
    let path = directory.0.join("old.log");
    let (control, _dispatch, guard) =
        logging::test_file_control(path.clone(), LARGE, 2, Some("info")).unwrap();
    let fixture = Fixture::new(directory, initial(false), Some(control.clone()), None).await;
    let mut candidate = initial(false);
    candidate.log.log_max_size = Some(SMALL);
    candidate.log.log_max_backups = Some(1);
    bounded(fixture.handle.reload(candidate).unwrap())
        .await
        .unwrap();
    control.test_write(&vec![b'A'; SMALL as usize]).unwrap();
    control.test_write(&vec![b'B'; SMALL as usize]).unwrap();
    control.test_write(b"tail").unwrap();
    assert_eq!(fs::read(&path).unwrap(), b"tail");
    assert_eq!(
        fs::read(fixture.directory.0.join("old.log.1")).unwrap(),
        vec![b'B'; SMALL as usize]
    );
    assert!(!fixture.directory.0.join("old.log.2").exists());
    assert_level(&control);
    fixture.finish().await;
    drop(guard);
}

#[tokio::test]
async fn path_or_rotation_changes_without_a_full_sink_require_restart() {
    for reduced in [false, true] {
        let directory = Directory::new();
        let path = directory.0.join("old.log");
        fs::write(&path, b"retained").unwrap();
        let (control, _dispatch) = logging::test_control(Some("info"));
        let attached = reduced.then(|| control.clone());
        let fixture = Fixture::new(directory, initial(false), attached, None).await;
        let old = fixture.generations.pin().unwrap();
        for mutation in 0..3 {
            let mut candidate = initial(false);
            candidate.log.log_level = Some("debug".into());
            match mutation {
                0 => candidate.log.log_file = Some("new.log".into()),
                1 => candidate.log.log_max_size = Some(SMALL),
                _ => candidate.log.log_max_backups = Some(1),
            }
            assert_eq!(
                bounded(fixture.handle.reload(candidate).unwrap()).await,
                Err(ReloadError::RequiresRestart)
            );
            assert!(Arc::ptr_eq(&old, &fixture.generations.pin().unwrap()));
            assert_eq!(fs::read(&path).unwrap(), b"retained");
            assert_level(&control);
        }
        fixture.finish().await;
    }
}

#[tokio::test]
async fn fifo_backup_directory_and_nondirectory_parent_fail_before_publication() {
    let directory = Directory::new();
    let path = directory.0.join("old.log");
    let (control, _dispatch, guard) =
        logging::test_file_control(path.clone(), LARGE, 2, Some("info")).unwrap();
    control.test_write(b"before").unwrap();
    fs::write(directory.0.join("blocked"), b"ordinary-file").unwrap();
    nix::unistd::mkfifo(
        &directory.0.join("input.fifo"),
        nix::sys::stat::Mode::S_IRUSR | nix::sys::stat::Mode::S_IWUSR,
    )
    .unwrap();
    fs::create_dir(directory.0.join("backup.log.1")).unwrap();
    let fixture = Fixture::new(directory, initial(false), Some(control.clone()), None).await;
    let old = fixture.generations.pin().unwrap();
    for target in ["blocked/new.log", "input.fifo", "backup.log"] {
        let mut candidate = initial(false);
        candidate.general.mode = "rule".into();
        candidate.log.log_file = Some(target.into());
        candidate.log.log_level = Some("debug".into());
        assert_eq!(
            bounded(fixture.handle.reload(candidate).unwrap()).await,
            Err(ReloadError::PreparationFailed)
        );
        assert!(Arc::ptr_eq(&old, &fixture.generations.pin().unwrap()));
        assert_eq!(old.snapshot().mode(), RoutingMode::Direct);
        assert_level(&control);
        assert_eq!(fs::read(&path).unwrap(), b"before");
    }
    control.test_write(b"-after").unwrap();
    assert_eq!(fs::read(&path).unwrap(), b"before-after");
    fixture.finish().await;
    drop(guard);
}

#[tokio::test]
async fn sink_open_failure_after_cache_apply_restores_provider_selected_and_runtime() {
    let directory = Directory::new();
    let old_path = directory.0.join("old.log");
    let new_path = directory.0.join("new.log");
    let (control, _dispatch, guard) =
        logging::test_file_control(old_path.clone(), LARGE, 2, Some("info")).unwrap();
    control.test_write(b"old-sink").unwrap();
    let broken = new_path.clone();
    let fixture = Fixture::new(
        directory,
        initial(true),
        Some(control.clone()),
        Some(Box::new(move || {
            if broken.is_file() {
                fs::remove_file(&broken).unwrap();
            }
            fs::create_dir(&broken).unwrap();
        })),
    )
    .await;
    let old = fixture.generations.pin().unwrap();
    let selected = fixture.directory.0.join("selected-cache");
    let selected_bytes = fs::read(&selected).unwrap();
    let selected_inode = fs::metadata(&selected).unwrap().ino();
    old.snapshot().try_select_group("choice", "REJECT").unwrap();
    assert_eq!(
        old.snapshot().proxy_info("choice").unwrap().now,
        Some("REJECT")
    );
    let cache = fixture.directory.0.join("downloaded.txt");
    let original = [0xff, 0xfe];
    fs::write(&cache, original).unwrap();
    let cache_inode = fs::metadata(&cache).unwrap().ino();
    let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let provider = format!("rule-providers: {{p: {{type: http, behavior: domain, format: text, path: downloaded.txt, url: 'http://{}/rules', interval: 0, proxy: DIRECT}}}}", origin.local_addr().unwrap());
    let candidate = config("log-file: new.log, log-level: debug", &provider, true);
    let receipt = fixture.handle.reload(candidate).unwrap();
    reply_provider(&origin).await;
    assert_eq!(bounded(receipt).await, Err(ReloadError::CommitFailed));
    assert!(Arc::ptr_eq(&old, &fixture.generations.pin().unwrap()));
    assert_eq!(fs::read(&cache).unwrap(), original);
    assert_eq!(fs::metadata(&cache).unwrap().ino(), cache_inode);
    assert_eq!(fs::read(&selected).unwrap(), selected_bytes);
    assert_eq!(fs::metadata(&selected).unwrap().ino(), selected_inode);
    assert_eq!(
        old.snapshot().proxy_info("choice").unwrap().now,
        Some("REJECT")
    );
    assert_level(&control);
    control.test_write(b"-retained").unwrap();
    assert_eq!(fs::read(&old_path).unwrap(), b"old-sink-retained");
    assert!(new_path.is_dir());
    fixture.finish().await;
    drop(guard);
}

#[tokio::test]
async fn moving_sink_does_not_let_a_new_provider_take_the_old_log_backup() {
    let directory = Directory::new();
    let old_path = directory.0.join("old.log");
    let backup = directory.0.join("old.log.1");
    let (control, _dispatch, guard) =
        logging::test_file_control(old_path.clone(), LARGE, 2, Some("info")).unwrap();
    control.test_write(b"active").unwrap();
    fs::write(&backup, b"backup.synthetic.test\n").unwrap();
    let fixture = Fixture::new(directory, initial(false), Some(control.clone()), None).await;
    let old = fixture.generations.pin().unwrap();
    let provider =
        "rule-providers: {p: {type: file, behavior: domain, format: text, path: old.log.1}}";
    let candidate = config("log-file: new.log, log-level: debug", provider, false);
    assert_eq!(
        bounded(fixture.handle.reload(candidate).unwrap()).await,
        Err(ReloadError::PreparationFailed)
    );
    assert!(Arc::ptr_eq(&old, &fixture.generations.pin().unwrap()));
    assert_eq!(fs::read(&backup).unwrap(), b"backup.synthetic.test\n");
    assert_level(&control);
    control.test_write(b"-retained").unwrap();
    assert_eq!(fs::read(&old_path).unwrap(), b"active-retained");
    fixture.finish().await;
    drop(guard);
}

#[tokio::test]
async fn removing_a_provider_does_not_let_the_new_sink_take_its_current_cache() {
    let directory = Directory::new();
    let path = directory.0.join("old.log");
    let cache = directory.0.join("cached.txt");
    let original = b"existing.synthetic.test\n";
    fs::write(&cache, original).unwrap();
    let (control, _dispatch, guard) =
        logging::test_file_control(path.clone(), LARGE, 2, Some("info")).unwrap();
    control.test_write(b"active").unwrap();
    let provider =
        "rule-providers: {p: {type: file, behavior: domain, format: text, path: cached.txt}}";
    let fixture = Fixture::new(
        directory,
        config("log-file: old.log, log-level: info", provider, false),
        Some(control.clone()),
        None,
    )
    .await;
    let old = fixture.generations.pin().unwrap();
    let candidate = config("log-file: cached.txt, log-level: debug", "", false);
    assert_eq!(
        bounded(fixture.handle.reload(candidate).unwrap()).await,
        Err(ReloadError::PreparationFailed)
    );
    assert!(Arc::ptr_eq(&old, &fixture.generations.pin().unwrap()));
    assert_eq!(fs::read(&cache).unwrap(), original);
    assert_level(&control);
    control.test_write(b"-retained").unwrap();
    assert_eq!(fs::read(&path).unwrap(), b"active-retained");
    fixture.finish().await;
    drop(guard);
}

#[tokio::test]
async fn lexical_destination_and_effective_defaults_can_reload_without_sink_control() {
    let directory = Directory::new();
    let current = config("log-file: logs/core.log", "", false);
    let fixture = Fixture::new(directory, current, None, None).await;
    let old = fixture.generations.pin().unwrap();
    let mut candidate = config(
        "log-file: logs/./core.log, log-level: info, log-max-size: 1048576, log-max-backups: 2",
        "",
        false,
    );
    candidate.general.mode = "rule".into();
    bounded(fixture.handle.reload(candidate).unwrap())
        .await
        .unwrap();
    let current = fixture.generations.pin().unwrap();
    assert!(!Arc::ptr_eq(&old, &current));
    assert_eq!(current.snapshot().mode(), RoutingMode::Rule);
    assert_eq!(current.log_config().log_max_size(), LARGE);
    assert_eq!(current.log_config().log_max_backups(), 2);
    fixture.finish().await;
}

#[tokio::test]
async fn full_put_preserves_accepted_alternate_source_and_rejects_a_source_as_its_own_sink() {
    let directory = Directory::new();
    let old_path = directory.0.join("old.log");
    let (control, _dispatch, guard) =
        logging::test_file_control(old_path.clone(), LARGE, 2, Some("info")).unwrap();
    let server = ProxyServer::bind_in_dir(&initial(false), &directory.0)
        .await
        .unwrap()
        .with_logging(control.clone());
    let controller = server.controller_addr().unwrap().unwrap();
    let (stop, stopped) = oneshot::channel();
    let owner = tokio::spawn(server.serve(async {
        let _ = stopped.await;
    }));
    let alternate = directory.0.join("alternate.yaml");
    let alternate_bytes =
        yaml("log-file: old.log, log-level: info", "", false).replace("mode: direct", "mode: rule");
    fs::write(&alternate, &alternate_bytes).unwrap();
    assert_eq!(
        api(controller, "PUT", json!({"path": alternate})).await.0,
        204
    );
    control.test_write(b"accepted-source\n").unwrap();
    let collision = yaml("log-file: alternate.yaml, log-level: debug", "", false);
    assert_eq!(
        api(controller, "PUT", json!({"payload": collision}))
            .await
            .0,
        503
    );
    assert_eq!(fs::read(&alternate).unwrap(), alternate_bytes.as_bytes());
    assert_level(&control);
    let (_, retained) = api(controller, "GET", Value::Null).await;
    assert!(retained["mode"]
        .as_str()
        .unwrap()
        .eq_ignore_ascii_case("rule"));
    assert_eq!(retained["log-level"], "info");
    let self_source = directory.0.join("self-source.yaml");
    let self_bytes = yaml("log-file: self-source.yaml, log-level: debug", "", false);
    fs::write(&self_source, &self_bytes).unwrap();
    assert_eq!(
        api(controller, "PUT", json!({"path": self_source})).await.0,
        503
    );
    assert_eq!(fs::read(&self_source).unwrap(), self_bytes.as_bytes());
    assert_eq!(fs::read(&alternate).unwrap(), alternate_bytes.as_bytes());
    assert_level(&control);
    let (_, retained) = api(controller, "GET", Value::Null).await;
    assert!(retained["mode"]
        .as_str()
        .unwrap()
        .eq_ignore_ascii_case("rule"));
    assert_eq!(retained["log-level"], "info");
    control.test_write(b"retained-source\n").unwrap();
    assert_eq!(
        fs::read(&old_path).unwrap(),
        b"accepted-source\nretained-source\n"
    );
    stop.send(()).unwrap();
    bounded(owner).await.unwrap().unwrap();
    drop(guard);
}

#[tokio::test]
async fn actual_sink_path_is_protected_when_config_declares_another_file() {
    let directory = Directory::new();
    let actual = directory.0.join("actual.log");
    let (control, _dispatch, guard) =
        logging::test_file_control(actual.clone(), LARGE, 2, Some("info")).unwrap();
    control.test_write(b"actual.synthetic.test\n").unwrap();
    let declared = config("log-file: declared.log, log-level: info", "", false);
    let server = ProxyServer::bind_in_dir(&declared, &directory.0)
        .await
        .unwrap()
        .with_logging(control.clone());
    let controller = server.controller_addr().unwrap().unwrap();
    let (stop, stopped) = oneshot::channel();
    let owner = tokio::spawn(server.serve(async {
        let _ = stopped.await;
    }));
    let provider =
        "rule-providers: {p: {type: file, behavior: domain, format: text, path: actual.log}}";
    let candidate = yaml("log-file: declared.log, log-level: debug", provider, false)
        .replace("mode: direct", "mode: rule");
    assert_eq!(
        api(controller, "PUT", json!({"payload": candidate}))
            .await
            .0,
        503
    );
    let (status, view) = api(controller, "GET", Value::Null).await;
    assert_eq!(status, 200);
    assert!(view["mode"]
        .as_str()
        .unwrap()
        .eq_ignore_ascii_case("direct"));
    assert_eq!(view["log-level"], "info");
    assert_level(&control);
    assert_eq!(fs::read(&actual).unwrap(), b"actual.synthetic.test\n");
    control.test_write(b"retained.synthetic.test\n").unwrap();
    assert_eq!(
        fs::read(&actual).unwrap(),
        b"actual.synthetic.test\nretained.synthetic.test\n"
    );
    assert!(!directory.0.join("declared.log").exists());
    stop.send(()).unwrap();
    bounded(owner).await.unwrap().unwrap();
    drop(guard);
}

#[tokio::test]
async fn startup_rejects_an_attached_actual_sink_that_overlaps_a_provider_source() {
    let directory = Directory::new();
    let actual = directory.0.join("actual.log");
    let source = b"provider.synthetic.test\n";
    fs::write(&actual, source).unwrap();
    let inode = fs::metadata(&actual).unwrap().ino();
    let (control, _dispatch, guard) =
        logging::test_file_control(actual.clone(), LARGE, 2, Some("info")).unwrap();
    let provider =
        "rule-providers: {p: {type: file, behavior: domain, format: text, path: actual.log}}";
    let declared = config("log-file: declared.log, log-level: info", provider, false);
    let server = ProxyServer::bind_in_dir(&declared, &directory.0)
        .await
        .unwrap()
        .with_logging(control.clone());
    assert!(bounded(server.serve(std::future::pending())).await.is_err());
    assert_eq!(fs::read(&actual).unwrap(), source);
    assert_eq!(fs::metadata(&actual).unwrap().ino(), inode);
    assert_level(&control);
    assert!(!directory.0.join("declared.log").exists());
    drop(guard);
}
