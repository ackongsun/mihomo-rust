//! Capacity publication keeps admitted work and every generation on one budget.
use crate::{
    capacity::Control,
    generation_resources::GenerationResources,
    logging,
    reload::{channel, Supervisor, SupervisorExit},
    ReloadError, ReloadHandle,
};
use mihomo_budget::Budget;
use mihomo_config::{parse_config_str, Config};
use mihomo_core::RuntimeGenerations;
use std::{fs, path::PathBuf, sync::Arc, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::watch,
    task::JoinSet,
};

const WAIT: Duration = Duration::from_secs(10);
async fn bounded<T>(future: impl std::future::Future<Output = T>) -> T {
    tokio::time::timeout(WAIT, future)
        .await
        .expect("local capacity fixture deadline")
}
struct Directory(PathBuf);
impl Directory {
    fn new() -> Self {
        Self(
            nix::unistd::mkdtemp(&std::env::temp_dir().join("mihomo-capacity-reload-XXXXXX"))
                .unwrap(),
        )
    }
}
impl Drop for Directory {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}
fn config(tcp: usize, udp: usize, health: usize, extra: &str) -> Config {
    parse_config_str(&format!("profile: {{store-selected: false, store-fake-ip: false}}\nruntime: {{tcp-max-connections: {tcp}, udp-max-connections: {udp}, health-check-concurrency: {health}}}\n{extra}\nrules: ['MATCH,DIRECT']")).unwrap()
}
struct Fixture {
    directory: Directory,
    generations: RuntimeGenerations,
    tcp: Arc<Budget>,
    udp: Arc<Budget>,
    handle: ReloadHandle,
    stop: watch::Sender<bool>,
    _stopped: watch::Receiver<bool>,
    jobs: JoinSet<SupervisorExit>,
}
impl Fixture {
    async fn new(initial: Config, control: Option<logging::Control>, capacity: bool) -> Self {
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
        let tcp = Arc::new(Budget::new(initial.runtime.tcp_max_connections));
        let udp = Arc::new(Budget::new(initial.runtime.udp_max_connections));
        let (handle, requests) = channel();
        let (stop, stopped) = watch::channel(false);
        let mut supervisor =
            Supervisor::new(current, generations.clone(), initial, directory.0.clone());
        if capacity {
            supervisor = supervisor.with_capacity(Control::new(tcp.clone(), udp.clone()));
        }
        if let Some(control) = control {
            supervisor = supervisor.with_logging(control);
        }
        let mut jobs = JoinSet::new();
        jobs.spawn(supervisor.run(requests, stop.clone()));
        Self {
            directory,
            generations,
            tcp,
            udp,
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

#[tokio::test]
async fn shrinking_three_live_budgets_acks_without_revoking_old_permits_or_resetting_counts() {
    let fixture = Fixture::new(config(2, 2, 2, ""), None, true).await;
    let old = fixture.generations.pin().unwrap();
    let health = old.snapshot().health_probe_budget();
    let mut held = Vec::new();
    for budget in [&fixture.tcp, &fixture.udp, &health] {
        held.push((
            budget.clone().try_acquire_owned().unwrap(),
            budget.clone().try_acquire_owned().unwrap(),
        ));
    }
    bounded(fixture.handle.reload(config(1, 1, 1, "")).unwrap())
        .await
        .unwrap();
    let current = fixture.generations.pin().unwrap();
    assert!(!Arc::ptr_eq(&old, &current));
    assert!(Arc::ptr_eq(
        &health,
        &current.snapshot().health_probe_budget()
    ));
    for budget in [&fixture.tcp, &fixture.udp, &health] {
        assert_eq!(budget.limit(), 1);
        assert_eq!(budget.in_use(), 2);
        assert_eq!(budget.available_permits(), 0);
        assert!(budget.clone().try_acquire_owned().is_err());
    }
    for ((first, second), budget) in held.into_iter().zip([&fixture.tcp, &fixture.udp, &health]) {
        drop(first);
        assert!(budget.clone().try_acquire_owned().is_err());
        drop(second);
        assert!(budget.clone().try_acquire_owned().is_ok());
    }
    fixture.finish().await;
}

#[tokio::test]
async fn growth_wakes_an_old_generation_health_waiter_and_preserves_data_plane_usage() {
    let fixture = Fixture::new(config(1, 1, 1, ""), None, true).await;
    let old = fixture.generations.pin().unwrap();
    let health = old.snapshot().health_probe_budget();
    let _tcp = fixture.tcp.clone().try_acquire_owned().unwrap();
    let _udp = fixture.udp.clone().try_acquire_owned().unwrap();
    let _health = health.clone().try_acquire_owned().unwrap();
    let mut waiter = Box::pin(health.clone().acquire_owned());
    assert!(tokio::time::timeout(Duration::from_millis(10), &mut waiter)
        .await
        .is_err());
    bounded(fixture.handle.reload(config(2, 2, 2, "")).unwrap())
        .await
        .unwrap();
    let _next = bounded(waiter).await.unwrap();
    assert_eq!(health.in_use(), 2);
    assert!(fixture.tcp.clone().try_acquire_owned().is_ok());
    assert!(fixture.udp.clone().try_acquire_owned().is_ok());
    fixture.finish().await;
}

#[tokio::test]
async fn failed_preparation_preserves_all_limits_and_the_current_generation() {
    let fixture = Fixture::new(config(2, 2, 2, ""), None, true).await;
    let old = fixture.generations.pin().unwrap();
    let candidate = config(
        1,
        1,
        1,
        "rule-providers: {p: {type: file, behavior: domain, path: missing.yaml}}",
    );
    assert_eq!(
        bounded(fixture.handle.reload(candidate).unwrap()).await,
        Err(ReloadError::PreparationFailed)
    );
    assert!(Arc::ptr_eq(&old, &fixture.generations.pin().unwrap()));
    for budget in [
        &fixture.tcp,
        &fixture.udp,
        &old.snapshot().health_probe_budget(),
    ] {
        assert_eq!(budget.limit(), 2);
    }
    assert!(fs::read_dir(&fixture.directory.0).unwrap().next().is_none());
    fixture.finish().await;
}

#[tokio::test]
async fn a_late_logging_failure_does_not_publish_any_new_capacity() {
    let fixture = Fixture::new(
        config(2, 2, 2, ""),
        Some(logging::test_disconnected_control()),
        true,
    )
    .await;
    let old = fixture.generations.pin().unwrap();
    let candidate = config(1, 1, 1, "log: {log-level: debug}");
    assert_eq!(
        bounded(fixture.handle.reload(candidate).unwrap()).await,
        Err(ReloadError::CommitFailed)
    );
    assert!(Arc::ptr_eq(&old, &fixture.generations.pin().unwrap()));
    for budget in [
        &fixture.tcp,
        &fixture.udp,
        &old.snapshot().health_probe_budget(),
    ] {
        assert_eq!(budget.limit(), 2);
    }
    fixture.finish().await;
}

#[tokio::test]
async fn data_plane_changes_need_attached_capacity_control_but_health_budget_is_store_owned() {
    let fixture = Fixture::new(config(2, 2, 2, ""), None, false).await;
    let old = fixture.generations.pin().unwrap();
    assert_eq!(
        bounded(fixture.handle.reload(config(1, 1, 1, "")).unwrap()).await,
        Err(ReloadError::RequiresRestart)
    );
    assert!(Arc::ptr_eq(&old, &fixture.generations.pin().unwrap()));
    bounded(fixture.handle.reload(config(2, 2, 1, "")).unwrap())
        .await
        .unwrap();
    assert_eq!(
        fixture
            .generations
            .pin()
            .unwrap()
            .snapshot()
            .health_probe_budget()
            .limit(),
        1
    );
    assert_eq!(fixture.tcp.limit(), 2);
    assert_eq!(fixture.udp.limit(), 2);
    fixture.finish().await;
}

async fn head(origin: &TcpListener) -> TcpStream {
    let (mut peer, _) = bounded(origin.accept()).await.unwrap();
    let mut head = Vec::new();
    while !head.ends_with(b"\r\n\r\n") {
        assert!(head.len() < 8192);
        head.push(bounded(peer.read_u8()).await.unwrap());
    }
    assert!(head.starts_with(b"HEAD "));
    peer
}
fn automatic(origin: &TcpListener, health: usize) -> Config {
    config(2,2,health,&format!("proxy-groups: [{{name: measured, type: url-test, proxies: [DIRECT], url: 'http://{}/health', interval: 3600, timeout: 5000}}]",origin.local_addr().unwrap()))
}
async fn reply(peer: &mut TcpStream) {
    peer.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    peer.shutdown().await.unwrap();
}

#[tokio::test]
async fn retirement_acks_without_cancelling_an_old_probe_and_new_generation_obeys_shared_shrink() {
    let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let fixture = Fixture::new(automatic(&origin, 2), None, true).await;
    let mut old_probe = head(&origin).await;
    let health = fixture
        .generations
        .pin()
        .unwrap()
        .snapshot()
        .health_probe_budget();
    assert_eq!(health.in_use(), 1);
    bounded(fixture.handle.reload(automatic(&origin, 1)).unwrap())
        .await
        .unwrap();
    assert_eq!(health.limit(), 1);
    assert_eq!(health.in_use(), 1);
    assert!(
        tokio::time::timeout(Duration::from_millis(20), old_probe.read(&mut [0; 1]))
            .await
            .is_err(),
        "retirement closed admitted probe"
    );
    assert!(
        tokio::time::timeout(Duration::from_millis(20), origin.accept())
            .await
            .is_err(),
        "new generation bypassed old probe capacity"
    );
    reply(&mut old_probe).await;
    let mut next = head(&origin).await;
    reply(&mut next).await;
    fixture.finish().await;
}

#[tokio::test]
async fn global_shutdown_cancels_a_retired_probe_and_releases_the_shared_slot() {
    let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let fixture = Fixture::new(automatic(&origin, 2), None, true).await;
    let mut old_probe = head(&origin).await;
    let health = fixture
        .generations
        .pin()
        .unwrap()
        .snapshot()
        .health_probe_budget();
    bounded(fixture.handle.reload(automatic(&origin, 1)).unwrap())
        .await
        .unwrap();
    fixture.finish().await;
    assert_eq!(bounded(old_probe.read(&mut [0; 1])).await.unwrap(), 0);
    assert_eq!(health.in_use(), 0);
}
