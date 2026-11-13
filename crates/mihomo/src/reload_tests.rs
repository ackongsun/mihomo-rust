use super::*;

#[path = "reload_diagnostic_supervisor_tests.rs"]
mod diagnostic_tests;

use std::fs;
use std::io;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use crate::generation_resources::GenerationResources;
use hickory_resolver::proto::op::{Message, Query};
use hickory_resolver::proto::rr::{Name, RecordType};
use mihomo_common::{Destination, FlowMetadata, Network};
use mihomo_config::{parse_config_str, Config};
use mihomo_core::{RoutingMode, RuntimeGenerations, RuntimeSnapshot};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{oneshot, watch};
use tokio::task::JoinSet;
use tokio::time::{sleep, timeout};

const WAIT: Duration = Duration::from_secs(10);
const INLINE: &str =
    "rule-providers: {p: {type: inline, behavior: domain, payload: [old.synthetic.test]}}";

struct Directory(PathBuf);
impl Directory {
    fn new() -> Self {
        Self(
            nix::unistd::mkdtemp(&std::env::temp_dir().join("mihomo-reload-supervisor-XXXXXX"))
                .unwrap(),
        )
    }
}
impl Drop for Directory {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn yaml(mode: &str, providers: &str) -> String {
    format!("mode: {mode}\nprofile: {{store-selected: false, store-fake-ip: false}}\ndns: {{enable: true, enhanced-mode: fake-ip, fake-ip-range: 198.18.0.1/24, nameserver: ['127.0.0.1:9'], use-hosts: false, use-system-hosts: false}}\n{providers}\nrules: ['RULE-SET,p,REJECT', 'MATCH,DIRECT']")
}
fn config(mode: &str) -> Config {
    parse_config_str(&yaml(mode, INLINE)).unwrap()
}
fn downloaded(address: SocketAddr) -> Config {
    parse_config_str(&yaml("direct", &format!("rule-providers: {{p: {{type: http, behavior: domain, format: text, path: downloaded.txt, url: 'http://{address}/rules', interval: 0}}}}"))).unwrap()
}
fn query(host: &str) -> Message {
    let mut message = Message::query();
    message.add_query(Query::query(Name::from_ascii(host).unwrap(), RecordType::A));
    message
}
async fn dns_alive(snapshot: &RuntimeSnapshot) {
    let answer = snapshot
        .dns_runtime()
        .unwrap()
        .unwrap()
        .answer(query("alive.synthetic.test."))
        .await
        .unwrap();
    assert_eq!(answer.answers.len(), 1);
}
async fn old_provider_alive(snapshot: &RuntimeSnapshot) {
    timeout(WAIT, snapshot.update_rule_provider("p"))
        .await
        .unwrap()
        .unwrap();
}

struct Fixture {
    jobs: JoinSet<SupervisorExit>,
    directory: Directory,
    generations: RuntimeGenerations,
    handle: ReloadHandle,
    stop: watch::Sender<bool>,
    _stopped: watch::Receiver<bool>,
}
impl Fixture {
    async fn new() -> Self {
        Self::with_hook(None).await
    }
    async fn with_hook(hook: Option<Box<dyn FnOnce() + Send>>) -> Self {
        Self::with_hook_and_listeners(hook, None).await
    }
    async fn with_hook_and_listeners(
        hook: Option<Box<dyn FnOnce() + Send>>,
        listeners: Option<crate::tcp_listeners::Control>,
    ) -> Self {
        Self::with_controls(
            hook,
            ResourceControls {
                capacity: None,
                tcp: listeners,
                dns: None,
                logging: None,
            },
        )
        .await
    }
    async fn with_controls(
        hook: Option<Box<dyn FnOnce() + Send>>,
        listeners: ResourceControls,
    ) -> Self {
        let directory = Directory::new();
        let initial = config("rule");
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
        let supervisor = match hook {
            Some(hook) => supervisor.with_commit_hook(hook),
            None => supervisor,
        };
        let supervisor = match listeners.tcp {
            Some(control) => supervisor.with_listeners(control),
            None => supervisor,
        };
        let supervisor = match listeners.dns {
            Some(control) => supervisor.with_dns_listener(control),
            None => supervisor,
        };
        let mut jobs = JoinSet::new();
        jobs.spawn(supervisor.run(requests, stop.clone()));
        Self {
            jobs,
            directory,
            generations,
            handle,
            stop,
            _stopped: stopped,
        }
    }
    async fn shutdown(&mut self) -> SupervisorExit {
        self.stop.send(true).unwrap();
        timeout(WAIT, self.jobs.join_next())
            .await
            .unwrap()
            .unwrap()
            .unwrap()
    }
    async fn finish(&mut self) {
        self.shutdown().await.finish().await.unwrap();
    }
}

async fn request_socket(listener: &TcpListener) -> TcpStream {
    let (mut socket, _) = listener.accept().await.unwrap();
    let mut head = Vec::new();
    while !head.ends_with(b"\r\n\r\n") {
        assert!(head.len() < 8192);
        head.push(socket.read_u8().await.unwrap());
    }
    assert!(head.starts_with(b"GET /rules HTTP/1.1\r\n"));
    socket
}
async fn reply(socket: &mut TcpStream) {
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
async fn peer_closed(socket: &mut TcpStream) {
    match socket.read(&mut [0]).await {
        Ok(0) => {}
        Err(error) if error.kind() == io::ErrorKind::ConnectionReset => {}
        other => panic!("cancelled preparation still owns its socket: {other:?}"),
    }
}
async fn admit_when_idle(handle: &ReloadHandle, candidate: Config) -> ReloadReceipt {
    // Busy polls are admission checks, never retries of an accepted reload.
    loop {
        match handle.reload(candidate.clone()) {
            Ok(receipt) => return receipt,
            Err(ReloadError::Busy) => sleep(Duration::from_millis(10)).await,
            Err(error) => panic!("reload admission failed: {error}"),
        }
    }
}

#[tokio::test]
async fn admission_is_single_flight_even_before_the_supervisor_polls_or_after_receipt_drop() {
    timeout(WAIT, async {
        let (handle, requests) = channel();
        let first = handle.reload(config("direct")).unwrap();
        assert!(matches!(
            handle.reload(config("global")),
            Err(ReloadError::Busy)
        ));
        assert!(matches!(handle.reload_from_file(), Err(ReloadError::Busy)));
        drop(first);
        assert!(matches!(
            handle.reload(config("global")),
            Err(ReloadError::Busy)
        ));
        drop(requests);
        assert!(matches!(
            handle.reload(config("global")),
            Err(ReloadError::Stopped)
        ));
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn dropping_a_receipt_does_not_cancel_queued_or_preparing_work() {
    timeout(WAIT, async {
        let mut fixture = Fixture::new().await;
        let old = fixture.generations.pin().unwrap();
        let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let receipt = fixture
            .handle
            .reload(downloaded(origin.local_addr().unwrap()))
            .unwrap();
        drop(receipt);
        let mut socket = request_socket(&origin).await;
        assert!(matches!(
            fixture.handle.reload(config("global")),
            Err(ReloadError::Busy)
        ));
        assert!(Arc::ptr_eq(&fixture.generations.pin().unwrap(), &old));
        reply(&mut socket).await;
        while fixture.generations.pin().unwrap().snapshot().mode() != RoutingMode::Direct {
            tokio::task::yield_now().await;
        }
        assert_eq!(
            fs::read(fixture.directory.0.join("downloaded.txt")).unwrap(),
            b"new.synthetic.test\n"
        );
        admit_when_idle(&fixture.handle, config("global"))
            .await
            .await
            .unwrap();
        assert_eq!(
            fixture.generations.pin().unwrap().snapshot().mode(),
            RoutingMode::Global
        );
        assert_eq!(old.snapshot().mode(), RoutingMode::Rule);
        fixture.finish().await;
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn invalid_missing_resource_and_fixed_binding_candidates_preserve_old_generation_and_background(
) {
    timeout(WAIT, async {
        let mut fixture = Fixture::new().await;
        let old = fixture.generations.pin().unwrap();
        let mut invalid = config("direct");
        invalid.authentication = vec!["private-secret-malformed".into()];
        let error = fixture.handle.reload(invalid).unwrap().await.unwrap_err();
        assert!(matches!(error, ReloadError::InvalidConfig));
        assert!(!format!("{error:?} {error}").contains("private-secret"));
        assert!(Arc::ptr_eq(&fixture.generations.pin().unwrap(), &old));
        old_provider_alive(old.snapshot()).await;
        dns_alive(old.snapshot()).await;
        let missing = parse_config_str(&yaml(
            "direct",
            "rule-providers: {p: {type: file, behavior: domain, format: text, path: missing.txt}}",
        ))
        .unwrap();
        assert!(matches!(
            fixture.handle.reload(missing).unwrap().await,
            Err(ReloadError::PreparationFailed)
        ));
        assert!(Arc::ptr_eq(&fixture.generations.pin().unwrap(), &old));
        old_provider_alive(old.snapshot()).await;
        dns_alive(old.snapshot()).await;
        let mut binding = config("direct");
        binding.general.mixed_port = Some(17890);
        assert!(matches!(
            fixture.handle.reload(binding).unwrap().await,
            Err(ReloadError::RequiresRestart)
        ));
        assert!(Arc::ptr_eq(&fixture.generations.pin().unwrap(), &old));
        old_provider_alive(old.snapshot()).await;
        fixture
            .handle
            .reload(config("direct"))
            .unwrap()
            .await
            .unwrap();
        assert_eq!(
            fixture.generations.pin().unwrap().snapshot().mode(),
            RoutingMode::Direct
        );
        fixture.finish().await;
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn shutdown_cancels_slow_http_preparation_drains_staging_and_does_not_publish() {
    timeout(WAIT, async {
        let mut fixture = Fixture::new().await;
        let old = fixture.generations.pin().unwrap();
        let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let receipt = fixture
            .handle
            .reload(downloaded(origin.local_addr().unwrap()))
            .unwrap();
        let mut socket = request_socket(&origin).await;
        let exit = fixture.shutdown().await;
        assert!(matches!(receipt.await, Err(ReloadError::Stopped)));
        peer_closed(&mut socket).await;
        assert!(Arc::ptr_eq(&fixture.generations.pin().unwrap(), &old));
        assert!(!fixture.directory.0.join("downloaded.txt").exists());
        assert!(fs::read_dir(&fixture.directory.0)
            .unwrap()
            .all(|entry| !entry
                .unwrap()
                .file_name()
                .to_string_lossy()
                .starts_with(".mihomo-provider-")));
        assert!(matches!(
            fixture.handle.reload(config("global")),
            Err(ReloadError::Stopped)
        ));
        dns_alive(old.snapshot()).await;
        let dns = old.snapshot().dns_runtime().unwrap().unwrap().clone();
        exit.finish().await.unwrap();
        assert_eq!(
            dns.answer(query("after-finish.test."))
                .await
                .unwrap_err()
                .kind(),
            io::ErrorKind::NotConnected
        );
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn file_reload_reads_directory_config_and_keeps_relative_provider_root_after_bad_yaml() {
    timeout(WAIT, async {
        let mut fixture = Fixture::new().await;
        let old = fixture.generations.pin().unwrap();
        fs::write(fixture.directory.0.join("config.yaml"), b"rules: [private-secret-malformed\n").unwrap();
        let error = fixture.handle.reload_from_file().unwrap().await.unwrap_err();
        assert!(matches!(error, ReloadError::InvalidConfig));
        assert!(!format!("{error:?} {error}").contains("private-secret"));
        assert!(Arc::ptr_eq(&fixture.generations.pin().unwrap(), &old));
        old_provider_alive(old.snapshot()).await;
        fs::write(fixture.directory.0.join("relative.txt"), b"relative.synthetic.test\n").unwrap();
        fs::write(fixture.directory.0.join("config.yaml"), yaml("global", "rule-providers: {p: {type: file, behavior: domain, format: text, path: relative.txt}}")).unwrap();
        fixture.handle.reload_from_file().unwrap().await.unwrap();
        let current = fixture.generations.pin().unwrap();
        assert!(!Arc::ptr_eq(&current, &old));
        assert_eq!(current.snapshot().mode(), RoutingMode::Global);
        let catalog = current.snapshot().rule_provider_reader().pin();
        let flow = FlowMetadata::new(Network::Tcp, Destination::Domain("relative.synthetic.test".into()), 443);
        assert!(catalog.version(0).unwrap().data().matches(&flow, None));
        old_provider_alive(current.snapshot()).await;
        dns_alive(current.snapshot()).await;
        fixture.finish().await;
    }).await.unwrap();
}

#[tokio::test]
async fn retained_snapshot_keeps_dns_open_until_timer_reaps_after_last_pin_drops() {
    timeout(WAIT, async {
        let mut fixture = Fixture::new().await;
        let old = fixture.generations.pin().unwrap();
        let snapshot = old.snapshot().clone();
        let weak = Arc::downgrade(&snapshot);
        let dns = snapshot.dns_runtime().unwrap().unwrap().clone();
        fixture
            .handle
            .reload(config("direct"))
            .unwrap()
            .await
            .unwrap();
        drop(old);
        sleep(Duration::from_millis(250)).await;
        dns_alive(&snapshot).await;
        drop(snapshot);
        // No further request is submitted: only the supervisor's reap timer
        // can release this retired owner and close its private resolver.
        timeout(Duration::from_secs(2), async {
            loop {
                match dns.answer(query("reaped.synthetic.test.")).await {
                    Err(error) => {
                        assert_eq!(error.kind(), io::ErrorKind::NotConnected);
                        break;
                    }
                    Ok(answer) => assert_eq!(answer.answers.len(), 1),
                }
                sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap();
        assert!(weak.upgrade().is_none());
        dns_alive(fixture.generations.pin().unwrap().snapshot()).await;
        fixture.finish().await;
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn retired_capacity_rejects_without_closing_old_flow_and_recovers_after_pin_release() {
    timeout(WAIT, async {
        let mut fixture = Fixture::new().await;
        let initial = fixture.generations.pin().unwrap();
        let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target = origin.local_addr().unwrap();
        let flow = FlowMetadata::new(Network::Tcp, Destination::Ip(target.ip()), target.port());
        let mut tunnel = initial.snapshot().connect_tcp(&flow).await.unwrap();
        let (mut socket, _) = origin.accept().await.unwrap();
        drop(initial);
        let mut pins = Vec::new();
        for index in 0..4 {
            let current = fixture.generations.pin().unwrap();
            pins.push(current.snapshot().clone());
            let mut candidate = config(if index % 2 == 0 { "direct" } else { "global" });
            candidate.authentication = vec![format!("fixture:generation-{index}")];
            fixture.handle.reload(candidate).unwrap().await.unwrap();
        }
        let before = fixture.generations.pin().unwrap();
        assert!(matches!(
            fixture.handle.reload(config("rule")).unwrap().await,
            Err(ReloadError::RetainedLimit)
        ));
        assert!(Arc::ptr_eq(&fixture.generations.pin().unwrap(), &before));
        tunnel.write_all(b"old-flow").await.unwrap();
        let mut bytes = [0; 8];
        socket.read_exact(&mut bytes).await.unwrap();
        assert_eq!(&bytes, b"old-flow");
        dns_alive(&pins[0]).await;
        let released = pins.remove(1);
        let weak = Arc::downgrade(&released);
        drop(released);
        timeout(Duration::from_secs(2), async {
            while weak.upgrade().is_some() {
                sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap();
        fixture
            .handle
            .reload(config("rule"))
            .unwrap()
            .await
            .unwrap();
        assert_eq!(
            fixture.generations.pin().unwrap().snapshot().mode(),
            RoutingMode::Rule
        );
        socket.write_all(b"survived").await.unwrap();
        tunnel.read_exact(&mut bytes).await.unwrap();
        assert_eq!(&bytes, b"survived");
        tunnel.shutdown().await.unwrap();
        assert_eq!(socket.read(&mut [0]).await.unwrap(), 0);
        socket.shutdown().await.unwrap();
        drop(tunnel);
        drop(pins);
        drop(before);
        fixture.finish().await;
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn supervisor_stop_preserves_current_resolver_until_explicit_finish() {
    timeout(WAIT, async {
        let mut fixture = Fixture::new().await;
        let current = fixture.generations.pin().unwrap();
        let dns = current.snapshot().dns_runtime().unwrap().unwrap().clone();
        let exit = fixture.shutdown().await;
        assert!(matches!(
            fixture.handle.reload(config("direct")),
            Err(ReloadError::Stopped)
        ));
        dns_alive(current.snapshot()).await;
        exit.finish().await.unwrap();
        assert_eq!(
            dns.answer(query("finished.synthetic.test."))
                .await
                .unwrap_err()
                .kind(),
            io::ErrorKind::NotConnected
        );
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn global_stop_cancels_retired_probe_before_waiting_for_current_file_work() {
    timeout(WAIT, async {
        let directory = Directory::new();
        let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let initial = parse_config_str(&format!(
            "{}\nproxy-groups: [{{name: measured, type: url-test, proxies: [DIRECT], url: 'http://{}/health', interval: 3600, timeout: 5000}}]",
            yaml("rule", INLINE), origin.local_addr().unwrap()
        )).unwrap();
        let generations = RuntimeGenerations::from_config(&initial).unwrap();
        let old = generations.pin().unwrap();
        let health = old.snapshot().health_probe_budget();
        let resources = GenerationResources::prepare(
            &initial, &directory.0, old.snapshot().clone(), None,
        ).await.unwrap();
        let mut previous = resources.start(None).await.unwrap();
        let (mut old_probe, _) = origin.accept().await.unwrap();
        let mut head = Vec::new();
        while !head.ends_with(b"\r\n\r\n") {
            assert!(head.len() < 8192);
            head.push(old_probe.read_u8().await.unwrap());
        }
        assert!(head.starts_with(b"HEAD "));
        assert_eq!(health.in_use(), 1);

        let next = config("direct");
        let candidate = generations.compile_candidate(&next).unwrap();
        let prepared = GenerationResources::prepare(
            &next, &directory.0, candidate.snapshot().clone(), Some(old.snapshot()),
        ).await.unwrap();
        let mut current = prepared.start(Some(GenerationCommit {
            generations: generations.clone(), previous: old.clone(), candidate,
        })).await.unwrap();
        previous.retire().await.unwrap();
        assert_eq!(health.in_use(), 1, "retirement must retain the admitted HEAD probe");

        let (release, blocked) = oneshot::channel();
        let (entered, inside) = oneshot::channel();
        current.add_background(async move {
            entered.send(()).unwrap();
            // Simulate an already admitted, non-cancellable filesystem job.
            blocked.await.map_err(|_| io::Error::other("filesystem barrier dropped"))
        });
        let mut supervisor = Supervisor::new(current, generations.clone(), next, directory.0.clone());
        supervisor.retired.push(previous);
        let (_handle, requests) = channel();
        let (stop, _stopped) = watch::channel(false);
        let running = tokio::spawn(supervisor.run(requests, stop.clone()));
        inside.await.unwrap();
        stop.send_replace(true);

        // Cancellation must precede the probe's own five-second network
        // deadline; simply using WAIT would let timeout masquerade as cancel.
        timeout(Duration::from_secs(1), async {
            assert_eq!(old_probe.read(&mut [0; 1]).await.unwrap(), 0);
            while health.in_use() != 0 {
                tokio::task::yield_now().await;
            }
        }).await.expect("retired probe must cancel without waiting for current filesystem work");
        assert!(!running.is_finished(), "shutdown skipped an admitted filesystem job");
        dns_alive(old.snapshot()).await;
        release.send(()).unwrap();
        let exit = running.await.unwrap();
        dns_alive(old.snapshot()).await;
        exit.finish().await.unwrap();
        assert_eq!(health.in_use(), 0);
        assert_eq!(old.snapshot().dns_runtime().unwrap().unwrap()
            .answer(query("shutdown-finished.synthetic.test.")).await.unwrap_err().kind(),
            io::ErrorKind::NotConnected);
    }).await.unwrap();
}

#[tokio::test]
async fn shutdown_joins_an_admitted_commit_and_adopts_its_published_owner() {
    timeout(WAIT, async {
        let (entered, inside) = oneshot::channel();
        let (release, released) = std::sync::mpsc::sync_channel(1);
        let mut fixture = Fixture::with_hook(Some(Box::new(move || {
            entered.send(()).unwrap();
            released.recv_timeout(WAIT).unwrap();
        })))
        .await;
        let old = fixture.generations.pin().unwrap();
        let receipt = fixture.handle.reload(config("direct")).unwrap();
        inside.await.unwrap();
        fixture.stop.send(true).unwrap();
        assert!(
            timeout(Duration::from_millis(100), fixture.jobs.join_next())
                .await
                .is_err()
        );
        assert!(Arc::ptr_eq(&fixture.generations.pin().unwrap(), &old));
        release.send(()).unwrap();
        let exit = fixture.shutdown().await;
        receipt.await.unwrap();
        let current = fixture.generations.pin().unwrap();
        assert!(!Arc::ptr_eq(&current, &old));
        assert_eq!(current.snapshot().mode(), RoutingMode::Direct);
        dns_alive(old.snapshot()).await;
        dns_alive(current.snapshot()).await;
        let old_dns = old.snapshot().dns_runtime().unwrap().unwrap().clone();
        let current_dns = current.snapshot().dns_runtime().unwrap().unwrap().clone();
        drop(old);
        drop(current);
        exit.finish().await.unwrap();
        for dns in [old_dns, current_dns] {
            assert_eq!(
                dns.answer(query("commit-finished.synthetic.test."))
                    .await
                    .unwrap_err()
                    .kind(),
                io::ErrorKind::NotConnected
            );
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn shutdown_during_forced_commit_does_not_install_listeners_or_fail_normal_exit() {
    timeout(WAIT, async {
        let (control, manager) = crate::tcp_listeners::Manager::new(Vec::new()).unwrap();
        let (manager_stop, mut stopped) = watch::channel(false);
        let manager = tokio::spawn(manager.serve(
            Arc::new(mihomo_budget::Budget::new(1)),
            async move {
                let _ = stopped.changed().await;
            },
            |_, _| async {},
        ));
        let (entered, inside) = oneshot::channel();
        let (release, released) = std::sync::mpsc::sync_channel(1);
        let mut fixture = Fixture::with_hook_and_listeners(
            Some(Box::new(move || {
                entered.send(()).unwrap();
                released.recv_timeout(WAIT).unwrap();
            })),
            Some(control.clone()),
        )
        .await;
        let old = fixture.generations.pin().unwrap();
        let temporary = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = temporary.local_addr().unwrap();
        drop(temporary);
        let receipt = fixture
            .handle
            .http_request(mihomo_api::ConfigReloadRequest {
                payload: format!(
                    "{}\nmixed-port: {}\n",
                    yaml("direct", INLINE),
                    address.port()
                ),
                path: String::new(),
                force: true,
            })
            .unwrap();
        inside.await.unwrap();
        fixture.handle.close();
        fixture.stop.send_replace(true);
        manager_stop.send_replace(true);
        manager.await.unwrap().unwrap();
        assert_eq!(
            control.local_addrs().unwrap_err().kind(),
            io::ErrorKind::NotConnected
        );
        assert!(Arc::ptr_eq(&fixture.generations.pin().unwrap(), &old));
        release.send(()).unwrap();
        let exit = fixture.jobs.join_next().await.unwrap().unwrap();
        receipt.await.unwrap();
        let current = fixture.generations.pin().unwrap();
        assert_eq!(current.snapshot().mode(), RoutingMode::Direct);
        dns_alive(old.snapshot()).await;
        dns_alive(current.snapshot()).await;
        assert_eq!(
            control.local_addrs().unwrap_err().kind(),
            io::ErrorKind::NotConnected
        );
        assert!(TcpStream::connect(address).await.is_err());
        drop(old);
        drop(current);
        exit.finish().await.unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn stopped_dns_manager_does_not_turn_an_admitted_commit_into_a_shutdown_failure() {
    timeout(WAIT, async {
        let source = crate::generation_source::SnapshotSource::from(
            RuntimeGenerations::from_config(&parse_config_str("{}").unwrap()).unwrap(),
        );
        let (control, manager) = mihomo_dns::DnsListenerManager::bind(
            None,
            source,
            Arc::new(tokio::sync::Semaphore::new(32)),
            Arc::new(tokio::sync::Semaphore::new(16)),
        )
        .await
        .unwrap();
        let (manager_stop, mut stopped) = watch::channel(false);
        let manager = tokio::spawn(manager.serve(async move {
            let _ = stopped.changed().await;
        }));
        let (entered, inside) = oneshot::channel();
        let (release, released) = std::sync::mpsc::sync_channel(1);
        let mut fixture = Fixture::with_controls(
            Some(Box::new(move || {
                entered.send(()).unwrap();
                released.recv_timeout(WAIT).unwrap();
            })),
            ResourceControls {
                capacity: None,
                tcp: None,
                dns: Some(control.clone()),
                logging: None,
            },
        )
        .await;
        let tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = tcp.local_addr().unwrap();
        let udp = tokio::net::UdpSocket::bind(address).await.unwrap();
        drop((tcp, udp));
        let mut candidate = config("direct");
        candidate.dns.listen = address.to_string();
        let old = fixture.generations.pin().unwrap();
        let receipt = fixture.handle.reload(candidate).unwrap();
        inside.await.unwrap();
        fixture.handle.close();
        fixture.stop.send_replace(true);
        manager_stop.send_replace(true);
        manager.await.unwrap().unwrap();
        assert_eq!(
            control.local_addr().unwrap_err().kind(),
            io::ErrorKind::NotConnected
        );
        release.send(()).unwrap();
        let exit = fixture.jobs.join_next().await.unwrap().unwrap();
        receipt.await.unwrap();
        let current = fixture.generations.pin().unwrap();
        assert_eq!(current.snapshot().mode(), RoutingMode::Direct);
        dns_alive(old.snapshot()).await;
        dns_alive(current.snapshot()).await;
        assert!(TcpStream::connect(address).await.is_err());
        drop(tokio::net::UdpSocket::bind(address).await.unwrap());
        drop((old, current));
        exit.finish().await.unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn closing_admission_during_preparation_prevents_late_publish_without_stopping_old_background(
) {
    timeout(WAIT, async {
        let mut fixture = Fixture::new().await;
        let old = fixture.generations.pin().unwrap();
        let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let receipt = fixture
            .handle
            .reload(downloaded(origin.local_addr().unwrap()))
            .unwrap();
        let mut socket = request_socket(&origin).await;
        fixture.handle.close();
        // Closing admission must fence the prepared candidate independently
        // of polling the supervisor's global shutdown-watch branch.
        assert!(!*fixture.stop.borrow());
        assert!(matches!(
            fixture.handle.reload(config("global")),
            Err(ReloadError::Stopped)
        ));
        reply(&mut socket).await;
        assert!(matches!(receipt.await, Err(ReloadError::Stopped)));
        assert!(!*fixture.stop.borrow());
        assert!(Arc::ptr_eq(&fixture.generations.pin().unwrap(), &old));
        assert!(!fixture.directory.0.join("downloaded.txt").exists());
        assert!(fs::read_dir(&fixture.directory.0)
            .unwrap()
            .all(|entry| !entry
                .unwrap()
                .file_name()
                .to_string_lossy()
                .starts_with(".mihomo-provider-")));
        old_provider_alive(old.snapshot()).await;
        dns_alive(old.snapshot()).await;
        fixture.finish().await;
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn activation_worker_panic_stops_admission_and_preserves_old_resolver_until_finish() {
    timeout(WAIT, async {
        let mut fixture = Fixture::with_hook(Some(Box::new(|| {
            panic!("synthetic activation worker panic");
        })))
        .await;
        let old = fixture.generations.pin().unwrap();
        let old_dns = old.snapshot().dns_runtime().unwrap().unwrap().clone();
        let selected = b"synthetic retained selected cache";
        let fake_ip = b"synthetic retained fake-ip cache";
        fs::write(fixture.directory.0.join("selected-cache"), selected).unwrap();
        fs::write(fixture.directory.0.join("fake-ip-cache"), fake_ip).unwrap();
        let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let receipt = fixture
            .handle
            .reload(downloaded(origin.local_addr().unwrap()))
            .unwrap();
        let mut socket = request_socket(&origin).await;
        reply(&mut socket).await;
        assert!(matches!(receipt.await, Err(ReloadError::Unavailable)));
        assert!(*fixture.stop.borrow());
        assert!(matches!(
            fixture.handle.reload(config("global")),
            Err(ReloadError::Stopped)
        ));
        // Observe the supervisor's own fatal exit; do not send a shutdown
        // signal from this test and accidentally mask failure propagation.
        let exit = fixture.jobs.join_next().await.unwrap().unwrap();
        assert!(Arc::ptr_eq(&fixture.generations.pin().unwrap(), &old));
        assert_eq!(old.snapshot().mode(), RoutingMode::Rule);
        dns_alive(old.snapshot()).await;
        assert_eq!(
            fs::read(fixture.directory.0.join("selected-cache")).unwrap(),
            selected
        );
        assert_eq!(
            fs::read(fixture.directory.0.join("fake-ip-cache")).unwrap(),
            fake_ip
        );
        assert!(!fixture.directory.0.join("downloaded.txt").exists());
        assert!(fs::read_dir(&fixture.directory.0).unwrap().all(|entry| {
            let name = entry.unwrap().file_name();
            matches!(name.to_str(), Some("selected-cache" | "fake-ip-cache"))
        }));
        assert_eq!(
            exit.finish().await.unwrap_err().kind(),
            io::ErrorKind::Other
        );
        assert_eq!(
            old_dns
                .answer(query("panic-finished.synthetic.test."))
                .await
                .unwrap_err()
                .kind(),
            io::ErrorKind::NotConnected
        );
    })
    .await
    .unwrap();
}

#[cfg(unix)]
#[tokio::test]
async fn recovery_required_stops_supervisor_and_retains_cache_journal_and_backup() {
    timeout(WAIT, async {
        let mut fixture = Fixture::with_hook(Some(Box::new(|| {
            crate::provider_store::fail_activation(Some(0), true, false);
        })))
        .await;
        let old = fixture.generations.pin().unwrap();
        let old_dns = old.snapshot().dns_runtime().unwrap().unwrap().clone();
        let original = [0xff_u8, 0xfe];
        fs::write(fixture.directory.0.join("downloaded.txt"), original).unwrap();
        let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let receipt = fixture
            .handle
            .reload(downloaded(origin.local_addr().unwrap()))
            .unwrap();
        let mut socket = request_socket(&origin).await;
        reply(&mut socket).await;
        assert!(matches!(receipt.await, Err(ReloadError::RecoveryRequired)));
        assert!(*fixture.stop.borrow());
        assert!(matches!(
            fixture.handle.reload(config("global")),
            Err(ReloadError::Stopped)
        ));
        let exit = fixture.jobs.join_next().await.unwrap().unwrap();
        assert!(Arc::ptr_eq(&fixture.generations.pin().unwrap(), &old));
        assert!(old
            .snapshot()
            .resource_epoch()
            .with_current::<()>(|| panic!("recovery-blocked writer ran"))
            .is_err());
        dns_alive(old.snapshot()).await;
        let entries = fs::read_dir(&fixture.directory.0)
            .unwrap()
            .map(|entry| entry.unwrap().path())
            .collect::<Vec<_>>();
        let recovery = entries
            .iter()
            .find(|path| path.is_dir() && path.join("journal").is_file())
            .expect("failed rollback must retain its recovery journal");
        assert!(fs::read_to_string(recovery.join("journal"))
            .unwrap()
            .contains("recovery-required"));
        let backup = entries
            .iter()
            .find(|path| {
                path.file_name()
                    .unwrap()
                    .to_string_lossy()
                    .ends_with(".backup")
            })
            .expect("failed rollback must retain the original cache backup");
        assert_eq!(fs::read(backup).unwrap(), original);
        assert!(!fixture.directory.0.join("downloaded.txt").exists());
        assert!(exit.finish().await.is_err());
        assert_eq!(
            old_dns
                .answer(query("recovery-finished.synthetic.test."))
                .await
                .unwrap_err()
                .kind(),
            io::ErrorKind::NotConnected
        );
        assert!(recovery.join("journal").is_file());
        assert_eq!(fs::read(backup).unwrap(), original);
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn fatal_worker_without_a_returned_owner_closes_actual_publication_only_at_finish() {
    timeout(WAIT, async {
        type Publication = (
            RuntimeGenerations,
            Arc<mihomo_core::RuntimeGeneration>,
            Arc<mihomo_core::RuntimeGeneration>,
        );
        let (entered, inside) = oneshot::channel();
        let (publish, publication) = std::sync::mpsc::sync_channel::<Publication>(1);
        let mut fixture = Fixture::with_hook(Some(Box::new(move || {
            entered.send(()).unwrap();
            let (generations, previous, candidate) = publication.recv_timeout(WAIT).unwrap();
            drop(generations.try_commit(&previous, candidate).unwrap());
            panic!("synthetic worker panic after foreign publication");
        })))
        .await;
        let old = fixture.generations.pin().unwrap();
        let old_dns = old.snapshot().dns_runtime().unwrap().unwrap().clone();
        let receipt = fixture.handle.reload(config("direct")).unwrap();
        inside.await.unwrap();
        assert!(Arc::ptr_eq(&fixture.generations.pin().unwrap(), &old));
        let foreign_config = config("global");
        let foreign = fixture
            .generations
            .compile_candidate(&foreign_config)
            .unwrap();
        let prepared = GenerationResources::prepare(
            &foreign_config,
            &fixture.directory.0,
            foreign.snapshot().clone(),
            Some(old.snapshot()),
        )
        .await
        .unwrap();
        // This snapshot has initialized resources but deliberately never has
        // a RunningGenerationResources owner returned to the supervisor.
        drop(prepared);
        let foreign_dns = foreign.snapshot().dns_runtime().unwrap().unwrap().clone();
        assert!(publish
            .send((fixture.generations.clone(), old.clone(), foreign.clone()))
            .is_ok());
        assert!(matches!(receipt.await, Err(ReloadError::Unavailable)));
        assert!(*fixture.stop.borrow());
        assert!(matches!(
            fixture.handle.reload(config("rule")),
            Err(ReloadError::Stopped)
        ));
        let exit = fixture.jobs.join_next().await.unwrap().unwrap();
        assert!(Arc::ptr_eq(&fixture.generations.pin().unwrap(), &foreign));
        assert_eq!(foreign.snapshot().mode(), RoutingMode::Global);
        dns_alive(old.snapshot()).await;
        dns_alive(foreign.snapshot()).await;
        assert!(exit.finish().await.is_err());
        for dns in [old_dns, foreign_dns] {
            assert_eq!(
                dns.answer(query("unowned-finished.synthetic.test."))
                    .await
                    .unwrap_err()
                    .kind(),
                io::ErrorKind::NotConnected
            );
        }
    })
    .await
    .unwrap();
}
