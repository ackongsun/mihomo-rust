use super::*;

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::Duration;

use mihomo_config::parse_config_str;
use tokio::time::timeout;

use crate::service_diagnostics::{runtime_failure, ServiceKind};

const WAIT: Duration = Duration::from_secs(5);

fn configuration() -> Config {
    parse_config_str(
        "profile: {store-selected: false, store-fake-ip: false}\nrules: ['MATCH,DIRECT']",
    )
    .unwrap()
}

fn empty_owner(snapshot: Arc<RuntimeSnapshot>) -> RunningGenerationResources {
    GenerationResources {
        snapshot,
        directory: PathBuf::new(),
        providers: None,
        health: None,
        persistence: None,
        selected: false,
        background_stop: None,
        logging: None,
        capacity: None,
    }
    .start_tasks(false)
}

fn owner() -> RunningGenerationResources {
    empty_owner(Arc::new(
        RuntimeSnapshot::from_config(&configuration()).unwrap(),
    ))
}

fn assert_diagnostic(error: &io::Error, service: &str, exit: &str) {
    let diagnostic = runtime_failure(error).expect("background error retains service identity");
    assert_eq!(diagnostic.service(), service);
    assert_eq!(diagnostic.exit(), exit);
    assert!(!format!("{error:?} {error}").contains("private-service-sentinel"));
}

#[tokio::test]
async fn active_background_errors_and_unexpected_returns_keep_their_identity() {
    timeout(WAIT, async {
        let mut running = owner();
        running.add_background_as(ServiceKind::SelectedPersistence, async {
            Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "private-service-sentinel",
            ))
        });
        let error = running.join_next().await.unwrap().unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
        assert_diagnostic(&error, "selected-persistence", "returned-error");
        assert!(running.task_services.is_empty());
        running.add_background_as(ServiceKind::DnsPersistence, async { Ok(()) });
        let error = running.join_next().await.unwrap().unwrap_err();
        assert_diagnostic(&error, "dns-persistence", "unexpected-return");
        assert!(running.task_services.is_empty());
        running.finish().await.unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn panicked_and_cancelled_backgrounds_retain_the_registered_service() {
    timeout(WAIT, async {
        let mut running = owner();
        running.add_background_as(ServiceKind::HealthChecks, async {
            panic!("private-service-sentinel");
        });
        let error = running.join_next().await.unwrap().unwrap_err();
        assert_diagnostic(&error, "health-checks", "panic");
        assert!(running.task_services.is_empty());
        running.add_background_as(ServiceKind::RuleProviders, std::future::pending());
        running.tasks.abort_all();
        let error = running.join_next().await.unwrap().unwrap_err();
        assert_diagnostic(&error, "rule-providers", "cancelled");
        assert!(running.task_services.is_empty());
        running.finish().await.unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn normal_retirement_accepts_background_success_and_reclaims_service_entries() {
    timeout(WAIT, async {
        let mut running = owner();
        for service in [ServiceKind::RuleProviders, ServiceKind::SelectedPersistence] {
            let mut stopped = running.retiring.subscribe();
            running.add_background_as(service, async move {
                stopped
                    .changed()
                    .await
                    .map_err(|_| io::Error::other("stop sender disappeared"))?;
                Ok(())
            });
        }
        running.retire().await.unwrap();
        assert!(running.is_empty());
        assert!(running.task_services.is_empty());
        running.finish().await.unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn current_interrupted_error_propagates_but_retired_epoch_error_stays_ignored() {
    timeout(WAIT, async {
        let config = configuration();
        let generations = RuntimeGenerations::from_config(&config).unwrap();
        let previous = generations.pin().unwrap();
        let mut current = empty_owner(previous.snapshot().clone());
        current.add_background_as(ServiceKind::DnsPersistence, async {
            Err(io::Error::new(
                io::ErrorKind::Interrupted,
                "private-service-sentinel",
            ))
        });
        let error = current.stop().await.unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::Interrupted);
        assert_diagnostic(&error, "dns-persistence", "returned-error");
        let candidate = generations.compile_candidate(&config).unwrap();
        drop(generations.try_commit(&previous, candidate).unwrap());
        current.add_background_as(ServiceKind::SelectedPersistence, async {
            Err(io::Error::new(
                io::ErrorKind::Interrupted,
                "private-service-sentinel",
            ))
        });
        current.retire().await.unwrap();
        assert!(current.task_services.is_empty());
        current.finish().await.unwrap();
        generations
            .pin()
            .unwrap()
            .snapshot()
            .shutdown_resolver()
            .await;
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn stop_preserves_first_error_and_still_drains_later_failed_backgrounds() {
    timeout(WAIT, async {
        let mut running = owner();
        let (completed, first_complete) = oneshot::channel();
        running.add_background_as(ServiceKind::RuleProviders, async move {
            completed.send(()).unwrap();
            Err(io::Error::new(
                io::ErrorKind::ConnectionAborted,
                "private-service-sentinel",
            ))
        });
        let drained = Arc::new(AtomicBool::new(false));
        let cleaned = drained.clone();
        let mut stopped = running.retiring.subscribe();
        running.add_background_as(ServiceKind::DnsPersistence, async move {
            stopped.changed().await.unwrap();
            cleaned.store(true, Ordering::Release);
            Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "private-service-sentinel",
            ))
        });
        first_complete.await.unwrap();
        let error = running.stop().await.unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::ConnectionAborted);
        assert_diagnostic(&error, "rule-providers", "returned-error");
        assert!(drained.load(Ordering::Acquire));
        assert!(running.is_empty());
        assert!(running.task_services.is_empty());
        running.finish().await.unwrap();
    })
    .await
    .unwrap();
}

struct Directory(PathBuf);
impl Directory {
    fn new() -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let path = std::env::temp_dir().join(format!(
            "mihomo-service-identity-{}-{}",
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

#[tokio::test]
async fn actual_background_owners_register_all_four_service_kinds_before_polling() {
    timeout(WAIT, async {
        let directory = Directory::new();
        let config = parse_config_str("external-controller: '127.0.0.1:0'\nprofile: {store-selected: true, store-fake-ip: true}\ndns: {enable: true, enhanced-mode: fake-ip, use-hosts: false, use-system-hosts: false, nameserver: ['127.0.0.1:9']}\nrule-providers: {p: {type: inline, behavior: domain, payload: [synthetic-service.test]}}\nproxy-groups: [{name: measured, type: url-test, proxies: [DIRECT], url: 'http://127.0.0.1:9/health', interval: 3600}]\nrules: ['RULE-SET,p,DIRECT', 'MATCH,DIRECT']").unwrap();
        let snapshot = Arc::new(RuntimeSnapshot::from_config(&config).unwrap());
        let resources = GenerationResources::prepare(&config, &directory.0, snapshot, None).await.unwrap();
        resources.initialize_selected(&directory.0).unwrap();
        let mut running = resources.start(None).await.unwrap();
        assert_eq!(running.task_services.len(), 4);
        for expected in [ServiceKind::RuleProviders, ServiceKind::HealthChecks, ServiceKind::SelectedPersistence, ServiceKind::DnsPersistence] {
            assert_eq!(running.task_services.iter().filter(|(_, kind)| *kind == expected).count(), 1);
        }
        assert!(running.health_task.is_some());
        running.retire().await.unwrap();
        running.stop().await.unwrap();
        assert!(running.task_services.is_empty());
        assert!(running.health_task.is_none());
        running.finish().await.unwrap();
    }).await.unwrap();
}
