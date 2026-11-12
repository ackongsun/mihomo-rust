use super::Prepared;

use std::io;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use mihomo_common::{Destination, FlowMetadata, Network};
use mihomo_core::RuntimeSnapshot;
use tokio::sync::{watch, Notify};
use tokio::task::JoinSet;
use tokio::time::{sleep, timeout};

struct SchedulerDirectory(PathBuf);

impl SchedulerDirectory {
    fn new() -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        loop {
            let path = std::env::temp_dir().join(format!(
                "mihomo-provider-scheduler-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            match std::fs::create_dir(&path) {
                Ok(()) => return Self(path),
                Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
                Err(error) => panic!("cannot create scheduler fixture directory: {error}"),
            }
        }
    }
}

impl Drop for SchedulerDirectory {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

enum Finished {
    Actor(io::Result<()>),
    Caller,
}

struct RunningScheduler {
    stop: watch::Sender<bool>,
    jobs: JoinSet<Finished>,
}

impl RunningScheduler {
    async fn finish(mut self) {
        self.stop.send(true).unwrap();
        timeout(Duration::from_secs(3), async {
            let mut actors = 0;
            let mut callers = 0;
            while let Some(result) = self.jobs.join_next().await {
                match result.unwrap() {
                    Finished::Actor(result) => {
                        result.unwrap();
                        actors += 1;
                    }
                    Finished::Caller => callers += 1,
                }
            }
            assert_eq!(actors, 1);
            assert_eq!(callers, 32);
        })
        .await
        .expect("provider actor and all callers must stop within three seconds");
    }
}

impl Drop for RunningScheduler {
    fn drop(&mut self) {
        let _ = self.stop.send(true);
        // JoinSet also aborts its tasks on Drop, including assertion/timeout
        // failures. No caller or actor is detached from the fixture lifetime.
        self.jobs.abort_all();
    }
}

fn scheduler_flow(host: &str) -> FlowMetadata {
    FlowMetadata::new(Network::Tcp, Destination::Domain(host.into()), 443)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn continuous_manual_inline_updates_do_not_starve_file_polling_or_shutdown() {
    let directory = SchedulerDirectory::new();
    let source = directory.0.join("source.txt");
    std::fs::write(&source, b"old.test\n").unwrap();
    let config = mihomo_config::parse_config_str(concat!(
        "profile: {store-selected: false}\n",
        "rule-providers:\n",
        "  file: {type: file, behavior: domain, format: text, path: source.txt}\n",
        "  hot: {type: inline, behavior: domain, payload: [hot.test]}\n",
        "rules: ['RULE-SET,file,REJECT', 'MATCH,DIRECT']",
    ))
    .unwrap();
    let snapshot = Arc::new(RuntimeSnapshot::from_config(&config).unwrap());
    let actor = timeout(
        Duration::from_secs(3),
        Prepared::prepare(
            snapshot.clone(),
            &directory.0,
            &directory.0.join("mihomo.log"),
        ),
    )
    .await
    .unwrap()
    .unwrap()
    .unwrap();
    let old = scheduler_flow("old.test");
    let new = scheduler_flow("new.test");
    assert_eq!(
        snapshot.resolve_route(&old, None, None).unwrap(),
        Some("REJECT")
    );
    assert_eq!(
        snapshot.resolve_route(&new, None, None).unwrap(),
        Some("DIRECT")
    );
    let file_index = snapshot
        .rule_provider_plans()
        .iter()
        .position(|(name, _)| name == "file")
        .unwrap();
    let reader = snapshot.rule_provider_reader();
    let (stop, stopped) = watch::channel(false);
    let mut running = RunningScheduler {
        stop,
        jobs: JoinSet::new(),
    };
    running
        .jobs
        .spawn(async move { Finished::Actor(actor.serve(stopped).await) });
    let completions = Arc::new(AtomicUsize::new(0));
    let completed = Arc::new(Notify::new());
    for _ in 0..32 {
        let snapshot = snapshot.clone();
        let completions = completions.clone();
        let completed = completed.clone();
        let mut stopped = running.stop.subscribe();
        running.jobs.spawn(async move {
            while !*stopped.borrow() {
                tokio::select! {
                    biased;
                    _ = stopped.changed() => break,
                    result = snapshot.update_rule_provider("hot") => match result {
                        Ok(()) => {
                            completions.fetch_add(1, Ordering::Relaxed);
                            completed.notify_one();
                        }
                        Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                            tokio::task::yield_now().await;
                        }
                        Err(_) if *stopped.borrow() => break,
                        Err(error) => panic!("unexpected manual update error: {:?}", error.kind()),
                    },
                }
            }
            Finished::Caller
        });
    }
    assert_eq!(running.jobs.len(), 33);
    timeout(Duration::from_secs(3), async {
        while completions.load(Ordering::Relaxed) == 0 {
            completed.notified().await;
        }
    })
    .await
    .expect("the sustained manual update load must begin before replacing the file");

    // The fixture producer replaces its file; the provider actor only reads
    // it. Keep all manual callers running until real routing sees publication.
    let replacement = directory.0.join("replacement.txt");
    std::fs::write(&replacement, b"new.test\n").unwrap();
    let before_publication = completions.load(Ordering::Relaxed);
    std::fs::rename(&replacement, &source).unwrap();
    timeout(Duration::from_secs(4), async {
        loop {
            let published = {
                let catalog = reader.pin_serving().unwrap();
                let data = catalog.version(file_index).unwrap().data();
                data.matches(&new, None) && !data.matches(&old, None)
            };
            if published {
                assert_eq!(
                    snapshot.resolve_route(&new, None, None).unwrap(),
                    Some("REJECT")
                );
                assert_eq!(
                    snapshot.resolve_route(&old, None, None).unwrap(),
                    Some("DIRECT")
                );
                break;
            }
            sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("file polling must publish within four seconds under continuous manual updates");
    assert!(completions.load(Ordering::Relaxed) > before_publication);
    assert_eq!(std::fs::read(&source).unwrap(), b"new.test\n");
    running.finish().await;
    assert_eq!(std::fs::read_dir(&directory.0).unwrap().count(), 1);
}
