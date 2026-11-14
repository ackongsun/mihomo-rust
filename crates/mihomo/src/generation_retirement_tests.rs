use super::*;

use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Barrier, Weak};
use std::time::Duration;

use hickory_resolver::proto::op::{Message, Query};
use hickory_resolver::proto::rr::{Name, RecordType};
use mihomo_config::parse_config_str;
use mihomo_dns::DnsRuntime;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::oneshot;
use tokio::time::timeout;

const WAIT: Duration = Duration::from_secs(5);

struct Directory(PathBuf);

impl Directory {
    fn new() -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let path = std::env::temp_dir().join(format!(
            "mihomo-generation-retirement-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&path).unwrap();
        Self(path)
    }
}

impl Drop for Directory {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn config(extra: &str) -> Config {
    parse_config_str(&format!(
        "profile: {{store-selected: false, store-fake-ip: false}}\ndns: {{enable: true, enhanced-mode: fake-ip, use-hosts: false, use-system-hosts: false, nameserver: ['127.0.0.1:9']}}\nrules: ['MATCH,DIRECT']\n{extra}"
    )).unwrap()
}

fn query() -> Message {
    let mut query = Message::query();
    query.add_query(Query::query(
        Name::from_ascii("retirement.test.").unwrap(),
        RecordType::A,
    ));
    query
}

async fn assert_live(runtime: &DnsRuntime) {
    assert_eq!(runtime.answer(query()).await.unwrap().answers.len(), 1);
}

async fn assert_closed(runtime: &DnsRuntime) {
    assert_eq!(
        runtime.answer(query()).await.unwrap_err().kind(),
        io::ErrorKind::NotConnected
    );
}

async fn reclaimed(owner: RunningGenerationResources) {
    match owner.try_finish_retired().await {
        Ok(result) => result.unwrap(),
        Err(_) => panic!("a stopped retired owner without business pins must be reclaimed"),
    }
}

async fn retained(owner: RunningGenerationResources) -> RunningGenerationResources {
    match owner.try_finish_retired().await {
        Err(owner) => owner,
        Ok(_) => panic!("a live generation lease or background owner must block retirement"),
    }
}

struct Fixture {
    _directory: Directory,
    generations: RuntimeGenerations,
    previous: Option<Arc<RuntimeGeneration>>,
    owner: Option<RunningGenerationResources>,
    weak: Weak<RuntimeSnapshot>,
    dns: Arc<DnsRuntime>,
}

impl Fixture {
    async fn retired() -> Self {
        let directory = Directory::new();
        let config = config("");
        let generations = RuntimeGenerations::from_config(&config).unwrap();
        let previous = generations.pin().unwrap();
        let resources =
            GenerationResources::prepare(&config, &directory.0, previous.snapshot().clone(), None)
                .await
                .unwrap();
        let owner = resources.start(None).await.unwrap();
        let weak = Arc::downgrade(previous.snapshot());
        let dns = previous.snapshot().dns_runtime().unwrap().unwrap().clone();
        let candidate = generations.compile_candidate(&config).unwrap();
        candidate
            .snapshot()
            .initialize_dns_with_router_from(previous.snapshot(), &directory.0)
            .unwrap();
        drop(generations.try_commit(&previous, candidate).unwrap());
        Self {
            _directory: directory,
            generations,
            previous: Some(previous),
            owner: Some(owner),
            weak,
            dns,
        }
    }

    async fn finish_current(&self) {
        self.generations
            .pin()
            .unwrap()
            .snapshot()
            .shutdown_resolver()
            .await;
    }
}

#[tokio::test]
async fn retired_snapshot_business_pin_defers_close_until_its_last_release() {
    timeout(WAIT, async {
        let mut fixture = Fixture::retired().await;
        let business_pin = fixture.weak.upgrade().unwrap();
        drop(fixture.previous.take());
        let mut owner = fixture.owner.take().unwrap();
        owner.stop().await.unwrap();
        let owner = retained(owner).await;
        assert_live(&fixture.dns).await;
        drop(business_pin);
        reclaimed(owner).await;
        assert!(fixture.weak.upgrade().is_none());
        assert_closed(&fixture.dns).await;
        fixture.finish_current().await;
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn retired_generation_pin_also_blocks_reclamation_and_returns_the_owner() {
    timeout(WAIT, async {
        let mut fixture = Fixture::retired().await;
        let mut owner = fixture.owner.take().unwrap();
        owner.stop().await.unwrap();
        let owner = retained(owner).await;
        assert_live(&fixture.dns).await;
        drop(fixture.previous.take());
        reclaimed(owner).await;
        assert!(fixture.weak.upgrade().is_none());
        assert_closed(&fixture.dns).await;
        fixture.finish_current().await;
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn empty_retired_owner_still_requires_an_explicit_stop() {
    timeout(WAIT, async {
        let mut fixture = Fixture::retired().await;
        drop(fixture.previous.take());
        let mut owner = retained(fixture.owner.take().unwrap()).await;
        assert!(owner.is_empty());
        assert_live(&fixture.dns).await;
        // With no watch receivers, send(true) would not retain the stop bit.
        owner.stop().await.unwrap();
        reclaimed(owner).await;
        assert!(fixture.weak.upgrade().is_none());
        fixture.finish_current().await;
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn active_owner_is_not_reclaimed_even_after_its_backgrounds_stop() {
    timeout(WAIT, async {
        let directory = Directory::new();
        let config = config("");
        let generations = RuntimeGenerations::from_config(&config).unwrap();
        let current = generations.pin().unwrap();
        let resources =
            GenerationResources::prepare(&config, &directory.0, current.snapshot().clone(), None)
                .await
                .unwrap();
        let mut owner = resources.start(None).await.unwrap();
        owner.stop().await.unwrap();
        let owner = retained(owner).await;
        assert_live(current.snapshot().dns_runtime().unwrap().unwrap()).await;
        assert!(Arc::ptr_eq(&current, &generations.pin().unwrap()));
        owner.finish().await.unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn pending_backgrounds_prevent_reclamation_after_stop_is_requested() {
    timeout(WAIT, async {
        let mut fixture = Fixture::retired().await;
        drop(fixture.previous.take());
        let mut owner = fixture.owner.take().unwrap();
        let (release, released) = oneshot::channel();
        // Deliberately retain no snapshot in this task: the task-empty gate
        // must independently prevent premature resolver closure.
        owner.add_background(async move {
            let _ = released.await;
            Ok(())
        });
        owner.request_stop();
        let mut owner = retained(owner).await;
        assert_live(&fixture.dns).await;
        release.send(()).unwrap();
        owner.stop().await.unwrap();
        reclaimed(owner).await;
        assert!(fixture.weak.upgrade().is_none());
        fixture.finish_current().await;
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn weak_upgrade_racing_reclamation_either_keeps_a_live_pin_or_cannot_upgrade() {
    timeout(WAIT, async {
        for _ in 0..8 {
            let mut fixture = Fixture::retired().await;
            drop(fixture.previous.take());
            let mut owner = fixture.owner.take().unwrap();
            owner.stop().await.unwrap();
            let barrier = Arc::new(Barrier::new(2));
            let upgrading = barrier.clone();
            let weak = fixture.weak.clone();
            let contender = std::thread::spawn(move || {
                upgrading.wait();
                weak.upgrade()
            });
            barrier.wait();
            let retirement = owner.try_finish_retired().await;
            let pin = contender.join().unwrap();
            match (retirement, pin) {
                (Ok(result), None) => result.unwrap(),
                (Err(owner), Some(pin)) => {
                    assert_live(pin.dns_runtime().unwrap().unwrap()).await;
                    drop(pin);
                    reclaimed(owner).await;
                }
                _ => panic!("reclamation and Weak upgrade must have one coherent winner"),
            }
            assert!(fixture.weak.upgrade().is_none());
            assert_closed(&fixture.dns).await;
            fixture.finish_current().await;
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn discard_prepared_candidate_removes_staging_and_closes_only_candidate_dns() {
    timeout(WAIT, async {
        let directory = Directory::new();
        let initial = config("rule-providers: {one: {type: inline, behavior: domain, payload: [old.test]}}");
        let generations = RuntimeGenerations::from_config(&initial).unwrap();
        let previous = generations.pin().unwrap();
        let active = GenerationResources::prepare(&initial, &directory.0, previous.snapshot().clone(), None).await.unwrap();
        let cache = directory.0.join("provider.txt");
        fs::write(&cache, [0xff, 0xfe]).unwrap();
        let before = fs::read(&cache).unwrap();
        let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = origin.local_addr().unwrap();
        let serving = tokio::spawn(async move {
            let (mut socket, _) = origin.accept().await.unwrap();
            let mut head = Vec::new();
            while !head.ends_with(b"\r\n\r\n") {
                assert!(head.len() < 8192);
                let mut byte = [0];
                socket.read_exact(&mut byte).await.unwrap();
                head.push(byte[0]);
            }
            let body = b"new.test\n";
            socket.write_all(format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", body.len()).as_bytes()).await.unwrap();
            socket.write_all(body).await.unwrap();
        });
        let replacement = config(&format!("rule-providers: {{one: {{type: http, behavior: domain, format: text, path: provider.txt, url: 'http://{address}/rules', interval: 0}}}}"));
        let candidate = generations.compile_candidate(&replacement).unwrap();
        let prepared = GenerationResources::prepare(&replacement, &directory.0, candidate.snapshot().clone(), Some(previous.snapshot())).await.unwrap();
        serving.await.unwrap();
        assert!(fs::read_dir(&directory.0).unwrap().any(|entry| entry.unwrap().file_name().to_string_lossy().starts_with(".mihomo-provider-candidate-")));
        prepared.discard().await.unwrap();
        assert_eq!(fs::read(&cache).unwrap(), before);
        assert!(fs::read_dir(&directory.0).unwrap().all(|entry| !entry.unwrap().file_name().to_string_lossy().starts_with(".mihomo-provider-")));
        assert!(Arc::ptr_eq(&generations.pin().unwrap(), &previous));
        assert_closed(candidate.snapshot().dns_runtime().unwrap().unwrap()).await;
        assert_live(previous.snapshot().dns_runtime().unwrap().unwrap()).await;
        // A mistaken discard of startup resources must not close Current.
        assert_eq!(active.discard().await.unwrap_err().kind(), io::ErrorKind::InvalidInput);
        assert_live(previous.snapshot().dns_runtime().unwrap().unwrap()).await;
        previous.snapshot().shutdown_resolver().await;
    }).await.unwrap();
}

#[tokio::test]
async fn admitted_commit_during_shutdown_publishes_without_starting_new_backgrounds() {
    timeout(WAIT, async {
        let directory = Directory::new();
        let config = config(
            "rule-providers: {one: {type: inline, behavior: domain, payload: [candidate.test]}}",
        );
        let generations = RuntimeGenerations::from_config(&config).unwrap();
        let previous = generations.pin().unwrap();
        let active =
            GenerationResources::prepare(&config, &directory.0, previous.snapshot().clone(), None)
                .await
                .unwrap();
        let candidate = generations.compile_candidate(&config).unwrap();
        let prepared = GenerationResources::prepare(
            &config,
            &directory.0,
            candidate.snapshot().clone(),
            Some(previous.snapshot()),
        )
        .await
        .unwrap();
        assert!(
            prepared.providers.is_some(),
            "ordinary startup would spawn a provider owner"
        );
        let (stop, stopped) = watch::channel(true);
        let running = prepared
            .with_background_stop(stopped)
            .start(Some(GenerationCommit {
                generations: generations.clone(),
                previous: previous.clone(),
                candidate: candidate.clone(),
            }))
            .await
            .unwrap();
        // Check immediately, before stop or any task joining can hide a
        // background task that was incorrectly created during shutdown.
        assert!(running.is_empty());
        assert!(Arc::ptr_eq(&generations.pin().unwrap(), &candidate));
        assert_eq!(
            candidate
                .snapshot()
                .update_rule_provider("one")
                .await
                .unwrap_err()
                .kind(),
            io::ErrorKind::NotConnected
        );
        assert_live(candidate.snapshot().dns_runtime().unwrap().unwrap()).await;
        running.finish().await.unwrap();
        assert_closed(candidate.snapshot().dns_runtime().unwrap().unwrap()).await;
        drop(stop);
        drop(active);
        previous.snapshot().shutdown_resolver().await;
    })
    .await
    .unwrap();
}
