use super::*;

use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use hickory_resolver::proto::op::{Message, Query};
use hickory_resolver::proto::rr::{Name, RecordType};
use mihomo_common::{Destination, FlowMetadata, Network};
use mihomo_config::{parse_config_str, Config};
use mihomo_core::RuntimeGenerations;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::time::timeout;

const WAIT: Duration = Duration::from_secs(3);

struct Directory(PathBuf);

impl Directory {
    fn new() -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let path = std::env::temp_dir().join(format!(
            "mihomo-generation-resources-{}-{}",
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

fn config(extra: &str) -> Config {
    parse_config_str(&format!(
        "external-controller: '127.0.0.1:0'\nprofile: {{store-selected: true, store-fake-ip: true}}\ndns: {{enable: true, enhanced-mode: fake-ip, nameserver: ['127.0.0.1:9'], use-hosts: false, use-system-hosts: false}}\nproxy-groups: [{{name: chosen, type: select, proxies: [DIRECT, REJECT]}}]\nrules: ['MATCH,DIRECT']\n{extra}"
    ))
    .unwrap()
}

fn query(host: &str) -> Message {
    let mut message = Message::query();
    message.add_query(Query::query(Name::from_ascii(host).unwrap(), RecordType::A));
    message
}

async fn prepared(
    config: &Config,
    directory: &Directory,
) -> (GenerationResources, Arc<RuntimeSnapshot>) {
    let snapshot = Arc::new(RuntimeSnapshot::from_config(config).unwrap());
    let resources = GenerationResources::prepare(config, &directory.0, snapshot.clone(), None)
        .await
        .unwrap();
    resources.initialize_selected(&directory.0).unwrap();
    (resources, snapshot)
}

#[tokio::test]
async fn failed_preparation_preserves_context_and_closes_initialized_resolvers() {
    let directory = Directory::new();
    let config = config(
        "rule-providers: {missing: {type: file, behavior: domain, format: text, path: missing.txt}}",
    );
    let snapshot = Arc::new(RuntimeSnapshot::from_config(&config).unwrap());
    let error = GenerationResources::prepare(&config, &directory.0, snapshot.clone(), None)
        .await
        .err()
        .expect("a required missing source must reject preparation");
    assert!(error
        .to_string()
        .contains("initializing required rule providers"));
    assert!(error.chain().any(|cause| cause
        .downcast_ref::<io::Error>()
        .is_some_and(|error| error.kind() == io::ErrorKind::NotFound)));
    assert!(!directory.0.join("selected-cache").exists());
    let dns = snapshot.dns_runtime().unwrap().unwrap();
    assert_eq!(
        dns.answer(query("closed-after-failed-prepare.test."))
            .await
            .unwrap_err()
            .kind(),
        io::ErrorKind::NotConnected
    );
}

#[tokio::test]
async fn stopped_before_first_poll_starts_no_probe_or_periodic_cache_write() {
    let directory = Directory::new();
    let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = origin.local_addr().unwrap();
    let mut config = config(&format!(
        "rule-providers: {{cached: {{type: http, behavior: domain, format: text, path: provider.txt, url: 'http://{address}/provider', interval: 60}}}}"
    ));
    config.proxy_groups.extend(
        parse_config_str(&format!(
            "proxy-groups: [{{name: automatic, type: url-test, proxies: [DIRECT], url: 'http://{address}/probe', interval: 60}}]"
        ))
        .unwrap()
        .proxy_groups,
    );
    std::fs::write(directory.0.join("provider.txt"), b"+.cached.test\n").unwrap();
    let (resources, snapshot) = prepared(&config, &directory).await;
    snapshot.try_select_group("chosen", "REJECT").unwrap();
    snapshot
        .dns_runtime()
        .unwrap()
        .unwrap()
        .pool()
        .unwrap()
        .allocate("unflushed.test")
        .unwrap();
    let selected = std::fs::read(directory.0.join("selected-cache")).unwrap();
    let fake_ip = std::fs::read(directory.0.join("fake-ip-cache")).unwrap();
    let provider = std::fs::read(directory.0.join("provider.txt")).unwrap();

    // The current-thread runtime cannot poll the spawned owners before stop
    // publishes its signal. Every owner starts with an already-true receiver.
    let mut running = resources.start(None).await.unwrap();
    timeout(WAIT, running.stop()).await.unwrap().unwrap();
    assert!(running.is_empty());
    assert!(timeout(Duration::from_millis(100), origin.accept())
        .await
        .is_err());
    assert_eq!(
        std::fs::read(directory.0.join("selected-cache")).unwrap(),
        selected
    );
    assert_eq!(
        std::fs::read(directory.0.join("fake-ip-cache")).unwrap(),
        fake_ip
    );
    assert_eq!(
        std::fs::read(directory.0.join("provider.txt")).unwrap(),
        provider
    );
    assert!(snapshot.selected_dirty());
    timeout(WAIT, running.finish()).await.unwrap().unwrap();
}

#[tokio::test]
async fn stopping_background_owners_preserves_dns_and_an_established_tunnel() {
    timeout(WAIT, async {
        let directory = Directory::new();
        let (resources, snapshot) = prepared(&config(""), &directory).await;
        let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target = origin.local_addr().unwrap();
        let flow = FlowMetadata::new(Network::Tcp, Destination::Ip(target.ip()), target.port());
        let mut tunnel = snapshot.connect_tcp(&flow).await.unwrap();
        let (mut socket, _) = origin.accept().await.unwrap();
        let mut running = resources.start(None).await.unwrap();
        running.stop().await.unwrap();

        let dns = snapshot.dns_runtime().unwrap().unwrap();
        assert_eq!(
            dns.answer(query("after-background-stop.test."))
                .await
                .unwrap()
                .answers
                .len(),
            1
        );
        tunnel.write_all(b"old-flow").await.unwrap();
        let mut upload = [0; 8];
        socket.read_exact(&mut upload).await.unwrap();
        assert_eq!(&upload, b"old-flow");
        tunnel.shutdown().await.unwrap();
        assert_eq!(socket.read(&mut [0; 1]).await.unwrap(), 0);
        socket.write_all(b"tail").await.unwrap();
        socket.shutdown().await.unwrap();
        let mut tail = Vec::new();
        tunnel.read_to_end(&mut tail).await.unwrap();
        assert_eq!(tail, b"tail");
        running.finish().await.unwrap();
    })
    .await
    .expect("background retirement must not close an established tunnel");
}

#[tokio::test]
async fn finish_flushes_pending_choices_and_fake_ips_before_closing_resolvers() {
    let directory = Directory::new();
    let config = config("");
    let (resources, snapshot) = prepared(&config, &directory).await;
    snapshot.try_select_group("chosen", "REJECT").unwrap();
    let dns = snapshot.dns_runtime().unwrap().unwrap();
    let address = dns
        .pool()
        .unwrap()
        .allocate("saved-at-finish.test")
        .unwrap();
    let running = resources.start(None).await.unwrap();
    timeout(WAIT, running.finish()).await.unwrap().unwrap();
    assert!(!snapshot.selected_dirty());
    assert!(!dns.pool().unwrap().is_dirty());
    assert_eq!(
        dns.answer(query("closed-after-finish.test."))
            .await
            .unwrap_err()
            .kind(),
        io::ErrorKind::NotConnected
    );

    let restored = Arc::new(RuntimeSnapshot::from_config(&config).unwrap());
    restored.initialize_dns_with_router(&directory.0).unwrap();
    restored.initialize_selected(&directory.0).unwrap();
    assert_eq!(restored.proxy_info("chosen").unwrap().now, Some("REJECT"));
    assert_eq!(
        restored
            .dns_runtime()
            .unwrap()
            .unwrap()
            .pool()
            .unwrap()
            .reverse(address.into())
            .as_deref(),
        Some("saved-at-finish.test")
    );
    restored.shutdown_resolver().await;
}

#[tokio::test]
async fn finish_attempts_remaining_cleanup_after_a_cache_flush_error() {
    let directory = Directory::new();
    let (resources, snapshot) = prepared(&config(""), &directory).await;
    snapshot.try_select_group("chosen", "REJECT").unwrap();
    let dns = snapshot.dns_runtime().unwrap().unwrap();
    dns.pool().unwrap().allocate("flush-failure.test").unwrap();
    std::fs::remove_file(directory.0.join("fake-ip-cache")).unwrap();
    std::fs::create_dir(directory.0.join("fake-ip-cache")).unwrap();
    let running = resources.start(None).await.unwrap();
    assert!(timeout(WAIT, running.finish()).await.unwrap().is_err());
    assert!(!snapshot.selected_dirty(), "choice cleanup must still run");
    assert_eq!(
        dns.answer(query("closed-after-flush-error.test."))
            .await
            .unwrap_err()
            .kind(),
        io::ErrorKind::NotConnected
    );
}

#[tokio::test]
async fn a_background_failure_remains_primary_while_finish_closes_resolvers() {
    let directory = Directory::new();
    let (resources, snapshot) = prepared(&config(""), &directory).await;
    let mut running = resources.start(None).await.unwrap();
    running.add_background(async {
        Err(io::Error::new(
            io::ErrorKind::ConnectionAborted,
            "fixture subsystem failed",
        ))
    });
    let error = timeout(WAIT, running.finish()).await.unwrap().unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::ConnectionAborted);
    assert_eq!(
        snapshot
            .dns_runtime()
            .unwrap()
            .unwrap()
            .answer(query("closed-after-owner-error.test."))
            .await
            .unwrap_err()
            .kind(),
        io::ErrorKind::NotConnected
    );
}

#[tokio::test]
async fn inheritance_rejects_current_and_foreign_owners_without_closing_current_dns() {
    let directory = Directory::new();
    let config = config("");
    let generations = RuntimeGenerations::from_config(&config).unwrap();
    let current = generations.pin().unwrap();
    let resources =
        GenerationResources::prepare(&config, &directory.0, current.snapshot().clone(), None)
            .await
            .unwrap();
    resources.initialize_selected(&directory.0).unwrap();
    let foreign = RuntimeGenerations::from_config(&config).unwrap();
    let foreign_candidate = foreign.compile_candidate(&config).unwrap();
    for invalid in [current.snapshot(), foreign_candidate.snapshot()] {
        let error = GenerationResources::prepare(
            &config,
            &directory.0,
            invalid.clone(),
            Some(current.snapshot()),
        )
        .await
        .err()
        .expect("invalid inheritance cannot enter resource initialization");
        assert!(error.chain().any(|cause| cause
            .downcast_ref::<io::Error>()
            .is_some_and(|error| error.kind() == io::ErrorKind::InvalidInput)));
        assert_eq!(
            current
                .snapshot()
                .dns_runtime()
                .unwrap()
                .unwrap()
                .answer(query("current-owner-stays-open.test."))
                .await
                .unwrap()
                .answers
                .len(),
            1
        );
    }
    let candidate = generations.compile_candidate(&config).unwrap();
    let unpublished_previous = generations.compile_candidate(&config).unwrap();
    let error = GenerationResources::prepare(
        &config,
        &directory.0,
        candidate.snapshot().clone(),
        Some(unpublished_previous.snapshot()),
    )
    .await
    .err()
    .expect("an unpublished predecessor cannot provide live resources");
    assert!(error.chain().any(|cause| cause
        .downcast_ref::<io::Error>()
        .is_some_and(|error| error.kind() == io::ErrorKind::InvalidInput)));
    assert_eq!(
        current
            .snapshot()
            .dns_runtime()
            .unwrap()
            .unwrap()
            .answer(query("current-owner-still-open.test."))
            .await
            .unwrap()
            .answers
            .len(),
        1
    );
    resources.start(None).await.unwrap().finish().await.unwrap();
}

#[tokio::test]
async fn unpublished_and_retired_resources_cannot_start_background_work() {
    let directory = Directory::new();
    let config = config("");
    let generations = RuntimeGenerations::from_config(&config).unwrap();
    let current = generations.pin().unwrap();
    let resources =
        GenerationResources::prepare(&config, &directory.0, current.snapshot().clone(), None)
            .await
            .unwrap();
    resources.initialize_selected(&directory.0).unwrap();
    let before = std::fs::read(directory.0.join("fake-ip-cache")).unwrap();
    let candidate = generations.compile_candidate(&config).unwrap();
    let prepared = GenerationResources::prepare(
        &config,
        &directory.0,
        candidate.snapshot().clone(),
        Some(current.snapshot()),
    )
    .await
    .unwrap();
    assert_eq!(
        prepared
            .start(None)
            .await
            .err()
            .expect("unpublished start")
            .kind(),
        io::ErrorKind::Interrupted
    );
    assert_eq!(
        std::fs::read(directory.0.join("fake-ip-cache")).unwrap(),
        before
    );
    drop(generations.try_commit(&current, candidate.clone()).unwrap());
    assert_eq!(
        resources
            .start(None)
            .await
            .err()
            .expect("retired start")
            .kind(),
        io::ErrorKind::Interrupted
    );
    // No async disposal is implied by dropping a prepared owner. These test
    // pins still own both explicitly initialized resolver lifecycles.
    current.snapshot().shutdown_resolver().await;
    candidate.snapshot().shutdown_resolver().await;
}

#[tokio::test]
async fn inherited_owner_keeps_live_fake_ips_when_retired_resources_finish() {
    let directory = Directory::new();
    let config = config("");
    let generations = RuntimeGenerations::from_config(&config).unwrap();
    let old = generations.pin().unwrap();
    let resources =
        GenerationResources::prepare(&config, &directory.0, old.snapshot().clone(), None)
            .await
            .unwrap();
    resources.initialize_selected(&directory.0).unwrap();
    let mut old_running = resources.start(None).await.unwrap();
    old_running.stop().await.unwrap();
    let old_dns = old.snapshot().dns_runtime().unwrap().unwrap();
    let address = old_dns
        .pool()
        .unwrap()
        .allocate("unflushed-before-prepare.test")
        .unwrap();
    let before = std::fs::read(directory.0.join("fake-ip-cache")).unwrap();
    let selected_before = std::fs::read(directory.0.join("selected-cache")).unwrap();

    let candidate = generations.compile_candidate(&config).unwrap();
    let resources = GenerationResources::prepare(
        &config,
        &directory.0,
        candidate.snapshot().clone(),
        Some(old.snapshot()),
    )
    .await
    .unwrap();
    resources.initialize_selected(&directory.0).unwrap();
    let candidate_dns = candidate.snapshot().dns_runtime().unwrap().unwrap();
    assert!(Arc::ptr_eq(
        old_dns.pool().unwrap(),
        candidate_dns.pool().unwrap()
    ));
    let late = old_dns
        .pool()
        .unwrap()
        .allocate("allocated-during-prepare.test")
        .unwrap();
    for (address, host) in [
        (address, "unflushed-before-prepare.test"),
        (late, "allocated-during-prepare.test"),
    ] {
        assert_eq!(
            candidate_dns
                .pool()
                .unwrap()
                .reverse(address.into())
                .as_deref(),
            Some(host)
        );
    }
    assert_eq!(
        std::fs::read(directory.0.join("fake-ip-cache")).unwrap(),
        before
    );
    assert_eq!(
        std::fs::read(directory.0.join("selected-cache")).unwrap(),
        selected_before
    );

    drop(generations.try_commit(&old, candidate.clone()).unwrap());
    let mut new_running = resources.start(None).await.unwrap();
    new_running.stop().await.unwrap();
    // Model a previously admitted writer reporting its epoch rejection while
    // retirement drains; this must not turn normal retirement into failure.
    old_running.add_background(async {
        Err(io::Error::new(
            io::ErrorKind::Interrupted,
            "fixture retired writer",
        ))
    });
    old_running.finish().await.unwrap();
    assert_eq!(
        std::fs::read(directory.0.join("fake-ip-cache")).unwrap(),
        before
    );
    assert!(candidate_dns.pool().unwrap().is_dirty());
    assert_eq!(
        old_dns
            .answer(query("retired-is-closed.test."))
            .await
            .unwrap_err()
            .kind(),
        io::ErrorKind::NotConnected
    );
    assert_eq!(
        candidate_dns
            .answer(query("new-owner-stays-open.test."))
            .await
            .unwrap()
            .answers
            .len(),
        1
    );
    new_running.finish().await.unwrap();
    assert!(!candidate_dns.pool().unwrap().is_dirty());
    assert_ne!(
        std::fs::read(directory.0.join("fake-ip-cache")).unwrap(),
        before
    );
}

#[tokio::test]
async fn candidate_provider_staging_is_activated_before_background_work_starts() {
    for kind in ["file", "inline", "http"] {
        let directory = Directory::new();
        let old_config = config("");
        let generations = RuntimeGenerations::from_config(&old_config).unwrap();
        let previous = generations.pin().unwrap();
        let old = GenerationResources::prepare(
            &old_config,
            &directory.0,
            previous.snapshot().clone(),
            None,
        )
        .await
        .unwrap();
        old.initialize_selected(&directory.0).unwrap();
        let mut old = old.start(None).await.unwrap();
        old.stop().await.unwrap();
        let source = b"+.candidate.test\n";
        let mut origin = None;
        let plan = match kind {
            "file" => {
                std::fs::write(directory.0.join("provider.txt"), source).unwrap();
                "type: file, behavior: domain, format: text, path: provider.txt".to_string()
            }
            "inline" => "type: inline, behavior: domain, payload: ['+.candidate.test']".into(),
            "http" => {
                let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
                let address = listener.local_addr().unwrap();
                origin = Some(tokio::spawn(async move {
                    timeout(WAIT, async {
                        let (mut socket, _) = listener.accept().await.unwrap();
                        let mut head = Vec::new();
                        while !head.ends_with(b"\r\n\r\n") {
                            assert!(head.len() < 8192);
                            let mut byte = [0];
                            socket.read_exact(&mut byte).await.unwrap();
                            head.push(byte[0]);
                        }
                        let response = format!(
                            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            source.len()
                        );
                        socket.write_all(response.as_bytes()).await.unwrap();
                        socket.write_all(source).await.unwrap();
                        socket.shutdown().await.unwrap();
                    })
                    .await
                    .expect("candidate provider HTTP fixture deadline");
                }));
                format!("type: http, behavior: domain, format: text, path: provider.txt, url: 'http://{address}/rules', interval: 60")
            }
            _ => unreachable!(),
        };
        let config = config(&format!("rule-providers: {{candidate: {{{plan}}}}}"));
        let candidate = generations.compile_candidate(&config).unwrap();
        let resources = GenerationResources::prepare(
            &config,
            &directory.0,
            candidate.snapshot().clone(),
            Some(previous.snapshot()),
        )
        .await
        .unwrap();
        resources.initialize_selected(&directory.0).unwrap();
        if let Some(origin) = origin {
            origin.await.unwrap();
            assert!(!directory.0.join("provider.txt").exists());
        }
        let mut running = resources
            .start(Some(GenerationCommit {
                generations: generations.clone(),
                previous: previous.clone(),
                candidate,
            }))
            .await
            .unwrap();
        timeout(WAIT, running.stop()).await.unwrap().unwrap();
        assert!(!std::fs::read_dir(&directory.0).unwrap().any(|entry| {
            entry
                .unwrap()
                .file_name()
                .to_string_lossy()
                .starts_with(".mihomo-provider-candidate-")
        }));
        if kind == "http" {
            assert_eq!(
                std::fs::read(directory.0.join("provider.txt")).unwrap(),
                source
            );
        }
        old.finish().await.unwrap();
        running.finish().await.unwrap();
    }
}
