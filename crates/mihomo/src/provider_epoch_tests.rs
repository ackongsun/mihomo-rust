use super::*;

use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};

use mihomo_common::{Destination, FlowMetadata, Network};
use mihomo_config::{parse_config_str, Config};
use mihomo_core::{RuntimeGeneration, RuntimeGenerations};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::task::JoinSet;
use tokio::time::timeout;

const WAIT: Duration = Duration::from_secs(5);

struct Directory(PathBuf);
impl Directory {
    fn new() -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let path = std::env::temp_dir().join(format!(
            "mihomo-provider-epoch-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir(&path).unwrap();
        Self(path)
    }
    fn entries(&self) -> Vec<String> {
        let mut entries = std::fs::read_dir(&self.0)
            .unwrap()
            .map(|entry| entry.unwrap().file_name().to_str().unwrap().to_string())
            .collect::<Vec<_>>();
        entries.sort();
        entries
    }
}
impl Drop for Directory {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn config(address: SocketAddr, suffix: &str) -> Config {
    parse_config_str(&format!(
        "profile: {{store-selected: false}}\nrule-providers:\n  remote:\n    type: http\n    behavior: domain\n    format: text\n    path: cache.txt\n    interval: 0\n    url: http://{address}/rules\n{suffix}\nrules: ['RULE-SET,remote,REJECT', 'MATCH,DIRECT']"
    ))
    .unwrap()
}

fn generations(config: &Config) -> (RuntimeGenerations, Arc<RuntimeGeneration>) {
    generations_with_candidate(config, config)
}

fn generations_with_candidate(
    initial: &Config,
    config: &Config,
) -> (RuntimeGenerations, Arc<RuntimeGeneration>) {
    let generations = RuntimeGenerations::from_config(initial).unwrap();
    let candidate = generations.compile_candidate(config).unwrap();
    candidate.snapshot().initialize_resolver().unwrap();
    (generations, candidate)
}

fn target(snapshot: &RuntimeSnapshot, domain: &str) -> String {
    snapshot
        .resolve_route(
            &FlowMetadata::new(Network::Tcp, Destination::Domain(domain.into()), 443),
            None,
            None,
        )
        .unwrap()
        .unwrap()
        .to_string()
}

async fn read_head(socket: &mut tokio::net::TcpStream) {
    let mut head = Vec::new();
    while !head.ends_with(b"\r\n\r\n") {
        assert!(head.len() < 8192);
        let mut byte = [0];
        socket.read_exact(&mut byte).await.unwrap();
        head.push(byte[0]);
    }
}

struct Origin {
    address: SocketAddr,
    jobs: JoinSet<()>,
}
impl Origin {
    async fn body(body: &'static [u8]) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let mut jobs = JoinSet::new();
        jobs.spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            read_head(&mut socket).await;
            let _ = socket
                .write_all(
                    format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        body.len()
                    )
                    .as_bytes(),
                )
                .await;
            // A bounded client may deliberately close while rejecting a body.
            let _ = socket.write_all(body).await;
        });
        Self { address, jobs }
    }
    async fn finish(mut self) {
        timeout(WAIT, async {
            while let Some(result) = self.jobs.join_next().await {
                result.unwrap();
            }
        })
        .await
        .unwrap();
    }
}

#[tokio::test]
async fn candidate_download_is_private_and_drop_removes_staged_sources() {
    timeout(WAIT, async {
        let directory = Directory::new();
        let origin = Origin::body(b"new.test\n").await;
        let (generations, candidate) = generations(&config(origin.address, ""));
        let mut prepared = Prepared::prepare_candidate(
            candidate.snapshot().clone(),
            &directory.0,
            &directory.0.join("core.log"),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(target(candidate.snapshot(), "new.test"), "REJECT");
        assert!(!directory.0.join("cache.txt").exists());
        let staging = prepared.staging.as_ref().unwrap().root.clone();
        assert!(staging.is_dir());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                std::fs::metadata(&staging).unwrap().permissions().mode() & 0o777,
                0o700
            );
        }
        assert_eq!(
            prepared.activate_staged().await.unwrap_err().kind(),
            io::ErrorKind::Interrupted
        );
        assert!(!directory.0.join("cache.txt").exists());
        drop(prepared);
        assert!(!staging.exists());
        assert!(directory.entries().is_empty());
        candidate.snapshot().shutdown_resolver().await;
        generations
            .pin()
            .unwrap()
            .snapshot()
            .shutdown_resolver()
            .await;
        origin.finish().await;
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn invalid_candidate_download_preserves_the_live_cache_and_reclaims_staging() {
    timeout(WAIT, async {
        let directory = Directory::new();
        let original = b"live.test\n";
        std::fs::write(directory.0.join("cache.txt"), original).unwrap();
        let before = directory.entries();
        let origin = Origin::body(b"\xff\xfe").await;
        let initial = config(origin.address, "");
        let mut replacement = initial.clone();
        replacement.rule_providers.get_mut("remote").unwrap().path =
            Some("candidate-cache.txt".into());
        let (generations, candidate) = generations_with_candidate(&initial, &replacement);
        let old = generations.pin().unwrap();
        let active = Prepared::prepare(
            old.snapshot().clone(),
            &directory.0,
            &directory.0.join("core.log"),
        )
        .await
        .unwrap()
        .unwrap();
        assert!(Prepared::prepare_candidate(
            candidate.snapshot().clone(),
            &directory.0,
            &directory.0.join("core.log")
        )
        .await
        .is_err());
        assert_eq!(
            std::fs::read(directory.0.join("cache.txt")).unwrap(),
            original
        );
        assert_eq!(directory.entries(), before);
        assert_eq!(target(old.snapshot(), "live.test"), "REJECT");
        assert!(!directory.0.join("candidate-cache.txt").exists());
        drop(active);
        old.snapshot().shutdown_resolver().await;
        candidate.snapshot().shutdown_resolver().await;
        origin.finish().await;
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn activation_writes_only_current_epoch_and_retired_download_304_and_file_publish_are_rejected(
) {
    timeout(WAIT, async {
        let directory = Directory::new();
        std::fs::write(directory.0.join("cache.txt"), b"old.test\n").unwrap();
        let config = config("127.0.0.1:9".parse().unwrap(), "");
        let (generations, candidate) = generations(&config);
        let old = generations.pin().unwrap();
        let mut active = Prepared::prepare(
            old.snapshot().clone(),
            &directory.0,
            &directory.0.join("core.log"),
        )
        .await
        .unwrap()
        .unwrap();
        let mut staged = Prepared::prepare_candidate(
            candidate.snapshot().clone(),
            &directory.0,
            &directory.0.join("core.log"),
        )
        .await
        .unwrap()
        .unwrap();
        let old_hash = active.states[0].hash.unwrap();
        staged
            .publish(0, Source::Download(b"new.test\n".to_vec()))
            .await
            .unwrap();
        assert_eq!(target(candidate.snapshot(), "new.test"), "REJECT");
        assert_eq!(target(old.snapshot(), "new.test"), "DIRECT");
        assert_eq!(
            std::fs::read(directory.0.join("cache.txt")).unwrap(),
            b"old.test\n"
        );
        let staging = staged.staging.as_ref().unwrap().root.clone();
        drop(generations.try_commit(&old, candidate.clone()).unwrap());
        staged.activate_staged().await.unwrap();
        assert!(staged.staging.is_none());
        assert!(!staging.exists());
        assert_eq!(
            std::fs::read(directory.0.join("cache.txt")).unwrap(),
            b"new.test\n"
        );
        for source in [
            Source::Download(b"late.test\n".to_vec()),
            Source::NotModified(old_hash),
            Source::File { initial: false },
            Source::Inline,
        ] {
            assert_eq!(
                active.publish(0, source).await.unwrap_err().kind(),
                io::ErrorKind::Interrupted
            );
            assert_eq!(
                std::fs::read(directory.0.join("cache.txt")).unwrap(),
                b"new.test\n"
            );
            assert_eq!(target(old.snapshot(), "old.test"), "REJECT");
            assert_eq!(target(old.snapshot(), "new.test"), "DIRECT");
        }
        drop(active);
        drop(staged);
        old.snapshot().shutdown_resolver().await;
        candidate.snapshot().shutdown_resolver().await;
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn a_304_response_arriving_after_publication_cannot_rewrite_cache_or_catalog() {
    timeout(WAIT, async {
        let directory = Directory::new();
        std::fs::write(directory.0.join("cache.txt"), b"old.test\n").unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let (arrived, observed) = oneshot::channel();
        let (release, released) = oneshot::channel();
        let config = config(listener.local_addr().unwrap(), "");
        let mut jobs = JoinSet::new();
        jobs.spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            read_head(&mut socket).await;
            arrived.send(()).unwrap();
            released.await.unwrap();
            socket.write_all(b"HTTP/1.1 304 Not Modified\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").await.unwrap();
        });
        let (generations, candidate) = generations(&config);
        let old = generations.pin().unwrap();
        old.snapshot().initialize_resolver().unwrap();
        let mut active = Prepared::prepare(old.snapshot().clone(), &directory.0, &directory.0.join("core.log")).await.unwrap().unwrap();
        active.states[0].etag = Some("\"synthetic-v1\"".into());
        let mut staged = Prepared::prepare_candidate(candidate.snapshot().clone(), &directory.0, &directory.0.join("core.log")).await.unwrap().unwrap();
        staged.publish(0, Source::Download(b"new.test\n".to_vec())).await.unwrap();
        {
            let update = active.update(0, None, false);
            tokio::pin!(update);
            tokio::select! {
                result = &mut update => panic!("provider completed before gated response: {result:?}"),
                result = observed => result.unwrap(),
            }
            drop(generations.try_commit(&old, candidate.clone()).unwrap());
            staged.activate_staged().await.unwrap();
            release.send(()).unwrap();
            assert_eq!(update.await.unwrap_err().kind(), io::ErrorKind::Interrupted);
        }
        assert_eq!(std::fs::read(directory.0.join("cache.txt")).unwrap(), b"new.test\n");
        assert_eq!(target(old.snapshot(), "old.test"), "REJECT");
        assert_eq!(target(old.snapshot(), "new.test"), "DIRECT");
        jobs.join_next().await.unwrap().unwrap();
        old.snapshot().shutdown_resolver().await;
        candidate.snapshot().shutdown_resolver().await;
    }).await.unwrap();
}

#[tokio::test]
async fn candidate_source_limit_and_unsafe_cache_path_fail_without_live_writes() {
    timeout(WAIT, async {
        let directory = Directory::new();
        let original = b"live.test\n";
        std::fs::write(directory.0.join("cache.txt"), original).unwrap();
        let before = directory.entries();
        let origin = Origin::body(b"too-long.test\n").await;
        let initial = config(origin.address, "");
        let mut replacement = config(origin.address, "    size-limit: 8");
        replacement.rule_providers.get_mut("remote").unwrap().path =
            Some("candidate-cache.txt".into());
        let (_, candidate) = generations_with_candidate(&initial, &replacement);
        assert!(Prepared::prepare_candidate(
            candidate.snapshot().clone(),
            &directory.0,
            &directory.0.join("core.log")
        )
        .await
        .is_err());
        assert_eq!(directory.entries(), before);
        assert_eq!(
            std::fs::read(directory.0.join("cache.txt")).unwrap(),
            original
        );
        assert!(!directory.0.join("candidate-cache.txt").exists());
        candidate.snapshot().shutdown_resolver().await;
        origin.finish().await;

        let mut unsafe_config = config("127.0.0.1:9".parse().unwrap(), "");
        unsafe_config.rule_providers.get_mut("remote").unwrap().path =
            Some("../outside-cache".into());
        let runtime = RuntimeGenerations::from_config(&initial).unwrap();
        assert!(matches!(
            runtime.compile_candidate(&unsafe_config),
            Err(mihomo_core::CoreError::Config(mihomo_config::ConfigError::Validation { path, .. }))
                if path == "rule-providers"
        ));
        assert_eq!(directory.entries(), before);
        assert_eq!(
            std::fs::read(directory.0.join("cache.txt")).unwrap(),
            original
        );
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn corrupted_private_staging_is_rejected_without_replacing_live_cache() {
    timeout(WAIT, async {
        let directory = Directory::new();
        std::fs::write(directory.0.join("cache.txt"), b"old.test\n").unwrap();
        let (generations, candidate) = generations(&config("127.0.0.1:9".parse().unwrap(), ""));
        let old = generations.pin().unwrap();
        let mut staged = Prepared::prepare_candidate(
            candidate.snapshot().clone(),
            &directory.0,
            &directory.0.join("core.log"),
        )
        .await
        .unwrap()
        .unwrap();
        staged
            .publish(0, Source::Download(b"new.test\n".to_vec()))
            .await
            .unwrap();
        let staging = staged.staging.as_ref().unwrap().root.clone();
        std::fs::write(staging.join(Staging::source_path(0)), b"tampered.test\n").unwrap();
        drop(generations.try_commit(&old, candidate.clone()).unwrap());
        assert_eq!(
            staged.activate_staged().await.unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
        assert_eq!(
            std::fs::read(directory.0.join("cache.txt")).unwrap(),
            b"old.test\n"
        );
        drop(staged);
        assert!(!staging.exists());
        candidate.snapshot().shutdown_resolver().await;
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn cancelling_candidate_fetch_removes_its_private_directory_and_preserves_live_bytes() {
    timeout(WAIT, async {
        let directory = Directory::new();
        let original = b"live.test\n";
        std::fs::write(directory.0.join("cache.txt"), original).unwrap();
        let before = directory.entries();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let initial = config(listener.local_addr().unwrap(), "");
        let mut replacement = initial.clone();
        replacement.rule_providers.get_mut("remote").unwrap().path =
            Some("candidate-cache.txt".into());
        let (generations, candidate) = generations_with_candidate(&initial, &replacement);
        let old = generations.pin().unwrap();
        let active = Prepared::prepare(
            old.snapshot().clone(),
            &directory.0,
            &directory.0.join("core.log"),
        )
        .await
        .unwrap()
        .unwrap();
        let (arrived, observed) = oneshot::channel();
        let mut jobs = JoinSet::new();
        jobs.spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            read_head(&mut socket).await;
            socket
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 1024\r\nConnection: close\r\n\r\n")
                .await
                .unwrap();
            arrived.send(()).unwrap();
            match socket.read(&mut [0; 1]).await {
                Ok(0) => {}
                Err(error) if error.kind() == io::ErrorKind::ConnectionReset => {}
                other => panic!("cancelled provider fetch retained its socket: {other:?}"),
            }
        });
        let snapshot = candidate.snapshot().clone();
        let root = directory.0.clone();
        let mut preparing = JoinSet::new();
        preparing.spawn(async move {
            Prepared::prepare_candidate(snapshot, &root, &root.join("core.log")).await
        });
        observed.await.unwrap();
        preparing.abort_all();
        match preparing.join_next().await.unwrap() {
            Err(error) => assert!(error.is_cancelled()),
            Ok(_) => panic!("cancelled candidate preparation completed"),
        }
        jobs.join_next().await.unwrap().unwrap();
        assert_eq!(directory.entries(), before);
        assert_eq!(
            std::fs::read(directory.0.join("cache.txt")).unwrap(),
            original
        );
        assert!(!directory.0.join("candidate-cache.txt").exists());
        assert_eq!(target(old.snapshot(), "live.test"), "REJECT");
        drop(active);
        old.snapshot().shutdown_resolver().await;
        candidate.snapshot().shutdown_resolver().await;
    })
    .await
    .unwrap();
}
