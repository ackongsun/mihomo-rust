use super::*;

use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};

use mihomo_config::{parse_config_str, Config};
use mihomo_core::RuntimeGenerations;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Notify;
use tokio::time::timeout;

const WAIT: Duration = Duration::from_secs(5);

struct Directory(PathBuf);

impl Directory {
    fn new() -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let path = std::env::temp_dir().join(format!(
            "mihomo-provider-prepare-cancel-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir(&path).unwrap();
        Self(path)
    }

    fn entries(&self) -> Vec<String> {
        let mut entries = std::fs::read_dir(&self.0)
            .unwrap()
            .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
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

fn config(provider: &str) -> Config {
    parse_config_str(&format!(
        "profile: {{store-selected: false}}\nrule-providers: {{{provider}}}\nrules: ['MATCH,DIRECT']"
    ))
    .unwrap()
}

fn remote(address: SocketAddr) -> Config {
    config(&format!(
        "remote: {{type: http, behavior: domain, format: text, path: downloaded.txt, url: 'http://{address}/rules', interval: 0, payload: ['retained.test']}}"
    ))
}

fn snapshot(config: &Config, candidate: bool) -> (RuntimeGenerations, Arc<RuntimeSnapshot>) {
    let generations = RuntimeGenerations::from_config(config).unwrap();
    let generation = if candidate {
        generations.compile_candidate(config).unwrap()
    } else {
        generations.pin().unwrap()
    };
    (generations, generation.snapshot().clone())
}

async fn read_head(socket: &mut TcpStream) {
    let mut bytes = Vec::new();
    while !bytes.ends_with(b"\r\n\r\n") {
        assert!(bytes.len() < 8192);
        let mut byte = [0];
        socket.read_exact(&mut byte).await.unwrap();
        bytes.push(byte[0]);
    }
}

#[tokio::test]
async fn pre_cancelled_or_closed_preparation_never_touches_paths_or_takes_the_writer() {
    for candidate in [false, true] {
        for closed in [false, true] {
            for provider in [
                "",
                "local: {type: file, behavior: domain, format: text, path: missing.txt}",
            ] {
                let directory = Directory::new();
                let (_generations, snapshot) = snapshot(&config(provider), candidate);
                let (stop, stopped) = watch::channel(false);
                if !closed {
                    stop.send(true).unwrap();
                }
                drop(stop);
                let error = Prepared::prepare_until(
                    snapshot.clone(),
                    &directory.0.join("does-not-exist"),
                    &directory.0.join("core.log"),
                    stopped,
                )
                .await
                .err()
                .expect("pre-cancelled preparation must not return an empty success");
                assert_eq!(error.kind(), io::ErrorKind::Interrupted);
                assert!(crate::preparation::is_cancelled_io(&error));
                assert!(snapshot.take_rule_provider_writer().is_ok());
                assert!(directory.entries().is_empty());
            }
        }
    }
}

#[tokio::test]
async fn cancellation_closes_stalled_http_headers_and_bodies_without_using_retained_payload() {
    timeout(Duration::from_secs(20), async {
        for candidate in [false, true] {
            for partial_body in [false, true] {
                let directory = Directory::new();
                std::fs::write(directory.0.join("unrelated.txt"), b"keep-me\n").unwrap();
                let before = directory.entries();
                let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
                let (_generations, snapshot) = snapshot(&remote(listener.local_addr().unwrap()), candidate);
                snapshot.initialize_resolver().unwrap();
                let (stop, stopped) = watch::channel(false);
                let (arrived, observed) = oneshot::channel();
                let origin = tokio::spawn(async move {
                    let (mut socket, _) = listener.accept().await.unwrap();
                    read_head(&mut socket).await;
                    if partial_body {
                        socket.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 1024\r\nConnection: close\r\n\r\npartial").await.unwrap();
                    }
                    arrived.send(()).unwrap();
                    match timeout(WAIT, socket.read(&mut [0])).await.unwrap() {
                        Ok(0) => {}
                        Err(error) if error.kind() == io::ErrorKind::ConnectionReset => {}
                        other => panic!("cancelled preparation kept its HTTP socket: {other:?}"),
                    }
                });
                let prepared_snapshot = snapshot.clone();
                let root = directory.0.clone();
                let preparing = tokio::spawn(async move {
                    Prepared::prepare_until(prepared_snapshot, &root, &root.join("core.log"), stopped).await
                });
                timeout(WAIT, observed).await.unwrap().unwrap();
                stop.send(true).unwrap();
                let error = timeout(WAIT, preparing).await.unwrap().unwrap().err().expect("cancel must not fall back to payload and mark ready");
                assert_eq!(error.kind(), io::ErrorKind::Interrupted);
                assert!(crate::preparation::is_cancelled_io(&error));
                assert!(!snapshot.rule_provider_reader().pin().is_ready());
                assert_eq!(directory.entries(), before);
                assert_eq!(std::fs::read(directory.0.join("unrelated.txt")).unwrap(), b"keep-me\n");
                assert_eq!(snapshot.update_rule_provider("remote").await.unwrap_err().kind(), io::ErrorKind::NotConnected);
                timeout(WAIT, origin).await.unwrap().unwrap();
                snapshot.shutdown_resolver().await;
            }
        }
    }).await.expect("all cooperative provider fetch cancellation cases must drain");
}

#[test]
fn cancellation_waits_for_an_admitted_blocking_initialization_before_returning() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .max_blocking_threads(1)
        .build()
        .unwrap();
    runtime.block_on(async {
        let directory = Directory::new();
        std::fs::write(directory.0.join("source.txt"), b"retained.test\n").unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let config = config(&format!(
            "first: {{type: file, behavior: domain, format: text, path: source.txt}}, next: {{type: http, behavior: domain, format: text, path: downloaded.txt, url: 'http://{}/rules'}}",
            listener.local_addr().unwrap()
        ));
        let (_generations, snapshot) = snapshot(&config, true);
        snapshot.initialize_resolver().unwrap();
        let (release, released) = std::sync::mpsc::channel();
        let began = Arc::new(Notify::new());
        let entered = began.clone();
        let blocker = tokio::task::spawn_blocking(move || {
            entered.notify_one();
            let _ = released.recv();
        });
        timeout(WAIT, began.notified()).await.unwrap();
        let (stop, stopped) = watch::channel(false);
        let log_path = directory.0.join("core.log");
        let mut preparing = Box::pin(Prepared::prepare_until(
            snapshot.clone(), &directory.0, &log_path, stopped,
        ));
        let first_poll = std::future::poll_fn(|context| {
            std::task::Poll::Ready(std::future::Future::poll(preparing.as_mut(), context))
        }).await;
        assert!(first_poll.is_pending(), "initialization must await its admitted blocking job");
        stop.send(true).unwrap();
        assert!(timeout(Duration::from_millis(100), &mut preparing).await.is_err(), "cancel must await the already admitted blocking operation");
        assert_eq!(directory.entries(), ["source.txt"]);
        release.send(()).unwrap();
        blocker.await.unwrap();
        let error = timeout(WAIT, preparing).await.unwrap().err().expect("cancelled source preparation must return after draining");
        assert!(crate::preparation::is_cancelled_io(&error));
        assert_eq!(directory.entries(), ["source.txt"]);
        assert_eq!(std::fs::read(directory.0.join("source.txt")).unwrap(), b"retained.test\n");
        assert!(!snapshot.rule_provider_reader().pin().is_ready());
        assert!(snapshot.take_rule_provider_writer().is_ok());
        assert_eq!(snapshot.update_rule_provider("first").await.unwrap_err().kind(), io::ErrorKind::NotConnected);
        assert!(timeout(Duration::from_millis(100), listener.accept()).await.is_err(), "cancelled preparation must not start the next HTTP resource");
        snapshot.shutdown_resolver().await;
    });
}

#[tokio::test]
async fn an_open_uncancelled_receiver_preserves_active_and_candidate_preparation() {
    for candidate in [false, true] {
        let directory = Directory::new();
        std::fs::write(directory.0.join("source.txt"), b"local.test\n").unwrap();
        let config =
            config("local: {type: file, behavior: domain, format: text, path: source.txt}");
        let (_generations, snapshot) = snapshot(&config, candidate);
        let (stop, stopped) = watch::channel(false);
        let prepared = Prepared::prepare_until(
            snapshot.clone(),
            &directory.0,
            &directory.0.join("core.log"),
            stopped,
        )
        .await
        .unwrap()
        .unwrap();
        assert!(snapshot.rule_provider_reader().pin().is_ready());
        assert_eq!(prepared.staging.is_some(), candidate);
        drop(prepared);
        assert_eq!(directory.entries(), ["source.txt"]);
        assert!(
            stop.send(true).is_err(),
            "preparation must not retain its cancellation receiver after returning"
        );
        snapshot.shutdown_resolver().await;
    }
}

#[tokio::test]
async fn a_non_cancelled_required_source_failure_retains_its_real_error_kind() {
    for candidate in [false, true] {
        let directory = Directory::new();
        std::fs::write(directory.0.join("source.txt"), b"\xff\xfe").unwrap();
        let config =
            config("local: {type: file, behavior: domain, format: text, path: source.txt}");
        let (_generations, snapshot) = snapshot(&config, candidate);
        let (_stop, stopped) = watch::channel(false);
        let error = Prepared::prepare_until(
            snapshot.clone(),
            &directory.0,
            &directory.0.join("core.log"),
            stopped,
        )
        .await
        .err()
        .expect("malformed required source must fail");
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
        assert!(!crate::preparation::is_cancelled_io(&error));
        assert_eq!(directory.entries(), ["source.txt"]);
        assert!(!snapshot.rule_provider_reader().pin().is_ready());
        snapshot.shutdown_resolver().await;
    }
}
