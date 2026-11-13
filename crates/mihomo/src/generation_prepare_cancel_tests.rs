use super::*;

use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use hickory_resolver::proto::op::{Message, Query};
use hickory_resolver::proto::rr::{Name, RecordType};
use mihomo_config::parse_config_str;
use mihomo_core::RuntimeGenerations;
use tokio::io::AsyncReadExt;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::oneshot;
use tokio::time::timeout;

const WAIT: Duration = Duration::from_secs(3);

struct Directory(PathBuf);

impl Directory {
    fn new() -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let path = std::env::temp_dir().join(format!(
            "mihomo-generation-prepare-cancel-{}-{}",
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

fn io_kind(error: &anyhow::Error) -> io::ErrorKind {
    error
        .chain()
        .find_map(|cause| cause.downcast_ref::<io::Error>())
        .expect("an IO error is preserved")
        .kind()
}

async fn assert_closed(snapshot: &RuntimeSnapshot) {
    assert_eq!(
        snapshot
            .dns_runtime()
            .unwrap()
            .unwrap()
            .answer(query("closed-prepare.test"))
            .await
            .unwrap_err()
            .kind(),
        io::ErrorKind::NotConnected
    );
}

async fn accept_request(listener: &TcpListener) -> TcpStream {
    timeout(WAIT, async {
        let (mut socket, _) = listener.accept().await.unwrap();
        let mut head = Vec::new();
        while !head.ends_with(b"\r\n\r\n") {
            assert!(head.len() < 8192);
            let mut byte = [0];
            socket.read_exact(&mut byte).await.unwrap();
            head.push(byte[0]);
        }
        assert!(head.starts_with(b"GET /rules HTTP/1.1\r\n"));
        socket
    })
    .await
    .expect("provider preparation request deadline")
}

async fn assert_peer_closed(socket: &mut TcpStream) {
    match timeout(WAIT, socket.read(&mut [0])).await.unwrap() {
        Ok(0) => {}
        Err(error) if error.kind() == io::ErrorKind::ConnectionReset => {}
        other => panic!("cancelled provider still owns its socket: {other:?}"),
    }
}

#[tokio::test]
async fn an_already_cancelled_or_closed_preparation_performs_no_initialization() {
    for closed in [false, true] {
        let directory = Directory::new();
        let config = config("");
        let snapshot = Arc::new(RuntimeSnapshot::from_config(&config).unwrap());
        let (stop, stopped) = watch::channel(!closed);
        let stop = (!closed).then_some(stop);
        let error = GenerationResources::prepare_until(
            &config,
            &directory.0,
            snapshot.clone(),
            None,
            stopped,
        )
        .await
        .err()
        .expect("pre-cancelled initialization cannot return resources");
        assert_eq!(io_kind(&error), io::ErrorKind::Interrupted);
        assert_eq!(
            snapshot
                .dns_runtime()
                .err()
                .expect("DNS is not initialized")
                .kind(),
            io::ErrorKind::NotConnected
        );
        assert_eq!(std::fs::read_dir(&directory.0).unwrap().count(), 0);
        drop(stop);
    }
}

#[tokio::test]
async fn invalid_inheritance_is_rejected_before_cancellation_without_closing_current_dns() {
    let directory = Directory::new();
    let config = config("");
    let generations = RuntimeGenerations::from_config(&config).unwrap();
    let current = generations.pin().unwrap();
    let resources =
        GenerationResources::prepare(&config, &directory.0, current.snapshot().clone(), None)
            .await
            .unwrap();
    let (stop, stopped) = watch::channel(true);
    let error = GenerationResources::prepare_until(
        &config,
        &directory.0,
        current.snapshot().clone(),
        Some(current.snapshot()),
        stopped,
    )
    .await
    .err()
    .expect("current resources cannot be adopted as a candidate");
    assert_eq!(io_kind(&error), io::ErrorKind::InvalidInput);
    assert_eq!(
        current
            .snapshot()
            .dns_runtime()
            .unwrap()
            .unwrap()
            .answer(query("current-stays-open.test"))
            .await
            .unwrap()
            .answers
            .len(),
        1
    );
    drop(stop);
    resources.start(None).await.unwrap().finish().await.unwrap();
}

#[tokio::test]
async fn cancelling_http_preparation_closes_network_and_initialized_resolvers() {
    for close_sender in [false, true] {
        let directory = Directory::new();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let config = config(&format!("rule-providers: {{candidate: {{type: http, behavior: domain, format: text, path: provider.txt, url: 'http://{address}/rules'}}}}"));
        let snapshot = Arc::new(RuntimeSnapshot::from_config(&config).unwrap());
        let (stop, stopped) = watch::channel(false);
        let mut stop = Some(stop);
        let path = directory.0.clone();
        let prepared_snapshot = snapshot.clone();
        let task = tokio::spawn(async move {
            GenerationResources::prepare_until(&config, &path, prepared_snapshot, None, stopped)
                .await
        });
        let mut socket = accept_request(&listener).await;
        if close_sender {
            drop(stop.take());
        } else {
            stop.as_ref().unwrap().send(true).unwrap();
        }
        let error = timeout(WAIT, task)
            .await
            .unwrap()
            .unwrap()
            .err()
            .expect("cancelled network preparation must not return resources");
        assert_eq!(io_kind(&error), io::ErrorKind::Interrupted);
        assert_peer_closed(&mut socket).await;
        assert_closed(&snapshot).await;
        assert!(!directory.0.join("provider.txt").exists());
        assert!(!directory.0.join("selected-cache").exists());
        drop(stop);
    }
}

#[tokio::test]
async fn cancelled_candidate_discards_staging_and_does_not_close_or_write_current_resources() {
    let directory = Directory::new();
    let old_config = config("");
    let generations = RuntimeGenerations::from_config(&old_config).unwrap();
    let current = generations.pin().unwrap();
    let resources =
        GenerationResources::prepare(&old_config, &directory.0, current.snapshot().clone(), None)
            .await
            .unwrap();
    resources.initialize_selected(&directory.0).unwrap();
    let before_fake = std::fs::read(directory.0.join("fake-ip-cache")).unwrap();
    let before_selected = std::fs::read(directory.0.join("selected-cache")).unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let config = config(&format!("rule-providers: {{candidate: {{type: http, behavior: domain, format: text, path: provider.txt, url: 'http://{address}/rules'}}}}"));
    let candidate = generations.compile_candidate(&config).unwrap();
    let (stop, stopped) = watch::channel(false);
    let path = directory.0.clone();
    let previous = current.snapshot().clone();
    let prepared_snapshot = candidate.snapshot().clone();
    let task = tokio::spawn(async move {
        GenerationResources::prepare_until(
            &config,
            &path,
            prepared_snapshot,
            Some(&previous),
            stopped,
        )
        .await
    });
    let mut socket = accept_request(&listener).await;
    let pool = current
        .snapshot()
        .dns_runtime()
        .unwrap()
        .unwrap()
        .pool()
        .unwrap();
    let retained = pool.allocate("allocated-during-cancel.test").unwrap();
    stop.send(true).unwrap();
    let error = timeout(WAIT, task).await.unwrap().unwrap().err().unwrap();
    assert_eq!(io_kind(&error), io::ErrorKind::Interrupted);
    assert_peer_closed(&mut socket).await;
    assert_closed(candidate.snapshot()).await;
    assert_eq!(
        pool.reverse(retained.into()).as_deref(),
        Some("allocated-during-cancel.test")
    );
    assert_eq!(
        current
            .snapshot()
            .dns_runtime()
            .unwrap()
            .unwrap()
            .answer(query("current-after-cancel.test"))
            .await
            .unwrap()
            .answers
            .len(),
        1
    );
    assert!(Arc::ptr_eq(&generations.pin().unwrap(), &current));
    assert_eq!(
        std::fs::read(directory.0.join("fake-ip-cache")).unwrap(),
        before_fake
    );
    assert_eq!(
        std::fs::read(directory.0.join("selected-cache")).unwrap(),
        before_selected
    );
    assert!(!directory.0.join("provider.txt").exists());
    assert!(!std::fs::read_dir(&directory.0).unwrap().any(|entry| entry
        .unwrap()
        .file_name()
        .to_string_lossy()
        .starts_with(".mihomo-provider-candidate-")));
    resources.start(None).await.unwrap().finish().await.unwrap();
}

struct Release(Option<std::sync::mpsc::Sender<io::Result<()>>>);

impl Release {
    fn send(&mut self, result: io::Result<()>) {
        self.0.take().unwrap().send(result).unwrap();
    }
}

impl Drop for Release {
    fn drop(&mut self) {
        if let Some(release) = self.0.take() {
            let _ = release.send(Ok(()));
        }
    }
}

async fn blocked_preparation(
    config: Config,
    directory: &Directory,
    snapshot: Arc<RuntimeSnapshot>,
    stopped: watch::Receiver<bool>,
) -> (
    Release,
    tokio::task::JoinHandle<anyhow::Result<GenerationResources>>,
) {
    let (entered, waiting) = oneshot::channel();
    let (release, released) = std::sync::mpsc::channel();
    let release = Release(Some(release));
    let hook = Box::new(move || {
        let _ = entered.send(());
        released.recv().unwrap()
    });
    let path = directory.0.clone();
    let task = tokio::spawn(async move {
        GenerationResources::prepare_until_impl(&config, &path, snapshot, None, stopped, Some(hook))
            .await
    });
    timeout(WAIT, waiting).await.unwrap().unwrap();
    (release, task)
}

#[tokio::test]
async fn cancellation_waits_for_the_started_blocking_initialization_before_cleanup() {
    let directory = Directory::new();
    let config = config("");
    let snapshot = Arc::new(RuntimeSnapshot::from_config(&config).unwrap());
    let (stop, stopped) = watch::channel(false);
    let (mut release, mut task) =
        blocked_preparation(config, &directory, snapshot.clone(), stopped).await;
    stop.send(true).unwrap();
    assert!(timeout(Duration::from_millis(100), &mut task)
        .await
        .is_err());
    assert_eq!(
        snapshot
            .dns_runtime()
            .unwrap()
            .unwrap()
            .answer(query("work-still-owned.test"))
            .await
            .unwrap()
            .answers
            .len(),
        1
    );
    release.send(Ok(()));
    let error = timeout(WAIT, task).await.unwrap().unwrap().err().unwrap();
    assert_eq!(io_kind(&error), io::ErrorKind::Interrupted);
    assert_closed(&snapshot).await;
}

#[tokio::test]
async fn a_started_blocking_io_error_is_not_replaced_by_later_cancellation() {
    let directory = Directory::new();
    let config = config("");
    let snapshot = Arc::new(RuntimeSnapshot::from_config(&config).unwrap());
    let (stop, stopped) = watch::channel(false);
    let (mut release, task) =
        blocked_preparation(config, &directory, snapshot.clone(), stopped).await;
    stop.send(true).unwrap();
    release.send(Err(io::Error::new(
        io::ErrorKind::NotFound,
        "synthetic blocking failure",
    )));
    let error = timeout(WAIT, task).await.unwrap().unwrap().err().unwrap();
    assert_eq!(io_kind(&error), io::ErrorKind::NotFound);
    assert_closed(&snapshot).await;
}

#[tokio::test]
async fn a_blocking_initialization_panic_still_closes_initialized_resolvers() {
    let directory = Directory::new();
    let config = config("");
    let snapshot = Arc::new(RuntimeSnapshot::from_config(&config).unwrap());
    let (_stop, stopped) = watch::channel(false);
    let error = GenerationResources::prepare_until_impl(
        &config,
        &directory.0,
        snapshot.clone(),
        None,
        stopped,
        Some(Box::new(|| panic!("synthetic preparation panic"))),
    )
    .await
    .err()
    .expect("blocking panic must fail initialization");
    assert_eq!(io_kind(&error), io::ErrorKind::Other);
    assert_closed(&snapshot).await;
}
