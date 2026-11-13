use super::*;
use mihomo_config::parse_config_str;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use tokio::sync::oneshot;
use tokio::time::timeout;

const WAIT: Duration = Duration::from_secs(4);

struct Directory(PathBuf);

impl Directory {
    fn new() -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let path = std::env::temp_dir().join(format!(
            "mihomo-bind-cancel-{}-{}",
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

#[tokio::test]
async fn ready_shutdown_precedes_cache_initialization_and_listener_admission() {
    let directory = Directory::new();
    let occupied = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mut config = config("");
    config.general.mixed_port = Some(occupied.local_addr().unwrap().port());
    let server = ProxyServer::bind_in_dir_with_shutdown(&config, &directory.0, async {})
        .await
        .unwrap();
    assert!(server.is_none());
    assert_eq!(std::fs::read_dir(&directory.0).unwrap().count(), 0);
}

#[tokio::test]
async fn pending_shutdown_is_reused_for_the_serving_lifecycle_after_successful_binding() {
    let directory = Directory::new();
    let reservation = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = reservation.local_addr().unwrap();
    drop(reservation);
    let mut config = config("");
    config.general.mixed_port = Some(address.port());
    let (stop, stopped) = oneshot::channel();
    let shutdown = async move {
        let _ = stopped.await;
    };
    tokio::pin!(shutdown);
    let server = ProxyServer::bind_in_dir_with_shutdown(&config, &directory.0, &mut shutdown)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(server.local_addrs().unwrap(), [address]);
    stop.send(()).unwrap();
    timeout(WAIT, server.serve(shutdown))
        .await
        .unwrap()
        .unwrap();
    let _released = TcpListener::bind(address).await.unwrap();
}

#[tokio::test]
async fn shutdown_during_provider_headers_or_body_drains_startup_without_late_cache_writes() {
    for partial_body in [false, true] {
        let directory = Directory::new();
        let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = origin.local_addr().unwrap();
        let config = config(&format!("rule-providers: {{download: {{type: http, behavior: domain, format: text, path: download.txt, url: 'http://{address}/rules'}}}}"));
        let (stop, stopped) = oneshot::channel();
        let path = directory.0.clone();
        let binding = tokio::spawn(async move {
            ProxyServer::bind_in_dir_with_shutdown(&config, &path, async move {
                let _ = stopped.await;
            })
            .await
        });
        let (mut peer, _) = timeout(WAIT, origin.accept()).await.unwrap().unwrap();
        timeout(WAIT, async {
            let mut head = Vec::new();
            while !head.windows(4).any(|part| part == b"\r\n\r\n") {
                let mut bytes = [0; 512];
                let size = peer.read(&mut bytes).await.unwrap();
                assert_ne!(size, 0);
                head.extend_from_slice(&bytes[..size]);
                assert!(head.len() <= 8192);
            }
            if partial_body {
                peer.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 4096\r\n\r\n+.partial.test\n")
                    .await
                    .unwrap();
            }
        })
        .await
        .unwrap();
        stop.send(()).unwrap();
        assert!(timeout(WAIT, binding)
            .await
            .unwrap()
            .unwrap()
            .unwrap()
            .is_none());
        match timeout(WAIT, peer.read(&mut [0; 1])).await.unwrap() {
            Ok(0) => {}
            Err(error) if error.kind() == io::ErrorKind::ConnectionReset => {}
            other => panic!("cancelled startup retained its download socket: {other:?}"),
        }
        assert!(!directory.0.join("download.txt").exists());
        assert!(!directory.0.join("selected-cache").exists());
        assert!(!std::fs::read_dir(&directory.0).unwrap().any(|entry| entry
            .unwrap()
            .file_name()
            .to_string_lossy()
            .starts_with(".mihomo-provider-candidate-")));
    }
}

#[tokio::test]
async fn genuine_preparation_errors_remain_errors_when_shutdown_is_pending() {
    let directory = Directory::new();
    let config = config("rule-providers: {missing: {type: file, behavior: domain, format: text, path: missing.txt}}");
    let error =
        ProxyServer::bind_in_dir_with_shutdown(&config, &directory.0, std::future::pending())
            .await
            .err()
            .expect("required provider failure must not become normal cancellation");
    assert!(error
        .to_string()
        .contains("initializing required rule providers"));
    assert!(error.chain().any(|cause| cause
        .downcast_ref::<io::Error>()
        .is_some_and(|error| error.kind() == io::ErrorKind::NotFound)));
    assert!(!directory.0.join("selected-cache").exists());
}
