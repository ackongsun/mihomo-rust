use std::sync::atomic::{AtomicU64, Ordering};

use mihomo::ProxyServer;
use mihomo_config::parse_config_str;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::oneshot,
};

struct Directory(std::path::PathBuf);
impl Directory {
    fn new() -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let path = std::env::temp_dir().join(format!(
            "mihomo-controller-{}-{}",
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

async fn request(address: std::net::SocketAddr, method: &str, path: &str, body: &str) -> String {
    let mut socket = TcpStream::connect(address).await.unwrap();
    socket.write_all(format!("{method} {path} HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer fixture\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{body}", body.len()).as_bytes()).await.unwrap();
    let mut data = Vec::new();
    tokio::time::timeout(
        std::time::Duration::from_secs(3),
        socket.read_to_end(&mut data),
    )
    .await
    .unwrap()
    .unwrap();
    String::from_utf8(data).unwrap()
}

#[tokio::test]
async fn authenticated_controller_updates_live_selection_and_flushes_on_shutdown() {
    let directory = Directory::new();
    let config = parse_config_str("external-controller: '127.0.0.1:0'\nsecret: fixture\nproxy-groups: [{name: choice, type: select, proxies: [DIRECT, REJECT]}]").unwrap();
    let server = ProxyServer::bind_in_dir(&config, &directory.0)
        .await
        .unwrap();
    let address = server.controller_addr().unwrap().unwrap();
    let (stop, stopped) = oneshot::channel();
    let task = tokio::spawn(server.serve(async {
        let _ = stopped.await;
    }));
    let response = request(address, "PUT", "/proxies/choice", r#"{"name":"REJECT"}"#).await;
    assert!(response.starts_with("HTTP/1.1 204"), "{response}");
    let response = request(address, "GET", "/proxies/choice", "").await;
    assert!(response.contains(r#""now":"REJECT""#), "{response}");
    stop.send(()).unwrap();
    task.await.unwrap().unwrap();
    assert!(directory.0.join("selected-cache").exists());
    let server = ProxyServer::bind_in_dir(&config, &directory.0)
        .await
        .unwrap();
    let address = server.controller_addr().unwrap().unwrap();
    let (stop, stopped) = oneshot::channel();
    let task = tokio::spawn(server.serve(async {
        let _ = stopped.await;
    }));
    assert!(request(address, "GET", "/proxies/choice", "")
        .await
        .contains(r#""now":"REJECT""#));
    stop.send(()).unwrap();
    task.await.unwrap().unwrap();
}

#[tokio::test]
async fn busy_controller_rolls_back_previously_bound_proxy_listener() {
    let directory = Directory::new();
    let initial = parse_config_str("external-controller: '127.0.0.1:0'\nproxy-groups: [{name: original, type: select, proxies: [DIRECT]}]").unwrap();
    drop(
        ProxyServer::bind_in_dir(&initial, &directory.0)
            .await
            .unwrap(),
    );
    let before = std::fs::read(directory.0.join("selected-cache")).unwrap();
    let busy = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = proxy.local_addr().unwrap().port();
    drop(proxy);
    let config = parse_config_str(&format!("mixed-port: {port}\nexternal-controller: '{}'\nproxy-groups: [{{name: replacement, type: select, proxies: [REJECT]}}]", busy.local_addr().unwrap())).unwrap();
    assert!(ProxyServer::bind_in_dir(&config, &directory.0)
        .await
        .is_err());
    assert_eq!(
        std::fs::read(directory.0.join("selected-cache")).unwrap(),
        before
    );
    assert!(TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, port))
        .await
        .is_ok());
}

#[test]
fn version_does_not_require_a_config_or_print_credentials() {
    let output = std::process::Command::new(env!("CARGO_BIN_EXE_mihomo"))
        .args(["-d", "/nonexistent/mihomo-version-fixture", "-v"])
        .output()
        .unwrap();
    assert!(output.status.success());
    assert!(String::from_utf8(output.stdout)
        .unwrap()
        .starts_with("Mihomo Rust v0.1.0-rust "));
    assert!(output.stderr.is_empty());
}
