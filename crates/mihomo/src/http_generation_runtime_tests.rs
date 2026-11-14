//! HTTP business leases exercised through the real supervisor reload handle.
use super::*;
use base64::Engine;
use mihomo_auth::Authenticator;
use mihomo_core::RuntimeGenerations;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Weak;
use tokio::sync::Notify;
use tokio::time::{sleep, timeout};

const WAIT: Duration = Duration::from_secs(5);
const MARKER: &[u8] = b"owned-old-route-marker";

async fn bounded<T>(future: impl std::future::Future<Output = T>) -> T {
    timeout(WAIT, future)
        .await
        .expect("owned HTTP generation fixture deadline")
}

fn configuration(route: &str, password: Option<&str>, epoch: usize) -> Config {
    let authentication = password.map_or_else(String::new, |password| {
        format!("authentication: ['synthetic:{password}']\n")
    });
    parse_config_str(&format!(
        "allow-lan: false\nbind-address: 127.0.0.1\nprofile: {{store-selected: false, store-fake-ip: false}}\nruntime: {{tcp-max-connections: 16}}\n{authentication}rules: ['DOMAIN,epoch-{epoch}.synthetic.invalid,REJECT', 'MATCH,{route}']\n"
    ))
    .unwrap()
}

struct Fixture {
    address: SocketAddr,
    generations: RuntimeGenerations,
    reload: crate::ReloadHandle,
    stop: Option<oneshot::Sender<()>>,
    owner: Option<tokio::task::JoinHandle<io::Result<()>>>,
    _directory: DnsDirectory,
}

impl Fixture {
    async fn start(password: Option<&str>) -> Self {
        let directory = DnsDirectory::new();
        let mut server =
            ProxyServer::bind_in_dir(&configuration("DIRECT", password, 0), &directory.0)
                .await
                .unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        server.listeners.push((listener, ListenerKind::Mixed));
        let reload = server.reload_handle();
        let generations = server.generations.clone();
        let (stop, stopped) = oneshot::channel();
        let owner = tokio::spawn(server.serve(async {
            let _ = stopped.await;
        }));
        Self {
            address,
            generations,
            reload,
            stop: Some(stop),
            owner: Some(owner),
            _directory: directory,
        }
    }

    async fn connect(&self) -> TcpStream {
        bounded(TcpStream::connect(self.address)).await.unwrap()
    }

    fn weak(&self) -> (Weak<RuntimeSnapshot>, Weak<Authenticator>) {
        let current = self.generations.pin().unwrap();
        (
            Arc::downgrade(current.snapshot()),
            Arc::downgrade(current.authenticator()),
        )
    }

    async fn publish(&self, route: &str, password: Option<&str>, epoch: usize) {
        bounded(
            self.reload
                .reload(configuration(route, password, epoch))
                .unwrap(),
        )
        .await
        .unwrap();
    }

    async fn finish(mut self) {
        self.stop.take().unwrap().send(()).unwrap();
        bounded(self.owner.take().unwrap()).await.unwrap().unwrap();
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        if let Some(stop) = self.stop.take() {
            let _ = stop.send(());
        }
        if let Some(owner) = self.owner.take() {
            owner.abort();
        }
    }
}

async fn released(snapshot: &Weak<RuntimeSnapshot>, auth: &Weak<Authenticator>) {
    bounded(async {
        while snapshot.upgrade().is_some() || auth.upgrade().is_some() {
            sleep(Duration::from_millis(10)).await;
        }
    })
    .await;
}

async fn head(socket: &mut TcpStream) -> String {
    bounded(async {
        let mut bytes = Vec::new();
        while !bytes.ends_with(b"\r\n\r\n") {
            assert!(bytes.len() < 8192, "owned HTTP head exceeded its bound");
            bytes.push(socket.read_u8().await.unwrap());
        }
        String::from_utf8(bytes).unwrap()
    })
    .await
}

fn status(head: &str) -> u16 {
    head.split_whitespace().nth(1).unwrap().parse().unwrap()
}

async fn fixed(socket: &mut TcpStream) -> (u16, Vec<u8>) {
    let header = head(socket).await;
    let length = header
        .lines()
        .filter_map(|line| line.split_once(':'))
        .find(|(name, _)| name.eq_ignore_ascii_case("content-length"))
        .map_or(0, |(_, value)| value.trim().parse::<usize>().unwrap());
    assert!(length <= 8192);
    let mut body = vec![0; length];
    bounded(socket.read_exact(&mut body)).await.unwrap();
    (status(&header), body)
}

fn authorization(password: Option<&str>) -> String {
    password.map_or_else(String::new, |password| {
        let encoded =
            base64::engine::general_purpose::STANDARD.encode(format!("synthetic:{password}"));
        format!("Proxy-Authorization: Basic {encoded}\r\n")
    })
}

async fn send_get(socket: &mut TcpStream, target: SocketAddr, path: &str, password: Option<&str>) {
    bounded(socket.write_all(format!(
        "GET http://{target}{path} HTTP/1.1\r\nHost: {target}\r\n{}Proxy-Connection: keep-alive\r\n\r\n",
        authorization(password)
    ).as_bytes())).await.unwrap();
}

struct Origin {
    address: SocketAddr,
    slow_release: Arc<Notify>,
    hits: Arc<AtomicUsize>,
    owner: Option<tokio::task::JoinHandle<()>>,
}

impl Origin {
    async fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let slow_release = Arc::new(Notify::new());
        let release = slow_release.clone();
        let hits = Arc::new(AtomicUsize::new(0));
        let count = hits.clone();
        let owner = tokio::spawn(async move {
            let mut jobs = JoinSet::new();
            loop {
                tokio::select! {
                    completed = jobs.join_next(), if !jobs.is_empty() => {
                        completed.unwrap().unwrap();
                    }
                    accepted = listener.accept() => {
                        let (mut socket, _) = accepted.unwrap();
                        assert!(jobs.len() < 16, "owned origin task budget exceeded");
                        let release = release.clone();
                        let count = count.clone();
                        jobs.spawn(async move {
                            let request = head(&mut socket).await;
                            count.fetch_add(1, Ordering::Relaxed);
                            if request.starts_with("GET /slow ") {
                                socket.write_all(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nTrailer: X-Generation\r\nConnection: close\r\n\r\n3\r\nold\r\n").await.unwrap();
                                release.notified().await;
                                socket.write_all(b"4\r\nbody\r\n0\r\nX-Generation: old\r\n\r\n").await.unwrap();
                            } else if request.starts_with("GET /upgrade ") {
                                socket.write_all(b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: owned-generation\r\n\r\nupgrade-before").await.unwrap();
                                let mut bytes = [0; 5];
                                socket.read_exact(&mut bytes).await.unwrap();
                                assert_eq!(&bytes, b"after");
                                socket.write_all(b"echo:after").await.unwrap();
                                assert_eq!(socket.read(&mut [0; 1]).await.unwrap(), 0);
                                socket.write_all(b"upgrade-tail").await.unwrap();
                            } else {
                                // A stale DIRECT route gets a definite 200 marker;
                                // rejection assertions do not rely on an accept timeout.
                                socket.write_all(format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", MARKER.len()).as_bytes()).await.unwrap();
                                socket.write_all(MARKER).await.unwrap();
                            }
                            socket.shutdown().await.unwrap();
                        });
                    }
                }
            }
        });
        Self {
            address,
            slow_release,
            hits,
            owner: Some(owner),
        }
    }

    async fn marker(&self, socket: &mut TcpStream, password: Option<&str>) {
        send_get(socket, self.address, "/marker", password).await;
        let (status, body) = fixed(socket).await;
        assert_eq!(status, 200);
        assert_eq!(body, MARKER);
    }

    async fn rejected(&self, socket: &mut TcpStream) {
        let before = self.hits.load(Ordering::Relaxed);
        send_get(socket, self.address, "/stale-route-must-not-arrive", None).await;
        let (status, body) = fixed(socket).await;
        assert_eq!(status, 502, "stale route returned body {body:?}");
        assert_eq!(self.hits.load(Ordering::Relaxed), before);
    }

    async fn finish(mut self) {
        let owner = self.owner.take().unwrap();
        owner.abort();
        assert!(bounded(owner).await.unwrap_err().is_cancelled());
    }
}

impl Drop for Origin {
    fn drop(&mut self) {
        if let Some(owner) = self.owner.take() {
            owner.abort();
        }
    }
}

#[tokio::test]
async fn http_generation_trusted_keep_alive_next_request_uses_reloaded_rules() {
    let origin = Origin::start().await;
    let fixture = Fixture::start(Some("old-password")).await;
    let mut client = fixture.connect().await;
    origin.marker(&mut client, Some("old-password")).await;
    fixture.publish("REJECT", Some("new-password"), 1).await;
    origin.rejected(&mut client).await;
    fixture.finish().await;
    origin.finish().await;
}

#[tokio::test]
async fn http_generation_slow_body_and_trailers_keep_only_their_request_lease() {
    let origin = Origin::start().await;
    let fixture = Fixture::start(None).await;
    let (old_snapshot, old_auth) = fixture.weak();
    let mut client = fixture.connect().await;
    send_get(&mut client, origin.address, "/slow", None).await;
    let header = head(&mut client).await;
    assert_eq!(status(&header), 200);
    assert!(header
        .to_ascii_lowercase()
        .contains("transfer-encoding: chunked"));
    let mut first = [0; 8];
    bounded(client.read_exact(&mut first)).await.unwrap();
    assert_eq!(&first, b"3\r\nold\r\n");
    fixture.publish("REJECT", None, 1).await;
    // Let the supervisor's retirement reaper run while the body remains open.
    sleep(Duration::from_millis(250)).await;
    assert!(
        old_snapshot.upgrade().is_some(),
        "in-flight body lost its runtime lease"
    );
    origin.slow_release.notify_one();
    let expected = b"4\r\nbody\r\n0\r\nx-generation: old\r\n\r\n";
    let mut tail = vec![0; expected.len()];
    bounded(client.read_exact(&mut tail)).await.unwrap();
    assert_eq!(tail, expected);
    origin.rejected(&mut client).await;
    released(&old_snapshot, &old_auth).await;
    fixture.finish().await;
    origin.finish().await;
}

#[tokio::test]
async fn http_generation_anonymous_idle_session_releases_snapshot_and_authenticator() {
    let origin = Origin::start().await;
    let fixture = Fixture::start(None).await;
    let (snapshot, auth) = fixture.weak();
    let mut client = fixture.connect().await;
    origin.marker(&mut client, None).await;
    fixture.publish("DIRECT", None, 1).await;
    released(&snapshot, &auth).await;
    // Keep the same TCP connection alive while proving the old generation is gone.
    origin.marker(&mut client, None).await;
    fixture.finish().await;
    origin.finish().await;
}

#[tokio::test]
async fn http_generation_six_trusted_idle_sessions_do_not_fill_retired_generation_limit() {
    let origin = Origin::start().await;
    let fixture = Fixture::start(Some("password-0")).await;
    let mut clients = Vec::new();
    for epoch in 0..6 {
        let password = format!("password-{epoch}");
        let next = format!("password-{}", epoch + 1);
        let (snapshot, auth) = fixture.weak();
        let mut client = fixture.connect().await;
        origin.marker(&mut client, Some(&password)).await;
        clients.push(client);
        fixture.publish("DIRECT", Some(&next), epoch + 1).await;
        released(&snapshot, &auth).await;
    }
    for client in &mut clients {
        origin.marker(client, None).await;
    }
    fixture.finish().await;
    origin.finish().await;
}

#[tokio::test]
async fn http_generation_partial_second_headers_pin_only_when_request_is_complete() {
    let origin = Origin::start().await;
    let fixture = Fixture::start(Some("old-password")).await;
    let mut client = fixture.connect().await;
    origin.marker(&mut client, Some("old-password")).await;
    bounded(client.write_all(format!("GET http://{}/partial HTTP/1.1\r\nHost: {}\r\nProxy-Connection: keep-alive\r\nX-Partial: ", origin.address, origin.address).as_bytes())).await.unwrap();
    fixture.publish("REJECT", Some("new-password"), 1).await;
    bounded(client.write_all(b"completed-after-publication\r\n\r\n"))
        .await
        .unwrap();
    let (status, body) = fixed(&mut client).await;
    assert_eq!(
        status, 502,
        "partial old session reused old route: {body:?}"
    );
    assert_eq!(origin.hits.load(Ordering::Relaxed), 1);
    fixture.finish().await;
    origin.finish().await;
}

#[tokio::test]
async fn http_generation_failed_reload_keeps_last_good_route_and_trusted_session() {
    let origin = Origin::start().await;
    let fixture = Fixture::start(Some("old-password")).await;
    let mut client = fixture.connect().await;
    origin.marker(&mut client, Some("old-password")).await;
    let old = fixture.generations.pin().unwrap();
    let mut invalid = configuration("REJECT", Some("new-password"), 1);
    invalid.authentication = vec!["synthetic-invalid-entry-without-colon".into()];
    assert!(bounded(fixture.reload.reload(invalid).unwrap())
        .await
        .is_err());
    assert!(Arc::ptr_eq(&old, &fixture.generations.pin().unwrap()));
    origin.marker(&mut client, None).await;
    drop(old);
    fixture.finish().await;
    origin.finish().await;
}

#[tokio::test]
async fn http_generation_connect_keeps_its_lease_through_reload_and_half_close() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target = listener.local_addr().unwrap();
    let fixture = Fixture::start(None).await;
    let (snapshot, auth) = fixture.weak();
    let mut client = fixture.connect().await;
    bounded(
        client.write_all(format!("CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n").as_bytes()),
    )
    .await
    .unwrap();
    assert_eq!(status(&head(&mut client).await), 200);
    let (mut origin, _) = bounded(listener.accept()).await.unwrap();
    bounded(origin.write_all(b"before")).await.unwrap();
    let mut before = [0; 6];
    bounded(client.read_exact(&mut before)).await.unwrap();
    assert_eq!(&before, b"before");
    fixture.publish("REJECT", None, 1).await;
    sleep(Duration::from_millis(250)).await;
    assert!(snapshot.upgrade().is_some());
    bounded(client.write_all(b"after")).await.unwrap();
    bounded(client.shutdown()).await.unwrap();
    let mut upload = Vec::new();
    bounded(origin.read_to_end(&mut upload)).await.unwrap();
    assert_eq!(upload, b"after");
    bounded(origin.write_all(b"tail-after-half-close"))
        .await
        .unwrap();
    bounded(origin.shutdown()).await.unwrap();
    let mut tail = Vec::new();
    bounded(client.read_to_end(&mut tail)).await.unwrap();
    assert_eq!(tail, b"tail-after-half-close");
    released(&snapshot, &auth).await;
    fixture.finish().await;
}

#[tokio::test]
async fn http_generation_101_upgrade_keeps_its_exchange_lease_until_tunnel_finishes() {
    let origin = Origin::start().await;
    let fixture = Fixture::start(None).await;
    let (snapshot, auth) = fixture.weak();
    let mut client = fixture.connect().await;
    bounded(client.write_all(format!("GET http://{}/upgrade HTTP/1.1\r\nHost: {}\r\nConnection: Upgrade\r\nUpgrade: owned-generation\r\n\r\n", origin.address, origin.address).as_bytes())).await.unwrap();
    assert_eq!(status(&head(&mut client).await), 101);
    let mut before = [0; 14];
    bounded(client.read_exact(&mut before)).await.unwrap();
    assert_eq!(&before, b"upgrade-before");
    fixture.publish("REJECT", None, 1).await;
    sleep(Duration::from_millis(250)).await;
    assert!(snapshot.upgrade().is_some());
    bounded(client.write_all(b"after")).await.unwrap();
    let mut echo = [0; 10];
    bounded(client.read_exact(&mut echo)).await.unwrap();
    assert_eq!(&echo, b"echo:after");
    bounded(client.shutdown()).await.unwrap();
    let mut tail = Vec::new();
    bounded(client.read_to_end(&mut tail)).await.unwrap();
    assert_eq!(tail, b"upgrade-tail");
    released(&snapshot, &auth).await;
    fixture.finish().await;
    origin.finish().await;
}

#[tokio::test]
async fn http_generation_first_partial_request_keeps_initial_auth_but_pins_current_route() {
    let origin = Origin::start().await;
    let fixture = Fixture::start(Some("old-password")).await;
    let (snapshot, auth) = fixture.weak();
    let mut client = fixture.connect().await;
    bounded(
        client.write_all(
            format!(
                "GET http://{}/partial-auth HTTP/1.1\r\nHost: {}\r\n",
                origin.address, origin.address
            )
            .as_bytes(),
        ),
    )
    .await
    .unwrap();
    bounded(async {
        while auth.strong_count() <= 1 {
            tokio::task::yield_now().await;
        }
    })
    .await;
    // The actual HTTP handler captured its authenticator before publication;
    // this is not merely an accepted socket waiting for its first byte.
    fixture.publish("REJECT", Some("new-password"), 1).await;
    bounded(
        client.write_all(
            format!(
                "{}Proxy-Connection: keep-alive\r\n\r\n",
                authorization(Some("old-password"))
            )
            .as_bytes(),
        ),
    )
    .await
    .unwrap();
    let (status, body) = fixed(&mut client).await;
    assert_eq!(
        status, 502,
        "initial credentials or current route differed: {body:?}"
    );
    assert_eq!(origin.hits.load(Ordering::Relaxed), 0);
    released(&snapshot, &auth).await;
    fixture.finish().await;
    origin.finish().await;
}

#[tokio::test]
async fn http_generation_anonymous_trust_survives_auth_reload_only_on_existing_session() {
    let origin = Origin::start().await;
    let fixture = Fixture::start(None).await;
    let mut existing = fixture.connect().await;
    origin.marker(&mut existing, None).await;
    fixture.publish("REJECT", Some("new-password"), 1).await;
    origin.rejected(&mut existing).await;

    let mut unauthenticated = fixture.connect().await;
    send_get(
        &mut unauthenticated,
        origin.address,
        "/new-needs-auth",
        None,
    )
    .await;
    let (status, body) = fixed(&mut unauthenticated).await;
    assert_eq!(
        status, 407,
        "new session bypassed replacement authentication: {body:?}"
    );

    let mut authenticated = fixture.connect().await;
    send_get(
        &mut authenticated,
        origin.address,
        "/new-auth-current-route",
        Some("new-password"),
    )
    .await;
    let (status, body) = fixed(&mut authenticated).await;
    assert_eq!(
        status, 502,
        "replacement credentials or route differed: {body:?}"
    );
    assert_eq!(origin.hits.load(Ordering::Relaxed), 1);
    fixture.finish().await;
    origin.finish().await;
}
