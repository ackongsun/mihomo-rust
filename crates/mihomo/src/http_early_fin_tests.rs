//! Queue the peer FIN before Hyper starts, rather than relying on TCP timing.
use super::*;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::time::timeout;

const WAIT: Duration = Duration::from_secs(3);
const EARLY: &[u8] = b"queued-connect-early\x00\xffGET /opaque HTTP/1.1\r\n\r\n";
const TAIL: &[u8] = b"owned-tail-after-queued-fin\x00\xfe";

async fn bounded<T>(future: impl Future<Output = T>) -> T {
    timeout(WAIT, future)
        .await
        .expect("owned pre-ACK HTTP FIN fixture deadline")
}

fn snapshot(route: &str) -> Arc<RuntimeSnapshot> {
    let config = mihomo_config::parse_config_str(&format!(
        "profile: {{store-selected: false, store-fake-ip: false}}\nrules: ['MATCH,{route}']"
    ))
    .unwrap();
    Arc::new(RuntimeSnapshot::from_config(&config).unwrap())
}

struct Owner(Option<tokio::task::JoinHandle<io::Result<()>>>);

impl Owner {
    fn start(socket: TcpStream, snapshot: Arc<RuntimeSnapshot>, auth: Authenticator) -> Self {
        Self(Some(tokio::spawn(serve(
            socket,
            Vec::new(),
            snapshot,
            Arc::new(auth),
            "DEFAULT-HTTP",
        ))))
    }

    async fn finish(mut self) -> io::Result<()> {
        // Keep ownership while awaiting so a fixture deadline/panic still
        // reaches Drop and aborts this task instead of detaching its handle.
        let result = bounded(self.0.as_mut().unwrap()).await.unwrap();
        drop(self.0.take());
        result
    }
}

impl Drop for Owner {
    fn drop(&mut self) {
        if let Some(owner) = self.0.take() {
            owner.abort();
        }
    }
}

async fn incoming() -> (TcpStream, TcpStream) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let client = bounded(TcpStream::connect(listener.local_addr().unwrap()))
        .await
        .unwrap();
    let (socket, _) = bounded(listener.accept()).await.unwrap();
    (client, socket)
}

async fn queued_fin(wire: &[u8]) -> (TcpStream, TcpStream) {
    let (mut client, socket) = incoming().await;
    bounded(client.write_all(wire)).await.unwrap();
    bounded(client.shutdown()).await.unwrap();
    bounded(async {
        loop {
            let ready = socket.ready(tokio::io::Interest::READABLE).await.unwrap();
            if ready.is_read_closed() {
                break;
            }
            tokio::task::yield_now().await;
        }
    })
    .await;
    assert!(
        socket.take_error().unwrap().is_none(),
        "FIN fixture must not contain a reset"
    );
    // Confirm both the complete bytes and kernel FIN are queued before the
    // production HTTP future is even constructed. Peek consumes neither.
    let mut observed = vec![0; wire.len()];
    assert_eq!(
        bounded(socket.peek(&mut observed)).await.unwrap(),
        wire.len()
    );
    assert_eq!(observed, wire);
    (client, socket)
}

fn request(target: SocketAddr, version: &str, authorization: &str, early: &[u8]) -> Vec<u8> {
    let mut wire =
        format!("CONNECT {target} HTTP/{version}\r\nHost: {target}\r\n{authorization}\r\n")
            .into_bytes();
    wire.extend_from_slice(early);
    wire
}

async fn head(socket: &mut TcpStream) -> Vec<u8> {
    bounded(async {
        let mut result = Vec::new();
        while !result.ends_with(b"\r\n\r\n") {
            assert!(result.len() < 8192);
            result.push(
                socket
                    .read_u8()
                    .await
                    .expect("HTTP response ended before its complete head"),
            );
        }
        result
    })
    .await
}

async fn remainder(socket: &mut TcpStream) -> Vec<u8> {
    let mut result = Vec::new();
    bounded(socket.take(8193).read_to_end(&mut result))
        .await
        .unwrap();
    assert!(result.len() <= 8192);
    result
}

async fn no_dial(listener: &TcpListener, state: &RuntimeSnapshot) {
    // Call only after the owned HTTP task has finished; no live producer can
    // dial after this observation. A connection in the backlog is a failure.
    assert!(timeout(Duration::from_millis(30), listener.accept())
        .await
        .is_err());
    assert!(state.connections().snapshot().connections.is_empty());
}

async fn accepted(version: &str, early: &[u8], auth: Authenticator, authorization: &str) {
    let target = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let wire = request(target.local_addr().unwrap(), version, authorization, early);
    let (mut client, socket) = queued_fin(&wire).await;
    let state = snapshot("DIRECT");
    let owner = Owner::start(socket, state.clone(), auth);
    assert_eq!(
        head(&mut client).await,
        format!("HTTP/{version} 200 Connection established\r\n\r\n").as_bytes()
    );
    let (mut upstream, _) = bounded(target.accept()).await.unwrap();
    let upload = remainder(&mut upstream).await;
    assert_eq!(
        upload, early,
        "early bytes must arrive once in original order before EOF"
    );
    bounded(upstream.write_all(TAIL)).await.unwrap();
    bounded(upstream.shutdown()).await.unwrap();
    assert_eq!(remainder(&mut client).await, TAIL);
    owner.finish().await.unwrap();
    no_dial(&target, &state).await;
    state.shutdown_resolver().await;
}

#[tokio::test]
async fn http_early_fin_http11_empty_connect_still_returns_200_and_tail() {
    accepted("1.1", b"", Authenticator::new(), "").await;
}

#[tokio::test]
async fn http_early_fin_http11_connect_preserves_opaque_early_bytes_once() {
    accepted("1.1", EARLY, Authenticator::new(), "").await;
}

#[tokio::test]
async fn http_early_fin_http10_empty_connect_still_returns_200_and_tail() {
    accepted("1.0", b"", Authenticator::new(), "").await;
}

#[tokio::test]
async fn http_early_fin_http10_connect_preserves_opaque_early_bytes_once() {
    accepted("1.0", EARLY, Authenticator::new(), "").await;
}

#[tokio::test]
async fn http_early_fin_authentication_keeps_challenge_rejection_and_valid_credentials() {
    for version in ["1.0", "1.1"] {
        for (authorization, status) in [
            ("", 407),
            ("Proxy-Authorization: Basic dXNlcjp3cm9uZw==\r\n", 403),
        ] {
            let target = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let wire = request(target.local_addr().unwrap(), version, authorization, b"");
            let (mut client, socket) = queued_fin(&wire).await;
            let state = snapshot("DIRECT");
            let owner = Owner::start(
                socket,
                state.clone(),
                Authenticator::from_credentials(["user:pass"]).unwrap(),
            );
            let response = head(&mut client).await;
            assert!(response.starts_with(format!("HTTP/{version} {status} ").as_bytes()));
            if status == 407 {
                assert!(String::from_utf8_lossy(&response)
                    .to_ascii_lowercase()
                    .contains("proxy-authenticate: basic"));
            }
            assert!(remainder(&mut client).await.is_empty());
            owner.finish().await.unwrap();
            no_dial(&target, &state).await;
            state.shutdown_resolver().await;
        }
        accepted(
            version,
            EARLY,
            Authenticator::from_credentials(["user:pass"]).unwrap(),
            "Proxy-Authorization: Basic dXNlcjpwYXNz\r\n",
        )
        .await;
    }
}

#[tokio::test]
async fn http_early_fin_incomplete_connect_headers_never_open_a_target() {
    let target = TcpListener::bind("127.0.0.1:0").await.unwrap();
    for suffix in ["Host: incomplete", "Host: incomplete\r\n"] {
        let wire = format!(
            "CONNECT {} HTTP/1.1\r\n{suffix}",
            target.local_addr().unwrap()
        );
        let (mut client, socket) = queued_fin(wire.as_bytes()).await;
        let state = snapshot("DIRECT");
        let owner = Owner::start(socket, state.clone(), Authenticator::new());
        let response = remainder(&mut client).await;
        assert!(!response.windows(4).any(|bytes| bytes == b" 200"));
        // Hyper may reject a truncated head via IO error or an HTTP response;
        // neither may leave a live owner or dial the requested destination.
        let _ = owner.finish().await;
        no_dial(&target, &state).await;
        state.shutdown_resolver().await;
    }
}

#[tokio::test]
async fn http_early_fin_reject_route_acknowledges_connect_without_dialing_target() {
    for version in ["1.0", "1.1"] {
        let target = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let wire = request(target.local_addr().unwrap(), version, "", b"");
        let (mut client, socket) = queued_fin(&wire).await;
        let state = snapshot("REJECT");
        let owner = Owner::start(socket, state.clone(), Authenticator::new());
        assert_eq!(
            head(&mut client).await,
            format!("HTTP/{version} 200 Connection established\r\n\r\n").as_bytes()
        );
        assert!(remainder(&mut client).await.is_empty());
        let _ = owner.finish().await;
        no_dial(&target, &state).await;
        state.shutdown_resolver().await;
    }
}

#[tokio::test]
async fn http_early_fin_real_reset_is_not_accepted_as_an_orderly_connect_fin() {
    let target = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let wire = request(target.local_addr().unwrap(), "1.1", "", b"");
    let (mut client, socket) = incoming().await;
    bounded(client.write_all(&wire)).await.unwrap();
    let mut first = [0; 1];
    assert_eq!(bounded(socket.peek(&mut first)).await.unwrap(), 1);
    client.set_zero_linger().unwrap();
    drop(client);
    assert!(bounded(socket.ready(tokio::io::Interest::ERROR))
        .await
        .unwrap()
        .is_error());
    let state = snapshot("DIRECT");
    let owner = Owner::start(socket, state.clone(), Authenticator::new());
    let _ = owner.finish().await;
    no_dial(&target, &state).await;
    state.shutdown_resolver().await;
}

#[tokio::test]
async fn http_early_fin_ordinary_request_fin_still_cancels_pending_response_and_tracker() {
    let target = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = target.local_addr().unwrap();
    let (mut client, socket) = incoming().await;
    let state = snapshot("DIRECT");
    let owner = Owner::start(socket, state.clone(), Authenticator::new());
    bounded(client.write_all(
        format!("GET http://{address}/pending HTTP/1.1\r\nHost: {address}\r\n\r\n").as_bytes(),
    ))
    .await
    .unwrap();
    let (mut upstream, _) = bounded(target.accept()).await.unwrap();
    assert!(head(&mut upstream)
        .await
        .starts_with(b"GET /pending HTTP/1.1\r\n"));
    assert_eq!(state.connections().snapshot().connections.len(), 1);
    bounded(client.shutdown()).await.unwrap();
    match bounded(upstream.read(&mut [0; 1])).await {
        Ok(count) => assert_eq!(count, 0),
        Err(error) => assert!(matches!(
            error.kind(),
            io::ErrorKind::ConnectionReset | io::ErrorKind::ConnectionAborted
        )),
    }
    let _ = owner.finish().await;
    no_dial(&target, &state).await;
    state.shutdown_resolver().await;
}

#[tokio::test]
async fn http_early_fin_connect_with_unfinished_declared_body_finishes_and_reclaims_owner() {
    for (framing, body) in [
        ("Content-Length: 5\r\n", b"".as_slice()),
        ("Transfer-Encoding: chunked\r\n", b"5\r\nab".as_slice()),
    ] {
        let target = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let wire = request(target.local_addr().unwrap(), "1.1", framing, body);
        let (mut client, socket) = queued_fin(&wire).await;
        let state = snapshot("DIRECT");
        let owner = Owner::start(socket, state.clone(), Authenticator::new());
        // These are complete legal CONNECT heads. The handler acknowledges
        // before routing and does not wait for their declared request bodies.
        assert_eq!(
            head(&mut client).await,
            b"HTTP/1.1 200 Connection established\r\n\r\n"
        );
        let (mut upstream, _) = bounded(target.accept()).await.unwrap();
        // Only assert finite EOF and ownership here. The interpretation or
        // exact forwarding of these unusual body bytes is outside this case.
        drop(remainder(&mut upstream).await);
        bounded(upstream.shutdown()).await.unwrap();
        assert!(remainder(&mut client).await.is_empty());
        owner.finish().await.unwrap();
        no_dial(&target, &state).await;
        state.shutdown_resolver().await;
    }
}

#[tokio::test]
async fn http_early_fin_auth_or_authority_rejection_with_missing_body_replies_and_never_dials() {
    for version in ["1.0", "1.1"] {
        for missing_auth in [true, false] {
            let target = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let (wire, auth, status) = if missing_auth {
                (
                    request(
                        target.local_addr().unwrap(),
                        version,
                        "Content-Length: 5\r\n",
                        b"",
                    ),
                    Authenticator::from_credentials(["user:pass"]).unwrap(),
                    407,
                )
            } else {
                // CONNECT requires an explicit authority port. The owned
                // target remains in Host only; it must never be dialed.
                (
                    format!(
                        "CONNECT 127.0.0.1 HTTP/{version}\r\nHost: {}\r\nContent-Length: 5\r\n\r\n",
                        target.local_addr().unwrap()
                    )
                    .into_bytes(),
                    Authenticator::new(),
                    400,
                )
            };
            let (mut client, socket) = queued_fin(&wire).await;
            let state = snapshot("DIRECT");
            let owner = Owner::start(socket, state.clone(), auth);
            let response = head(&mut client).await;
            assert!(response.starts_with(format!("HTTP/{version} {status} ").as_bytes()));
            if missing_auth {
                assert!(String::from_utf8_lossy(&response)
                    .to_ascii_lowercase()
                    .contains("proxy-authenticate: basic"));
            }
            assert!(remainder(&mut client).await.is_empty());
            owner.finish().await.unwrap();
            no_dial(&target, &state).await;
            state.shutdown_resolver().await;
        }
    }
}
