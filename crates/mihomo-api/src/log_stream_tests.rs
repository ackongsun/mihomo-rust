//! Log delivery uses real controller sockets and a private audited event source.
use super::*;
use axum::http::{header, Request, StatusCode};
use chrono::Timelike;
use futures_util::{SinkExt, StreamExt};
use mihomo_log::{LogBus, LogLevel};
use serde_json::{json, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::oneshot;
use tokio::time::{advance, pause, resume, timeout};
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::WebSocketStream;
use tracing_subscriber::prelude::*;

type WebSocket = WebSocketStream<TcpStream>;
const SECRET: &str = "synthetic-log-stream-secret";
const AUTH: &str = "Bearer synthetic-log-stream-secret";
const WAIT: Duration = Duration::from_secs(3);
const LOG_SLOT: usize = 64 * 1024;
const LOG_FRAME: usize = 8 * 1024;
const INFO: &str = "controller proxy selection accepted";
const WARNING: &str = "rule-provider update failed; retaining previous content";

struct Fixture {
    address: SocketAddr,
    logs: LogBus,
    dispatch: tracing::Dispatch,
    budget: Arc<Semaphore>,
    stop: oneshot::Sender<()>,
    jobs: JoinSet<io::Result<()>>,
}
impl Fixture {
    async fn start() -> Self {
        let config = mihomo_config::parse_config_str(&format!(
            "secret: {SECRET}\nlog: {{log-level: silent}}\nprofile: {{store-selected: false}}\nrules: ['MATCH,DIRECT']"
        ))
        .unwrap();
        let snapshot = Arc::new(RuntimeSnapshot::from_config(&config).unwrap());
        let mut server = ApiServer::bind(
            "127.0.0.1:0".parse().unwrap(),
            snapshot,
            &config,
            crate::PreparedUi::disabled(),
        )
        .unwrap();
        let logs = LogBus::new();
        let crate::ApiSource::Static(state) = &mut server.state else {
            panic!("log fixture requires a static controller");
        };
        state.logs = logs.clone();
        let dispatch = tracing::Dispatch::new(
            tracing_subscriber::registry().with(mihomo_log::layer(logs.clone())),
        );
        let address = server.local_addr().unwrap();
        let budget = server.state.output_budget();
        let (stop, stopped) = oneshot::channel();
        let mut jobs = JoinSet::new();
        jobs.spawn(server.serve(async {
            let _ = stopped.await;
        }));
        Self {
            address,
            logs,
            dispatch,
            budget,
            stop,
            jobs,
        }
    }

    fn ws_request(&self, uri: &str) -> Request<()> {
        let mut request = format!("ws://{}{}", self.address, uri)
            .into_client_request()
            .unwrap();
        request
            .headers_mut()
            .insert(header::AUTHORIZATION, AUTH.parse().unwrap());
        request
    }

    async fn websocket(&self, uri: &str) -> WebSocket {
        let before = self.logs.receiver_count();
        let socket = TcpStream::connect(self.address).await.unwrap();
        let (socket, response) = timeout(
            WAIT,
            tokio_tungstenite::client_async(self.ws_request(uri), socket),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(response.status(), StatusCode::SWITCHING_PROTOCOLS);
        self.receivers(before + 1).await;
        socket
    }

    async fn http(&self, uri: &str, half_close: bool) -> HttpLog {
        let before = self.logs.receiver_count();
        let mut socket = TcpStream::connect(self.address).await.unwrap();
        socket
            .write_all(
                format!(
                    "GET {uri} HTTP/1.1\r\nHost: synthetic.test\r\nAuthorization: {AUTH}\r\n\r\n"
                )
                .as_bytes(),
            )
            .await
            .unwrap();
        if half_close {
            socket.shutdown().await.unwrap();
        }
        self.receivers(before + 1).await;
        // Subscription is the readiness barrier. A quiet HTTP stream need not
        // have emitted its response headers or any body frame yet.
        for _ in 0..8 {
            tokio::task::yield_now().await;
        }
        HttpLog {
            socket,
            head_read: false,
            pending: Vec::new(),
        }
    }

    async fn receivers(&self, expected: usize) {
        timeout(WAIT, async {
            while self.logs.receiver_count() != expected {
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        })
        .await
        .expect("log source receiver ownership did not settle");
    }

    fn emit(&self, level: LogLevel) {
        emit(&self.dispatch, level);
    }

    async fn finish(mut self) {
        self.stop.send(()).unwrap();
        timeout(WAIT, async {
            while let Some(result) = self.jobs.join_next().await {
                result.unwrap().unwrap();
            }
        })
        .await
        .unwrap();
        assert_eq!(self.logs.receiver_count(), 0);
        assert_eq!(self.budget.available_permits(), crate::OUTPUT_BUDGET);
        assert_eq!(
            tokio::net::TcpListener::bind(self.address)
                .await
                .unwrap()
                .local_addr()
                .unwrap(),
            self.address
        );
    }
}

fn emit(dispatch: &tracing::Dispatch, level: LogLevel) {
    tracing::dispatcher::with_default(dispatch, || match level {
        LogLevel::Debug => {
            tracing::debug!(target: "mihomo::synthetic", mode = "rule", "controller routing mode updated")
        }
        LogLevel::Info => {
            tracing::info!(target: "mihomo::synthetic", "controller proxy selection accepted")
        }
        LogLevel::Warning => {
            tracing::warn!(target: "mihomo::synthetic", kind = ?io::ErrorKind::TimedOut, "rule-provider update failed; retaining previous content")
        }
        LogLevel::Error => {
            tracing::error!(target: "mihomo::synthetic", kind = ?io::ErrorKind::InvalidData, "proxy runtime stopped after a subsystem failure")
        }
        LogLevel::Silent => unreachable!("silent is a subscription filter, not an emitted event"),
    });
}

async fn budget(budget: &Semaphore, expected: usize) {
    timeout(WAIT, async {
        while budget.available_permits() != expected {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    })
    .await
    .expect("log stream did not release/reserve its output capacity");
}

async fn text_json(socket: &mut WebSocket) -> Value {
    timeout(WAIT, async {
        for _ in 0..16 {
            match socket.next().await.expect("log stream ended").unwrap() {
                Message::Text(text) => {
                    assert!(text.len() <= LOG_FRAME && text.ends_with('\n'));
                    return serde_json::from_str(&text).unwrap();
                }
                Message::Ping(_) => socket.flush().await.unwrap(),
                other => panic!("unexpected log stream frame: {other:?}"),
            }
        }
        panic!("log JSON hidden behind unbounded control frames")
    })
    .await
    .unwrap()
}

async fn close(mut socket: WebSocket) {
    timeout(WAIT, async {
        socket.send(Message::Close(None)).await.unwrap();
        for _ in 0..16 {
            match socket.next().await {
                Some(Ok(Message::Close(_))) | None => return,
                Some(Ok(Message::Text(_))) => {}
                other => panic!("log stream close did not complete: {other:?}"),
            }
        }
        panic!("log close was hidden by unbounded queued events")
    })
    .await
    .unwrap();
}

async fn ended(socket: &mut WebSocket) {
    timeout(WAIT, async {
        for _ in 0..16 {
            match socket.next().await {
                None | Some(Err(_)) | Some(Ok(Message::Close(_))) => return,
                Some(Ok(Message::Text(_))) => {}
                other => panic!("unexpected log shutdown frame: {other:?}"),
            }
        }
        panic!("log socket retained by an ended owner")
    })
    .await
    .unwrap();
}

async fn read_head(socket: &mut TcpStream) -> String {
    let mut bytes = Vec::new();
    while !bytes.ends_with(b"\r\n\r\n") {
        assert!(bytes.len() < HEADER_BYTES);
        let mut byte = [0];
        socket.read_exact(&mut byte).await.unwrap();
        bytes.push(byte[0]);
    }
    String::from_utf8(bytes).unwrap()
}

async fn raw_response(address: SocketAddr, request: &str) -> (u16, Vec<u8>) {
    timeout(WAIT, async {
        let mut socket = TcpStream::connect(address).await.unwrap();
        socket.write_all(request.as_bytes()).await.unwrap();
        let head = read_head(&mut socket).await;
        let status = head.split_whitespace().nth(1).unwrap().parse().unwrap();
        let mut body = Vec::new();
        (&mut socket)
            .take(LOG_FRAME as u64 + 1)
            .read_to_end(&mut body)
            .await
            .unwrap();
        assert!(body.len() <= LOG_FRAME);
        assert!(!String::from_utf8_lossy(&body).contains(SECRET));
        (status, body)
    })
    .await
    .unwrap()
}

struct HttpLog {
    socket: TcpStream,
    head_read: bool,
    pending: Vec<u8>,
}
impl HttpLog {
    async fn line(&mut self) -> Vec<u8> {
        let mut bytes = Vec::new();
        while !bytes.ends_with(b"\r\n") {
            assert!(bytes.len() < 32);
            let mut byte = [0];
            self.socket.read_exact(&mut byte).await.unwrap();
            bytes.push(byte[0]);
        }
        bytes
    }

    async fn json(&mut self) -> Value {
        timeout(WAIT, async {
            if !self.head_read {
                let headers = read_head(&mut self.socket).await;
                assert!(headers.starts_with("HTTP/1.1 200 "), "{headers}");
                let headers = headers.to_ascii_lowercase();
                assert!(headers.contains("content-type: application/json\r\n"));
                assert!(headers.contains("transfer-encoding: chunked\r\n"));
                assert!(headers.contains("connection: close\r\n"));
                self.head_read = true;
            }
            loop {
                if let Some(end) = self.pending.iter().position(|&byte| byte == b'\n') {
                    let rest = self.pending.split_off(end + 1);
                    let line = std::mem::replace(&mut self.pending, rest);
                    assert!(line.len() <= LOG_FRAME);
                    return serde_json::from_slice(&line).unwrap();
                }
                let line = self.line().await;
                let size = usize::from_str_radix(
                    std::str::from_utf8(&line[..line.len() - 2]).unwrap(),
                    16,
                )
                .unwrap();
                assert!(size != 0 && size <= LOG_FRAME);
                assert!(self.pending.len() + size <= LOG_FRAME);
                let offset = self.pending.len();
                self.pending.resize(offset + size, 0);
                self.socket
                    .read_exact(&mut self.pending[offset..])
                    .await
                    .unwrap();
                let mut ending = [0; 2];
                self.socket.read_exact(&mut ending).await.unwrap();
                assert_eq!(ending, *b"\r\n");
            }
        })
        .await
        .unwrap()
    }

    async fn finish_quiet(mut self) {
        assert!(!self.head_read && self.pending.is_empty());
        let mut raw = Vec::new();
        timeout(
            WAIT,
            (&mut self.socket)
                .take((HEADER_BYTES + LOG_FRAME + 1) as u64)
                .read_to_end(&mut raw),
        )
        .await
        .unwrap()
        .unwrap();
        assert!(raw.len() <= HEADER_BYTES + LOG_FRAME);
        let raw = String::from_utf8(raw).unwrap();
        assert!(raw.starts_with("HTTP/1.1 200 "));
        let (_, body) = raw.split_once("\r\n\r\n").unwrap();
        assert!(
            body.is_empty() || body == "0\r\n\r\n",
            "quiet log subscription emitted a heartbeat or event: {body:?}"
        );
    }
}

#[tokio::test]
async fn logs_auth_level_validation_and_head_never_create_a_subscription() {
    let fixture = Fixture::start().await;
    for uri in ["/logs", "/logs?token=incorrect&level=invalid"] {
        let raw =
            format!("GET {uri} HTTP/1.1\r\nHost: synthetic.test\r\nConnection: close\r\n\r\n");
        assert_eq!(raw_response(fixture.address, &raw).await.0, 401);
    }
    for level in ["warn", "INFO", "trace", "unknown", "warning%00"] {
        for websocket in [false, true] {
            let upgrade = if websocket {
                "Upgrade: websocket\r\nConnection: close, Upgrade\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n"
            } else {
                "Connection: close\r\n"
            };
            let raw = format!("GET /logs?level={level} HTTP/1.1\r\nHost: synthetic.test\r\nAuthorization: {AUTH}\r\n{upgrade}\r\n");
            assert_eq!(
                raw_response(fixture.address, &raw).await.0,
                400,
                "{level}/{websocket}"
            );
        }
    }
    for method in ["HEAD", "POST", "DELETE"] {
        let authorization = if method == "HEAD" {
            String::new()
        } else {
            format!("Authorization: {AUTH}\r\n")
        };
        let raw = format!("{method} /logs HTTP/1.1\r\nHost: synthetic.test\r\n{authorization}Connection: close\r\n\r\n");
        assert_eq!(raw_response(fixture.address, &raw).await.0, 405, "{method}");
    }
    assert_eq!(fixture.logs.receiver_count(), 0);
    assert_eq!(fixture.budget.available_permits(), crate::OUTPUT_BUDGET);
    fixture.finish().await;
}

#[tokio::test]
async fn logs_query_token_keeps_its_existing_websocket_precedence() {
    let fixture = Fixture::start().await;
    let mut request = fixture.ws_request(&format!("/logs?token={SECRET}"));
    request
        .headers_mut()
        .insert(header::AUTHORIZATION, "Bearer incorrect".parse().unwrap());
    let socket = TcpStream::connect(fixture.address).await.unwrap();
    let (mut socket, response) = timeout(WAIT, tokio_tungstenite::client_async(request, socket))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(response.status(), StatusCode::SWITCHING_PROTOCOLS);
    fixture.receivers(1).await;
    fixture.emit(LogLevel::Info);
    assert_eq!(
        text_json(&mut socket).await,
        json!({"type":"info","payload":INFO})
    );
    close(socket).await;
    let raw = format!("GET /logs?token=incorrect HTTP/1.1\r\nHost: synthetic.test\r\nAuthorization: {AUTH}\r\nUpgrade: websocket\r\nConnection: close, Upgrade\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n");
    assert_eq!(raw_response(fixture.address, &raw).await.0, 401);
    fixture.receivers(0).await;
    fixture.finish().await;
}

#[tokio::test]
async fn logs_levels_filter_the_live_source_and_plain_format_fallback_is_exact() {
    for (query, expected) in [
        ("", vec!["info", "warning", "error"]),
        ("?level=", vec!["info", "warning", "error"]),
        ("?level=debug", vec!["debug", "info", "warning", "error"]),
        ("?level=info&level=debug", vec!["info", "warning", "error"]),
        ("?level=warning", vec!["warning", "error"]),
        ("?level=error", vec!["error"]),
    ] {
        let fixture = Fixture::start().await;
        let mut socket = fixture.websocket(&format!("/logs{query}")).await;
        for level in [
            LogLevel::Debug,
            LogLevel::Info,
            LogLevel::Warning,
            LogLevel::Error,
        ] {
            fixture.emit(level);
        }
        for kind in expected {
            let value = text_json(&mut socket).await;
            assert_eq!(value.as_object().unwrap().len(), 2);
            assert_eq!(value["type"], kind);
            assert!(value["payload"].as_str().unwrap().len() <= 1024);
        }
        close(socket).await;
        fixture.finish().await;
    }
    for format in ["", "Structured", "unknown"] {
        let fixture = Fixture::start().await;
        let mut socket = fixture.websocket(&format!("/logs?format={format}")).await;
        fixture.emit(LogLevel::Warning);
        let value = text_json(&mut socket).await;
        assert_eq!(value.as_object().unwrap().len(), 2);
        assert_eq!(value["type"], "warning");
        assert!(value["payload"].as_str().unwrap().starts_with(WARNING));
        close(socket).await;
        fixture.finish().await;
    }
}

#[tokio::test]
async fn logs_structured_uses_send_local_time_warn_and_an_empty_fields_array() {
    fn system_local_seconds() -> u32 {
        #[cfg(unix)]
        {
            // An independent system clock catches missing zoneinfo on OpenWrt;
            // Chrono Local alone can silently use UTC instead of /etc/TZ.
            let output = std::process::Command::new("date")
                .arg("+%H:%M:%S")
                .output()
                .unwrap();
            assert!(output.status.success());
            chrono::NaiveTime::parse_from_str(
                std::str::from_utf8(&output.stdout).unwrap().trim(),
                "%H:%M:%S",
            )
            .unwrap()
            .num_seconds_from_midnight()
        }
        #[cfg(not(unix))]
        chrono::Local::now().num_seconds_from_midnight()
    }
    let fixture = Fixture::start().await;
    let mut socket = fixture.websocket("/logs?format=structured").await;
    let before = system_local_seconds();
    fixture.emit(LogLevel::Warning);
    let value = text_json(&mut socket).await;
    let after = system_local_seconds();
    assert_eq!(value.as_object().unwrap().len(), 4);
    assert_eq!(value["level"], "warn");
    assert!(value["message"].as_str().unwrap().starts_with(WARNING));
    assert_eq!(value["fields"], json!([]));
    let text = value["time"].as_str().unwrap();
    assert_eq!(text.len(), 8);
    let digits: Vec<_> = text
        .split(':')
        .map(|part| part.parse::<u32>().unwrap())
        .collect();
    assert_eq!(digits.len(), 3);
    assert!(digits[0] < 24 && digits[1] < 60 && digits[2] < 60);
    let sent = digits[0] * 3600 + digits[1] * 60 + digits[2];
    assert!((sent + 86400 - before) % 86400 <= (after + 86400 - before) % 86400);
    close(socket).await;
    fixture.finish().await;
}

#[tokio::test]
async fn logs_have_no_replay_or_periodic_first_frame_and_reject_private_fields() {
    let fixture = Fixture::start().await;
    fixture.emit(LogLevel::Warning);
    let mut socket = fixture.websocket("/logs?level=debug").await;
    assert!(timeout(Duration::from_millis(100), socket.next())
        .await
        .is_err());
    tracing::dispatcher::with_default(&fixture.dispatch, || {
        tracing::info!(target: "mihomo::synthetic", "unreviewed credential {}", "synthetic-private-token");
        tracing::info!(target: "hickory_proto::wire", "mihomo shutting down");
        tracing::info!(target: "mihomo::synthetic", token = "synthetic-private-token", password = "synthetic-password", uuid = "b831381d-6324-4d53-ad4f-8cda48b30811", authorization = "Bearer synthetic-private-auth", url = "https://synthetic-user:synthetic-pass@invalid.test/path?secret=synthetic-query", "controller proxy selection accepted");
    });
    let value = text_json(&mut socket).await;
    assert_eq!(value, json!({"type":"info","payload":INFO}));
    let text = value.to_string();
    for secret in [
        "synthetic-private",
        "synthetic-password",
        "b831381d",
        "synthetic-user",
        "synthetic-query",
        "Bearer",
    ] {
        assert!(!text.contains(secret));
    }
    close(socket).await;
    fixture.finish().await;
}

#[tokio::test]
async fn logs_http_ndjson_keeps_request_write_half_close_and_live_events() {
    let fixture = Fixture::start().await;
    let mut http = fixture.http("/logs", true).await;
    budget(&fixture.budget, crate::OUTPUT_BUDGET - LOG_SLOT).await;
    fixture.emit(LogLevel::Info);
    assert_eq!(http.json().await, json!({"type":"info","payload":INFO}));
    fixture.emit(LogLevel::Warning);
    let warning = http.json().await;
    assert_eq!(warning["type"], "warning");
    assert!(warning["payload"].as_str().unwrap().starts_with(WARNING));
    drop(http);
    fixture.finish().await;
}

#[tokio::test]
async fn logs_http_silent_idle_deadline_is_not_extended_by_filtered_events() {
    let fixture = Fixture::start().await;
    let http = fixture.http("/logs?level=silent", false).await;
    pause();
    advance(Duration::from_secs(59)).await;
    for _ in 0..8 {
        tokio::task::yield_now().await;
    }
    resume();
    assert_eq!(fixture.logs.receiver_count(), 1);
    fixture.emit(LogLevel::Info);
    for _ in 0..16 {
        tokio::task::yield_now().await;
    }
    pause();
    advance(Duration::from_secs(1)).await;
    for _ in 0..8 {
        tokio::task::yield_now().await;
    }
    resume();
    budget(&fixture.budget, crate::OUTPUT_BUDGET).await;
    fixture.receivers(0).await;
    http.finish_quiet().await;
    fixture.finish().await;
}

#[tokio::test]
async fn logs_http_matching_event_resets_the_idle_deadline() {
    let fixture = Fixture::start().await;
    let mut http = fixture.http("/logs?level=info", false).await;
    pause();
    advance(Duration::from_secs(59)).await;
    for _ in 0..8 {
        tokio::task::yield_now().await;
    }
    resume();
    fixture.emit(LogLevel::Info);
    assert_eq!(http.json().await, json!({"type":"info","payload":INFO}));
    for _ in 0..8 {
        tokio::task::yield_now().await;
    }
    pause();
    advance(Duration::from_secs(59)).await;
    for _ in 0..8 {
        tokio::task::yield_now().await;
    }
    resume();
    assert_eq!(
        fixture.logs.receiver_count(),
        1,
        "matching delivery failed to renew the idle window"
    );
    pause();
    advance(Duration::from_secs(1)).await;
    for _ in 0..8 {
        tokio::task::yield_now().await;
    }
    resume();
    budget(&fixture.budget, crate::OUTPUT_BUDGET).await;
    fixture.receivers(0).await;
    drop(http);
    fixture.finish().await;
}

#[tokio::test]
async fn logs_quiet_websocket_has_no_idle_expiry_and_close_is_immediate() {
    let fixture = Fixture::start().await;
    let mut socket = fixture.websocket("/logs?level=silent").await;
    pause();
    advance(Duration::from_secs(61)).await;
    for _ in 0..8 {
        tokio::task::yield_now().await;
    }
    resume();
    assert_eq!(fixture.logs.receiver_count(), 1);
    socket
        .send(Message::Ping(b"quiet-ping".to_vec().into()))
        .await
        .unwrap();
    assert_eq!(
        timeout(Duration::from_millis(500), socket.next())
            .await
            .unwrap()
            .unwrap()
            .unwrap(),
        Message::Pong(b"quiet-ping".to_vec().into())
    );
    close(socket).await;
    fixture.receivers(0).await;
    budget(&fixture.budget, crate::OUTPUT_BUDGET).await;
    let socket = fixture.websocket("/logs?level=silent").await;
    drop(socket);
    fixture.receivers(0).await;
    budget(&fixture.budget, crate::OUTPUT_BUDGET).await;
    fixture.finish().await;
}

#[tokio::test]
async fn logs_http_and_websocket_receive_events_after_the_ordinary_connection_limit() {
    let fixture = Fixture::start().await;
    let mut http = fixture.http("/logs", false).await;
    let mut socket = fixture.websocket("/logs").await;
    pause();
    advance(Duration::from_secs(31)).await;
    for _ in 0..8 {
        tokio::task::yield_now().await;
    }
    resume();
    fixture.emit(LogLevel::Info);
    assert_eq!(http.json().await, json!({"type":"info","payload":INFO}));
    assert_eq!(
        text_json(&mut socket).await,
        json!({"type":"info","payload":INFO})
    );
    close(socket).await;
    drop(http);
    fixture.finish().await;
}

#[tokio::test]
async fn logs_upgrades_retain_connection_admission_and_receiver_ownership() {
    let fixture = Fixture::start().await;
    let mut sockets = Vec::new();
    for _ in 0..MAX_CONNECTIONS {
        sockets.push(fixture.websocket("/logs?level=silent").await);
    }
    budget(
        &fixture.budget,
        crate::OUTPUT_BUDGET - MAX_CONNECTIONS * LOG_SLOT,
    )
    .await;
    let mut excess = TcpStream::connect(fixture.address).await.unwrap();
    let _ = excess
        .write_all(b"GET /version HTTP/1.1\r\nHost: synthetic.test\r\nConnection: close\r\n\r\n")
        .await;
    let result = timeout(WAIT, excess.read(&mut [0])).await.unwrap();
    assert!(
        matches!(result, Ok(0) | Err(_)),
        "upgraded log subscriber released its admission permit"
    );
    for socket in sockets {
        close(socket).await;
    }
    fixture.receivers(0).await;
    budget(&fixture.budget, crate::OUTPUT_BUDGET).await;
    fixture.finish().await;
}

#[tokio::test]
async fn logs_shutdown_and_parent_cancellation_release_quiet_streams_without_a_producer() {
    for cancel in [false, true] {
        let mut fixture = Fixture::start().await;
        let mut socket = fixture.websocket("/logs?level=silent").await;
        let http = fixture.http("/logs?level=silent", false).await;
        fixture.receivers(2).await;
        budget(&fixture.budget, crate::OUTPUT_BUDGET - 2 * LOG_SLOT).await;
        if cancel {
            fixture.jobs.abort_all();
            timeout(WAIT, async {
                while let Some(result) = fixture.jobs.join_next().await {
                    assert!(result.unwrap_err().is_cancelled());
                }
            })
            .await
            .unwrap();
            fixture.receivers(0).await;
            budget(&fixture.budget, crate::OUTPUT_BUDGET).await;
            ended(&mut socket).await;
            drop(http);
            assert_eq!(
                tokio::net::TcpListener::bind(fixture.address)
                    .await
                    .unwrap()
                    .local_addr()
                    .unwrap(),
                fixture.address
            );
        } else {
            let bus = fixture.logs.clone();
            let output = fixture.budget.clone();
            fixture.finish().await;
            assert_eq!(bus.receiver_count(), 0);
            assert_eq!(output.available_permits(), crate::OUTPUT_BUDGET);
            ended(&mut socket).await;
            drop(http);
        }
    }
}

#[tokio::test]
async fn logs_unread_websocket_times_out_without_growing_a_subscriber_queue() {
    let fixture = Fixture::start().await;
    let socket = TcpSocket::new_v4().unwrap();
    socket.set_recv_buffer_size(1024).unwrap();
    let socket = socket.connect(fixture.address).await.unwrap();
    let (socket, response) = timeout(
        WAIT,
        tokio_tungstenite::client_async(fixture.ws_request("/logs?level=debug"), socket),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(response.status(), StatusCode::SWITCHING_PROTOCOLS);
    fixture.receivers(1).await;
    budget(&fixture.budget, crate::OUTPUT_BUDGET - LOG_SLOT).await;
    let dispatch = fixture.dispatch.clone();
    let logs = fixture.logs.clone();
    let mut producers = JoinSet::new();
    producers.spawn(async move {
        for _ in 0..31250 {
            if logs.receiver_count() == 0 { return; }
            tracing::dispatcher::with_default(&dispatch, || {
                for _ in 0..32 {
                    tracing::info!(target: "mihomo::synthetic", proxies = u64::MAX, rules = u64::MAX, listeners = u64::MAX, dns_listening = true, tcp_max_connections = u64::MAX, udp_max_connections = u64::MAX, health_check_concurrency = u64::MAX, groups = u64::MAX, "mihomo proxy runtime started");
                }
            });
            tokio::task::yield_now().await;
        }
    });
    let started = Instant::now();
    timeout(Duration::from_secs(14), async {
        while fixture.logs.receiver_count() != 0 {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    })
    .await
    .unwrap();
    assert!(
        started.elapsed() >= Duration::from_secs(4),
        "log subscriber ended before real write backpressure"
    );
    budget(&fixture.budget, crate::OUTPUT_BUDGET).await;
    producers.shutdown().await;
    drop(socket);
    fixture.finish().await;
}
