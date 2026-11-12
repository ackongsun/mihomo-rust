//! Real controller sockets exercise streaming ownership, not detached handlers.
use super::*;
use axum::http::{header, Request, StatusCode};
use futures_util::{SinkExt, StreamExt};
use mihomo_common::{Destination, FlowMetadata, Network};
use mihomo_core::{ConnectionContext, ConnectionGuard};
use serde_json::{json, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpSocket, TcpStream};
use tokio::sync::oneshot;
use tokio::task::JoinSet;
use tokio::time::{advance, pause, resume, timeout};
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::protocol::frame::coding::{Data, OpCode};
use tokio_tungstenite::tungstenite::protocol::frame::Frame;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::WebSocketStream;

type WebSocket = WebSocketStream<TcpStream>;
const SECRET: &str = "synthetic-streaming-secret";
const AUTHORIZATION: &str = "Bearer synthetic-streaming-secret";
const SOCKET_TIMEOUT: Duration = Duration::from_secs(3);
const STREAM_SLOT: usize = 16 * 1024;
const CONNECTION_SLOT: usize = 4 * crate::RESPONSE_LIMIT;

struct Fixture {
    address: SocketAddr,
    snapshot: Arc<RuntimeSnapshot>,
    statistics: Arc<crate::statistics::Statistics>,
    budget: Arc<Semaphore>,
    stop: oneshot::Sender<()>,
    jobs: JoinSet<io::Result<()>>,
    started: Instant,
}

impl Fixture {
    async fn start() -> Self {
        let config = mihomo_config::parse_config_str(&format!(
            "secret: {SECRET}\nprofile: {{store-selected: false}}\nrules: ['MATCH,DIRECT']"
        ))
        .unwrap();
        let snapshot = Arc::new(RuntimeSnapshot::from_config(&config).unwrap());
        let server = ApiServer::bind(
            "127.0.0.1:0".parse().unwrap(),
            snapshot.clone(),
            &config,
            crate::PreparedUi::disabled(),
        )
        .unwrap();
        let address = server.local_addr().unwrap();
        let budget = server.state.output_budget.clone();
        let statistics = server.state.statistics.clone();
        let (stop, stopped) = oneshot::channel();
        let mut jobs = JoinSet::new();
        let started = Instant::now();
        jobs.spawn(server.serve(async {
            let _ = stopped.await;
        }));
        Self {
            address,
            snapshot,
            statistics,
            budget,
            stop,
            jobs,
            started,
        }
    }

    fn ws_request(&self, uri: &str) -> Request<()> {
        let mut request = format!("ws://{}{}", self.address, uri)
            .into_client_request()
            .unwrap();
        request
            .headers_mut()
            .insert(header::AUTHORIZATION, AUTHORIZATION.parse().unwrap());
        request
    }

    async fn websocket(&self, uri: &str) -> WebSocket {
        let socket = timeout(SOCKET_TIMEOUT, TcpStream::connect(self.address))
            .await
            .unwrap()
            .unwrap();
        let (websocket, response) = timeout(
            SOCKET_TIMEOUT,
            tokio_tungstenite::client_async(self.ws_request(uri), socket),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(response.status(), StatusCode::SWITCHING_PROTOCOLS);
        websocket
    }

    async fn udp_guard(&self, source_port: u16, large: bool) -> ConnectionGuard {
        let mut flow = FlowMetadata::new(
            Network::Udp,
            Destination::Ip("127.0.0.1".parse().unwrap()),
            5001,
        )
        .with_source_addr(SocketAddr::from(([127, 0, 0, 1], source_port)));
        let mut context = ConnectionContext::new("Socks5", None);
        if large {
            flow = flow.with_process_name("p".repeat(512));
            context.inbound_name = "n".repeat(512);
            context.inbound_user = "u".repeat(512);
        }
        self.snapshot
            .udp_route_tracked(&flow, context)
            .await
            .unwrap()
            .register()
            .unwrap()
    }

    async fn finish(mut self) {
        self.stop.send(()).unwrap();
        timeout(SOCKET_TIMEOUT, async {
            while let Some(result) = self.jobs.join_next().await {
                result.unwrap().unwrap();
            }
        })
        .await
        .unwrap();
        assert_eq!(self.budget.available_permits(), crate::OUTPUT_BUDGET);
        let rebound = tokio::net::TcpListener::bind(self.address).await.unwrap();
        assert_eq!(rebound.local_addr().unwrap(), self.address);
    }
}

async fn available(budget: &Semaphore, expected: usize, limit: Duration) {
    timeout(limit, async {
        while budget.available_permits() != expected {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    })
    .await
    .expect("stream output ownership was not released/reserved");
}

async fn text_json(socket: &mut WebSocket) -> Value {
    timeout(SOCKET_TIMEOUT, async {
        for _ in 0..16 {
            match socket
                .next()
                .await
                .expect("stream ended")
                .expect("invalid WS frame")
            {
                Message::Text(text) => {
                    assert!(
                        text.ends_with('\n'),
                        "Go text JSON includes its encoder newline"
                    );
                    return serde_json::from_str(&text).unwrap();
                }
                Message::Ping(_) => socket.flush().await.unwrap(),
                other => panic!("expected text JSON, got {other:?}"),
            }
        }
        panic!("no text frame within bounded control-frame allowance")
    })
    .await
    .unwrap()
}

async fn close_websocket(mut socket: WebSocket) {
    timeout(SOCKET_TIMEOUT, async {
        socket.send(Message::Close(None)).await.unwrap();
        for _ in 0..16 {
            match socket.next().await {
                Some(Ok(Message::Close(_))) | None => return,
                Some(Ok(Message::Text(_))) => {}
                other => panic!("peer did not complete the close handshake: {other:?}"),
            }
        }
        panic!("close response hidden behind unbounded queued messages")
    })
    .await
    .unwrap();
}

async fn websocket_ended(socket: &mut WebSocket) {
    timeout(SOCKET_TIMEOUT, async {
        for _ in 0..16 {
            match socket.next().await {
                None | Some(Err(_)) | Some(Ok(Message::Close(_))) => return,
                Some(Ok(Message::Text(_))) => {}
                other => panic!("unexpected terminal message: {other:?}"),
            }
        }
        panic!("stream remained open after its owner ended")
    })
    .await
    .unwrap();
}

async fn head(socket: &mut TcpStream) -> String {
    timeout(SOCKET_TIMEOUT, async {
        let mut bytes = Vec::new();
        while !bytes.ends_with(b"\r\n\r\n") {
            assert!(bytes.len() < HEADER_BYTES);
            let mut byte = [0];
            socket.read_exact(&mut byte).await.unwrap();
            bytes.push(byte[0]);
        }
        String::from_utf8(bytes).unwrap()
    })
    .await
    .unwrap()
}

async fn raw_response(address: SocketAddr, request: &str) -> (u16, Vec<u8>) {
    let mut socket = timeout(SOCKET_TIMEOUT, TcpStream::connect(address))
        .await
        .unwrap()
        .unwrap();
    socket.write_all(request.as_bytes()).await.unwrap();
    let headers = head(&mut socket).await;
    let status = headers.split_whitespace().nth(1).unwrap().parse().unwrap();
    let mut bytes = Vec::new();
    timeout(
        SOCKET_TIMEOUT,
        (&mut socket)
            .take(crate::RESPONSE_LIMIT as u64 + 1)
            .read_to_end(&mut bytes),
    )
    .await
    .unwrap()
    .unwrap();
    assert!(bytes.len() <= crate::RESPONSE_LIMIT);
    assert!(!String::from_utf8_lossy(&bytes).contains(SECRET));
    (status, bytes)
}

struct HttpStream {
    socket: TcpStream,
    pending: Vec<u8>,
}

impl HttpStream {
    async fn open(fixture: &Fixture, uri: &str) -> Self {
        let mut socket = timeout(SOCKET_TIMEOUT, TcpStream::connect(fixture.address))
            .await
            .unwrap()
            .unwrap();
        socket.write_all(format!("GET {uri} HTTP/1.1\r\nHost: synthetic.test\r\nAuthorization: {AUTHORIZATION}\r\n\r\n").as_bytes()).await.unwrap();
        let headers = head(&mut socket).await;
        assert!(headers.starts_with("HTTP/1.1 200 "), "{headers}");
        let headers = headers.to_ascii_lowercase();
        assert!(
            headers.contains("content-type: application/json\r\n"),
            "{headers}"
        );
        assert!(
            headers.contains("transfer-encoding: chunked\r\n"),
            "{headers}"
        );
        Self {
            socket,
            pending: Vec::new(),
        }
    }

    async fn line(&mut self, limit: usize) -> Vec<u8> {
        let mut bytes = Vec::new();
        while !bytes.ends_with(b"\r\n") {
            assert!(bytes.len() < limit);
            let mut byte = [0];
            self.socket.read_exact(&mut byte).await.unwrap();
            bytes.push(byte[0]);
        }
        bytes
    }

    async fn json(&mut self) -> Value {
        timeout(SOCKET_TIMEOUT, async {
            loop {
                if let Some(end) = self.pending.iter().position(|&byte| byte == b'\n') {
                    let rest = self.pending.split_off(end + 1);
                    let line = std::mem::replace(&mut self.pending, rest);
                    return serde_json::from_slice(&line).unwrap();
                }
                let line = self.line(32).await;
                let size = usize::from_str_radix(
                    std::str::from_utf8(&line[..line.len() - 2]).unwrap(),
                    16,
                )
                .unwrap();
                assert!(
                    size > 0 && size <= 4096,
                    "unexpected statistics chunk size {size}"
                );
                assert!(self.pending.len() + size <= 4096);
                let start = self.pending.len();
                self.pending.resize(start + size, 0);
                self.socket
                    .read_exact(&mut self.pending[start..])
                    .await
                    .unwrap();
                let mut suffix = [0; 2];
                self.socket.read_exact(&mut suffix).await.unwrap();
                assert_eq!(&suffix, b"\r\n");
            }
        })
        .await
        .unwrap()
    }
}

#[tokio::test]
async fn streaming_authentication_and_invalid_handshakes_never_switch_protocols() {
    let fixture = Fixture::start().await;
    for path in ["/connections", "/traffic", "/memory"] {
        let raw = format!("GET {path} HTTP/1.1\r\nHost: synthetic.test\r\nUpgrade: websocket\r\nConnection: close, Upgrade\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n");
        assert_eq!(raw_response(fixture.address, &raw).await.0, 401, "{path}");
        for (version, key) in [
            ("12", "dGhlIHNhbXBsZSBub25jZQ=="),
            ("13", "invalid"),
            ("13", ""),
        ] {
            let raw = format!("GET {path} HTTP/1.1\r\nHost: synthetic.test\r\nAuthorization: {AUTHORIZATION}\r\nUpgrade: websocket\r\nConnection: close, Upgrade\r\nSec-WebSocket-Version: {version}\r\nSec-WebSocket-Key: {key}\r\n\r\n");
            assert_eq!(
                raw_response(fixture.address, &raw).await.0,
                400,
                "{path}/{version}/{key}"
            );
        }
    }
    for interval in ["0", "-1", "invalid", "18446744073709551616"] {
        let raw = format!("GET /connections?interval={interval} HTTP/1.1\r\nHost: synthetic.test\r\nAuthorization: {AUTHORIZATION}\r\nUpgrade: websocket\r\nConnection: close, Upgrade\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n");
        assert_eq!(
            raw_response(fixture.address, &raw).await.0,
            400,
            "{interval}"
        );
    }
    available(&fixture.budget, crate::OUTPUT_BUDGET, SOCKET_TIMEOUT).await;
    fixture.finish().await;
}

#[tokio::test]
async fn streaming_query_token_retains_its_authorization_precedence() {
    let fixture = Fixture::start().await;
    for path in ["/connections", "/traffic", "/memory"] {
        let mut request = fixture.ws_request(&format!("{path}?token={SECRET}"));
        request
            .headers_mut()
            .insert(header::AUTHORIZATION, "Bearer incorrect".parse().unwrap());
        let socket = TcpStream::connect(fixture.address).await.unwrap();
        let (socket, response) = timeout(
            SOCKET_TIMEOUT,
            tokio_tungstenite::client_async(request, socket),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(response.status(), StatusCode::SWITCHING_PROTOCOLS);
        close_websocket(socket).await;
        let raw = format!("GET {path}?token=incorrect HTTP/1.1\r\nHost: synthetic.test\r\nAuthorization: {AUTHORIZATION}\r\nUpgrade: websocket\r\nConnection: close, Upgrade\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n");
        assert_eq!(raw_response(fixture.address, &raw).await.0, 401);
    }
    fixture.finish().await;
}

#[tokio::test]
async fn streaming_connections_send_immediately_and_keep_real_totals_after_delete() {
    let fixture = Fixture::start().await;
    let guard = fixture.udp_guard(23001, false).await;
    guard.record_upload(11);
    guard.record_download(7);
    let mut socket = fixture.websocket("/connections?interval=75").await;
    let first = timeout(Duration::from_millis(500), text_json(&mut socket))
        .await
        .unwrap();
    assert_eq!(first["uploadTotal"], 11);
    assert_eq!(first["downloadTotal"], 7);
    assert_eq!(first["connections"].as_array().unwrap().len(), 1);
    let id = first["connections"][0]["id"].as_str().unwrap();
    assert_eq!(first["connections"][0]["metadata"]["network"], "udp");
    assert_eq!(first["connections"][0]["upload"], 11);
    assert_eq!(first["connections"][0]["download"], 7);
    available(
        &fixture.budget,
        crate::OUTPUT_BUDGET - CONNECTION_SLOT,
        SOCKET_TIMEOUT,
    )
    .await;
    let raw = format!("DELETE /connections/{id} HTTP/1.1\r\nHost: synthetic.test\r\nAuthorization: {AUTHORIZATION}\r\nConnection: close\r\n\r\n");
    assert_eq!(raw_response(fixture.address, &raw).await, (204, Vec::new()));
    assert!(guard.is_cancelled());
    drop(guard);
    let closed = text_json(&mut socket).await;
    assert!(closed["connections"].is_null());
    assert_eq!(closed["uploadTotal"], 11);
    assert_eq!(closed["downloadTotal"], 7);
    close_websocket(socket).await;
    available(&fixture.budget, crate::OUTPUT_BUDGET, SOCKET_TIMEOUT).await;
    fixture.finish().await;
}

#[tokio::test]
async fn streaming_connection_default_interval_and_ping_do_not_wait_for_the_next_sample() {
    let fixture = Fixture::start().await;
    let mut socket = fixture.websocket("/connections/").await;
    let first = text_json(&mut socket).await;
    assert!(first["connections"].is_null());
    assert_eq!(first["uploadTotal"], 0);
    assert_eq!(first["downloadTotal"], 0);
    let sent = Instant::now();
    socket
        .send(Message::Ping(b"bounded-ping".to_vec().into()))
        .await
        .unwrap();
    let pong = timeout(Duration::from_millis(500), socket.next())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(pong, Message::Pong(b"bounded-ping".to_vec().into()));
    assert!(timeout(Duration::from_millis(100), socket.next())
        .await
        .is_err());
    let _ = text_json(&mut socket).await;
    assert!(sent.elapsed() >= Duration::from_millis(900));
    close_websocket(socket).await;
    fixture.finish().await;
}

#[tokio::test]
async fn streaming_traffic_subscribers_share_one_sample_and_idle_windows_are_zero() {
    let fixture = Fixture::start().await;
    let guard = fixture.udp_guard(23001, false).await;
    let mut one = fixture.websocket("/traffic").await;
    let mut two = fixture.websocket("/traffic").await;
    guard.record_upload(13);
    guard.record_download(17);
    assert!(timeout(Duration::from_millis(150), one.next())
        .await
        .is_err());
    let first = text_json(&mut one).await;
    let second = text_json(&mut two).await;
    assert!(fixture.started.elapsed() >= Duration::from_millis(900));
    assert_eq!(
        first,
        json!({"up":13,"down":17,"upTotal":13,"downTotal":17})
    );
    assert_eq!(
        second, first,
        "reading one subscription must not consume a global sample"
    );
    assert_eq!(fixture.statistics.current().up_total, 13);
    assert_eq!(fixture.statistics.current().down_total, 17);
    available(
        &fixture.budget,
        crate::OUTPUT_BUDGET - 2 * STREAM_SLOT,
        SOCKET_TIMEOUT,
    )
    .await;
    let idle = text_json(&mut one).await;
    assert_eq!(idle, json!({"up":0,"down":0,"upTotal":13,"downTotal":17}));
    close_websocket(one).await;
    close_websocket(two).await;
    drop(guard);
    fixture.finish().await;
}

#[tokio::test]
async fn streaming_http_traffic_is_chunked_ndjson_with_delayed_first_sample() {
    let fixture = Fixture::start().await;
    let guard = fixture.udp_guard(23001, false).await;
    guard.record_upload(23);
    guard.record_download(29);
    let mut stream = HttpStream::open(&fixture, "/traffic").await;
    assert_eq!(
        stream.json().await,
        json!({"up":23,"down":29,"upTotal":23,"downTotal":29})
    );
    assert!(fixture.started.elapsed() >= Duration::from_millis(900));
    assert_eq!(
        stream.json().await,
        json!({"up":0,"down":0,"upTotal":23,"downTotal":29})
    );
    drop(stream);
    drop(guard);
    available(&fixture.budget, crate::OUTPUT_BUDGET, SOCKET_TIMEOUT).await;
    fixture.finish().await;
}

#[tokio::test]
async fn streaming_memory_starts_at_zero_then_reports_real_resident_bytes_on_both_transports() {
    let fixture = Fixture::start().await;
    let mut websocket = fixture.websocket("/memory").await;
    assert!(timeout(Duration::from_millis(150), websocket.next())
        .await
        .is_err());
    let mut http = HttpStream::open(&fixture, "/memory").await;
    assert_eq!(
        text_json(&mut websocket).await,
        json!({"inuse":0,"oslimit":0})
    );
    assert_eq!(http.json().await, json!({"inuse":0,"oslimit":0}));
    assert!(fixture.started.elapsed() >= Duration::from_millis(900));
    for sample in [text_json(&mut websocket).await, http.json().await] {
        assert_eq!(sample["oslimit"], 0);
        let bytes = sample["inuse"].as_u64().unwrap();
        assert!(
            (1024..(1_u64 << 48)).contains(&bytes),
            "RSS must be nonzero and within the supported process address range"
        );
    }
    assert!(fixture.snapshot.connections().snapshot().memory >= 1024);
    close_websocket(websocket).await;
    drop(http);
    available(&fixture.budget, crate::OUTPUT_BUDGET, SOCKET_TIMEOUT).await;
    fixture.finish().await;
}

#[tokio::test]
async fn streaming_valid_http_and_websocket_streams_survive_the_ordinary_thirty_second_limit() {
    let fixture = Fixture::start().await;
    let mut connection = fixture.websocket("/connections?interval=100").await;
    let mut traffic = fixture.websocket("/traffic").await;
    let mut memory = HttpStream::open(&fixture, "/memory").await;
    let _ = text_json(&mut connection).await;
    let _ = text_json(&mut traffic).await;
    let _ = memory.json().await;
    pause();
    advance(Duration::from_secs(31)).await;
    for _ in 0..8 {
        tokio::task::yield_now().await;
    }
    resume();
    assert!(text_json(&mut connection).await["connections"].is_null());
    assert_eq!(text_json(&mut traffic).await["upTotal"], 0);
    assert!(memory.json().await["inuse"].as_u64().unwrap() >= 1024);
    close_websocket(connection).await;
    close_websocket(traffic).await;
    drop(memory);
    available(&fixture.budget, crate::OUTPUT_BUDGET, SOCKET_TIMEOUT).await;
    fixture.finish().await;
}

#[tokio::test]
async fn streaming_oversized_frames_and_fragmented_messages_release_the_upgrade_owner() {
    for fragmented in [false, true] {
        let fixture = Fixture::start().await;
        let mut socket = fixture.websocket("/connections").await;
        let _ = text_json(&mut socket).await;
        if fragmented {
            socket
                .send(Message::Frame(Frame::message(
                    vec![b'a'; 3000],
                    OpCode::Data(Data::Text),
                    false,
                )))
                .await
                .unwrap();
            socket
                .send(Message::Frame(Frame::message(
                    vec![b'b'; 3000],
                    OpCode::Data(Data::Continue),
                    true,
                )))
                .await
                .unwrap();
        } else {
            socket
                .send(Message::Text("x".repeat(4097).into()))
                .await
                .unwrap();
        }
        websocket_ended(&mut socket).await;
        available(&fixture.budget, crate::OUTPUT_BUDGET, SOCKET_TIMEOUT).await;
        fixture.finish().await;
    }
}

#[tokio::test]
async fn streaming_upgrade_keeps_the_controller_connection_admission_permit() {
    let fixture = Fixture::start().await;
    let mut sockets = Vec::new();
    for _ in 0..MAX_CONNECTIONS {
        sockets.push(fixture.websocket("/traffic").await);
    }
    available(
        &fixture.budget,
        crate::OUTPUT_BUDGET - MAX_CONNECTIONS * STREAM_SLOT,
        SOCKET_TIMEOUT,
    )
    .await;
    let mut excess = TcpStream::connect(fixture.address).await.unwrap();
    let _ = excess
        .write_all(b"GET /version HTTP/1.1\r\nHost: synthetic.test\r\n\r\n")
        .await;
    let result = timeout(SOCKET_TIMEOUT, excess.read(&mut [0]))
        .await
        .unwrap();
    assert!(
        matches!(result, Ok(0) | Err(_)),
        "an upgraded socket released its admission slot: {result:?}"
    );
    drop(excess);
    for socket in sockets {
        close_websocket(socket).await;
    }
    available(&fixture.budget, crate::OUTPUT_BUDGET, SOCKET_TIMEOUT).await;
    fixture.finish().await;
}

#[tokio::test]
async fn streaming_shutdown_and_cancel_reclaim_upgraded_sockets_budgets_and_listener() {
    for cancel in [false, true] {
        let mut fixture = Fixture::start().await;
        let mut websocket = fixture.websocket("/connections").await;
        let _ = text_json(&mut websocket).await;
        let http = HttpStream::open(&fixture, "/traffic").await;
        available(
            &fixture.budget,
            crate::OUTPUT_BUDGET - CONNECTION_SLOT - STREAM_SLOT,
            SOCKET_TIMEOUT,
        )
        .await;
        if cancel {
            fixture.jobs.abort_all();
            timeout(SOCKET_TIMEOUT, async {
                while let Some(result) = fixture.jobs.join_next().await {
                    assert!(result.unwrap_err().is_cancelled());
                }
            })
            .await
            .unwrap();
            available(&fixture.budget, crate::OUTPUT_BUDGET, SOCKET_TIMEOUT).await;
            websocket_ended(&mut websocket).await;
            drop(http);
            let rebound = tokio::net::TcpListener::bind(fixture.address)
                .await
                .unwrap();
            assert_eq!(rebound.local_addr().unwrap(), fixture.address);
        } else {
            let budget = fixture.budget.clone();
            fixture.finish().await;
            assert_eq!(budget.available_permits(), crate::OUTPUT_BUDGET);
            websocket_ended(&mut websocket).await;
            drop(http);
        }
    }
}

#[tokio::test]
async fn streaming_unread_large_snapshots_time_out_without_releasing_the_frame_budget_early() {
    let fixture = Fixture::start().await;
    let mut guards = Vec::new();
    for source in 23001..23065 {
        guards.push(fixture.udp_guard(source, true).await);
    }
    fixture
        .snapshot
        .connections()
        .snapshot_limited(crate::RESPONSE_LIMIT / 2)
        .unwrap();
    let socket = TcpSocket::new_v4().unwrap();
    socket.set_recv_buffer_size(1024).unwrap();
    let socket = socket.connect(fixture.address).await.unwrap();
    let (socket, response) = timeout(
        SOCKET_TIMEOUT,
        tokio_tungstenite::client_async(fixture.ws_request("/connections?interval=1"), socket),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(response.status(), StatusCode::SWITCHING_PROTOCOLS);
    available(
        &fixture.budget,
        crate::OUTPUT_BUDGET - CONNECTION_SLOT,
        SOCKET_TIMEOUT,
    )
    .await;
    let held = Instant::now();
    // No frame is consumed: the small receive window forces real socket
    // backpressure while one bounded snapshot remains charged to its owner.
    available(
        &fixture.budget,
        crate::OUTPUT_BUDGET,
        Duration::from_secs(12),
    )
    .await;
    assert!(
        held.elapsed() >= Duration::from_secs(4),
        "the stream failed before its bounded write timeout"
    );
    drop(socket);
    drop(guards);
    fixture.finish().await;
}

#[tokio::test]
async fn streaming_head_is_method_rejected_before_authentication_or_output_reservation() {
    let fixture = Fixture::start().await;
    for path in ["/connections", "/connections/", "/traffic", "/memory"] {
        for authorization in ["", "Authorization: Bearer incorrect\r\n"] {
            let request = format!("HEAD {path} HTTP/1.1\r\nHost: synthetic.test\r\n{authorization}Upgrade: websocket\r\nConnection: close\r\n\r\n");
            assert_eq!(
                raw_response(fixture.address, &request).await.0,
                405,
                "{path}"
            );
            assert_eq!(fixture.budget.available_permits(), crate::OUTPUT_BUDGET);
        }
    }
    fixture.finish().await;
}

#[tokio::test]
async fn streaming_snapshot_admission_leaves_control_headroom_and_releases_it_after_close() {
    let fixture = Fixture::start().await;
    let guard = fixture.udp_guard(23001, false).await;
    let id = fixture.snapshot.connections().snapshot().connections[0]
        .id
        .clone();
    let mut first = fixture.websocket("/connections?interval=50").await;
    assert_eq!(text_json(&mut first).await["connections"][0]["id"], id);
    available(
        &fixture.budget,
        crate::OUTPUT_BUDGET - CONNECTION_SLOT,
        SOCKET_TIMEOUT,
    )
    .await;
    let socket = TcpStream::connect(fixture.address).await.unwrap();
    let result = timeout(
        SOCKET_TIMEOUT,
        tokio_tungstenite::client_async(fixture.ws_request("/connections"), socket),
    )
    .await
    .unwrap();
    match result {
        Err(tokio_tungstenite::tungstenite::Error::Http(response)) => {
            assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE)
        }
        _ => panic!("snapshot admission consumed the control-response headroom"),
    }
    let request = format!("DELETE /connections/{id} HTTP/1.1\r\nHost: synthetic.test\r\nAuthorization: {AUTHORIZATION}\r\nConnection: close\r\n\r\n");
    let (status, body) = raw_response(fixture.address, &request).await;
    assert_eq!(status, 204);
    assert!(body.is_empty());
    assert!(guard.is_cancelled());
    drop(guard);
    close_websocket(first).await;
    available(&fixture.budget, crate::OUTPUT_BUDGET, SOCKET_TIMEOUT).await;
    fixture.finish().await;
}
