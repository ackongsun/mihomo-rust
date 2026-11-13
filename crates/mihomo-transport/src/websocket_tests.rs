use super::*;
use std::collections::VecDeque;
use std::future::Future;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Wake, Waker};
use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream};
use tungstenite::handshake::derive_accept_key;

fn config() -> WebSocketConfig {
    WebSocketConfig::new("proxy.test", 443, "/ws", &[], 0, "").unwrap()
}

async fn request(server: &mut DuplexStream) -> String {
    let mut bytes = Vec::new();
    while !bytes.ends_with(b"\r\n\r\n") {
        bytes.push(server.read_u8().await.unwrap());
        assert!(bytes.len() <= 8192);
    }
    String::from_utf8(bytes).unwrap()
}

fn response(request: &str) -> Vec<u8> {
    let key = request
        .lines()
        .find_map(|line| {
            let (name, value) = line.split_once(':')?;
            name.eq_ignore_ascii_case("Sec-WebSocket-Key")
                .then(|| value.trim())
        })
        .unwrap();
    format!("HTTP/1.1 101 Switching Protocols\r\nConnection: keep-alive, Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Accept: {}\r\n\r\n", derive_accept_key(key.as_bytes())).into_bytes()
}

async fn pair(config: &WebSocketConfig) -> (WebSocketStream<DuplexStream>, DuplexStream, String) {
    let (client, mut server) = tokio::io::duplex(8192);
    let mut client = WebSocketStream::new(client, config);
    let handshake = async {
        let request = request(&mut server).await;
        server.write_all(&response(&request)).await.unwrap();
        request
    };
    let (flushed, request) = tokio::join!(client.flush(), handshake);
    flushed.unwrap();
    (client, server, request)
}

fn frame(opcode: u8, final_frame: bool, payload: &[u8]) -> Vec<u8> {
    let mut bytes = vec![opcode | if final_frame { 128 } else { 0 }];
    if payload.len() < 126 {
        bytes.push(payload.len() as u8);
    } else if payload.len() <= 65535 {
        bytes.push(126);
        bytes.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    } else {
        bytes.push(127);
        bytes.extend_from_slice(&(payload.len() as u64).to_be_bytes());
    }
    bytes.extend_from_slice(payload);
    bytes
}

async fn client_frame(server: &mut DuplexStream) -> (u8, Vec<u8>) {
    let first = server.read_u8().await.unwrap();
    let second = server.read_u8().await.unwrap();
    assert_ne!(second & 128, 0, "client frames must be masked");
    let length = match second & 127 {
        126 => usize::from(server.read_u16().await.unwrap()),
        127 => usize::try_from(server.read_u64().await.unwrap()).unwrap(),
        length => usize::from(length),
    };
    assert!(length <= 16384);
    let mut mask = [0; 4];
    server.read_exact(&mut mask).await.unwrap();
    let mut payload = vec![0; length];
    server.read_exact(&mut payload).await.unwrap();
    for (index, byte) in payload.iter_mut().enumerate() {
        *byte ^= mask[index % 4];
    }
    (first, payload)
}

#[test]
fn config_rejects_injection_invalid_targets_and_handshake_resource_overruns() {
    for (host, port, path, name, value, early, early_header) in [
        ("bad\nname", 443, "/", "X-Test", "ok", 0, ""),
        ("proxy.test", 0, "/", "X-Test", "ok", 0, ""),
        (
            "proxy.test",
            443,
            "https://other.test/ws",
            "X-Test",
            "ok",
            0,
            "",
        ),
        ("proxy.test", 443, "/bad\r\nrequest", "X-Test", "ok", 0, ""),
        ("proxy.test", 443, "/#fragment", "X-Test", "ok", 0, ""),
        ("proxy.test", 443, "/", "bad name", "ok", 0, ""),
        ("proxy.test", 443, "/", "X-Test", "bad\r\nheader", 0, ""),
        ("proxy.test", 443, "/", "Host", "user@host.test", 0, ""),
        (
            "proxy.test",
            443,
            "/",
            "Transfer-Encoding",
            "chunked",
            0,
            "",
        ),
        (
            "proxy.test",
            443,
            "/",
            "Sec-WebSocket-Extensions",
            "permessage-deflate",
            0,
            "",
        ),
        ("proxy.test", 443, "/?ed=bad", "X-Test", "ok", 0, ""),
        ("proxy.test", 443, "/?ed=-1", "X-Test", "ok", 0, ""),
        ("proxy.test", 443, "/", "X-Test", "ok", 10, "Host"),
    ] {
        assert!(WebSocketConfig::new(
            host,
            port,
            path,
            &[(name.into(), value.into())],
            early,
            early_header
        )
        .is_err());
    }
    assert!(WebSocketConfig::new(
        "proxy.test",
        443,
        &format!("/{}", "a".repeat(8192)),
        &[],
        0,
        ""
    )
    .is_err());
    let headers: Vec<_> = (0..65).map(|i| (format!("X-{i}"), "v".into())).collect();
    assert!(WebSocketConfig::new("proxy.test", 443, "/", &headers, 0, "").is_err());
}

#[tokio::test]
async fn large_early_max_uses_only_available_header_budget_and_preserves_remaining_data() {
    for max in [8192, 65536, usize::MAX] {
        let config = WebSocketConfig::new(
            "proxy.test",
            80,
            "relative/path",
            &[],
            max,
            "Sec-WebSocket-Protocol",
        )
        .unwrap();
        let (stream, mut server) = tokio::io::duplex(8192);
        let mut client = WebSocketStream::new(stream, &config);
        let original = vec![47; 10000];
        let sender = async {
            client.write_all(&original).await.unwrap();
            client.flush().await.unwrap();
        };
        let receiver = async {
            use base64::Engine;
            let request = request(&mut server).await;
            assert!(request.starts_with("GET /relative/path HTTP/1.1\r\n"));
            let early = request
                .lines()
                .find_map(|line| line.strip_prefix("Sec-WebSocket-Protocol: "))
                .unwrap();
            let mut data = base64::engine::general_purpose::URL_SAFE_NO_PAD
                .decode(early)
                .unwrap();
            assert!(data.len() < original.len());
            server.write_all(&response(&request)).await.unwrap();
            while data.len() < original.len() {
                data.extend(client_frame(&mut server).await.1);
            }
            assert_eq!(data, original);
        };
        tokio::join!(sender, receiver);
    }
}

#[tokio::test]
async fn empty_early_handshake_omits_the_header_and_custom_subprotocols_are_valid_tokens() {
    for protocols in ["", ",a", "a,", "a,,b", "foo bar"] {
        assert!(WebSocketConfig::new(
            "proxy.test",
            80,
            "/",
            &[("Sec-WebSocket-Protocol".into(), protocols.into())],
            0,
            ""
        )
        .is_err());
    }
    let config =
        WebSocketConfig::new("proxy.test", 80, "/", &[], 65536, "Sec-WebSocket-Protocol").unwrap();
    let (_client, _server, request) = pair(&config).await;
    assert!(!request
        .to_ascii_lowercase()
        .contains("sec-websocket-protocol:"));
    let headers = [
        ("Host".into(), "one.test".into()),
        ("hOsT".into(), "two.test".into()),
    ];
    assert!(WebSocketConfig::new("proxy.test", 80, "/", &headers, 0, "").is_err());
}

#[derive(Default)]
struct CountWake(AtomicUsize);
impl Wake for CountWake {
    fn wake(self: Arc<Self>) {
        self.0.fetch_add(1, Ordering::Relaxed);
    }
    fn wake_by_ref(self: &Arc<Self>) {
        self.0.fetch_add(1, Ordering::Relaxed);
    }
}

struct BlockedIo(Arc<Mutex<Option<Waker>>>);
impl AsyncRead for BlockedIo {
    fn poll_read(
        self: Pin<&mut Self>,
        _: &mut Context<'_>,
        _: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Poll::Pending
    }
}
impl AsyncWrite for BlockedIo {
    fn poll_write(self: Pin<&mut Self>, cx: &mut Context<'_>, _: &[u8]) -> Poll<io::Result<usize>> {
        *self.0.lock().unwrap() = Some(cx.waker().clone());
        Poll::Pending
    }
    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

#[test]
fn opportunistic_control_writes_preserve_distinct_reader_and_writer_wakers() {
    let readiness = Arc::new(Mutex::new(None));
    let mut stream = frame::Framed::new(BlockedIo(readiness.clone()), Vec::new());
    let read = Arc::new(CountWake::default());
    let write = Arc::new(CountWake::default());
    let read_waker = Waker::from(read.clone());
    let write_waker = Waker::from(write.clone());
    let mut write_context = Context::from_waker(&write_waker);
    assert!(matches!(
        stream.poll_write(&mut write_context, b"queued"),
        Poll::Ready(Ok(6))
    ));
    assert!(stream.poll_flush(&mut write_context).is_pending());
    let mut read_context = Context::from_waker(&read_waker);
    assert!(stream
        .poll_read(&mut read_context, &mut ReadBuf::new(&mut [0; 8]))
        .is_pending());
    readiness.lock().unwrap().take().unwrap().wake();
    assert_eq!(read.0.load(Ordering::Relaxed), 1);
    assert_eq!(write.0.load(Ordering::Relaxed), 1);
}

#[derive(Default)]
struct IoState {
    input: VecDeque<u8>,
    written: Vec<u8>,
    waiter: Option<Waker>,
    write_blocked: bool,
    flush_blocked: bool,
    shutdown_blocked: bool,
    shutdown_started: bool,
    fail_once_after: Option<usize>,
    read_failure: Option<io::ErrorKind>,
}

struct ControlledIo(Arc<Mutex<IoState>>);
impl AsyncRead for ControlledIo {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        out: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let mut state = self.0.lock().unwrap();
        if let Some(error) = state.read_failure.take() {
            return Poll::Ready(Err(error.into()));
        }
        if state.input.is_empty() {
            state.waiter = Some(cx.waker().clone());
            return Poll::Pending;
        }
        for _ in 0..out.remaining().min(state.input.len()) {
            out.put_slice(&[state.input.pop_front().unwrap()]);
        }
        Poll::Ready(Ok(()))
    }
}
impl AsyncWrite for ControlledIo {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        let mut state = self.0.lock().unwrap();
        if state.shutdown_started {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        if state.write_blocked {
            state.waiter = Some(cx.waker().clone());
            return Poll::Pending;
        }
        if state
            .fail_once_after
            .is_some_and(|limit| state.written.len() >= limit)
        {
            state.fail_once_after = None;
            return Poll::Ready(Err(io::Error::other("synthetic partial write failure")));
        }
        let length = bytes.len().min(3);
        state.written.extend_from_slice(&bytes[..length]);
        Poll::Ready(Ok(length))
    }
    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let mut state = self.0.lock().unwrap();
        if state.shutdown_started {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        if state.flush_blocked {
            state.waiter = Some(cx.waker().clone());
            Poll::Pending
        } else {
            Poll::Ready(Ok(()))
        }
    }
    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let mut state = self.0.lock().unwrap();
        state.shutdown_started = true;
        if state.shutdown_blocked {
            state.waiter = Some(cx.waker().clone());
            Poll::Pending
        } else {
            Poll::Ready(Ok(()))
        }
    }
}

#[derive(Clone, Copy, Debug)]
enum HandshakeOp {
    Read,
    Write,
    Flush,
    Shutdown,
}

fn poll_handshake_op(
    stream: &mut WebSocketStream<ControlledIo>,
    cx: &mut Context<'_>,
    operation: HandshakeOp,
) -> Poll<io::Result<usize>> {
    match operation {
        HandshakeOp::Read => {
            let mut bytes = [0; 16];
            let mut output = ReadBuf::new(&mut bytes);
            Pin::new(stream)
                .poll_read(cx, &mut output)
                .map(|result| result.map(|()| output.filled().len()))
        }
        HandshakeOp::Write => Pin::new(stream).poll_write(cx, b"later"),
        HandshakeOp::Flush => Pin::new(stream)
            .poll_flush(cx)
            .map(|result| result.map(|()| 0)),
        HandshakeOp::Shutdown => Pin::new(stream)
            .poll_shutdown(cx)
            .map(|result| result.map(|()| 0)),
    }
}

fn handshake_stream(
    write_blocked: bool,
    flush_blocked: bool,
) -> (WebSocketStream<ControlledIo>, Arc<Mutex<IoState>>) {
    let state = Arc::new(Mutex::new(IoState {
        write_blocked,
        flush_blocked,
        ..IoState::default()
    }));
    (
        WebSocketStream::new(ControlledIo(state.clone()), &config()),
        state,
    )
}

fn wake_io(state: &Arc<Mutex<IoState>>) {
    let waiter = state.lock().unwrap().waiter.take().unwrap();
    waiter.wake();
}

fn queue_upgrade(state: &Arc<Mutex<IoState>>, accepted: bool) -> usize {
    let mut state = state.lock().unwrap();
    let request = std::str::from_utf8(&state.written).unwrap();
    assert!(request.ends_with("\r\n\r\n"));
    let length = request.len();
    let reply = if accepted {
        [response(request), frame(2, true, b"banner")].concat()
    } else {
        b"HTTP/1.1 403 Forbidden\r\n\r\n".to_vec()
    };
    state.input.extend(reply);
    length
}

#[test]
fn pending_handshake_io_wakes_reader_and_each_writer_in_either_poll_order() {
    for (write_blocked, flush_blocked) in [(true, false), (false, true), (false, false)] {
        for writer in [
            HandshakeOp::Write,
            HandshakeOp::Flush,
            HandshakeOp::Shutdown,
        ] {
            for read_first in [false, true] {
                let (mut stream, state) = handshake_stream(write_blocked, flush_blocked);
                let read = Arc::new(CountWake::default());
                let write = Arc::new(CountWake::default());
                let read_waker = Waker::from(read.clone());
                let write_waker = Waker::from(write.clone());
                let mut reader = Context::from_waker(&read_waker);
                let mut writer_context = Context::from_waker(&write_waker);
                for is_reader in [read_first, !read_first] {
                    let (operation, cx) = if is_reader {
                        (HandshakeOp::Read, &mut reader)
                    } else {
                        (writer, &mut writer_context)
                    };
                    assert!(poll_handshake_op(&mut stream, cx, operation).is_pending());
                }
                wake_io(&state);
                assert_eq!(read.0.load(Ordering::Relaxed), 1, "{writer:?}/{read_first}");
                assert_eq!(
                    write.0.load(Ordering::Relaxed),
                    1,
                    "{writer:?}/{read_first}"
                );
            }
        }
    }
}

#[test]
fn handshake_completion_notifies_the_other_side_on_success_or_protocol_or_io_failure() {
    for failure in [
        None,
        Some(io::ErrorKind::InvalidData),
        Some(io::ErrorKind::BrokenPipe),
    ] {
        for writer in [
            HandshakeOp::Write,
            HandshakeOp::Flush,
            HandshakeOp::Shutdown,
        ] {
            for reader_completes in [false, true] {
                let (mut stream, state) = handshake_stream(false, false);
                let read = Arc::new(CountWake::default());
                let write = Arc::new(CountWake::default());
                let read_waker = Waker::from(read.clone());
                let write_waker = Waker::from(write.clone());
                let mut reader = Context::from_waker(&read_waker);
                let mut writer_context = Context::from_waker(&write_waker);
                assert!(
                    poll_handshake_op(&mut stream, &mut reader, HandshakeOp::Read).is_pending()
                );
                assert!(poll_handshake_op(&mut stream, &mut writer_context, writer).is_pending());
                match failure {
                    Some(io::ErrorKind::BrokenPipe) => {
                        state.lock().unwrap().read_failure = failure;
                    }
                    _ => {
                        queue_upgrade(&state, failure.is_none());
                    }
                }
                wake_io(&state);
                // Isolate the state transition's notification from IO readiness.
                read.0.store(0, Ordering::Relaxed);
                write.0.store(0, Ordering::Relaxed);
                let (first, other) = if reader_completes {
                    (
                        poll_handshake_op(&mut stream, &mut reader, HandshakeOp::Read),
                        &write,
                    )
                } else {
                    (
                        poll_handshake_op(&mut stream, &mut writer_context, writer),
                        &read,
                    )
                };
                let Poll::Ready(first) = first else {
                    panic!("handshake did not complete: {failure:?}/{writer:?}/{reader_completes}");
                };
                match failure {
                    Some(kind) => assert_eq!(first.unwrap_err().kind(), kind),
                    None => assert_eq!(
                        first.unwrap(),
                        if reader_completes {
                            6
                        } else if matches!(writer, HandshakeOp::Write) {
                            5
                        } else {
                            0
                        }
                    ),
                }
                assert!(
                    other.0.load(Ordering::Relaxed) > 0,
                    "{failure:?}/{writer:?}/{reader_completes}"
                );
                let other = if reader_completes {
                    poll_handshake_op(&mut stream, &mut writer_context, writer)
                } else {
                    poll_handshake_op(&mut stream, &mut reader, HandshakeOp::Read)
                };
                let Poll::Ready(other) = other else {
                    panic!("other side remained pending after handshake completion");
                };
                if failure.is_some() {
                    let error = other.unwrap_err();
                    assert_eq!(error.kind(), io::ErrorKind::InvalidData);
                    assert_eq!(error.to_string(), "WebSocket transport failed");
                    let before = state.lock().unwrap().written.len();
                    assert!(matches!(
                        poll_handshake_op(&mut stream, &mut writer_context, HandshakeOp::Flush),
                        Poll::Ready(Err(_))
                    ));
                    assert_eq!(state.lock().unwrap().written.len(), before);
                } else {
                    assert_eq!(
                        other.unwrap(),
                        if !reader_completes {
                            6
                        } else if matches!(writer, HandshakeOp::Write) {
                            5
                        } else {
                            0
                        }
                    );
                    assert_eq!(
                        state.lock().unwrap().shutdown_started,
                        matches!(writer, HandshakeOp::Shutdown)
                    );
                }
            }
        }
    }
}

#[test]
fn cancelled_handshake_operations_replace_each_direction_waker_without_losing_the_other() {
    let (mut stream, state) = handshake_stream(false, false);
    let old_read = Arc::new(CountWake::default());
    let old_write = Arc::new(CountWake::default());
    let read = Arc::new(CountWake::default());
    let write = Arc::new(CountWake::default());
    let old_read_waker = Waker::from(old_read.clone());
    let old_write_waker = Waker::from(old_write.clone());
    let read_waker = Waker::from(read.clone());
    let write_waker = Waker::from(write.clone());
    let mut bytes = [0; 16];
    let mut cancelled = Box::pin(stream.read(&mut bytes));
    assert!(cancelled
        .as_mut()
        .poll(&mut Context::from_waker(&old_read_waker))
        .is_pending());
    drop(cancelled);
    let mut cancelled = Box::pin(stream.flush());
    assert!(cancelled
        .as_mut()
        .poll(&mut Context::from_waker(&old_write_waker))
        .is_pending());
    drop(cancelled);
    assert!(poll_handshake_op(
        &mut stream,
        &mut Context::from_waker(&read_waker),
        HandshakeOp::Read
    )
    .is_pending());
    assert!(poll_handshake_op(
        &mut stream,
        &mut Context::from_waker(&write_waker),
        HandshakeOp::Shutdown
    )
    .is_pending());
    wake_io(&state);
    assert_eq!(old_read.0.load(Ordering::Relaxed), 0);
    assert_eq!(old_write.0.load(Ordering::Relaxed), 0);
    assert_eq!(read.0.load(Ordering::Relaxed), 1);
    assert_eq!(write.0.load(Ordering::Relaxed), 1);
}

#[test]
fn handshake_shared_task_waker_is_not_notified_twice_for_one_io_event() {
    let (mut stream, state) = handshake_stream(false, false);
    let wake = Arc::new(CountWake::default());
    let waker = Waker::from(wake.clone());
    let mut cx = Context::from_waker(&waker);
    for operation in [HandshakeOp::Read, HandshakeOp::Flush, HandshakeOp::Read] {
        assert!(poll_handshake_op(&mut stream, &mut cx, operation).is_pending());
    }
    wake_io(&state);
    assert_eq!(wake.0.load(Ordering::Relaxed), 1);
}

#[test]
fn cancelled_early_write_keeps_owned_bytes_once_while_read_and_flush_drive_handshake() {
    let config = WebSocketConfig::new("proxy.test", 80, "/ws", &[], 3, "X-Early").unwrap();
    let state = Arc::new(Mutex::new(IoState::default()));
    let mut stream = WebSocketStream::new(ControlledIo(state.clone()), &config);
    let early = Arc::new(CountWake::default());
    let read = Arc::new(CountWake::default());
    let write = Arc::new(CountWake::default());
    let early_waker = Waker::from(early.clone());
    let read_waker = Waker::from(read.clone());
    let write_waker = Waker::from(write.clone());
    let mut original = b"abcdef".to_vec();
    let mut cancelled = Box::pin(stream.write_all(&original));
    assert!(cancelled
        .as_mut()
        .poll(&mut Context::from_waker(&early_waker))
        .is_pending());
    drop(cancelled);
    original.fill(b'x');
    drop(original);
    assert!(std::str::from_utf8(&state.lock().unwrap().written)
        .unwrap()
        .contains("X-Early: YWJj\r\n"));
    assert!(poll_handshake_op(
        &mut stream,
        &mut Context::from_waker(&read_waker),
        HandshakeOp::Read
    )
    .is_pending());
    assert!(poll_handshake_op(
        &mut stream,
        &mut Context::from_waker(&write_waker),
        HandshakeOp::Flush
    )
    .is_pending());
    let request_length = queue_upgrade(&state, true);
    wake_io(&state);
    assert_eq!(early.0.load(Ordering::Relaxed), 0);
    assert_eq!(read.0.load(Ordering::Relaxed), 1);
    assert_eq!(write.0.load(Ordering::Relaxed), 1);
    let mut output = [0; 6];
    let mut banner = ReadBuf::new(&mut output);
    assert!(matches!(
        Pin::new(&mut stream).poll_read(&mut Context::from_waker(&read_waker), &mut banner),
        Poll::Ready(Ok(()))
    ));
    assert_eq!(banner.filled(), b"banner");
    assert!(matches!(
        poll_handshake_op(
            &mut stream,
            &mut Context::from_waker(&write_waker),
            HandshakeOp::Flush
        ),
        Poll::Ready(Ok(0))
    ));
    assert_eq!(state.lock().unwrap().written.len(), request_length);
    assert!(matches!(
        poll_handshake_op(
            &mut stream,
            &mut Context::from_waker(&write_waker),
            HandshakeOp::Write
        ),
        Poll::Ready(Ok(5))
    ));
    assert!(matches!(
        poll_handshake_op(
            &mut stream,
            &mut Context::from_waker(&write_waker),
            HandshakeOp::Flush
        ),
        Poll::Ready(Ok(0))
    ));
    let written = state.lock().unwrap().written.clone();
    let sent = &written[request_length..];
    assert_eq!(&sent[..2], &[0x82, 0x85]);
    assert_eq!(sent.len(), 11);
    assert_eq!(
        sent[6..]
            .iter()
            .enumerate()
            .map(|(i, byte)| byte ^ sent[2 + i % 4])
            .collect::<Vec<_>>(),
        b"later"
    );
    assert!(matches!(
        poll_handshake_op(
            &mut stream,
            &mut Context::from_waker(&write_waker),
            HandshakeOp::Shutdown
        ),
        Poll::Ready(Ok(0))
    ));
    assert!(state.lock().unwrap().shutdown_started);
    assert_eq!(state.lock().unwrap().written, written);
}

#[test]
fn pending_underlying_shutdown_does_not_answer_ping_or_close_but_still_reads_tail() {
    let state = Arc::new(Mutex::new(IoState {
        input: [
            frame(9, true, b"ping"),
            frame(2, true, b"tail"),
            frame(8, true, &[3, 232]),
        ]
        .concat()
        .into(),
        shutdown_blocked: true,
        ..IoState::default()
    }));
    let mut stream = frame::Framed::new(ControlledIo(state.clone()), Vec::new());
    let read = Arc::new(CountWake::default());
    let write = Arc::new(CountWake::default());
    let read_waker = Waker::from(read.clone());
    let write_waker = Waker::from(write.clone());
    let mut writer = Context::from_waker(&write_waker);
    let mut reader = Context::from_waker(&read_waker);
    assert!(stream.poll_shutdown(&mut writer).is_pending());
    let mut output = [0; 4];
    let mut tail = ReadBuf::new(&mut output);
    assert!(matches!(
        stream.poll_read(&mut reader, &mut tail),
        Poll::Ready(Ok(()))
    ));
    assert_eq!(tail.filled(), b"tail");
    let mut eof = ReadBuf::new(&mut output);
    assert!(matches!(
        stream.poll_read(&mut reader, &mut eof),
        Poll::Ready(Ok(()))
    ));
    assert!(eof.filled().is_empty());
    assert!(state.lock().unwrap().written.is_empty());
    let waker = state.lock().unwrap().waiter.take().unwrap();
    waker.wake();
    assert!(read.0.load(Ordering::Relaxed) > 0);
    assert!(write.0.load(Ordering::Relaxed) > 0);
    state.lock().unwrap().shutdown_blocked = false;
    assert!(matches!(
        stream.poll_shutdown(&mut writer),
        Poll::Ready(Ok(()))
    ));
}

#[test]
fn close_ack_flush_and_another_task_flush_keep_both_notifications() {
    let state = Arc::new(Mutex::new(IoState {
        input: frame(8, true, &[3, 232]).into(),
        flush_blocked: true,
        ..IoState::default()
    }));
    let mut stream = frame::Framed::new(ControlledIo(state.clone()), Vec::new());
    let read = Arc::new(CountWake::default());
    let write = Arc::new(CountWake::default());
    let read_waker = Waker::from(read.clone());
    let write_waker = Waker::from(write.clone());
    let mut reader = Context::from_waker(&read_waker);
    let mut writer = Context::from_waker(&write_waker);
    assert!(stream
        .poll_read(&mut reader, &mut ReadBuf::new(&mut [0; 8]))
        .is_pending());
    assert!(stream.poll_flush(&mut writer).is_pending());
    state.lock().unwrap().waiter.take().unwrap().wake();
    assert_eq!(read.0.load(Ordering::Relaxed), 1);
    assert_eq!(write.0.load(Ordering::Relaxed), 1);
    state.lock().unwrap().flush_blocked = false;
    assert!(matches!(
        stream.poll_read(&mut reader, &mut ReadBuf::new(&mut [0; 8])),
        Poll::Ready(Ok(()))
    ));
    assert!(matches!(
        stream.poll_flush(&mut writer),
        Poll::Ready(Ok(()))
    ));
}

#[test]
fn partial_outbound_io_error_retires_the_stream_instead_of_reusing_the_frame() {
    let state = Arc::new(Mutex::new(IoState {
        fail_once_after: Some(3),
        ..IoState::default()
    }));
    let mut stream = frame::Framed::new(ControlledIo(state.clone()), Vec::new());
    let waker = Waker::from(Arc::new(CountWake::default()));
    let mut cx = Context::from_waker(&waker);
    assert!(matches!(
        stream.poll_write(&mut cx, b"first"),
        Poll::Ready(Ok(5))
    ));
    assert!(matches!(stream.poll_flush(&mut cx), Poll::Ready(Err(_))));
    assert_eq!(state.lock().unwrap().written.len(), 3);
    // The fixture would now accept IO again. A failed frame must nevertheless
    // remain terminal rather than completing old bytes and accepting new data.
    assert!(matches!(
        stream.poll_write(&mut cx, b"second"),
        Poll::Ready(Err(_))
    ));
    assert!(matches!(stream.poll_flush(&mut cx), Poll::Ready(Err(_))));
    assert!(matches!(
        stream.poll_read(&mut cx, &mut ReadBuf::new(&mut [0; 8])),
        Poll::Ready(Err(_))
    ));
    assert_eq!(state.lock().unwrap().written.len(), 3);
}

#[tokio::test]
async fn upgrade_preserves_host_path_custom_headers_and_coalesced_server_first_data() {
    let config = WebSocketConfig::new(
        "proxy.test",
        443,
        "/socket?a=1",
        &[
            ("Host".into(), "front.test:8443".into()),
            ("X-Test".into(), "synthetic-token".into()),
        ],
        0,
        "",
    )
    .unwrap();
    assert!(!format!("{config:?}").contains("synthetic-token"));
    let (client, mut server) = tokio::io::duplex(8192);
    let mut client = WebSocketStream::new(client, &config);
    let handshake = async {
        let request = request(&mut server).await;
        assert!(request.starts_with("GET /socket?a=1 HTTP/1.1\r\n"));
        assert!(request.contains("Host: front.test:8443\r\n"));
        assert!(request.contains("X-Test: synthetic-token\r\n"));
        let mut bytes = response(&request);
        bytes.extend_from_slice(&frame(2, true, b"banner"));
        server.write_all(&bytes).await.unwrap();
    };
    let read = async {
        let mut banner = [0; 6];
        client.read_exact(&mut banner).await.unwrap();
        assert_eq!(&banner, b"banner");
    };
    tokio::join!(read, handshake);
    assert!(!format!("{client:?}").contains("synthetic-token"));
}

#[tokio::test]
async fn early_data_query_overrides_header_and_remaining_bytes_use_masked_binary_frames() {
    let config =
        WebSocketConfig::new("proxy.test", 80, "/ws?z=1&ed=5&a=b%20c", &[], 1, "X-Early").unwrap();
    let (client, mut server) = tokio::io::duplex(8192);
    let mut client = WebSocketStream::new(client, &config);
    let send = async {
        client.write_all(b"abcdefgh").await.unwrap();
        client.flush().await.unwrap();
    };
    let receive = async {
        let request = request(&mut server).await;
        assert!(request.starts_with("GET /ws?a=b+c&z=1 HTTP/1.1\r\n"));
        assert!(request.contains("Sec-WebSocket-Protocol: YWJjZGU\r\n"));
        assert!(!request.contains("X-Early:"));
        server.write_all(&response(&request)).await.unwrap();
        let (opcode, payload) = client_frame(&mut server).await;
        assert_eq!(opcode, 0x82);
        assert_eq!(payload, b"fgh");
    };
    tokio::join!(send, receive);
}

#[tokio::test]
async fn explicit_early_header_and_path_suffix_are_lazy_and_owned_after_write_cancellation() {
    for early_header in ["X-Early", ""] {
        let config =
            WebSocketConfig::new("proxy.test", 80, "/ws/?a=1", &[], 3, early_header).unwrap();
        let (client, mut server) = tokio::io::duplex(8192);
        let mut client = WebSocketStream::new(client, &config);
        // Accepting into owned early-data storage must not depend on a future
        // retaining the original write slice or on the server responding yet.
        assert_eq!(client.write(b"abc").await.unwrap(), 3);
        let mut flush = Box::pin(client.flush());
        std::future::poll_fn(|cx| {
            assert!(flush.as_mut().poll(cx).is_pending());
            Poll::Ready(())
        })
        .await;
        drop(flush);
        let request = request(&mut server).await;
        if early_header.is_empty() {
            assert!(request.starts_with("GET /ws/YWJj?a=1 HTTP/1.1\r\n"));
        } else {
            assert!(request.contains("X-Early: YWJj\r\n"));
        }
        server.write_all(&response(&request)).await.unwrap();
        client.flush().await.unwrap();
    }
}

#[tokio::test]
async fn giant_declared_frame_is_streamed_before_the_complete_payload_arrives() {
    let (mut client, mut server, _) = pair(&config()).await;
    let mut bytes = vec![0x82, 127];
    bytes.extend_from_slice(&(1024_u64 * 1024 * 1024).to_be_bytes());
    bytes.extend_from_slice(&[7; 512]);
    server.write_all(&bytes).await.unwrap();
    let mut chunk = [0; 512];
    tokio::time::timeout(
        std::time::Duration::from_secs(1),
        client.read_exact(&mut chunk),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(chunk, [7; 512]);
    drop(server);
    for _ in 0..2 {
        assert_eq!(
            client.read(&mut chunk).await.unwrap_err().kind(),
            io::ErrorKind::UnexpectedEof
        );
    }
}

#[tokio::test]
async fn fragments_and_interleaved_ping_pong_preserve_the_byte_stream() {
    let (mut client, mut server, _) = pair(&config()).await;
    for bytes in [
        frame(2, false, b"abc"),
        frame(9, true, b"ping"),
        frame(10, true, b"ignored"),
        frame(0, true, b"def"),
    ] {
        server.write_all(&bytes).await.unwrap();
    }
    let mut output = [0; 6];
    client.read_exact(&mut output).await.unwrap();
    assert_eq!(&output, b"abcdef");
    client.flush().await.unwrap();
    let (opcode, payload) = client_frame(&mut server).await;
    assert_eq!(opcode, 0x8a);
    assert_eq!(payload, b"ping");
}

#[tokio::test]
async fn text_utf8_is_validated_across_reads_fragments_and_control_frames() {
    let (mut client, mut server, _) = pair(&config()).await;
    for bytes in [
        frame(1, false, &[0xf0, 0x9f]),
        frame(9, true, b""),
        frame(0, true, &[0x98, 0x80]),
    ] {
        server.write_all(&bytes).await.unwrap();
    }
    let mut bytes = [0; 4];
    for byte in &mut bytes {
        client.read_exact(std::slice::from_mut(byte)).await.unwrap();
    }
    assert_eq!(bytes, [0xf0, 0x9f, 0x98, 0x80]);
    for (first, second) in [
        (vec![0xe0], vec![0x80, 0x80]),
        (vec![0xed], vec![0xa0, 0x80]),
        (vec![0xf4], vec![0x90, 0x80, 0x80]),
        (vec![0xc2], vec![]),
    ] {
        let (mut client, mut server, _) = pair(&config()).await;
        server.write_all(&frame(1, false, &first)).await.unwrap();
        server.write_all(&frame(0, true, &second)).await.unwrap();
        drop(server);
        assert!(client.read_to_end(&mut Vec::new()).await.is_err());
    }
}

#[tokio::test]
async fn invalid_frame_headers_controls_and_partial_payloads_fail_closed() {
    for bytes in [
        vec![0xc2, 0],
        vec![0x82, 0x80, 1, 2, 3, 4],
        vec![0x83, 0],
        vec![0x80, 0],
        frame(9, false, b""),
        frame(9, true, &[0; 126]),
        frame(8, true, &[0]),
        frame(8, true, &[3, 237]),
        frame(8, true, &[3, 232, 0xff]),
        vec![0x82, 126, 0, 1, 7],
        vec![0x82, 127, 128, 0, 0, 0, 0, 0, 0, 0],
        vec![0x82],
        vec![0x82, 3, 1],
        [frame(2, false, b"first"), frame(2, true, b"overlap")].concat(),
    ] {
        let (mut client, mut server, _) = pair(&config()).await;
        server.write_all(&bytes).await.unwrap();
        drop(server);
        assert!(client.read_to_end(&mut Vec::new()).await.is_err());
        assert!(client.read(&mut [0; 1]).await.is_err());
    }
}

#[tokio::test]
async fn cancelled_frame_reads_preserve_every_partial_header_and_payload_boundary() {
    let wire = frame(2, true, b"cancel-safe");
    for split in 0..wire.len() {
        let (mut client, mut server, _) = pair(&config()).await;
        server.write_all(&wire[..split]).await.unwrap();
        let mut output = [0; 11];
        let mut read = Box::pin(client.read_exact(&mut output));
        // read_exact is not itself cancellation-safe after exposing payload;
        // retain its caller buffer progress and compare only bytes not yet read.
        let result = std::future::poll_fn(|cx| Poll::Ready(read.as_mut().poll(cx))).await;
        drop(read);
        if let Poll::Ready(result) = result {
            result.unwrap();
        }
        server.write_all(&wire[split..]).await.unwrap();
        let consumed = split.saturating_sub(2).min(11);
        client.read_exact(&mut output[consumed..]).await.unwrap();
        assert_eq!(&output, b"cancel-safe");
    }
}

#[tokio::test]
async fn writes_are_masked_bounded_and_backpressure_does_not_block_incoming_data() {
    let (mut client, mut server, _) = pair(&config()).await;
    let payload = vec![37; 70001];
    let send = async {
        client.write_all(&payload).await.unwrap();
        client.flush().await.unwrap();
    };
    let receive = async {
        let mut output = Vec::new();
        while output.len() < payload.len() {
            let (opcode, bytes) = client_frame(&mut server).await;
            assert_eq!(opcode, 0x82);
            output.extend_from_slice(&bytes);
        }
        assert_eq!(output, payload);
    };
    tokio::join!(send, receive);
    // Queue one full frame while the server leaves its receive side blocked.
    client.write_all(&vec![42; 16384]).await.unwrap();
    server.write_all(&frame(2, true, b"reply")).await.unwrap();
    let mut reply = [0; 5];
    client.read_exact(&mut reply).await.unwrap();
    assert_eq!(&reply, b"reply");
    let (flushed, (opcode, bytes)) = tokio::join!(client.flush(), client_frame(&mut server));
    flushed.unwrap();
    assert_eq!(opcode, 0x82);
    assert_eq!(bytes, vec![42; 16384]);
}

#[tokio::test]
async fn write_half_close_preserves_tail_reply_and_peer_close_is_acknowledged() {
    let (mut client, mut server, _) = pair(&config()).await;
    client.write_all(b"upload").await.unwrap();
    client.shutdown().await.unwrap();
    let (opcode, payload) = client_frame(&mut server).await;
    assert_eq!(opcode, 0x82);
    assert_eq!(payload, b"upload");
    assert_eq!(
        server.read(&mut [0]).await.unwrap(),
        0,
        "half-close must not emit a WebSocket Close frame"
    );
    server
        .write_all(&frame(2, true, b"after FIN"))
        .await
        .unwrap();
    server.shutdown().await.unwrap();
    let mut output = Vec::new();
    client.read_to_end(&mut output).await.unwrap();
    assert_eq!(output, b"after FIN");
    assert!(client.write(b"after shutdown").await.is_err());
    let (mut client, mut server, _) = pair(&config()).await;
    server.write_all(&frame(8, true, &[3, 232])).await.unwrap();
    assert_eq!(client.read(&mut [0; 1]).await.unwrap(), 0);
    let (opcode, payload) = client_frame(&mut server).await;
    assert_eq!(opcode, 0x88);
    assert_eq!(payload, [3, 232]);
}

#[tokio::test]
async fn invalid_accept_status_extensions_and_header_limits_are_rejected_without_credentials() {
    for variant in 0..7 {
        let (client, mut server) = tokio::io::duplex(16384);
        let mut client = WebSocketStream::new(client, &config());
        let handshake = async {
            let request = request(&mut server).await;
            let mut reply = String::from_utf8(response(&request)).unwrap();
            match variant {
                0 => reply = reply.replace("101 Switching Protocols", "200 OK"),
                1 => reply = reply.replace("Sec-WebSocket-Accept:", "X-Wrong-Accept:"),
                2 => reply = reply.replace("keep-alive, Upgrade", "keep-alive"),
                3 => {
                    reply = reply.replace(
                        "\r\n\r\n",
                        "\r\nSec-WebSocket-Extensions: permessage-deflate\r\n\r\n",
                    )
                }
                4 => {
                    reply = reply.replace(
                        "\r\n\r\n",
                        &format!("\r\nX-Large: {}\r\n\r\n", "a".repeat(8192)),
                    )
                }
                5 => {
                    reply =
                        reply.replace("\r\n\r\n", &format!("\r\n{}\r\n", "X-A: b\r\n".repeat(65)))
                }
                6 => reply = reply.replace("\r\n\r\n", "\r\nContent-Length: 4\r\n\r\nbody"),
                _ => unreachable!(),
            }
            let _ = server.write_all(reply.as_bytes()).await;
        };
        let (result, ()) = tokio::join!(client.flush(), handshake);
        let error = result.unwrap_err();
        assert!(!error.to_string().contains("X-Large"));
        assert!(client.flush().await.is_err());
    }
}
