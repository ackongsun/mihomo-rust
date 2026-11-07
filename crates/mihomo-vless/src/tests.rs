use super::*;
use std::collections::VecDeque;
use std::future::Future;
use std::sync::{Arc, Mutex};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const UUID: &str = "01010101-0101-0101-0101-010101010101";

fn config(flow: &str) -> VlessConfig {
    VlessConfig::new(UUID, flow).unwrap()
}

fn target() -> Destination {
    Destination::Ip("127.0.0.1".parse().unwrap())
}

#[test]
fn configuration_validates_uuid_and_exact_flow_without_exposing_identity() {
    assert_eq!(
        VlessConfig::new("", "").unwrap_err().kind(),
        io::ErrorKind::InvalidInput
    );
    for invalid in ["vision", "xtls-rprx-vision-extra", "xtls-rprx-origin"] {
        assert!(VlessConfig::new(UUID, invalid).is_err());
    }
    for flow in ["", "xtls-rprx-vision"] {
        let config = config(flow);
        assert_eq!(config.is_vision(), !flow.is_empty());
        assert!(!format!("{config:?}").contains(UUID));
    }
    for identity in [
        "B831381D-6324-4D53-AD4F-8CDA48B30811",
        "b831381d63244d53ad4f8cda48b30811",
    ] {
        let config = VlessConfig::new(identity, "").unwrap();
        assert_eq!(
            &config.uuid,
            uuid::Uuid::parse_str("b831381d-6324-4d53-ad4f-8cda48b30811")
                .unwrap()
                .as_bytes()
        );
    }
}

#[tokio::test]
async fn text_identities_emit_go_uuid_v5_mapping_in_tcp_and_mux_requests() {
    // Fixed UUIDv5(nil, UTF-8 name) values, independently generated using Python
    // uuid.uuid5. Go's utils.UUIDMap uses the same namespace and raw name bytes.
    for (name, expected) in [
        (
            "synthetic-vless-user",
            "ac9726a5-ce04-5b5f-b1d2-f28d281f4af3",
        ),
        (
            "01010101-0101-0101-0101-01010101010x",
            "6e455f52-3ede-5bbf-942d-540a0f86183a",
        ),
        ("迁移测试", "248e8eec-9e3d-597c-bf63-8597e9f04827"),
        (" ", "06921d9c-e2aa-5308-9817-b8f902bfde05"),
    ] {
        let expected = uuid::Uuid::parse_str(expected).unwrap();
        for flow in ["", "xtls-rprx-vision"] {
            let config = VlessConfig::new(name, flow).unwrap();
            assert_eq!(&config.uuid, expected.as_bytes());
            assert_eq!(format!("{config:?}"), format!("{:?}", self::config(flow)));
            let transport = Mock::new(vec![], vec![], 4096);
            let capture = transport.capture.clone();
            if flow.is_empty() {
                connect_tcp(transport, &config, &target(), 80)
                    .await
                    .unwrap();
            } else {
                connect_vision_tcp(transport, &config, &target(), 80)
                    .await
                    .unwrap();
            }
            {
                let capture = capture.lock().unwrap();
                assert_eq!(capture.tls[0], 0);
                assert_eq!(&capture.tls[1..17], expected.as_bytes());
            }

            let transport = Mock::new(vec![], vec![], 4096);
            let capture = transport.capture.clone();
            if flow.is_empty() {
                connect_mux(transport, &config).await.unwrap();
            } else {
                connect_vision_mux(transport, &config).await.unwrap();
            }
            let capture = capture.lock().unwrap();
            assert_eq!(capture.tls[0], 0);
            assert_eq!(&capture.tls[1..17], expected.as_bytes());
        }
    }
}

#[tokio::test]
async fn generic_connect_emits_request_before_server_response_for_every_address_family() {
    for destination in [
        target(),
        Destination::Ip("::1".parse().unwrap()),
        Destination::Domain("local.test".into()),
    ] {
        let (client, mut server) = tokio::io::duplex(4096);
        let mut stream = connect_tcp(client, &config(""), &destination, 443)
            .await
            .unwrap();
        let request = encode_request(&config(""), &destination, 443).unwrap();
        let mut received = vec![0; request.len()];
        server.read_exact(&mut received).await.unwrap();
        assert_eq!(received, request);
        assert_eq!(
            &request[..18],
            &[0, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 0]
        );
        assert_eq!(&request[18..21], &[1, 1, 187]);
        let atyp = match destination {
            Destination::Ip(ip) if ip.is_ipv4() => 1,
            Destination::Ip(_) => 3,
            Destination::Domain(_) => 2,
        };
        assert_eq!(request[21], atyp);
        // The first server data can arrive before any client application write.
        server
            .write_all(&[0, 3, 7, 8, 9, b'o', b'k'])
            .await
            .unwrap();
        let mut banner = [0; 2];
        stream.read_exact(&mut banner).await.unwrap();
        assert_eq!(&banner, b"ok");
    }
}

#[tokio::test]
async fn malformed_response_headers_and_truncated_addons_are_terminal() {
    for bytes in [vec![], vec![0], vec![1, 0], vec![0, 3, 1, 2]] {
        let transport = Mock::new(bytes, vec![], 1);
        let mut stream = connect_tcp(transport, &config(""), &target(), 80)
            .await
            .unwrap();
        let first = stream.read(&mut [0; 16]).await.unwrap_err();
        assert!(matches!(
            first.kind(),
            io::ErrorKind::InvalidData | io::ErrorKind::UnexpectedEof
        ));
        assert!(stream.read(&mut [0; 16]).await.is_err());
    }
}

#[tokio::test]
async fn response_addons_are_bounded_and_fragmentation_preserves_application_bytes() {
    let mut bytes = vec![0, 255];
    bytes.extend_from_slice(&[42; 255]);
    bytes.extend_from_slice(b"application");
    let transport = Mock::new(bytes, vec![], 1);
    let mut stream = connect_tcp(transport, &config(""), &target(), 80)
        .await
        .unwrap();
    let mut output = Vec::new();
    stream.read_to_end(&mut output).await.unwrap();
    assert_eq!(output, b"application");
}

#[tokio::test]
async fn invalid_targets_and_vision_on_generic_transport_fail_before_any_write() {
    for destination in [
        Destination::Domain("bad\nname".into()),
        Destination::Domain("".into()),
    ] {
        let transport = Mock::new(vec![], vec![], 1);
        let capture = transport.capture.clone();
        assert!(connect_tcp(transport, &config(""), &destination, 80)
            .await
            .is_err());
        assert!(capture.lock().unwrap().tls.is_empty());
    }
    for (flow, port) in [("", 0), ("xtls-rprx-vision", 80)] {
        let transport = Mock::new(vec![], vec![], 1);
        let capture = transport.capture.clone();
        assert!(connect_tcp(transport, &config(flow), &target(), port)
            .await
            .is_err());
        assert!(capture.lock().unwrap().tls.is_empty());
    }
}

#[tokio::test]
async fn generic_stream_preserves_partial_writes_flush_and_write_half_close() {
    let transport = Mock::new([vec![0, 0], b"after shutdown".to_vec()].concat(), vec![], 1);
    let capture = transport.capture.clone();
    let mut stream = connect_tcp(transport, &config(""), &target(), 80)
        .await
        .unwrap();
    stream.write_all(b"payload").await.unwrap();
    stream.flush().await.unwrap();
    stream.shutdown().await.unwrap();
    let mut output = Vec::new();
    stream.read_to_end(&mut output).await.unwrap();
    assert_eq!(output, b"after shutdown");
    let capture = capture.lock().unwrap();
    assert!(capture.tls.ends_with(b"payload"));
    assert_eq!(capture.tls_shutdowns, 1);
}

fn frame(first: bool, command: u8, content: &[u8], padding: usize) -> Vec<u8> {
    let mut bytes = Vec::new();
    if first {
        bytes.extend_from_slice(&[1; 16]);
    }
    bytes.push(command);
    bytes.extend_from_slice(&(content.len() as u16).to_be_bytes());
    bytes.extend_from_slice(&(padding as u16).to_be_bytes());
    bytes.extend_from_slice(content);
    bytes.resize(bytes.len() + padding, 0);
    bytes
}

fn server_hello(tls13: bool) -> Vec<u8> {
    let mut body = vec![3, 3];
    body.extend_from_slice(&[0; 32]);
    body.extend_from_slice(&[0, 0x13, 1, 0]); // empty session id, cipher, compression
    if tls13 {
        body.extend_from_slice(&[0, 6, 0, 43, 0, 2, 3, 4]);
    } else {
        body.extend_from_slice(&[0, 0]);
    }
    let mut handshake = vec![2, 0, 0, body.len() as u8];
    handshake.extend_from_slice(&body);
    let mut record = vec![22, 3, 3];
    record.extend_from_slice(&(handshake.len() as u16).to_be_bytes());
    record.extend_from_slice(&handshake);
    record
}

#[tokio::test]
async fn vision_initial_padding_is_sent_without_application_data_or_server_response() {
    let transport = Mock::new(vec![], vec![], 1);
    let capture = transport.capture.clone();
    let stream = connect_vision_tcp(transport, &config("xtls-rprx-vision"), &target(), 80)
        .await
        .unwrap();
    let capture = capture.lock().unwrap();
    let request = encode_request(&config("xtls-rprx-vision"), &target(), 80).unwrap();
    assert!(capture.tls.starts_with(&request));
    let initial = &capture.tls[request.len()..];
    assert_eq!(
        &initial[..19],
        &[1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 0, 0, 0]
    );
    let padding = usize::from(u16::from_be_bytes([initial[19], initial[20]]));
    assert!((900..1400).contains(&padding));
    assert_eq!(initial.len(), 21 + padding);
    assert!(capture.raw.is_empty());
    assert!(!format!("{stream:?}").contains(UUID));
}

#[tokio::test]
async fn vision_continue_end_and_same_read_tail_preserve_bytes_at_every_fragment_size() {
    for chunk in [1, 2, 5, 21, 8192] {
        let bytes = [
            vec![0, 0],
            frame(true, 0, b"one", 9),
            frame(false, 0, b"", 0),
            frame(false, 1, b"two", 17),
            b"tail outside padding".to_vec(),
        ]
        .concat();
        let transport = Mock::new(bytes, vec![], chunk);
        let mut stream = connect_vision_tcp(transport, &config("xtls-rprx-vision"), &target(), 80)
            .await
            .unwrap();
        let mut output = Vec::new();
        stream.read_to_end(&mut output).await.unwrap();
        assert_eq!(output, b"onetwotail outside padding");
    }
}

#[tokio::test]
async fn vision_rejects_bad_uuid_commands_and_eof_inside_header_content_or_padding() {
    let valid = frame(true, 1, b"body", 3);
    let mut cases = Vec::new();
    for length in 1..valid.len() {
        cases.push(valid[..length].to_vec());
    }
    let mut wrong_uuid = valid.clone();
    wrong_uuid[0] ^= 1;
    cases.push(wrong_uuid);
    cases.push(frame(true, 3, b"", 0));
    cases.push(frame(true, 2, b"unverified direct", 0));
    for malformed in cases {
        let transport = Mock::new([vec![0, 0], malformed].concat(), vec![], 1);
        let mut stream = connect_vision_tcp(transport, &config("xtls-rprx-vision"), &target(), 80)
            .await
            .unwrap();
        assert!(stream.read_to_end(&mut Vec::new()).await.is_err());
    }
}

#[tokio::test]
async fn vision_direct_read_drains_decrypted_tail_before_raw_and_keeps_writes_independent() {
    let hello = server_hello(true);
    let transport = Mock::new(
        [
            vec![0, 0],
            frame(true, 0, &hello, 11),
            frame(false, 2, b"\x17\x03\x03\x00\x01x", 23),
            b"decrypted tail".to_vec(),
        ]
        .concat(),
        b"raw tail".to_vec(),
        1,
    );
    let capture = transport.capture.clone();
    let mut stream = connect_vision_tcp(transport, &config("xtls-rprx-vision"), &target(), 80)
        .await
        .unwrap();
    let mut output = Vec::new();
    stream.read_to_end(&mut output).await.unwrap();
    assert_eq!(
        output,
        [
            hello.as_slice(),
            b"\x17\x03\x03\x00\x01x",
            b"decrypted tailraw tail"
        ]
        .concat()
    );
    stream
        .write_all(b"not inner TLS application data")
        .await
        .unwrap();
    stream.flush().await.unwrap();
    assert!(capture.lock().unwrap().raw.is_empty());
    assert!(capture.lock().unwrap().direct_reads > 0);
}

#[tokio::test]
async fn vision_direct_write_flushes_full_frame_before_raw_and_shutdown_is_a_raw_fin() {
    let hello = server_hello(true);
    let transport = Mock::new([vec![0, 0], frame(true, 0, &hello, 0)].concat(), vec![], 1);
    let capture = transport.capture.clone();
    let mut stream = connect_vision_tcp(transport, &config("xtls-rprx-vision"), &target(), 80)
        .await
        .unwrap();
    let mut read_hello = vec![0; hello.len()];
    stream.read_exact(&mut read_hello).await.unwrap();
    let application = b"\x17\x03\x03\x00\x03abc";
    stream.write_all(application).await.unwrap();
    stream.write_all(b"next raw record").await.unwrap();
    stream.shutdown().await.unwrap();
    let capture = capture.lock().unwrap();
    assert_eq!(capture.raw, b"next raw record");
    assert_eq!(capture.raw_shutdowns, 1);
    assert_eq!(capture.tls_shutdowns, 0);
    let direct = capture
        .events
        .iter()
        .position(|event| *event == "raw-write")
        .unwrap();
    assert_eq!(capture.events[direct - 1], "tls-flush");
    assert!(capture
        .tls
        .windows(application.len())
        .any(|window| window == application));
}

#[tokio::test]
async fn tls12_and_non_tls_writes_end_padding_without_switching_raw() {
    for tls12 in [false, true] {
        let response = if tls12 {
            frame(true, 0, &server_hello(false), 0)
        } else {
            frame(true, 0, b"banner", 0)
        };
        let transport = Mock::new([vec![0, 0], response].concat(), vec![], 2);
        let capture = transport.capture.clone();
        let mut stream = connect_vision_tcp(transport, &config("xtls-rprx-vision"), &target(), 80)
            .await
            .unwrap();
        let mut content = vec![0; if tls12 { server_hello(false).len() } else { 6 }];
        stream.read_exact(&mut content).await.unwrap();
        for _ in 0..12 {
            stream
                .write_all(if tls12 {
                    b"\x17\x03\x03\x00\x01x"
                } else {
                    b"ordinary payload"
                })
                .await
                .unwrap();
        }
        stream.shutdown().await.unwrap();
        let capture = capture.lock().unwrap();
        assert!(capture.raw.is_empty());
        assert_eq!(capture.tls_shutdowns, 1);
    }
}

#[tokio::test]
async fn cancelled_response_reads_keep_header_progress_without_consuming_application_data() {
    let transport = Mock::new(vec![0, 2, 8, 9, b'o', b'k'], vec![], 1);
    let mut stream = connect_tcp(transport, &config(""), &target(), 80)
        .await
        .unwrap();
    let mut buffer = [0; 8];
    let mut read = Box::pin(stream.read(&mut buffer));
    for _ in 0..2 {
        std::future::poll_fn(|cx| {
            assert!(read.as_mut().poll(cx).is_pending());
            Poll::Ready(())
        })
        .await;
    }
    drop(read);
    let mut output = Vec::new();
    stream.read_to_end(&mut output).await.unwrap();
    assert_eq!(output, b"ok");
}

#[tokio::test]
async fn cancelled_flush_retries_the_owned_frame_without_duplicate_payload() {
    let transport = Mock::new(vec![], vec![], 1);
    let capture = transport.capture.clone();
    let mut stream = connect_vision_tcp(transport, &config("xtls-rprx-vision"), &target(), 80)
        .await
        .unwrap();
    let before = capture.lock().unwrap().tls.len();
    stream.write_all(b"only-once-payload").await.unwrap();
    let mut flush = Box::pin(stream.flush());
    for _ in 0..3 {
        std::future::poll_fn(|cx| {
            assert!(flush.as_mut().poll(cx).is_pending());
            Poll::Ready(())
        })
        .await;
    }
    drop(flush);
    stream.flush().await.unwrap();
    let capture = capture.lock().unwrap();
    let frame = &capture.tls[before..];
    assert_eq!(frame[0], 0);
    assert_eq!(u16::from_be_bytes([frame[1], frame[2]]), 17);
    assert_eq!(&frame[5..22], b"only-once-payload");
    let padding = usize::from(u16::from_be_bytes([frame[3], frame[4]]));
    assert_eq!(frame.len(), 22 + padding);
}

#[derive(Default)]
struct Capture {
    tls: Vec<u8>,
    raw: Vec<u8>,
    events: Vec<&'static str>,
    tls_shutdowns: usize,
    raw_shutdowns: usize,
    direct_reads: usize,
}

struct Mock {
    tls: VecDeque<u8>,
    raw: VecDeque<u8>,
    chunk: usize,
    pending: bool,
    capture: Arc<Mutex<Capture>>,
}

impl Mock {
    fn new(tls: Vec<u8>, raw: Vec<u8>, chunk: usize) -> Self {
        Self {
            tls: tls.into(),
            raw: raw.into(),
            chunk,
            pending: false,
            capture: Arc::default(),
        }
    }

    fn ready(&mut self, cx: &mut Context<'_>) -> bool {
        self.pending = !self.pending;
        if self.pending {
            cx.waker().wake_by_ref();
        }
        !self.pending
    }

    fn read_queue(queue: &mut VecDeque<u8>, chunk: usize, output: &mut ReadBuf<'_>) {
        for _ in 0..chunk.min(output.remaining()).min(queue.len()) {
            output.put_slice(&[queue.pop_front().unwrap()]);
        }
    }
}

impl AsyncRead for Mock {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if !self.ready(cx) {
            return Poll::Pending;
        }
        let chunk = self.chunk;
        Self::read_queue(&mut self.tls, chunk, output);
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for Mock {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        if !self.ready(cx) {
            return Poll::Pending;
        }
        let length = bytes.len().min(self.chunk);
        let mut capture = self.capture.lock().unwrap();
        capture.tls.extend_from_slice(&bytes[..length]);
        capture.events.push("tls-write");
        Poll::Ready(Ok(length))
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if !self.ready(cx) {
            return Poll::Pending;
        }
        self.capture.lock().unwrap().events.push("tls-flush");
        Poll::Ready(Ok(()))
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if !self.ready(cx) {
            return Poll::Pending;
        }
        self.capture.lock().unwrap().tls_shutdowns += 1;
        Poll::Ready(Ok(()))
    }
}

impl VisionTransport for Mock {
    fn poll_read_direct(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if !self.ready(cx) {
            return Poll::Pending;
        }
        self.capture.lock().unwrap().direct_reads += 1;
        let chunk = self.chunk;
        if self.tls.is_empty() {
            Self::read_queue(&mut self.raw, chunk, output);
        } else {
            Self::read_queue(&mut self.tls, chunk, output);
        }
        Poll::Ready(Ok(()))
    }
    fn poll_write_direct(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        if !self.ready(cx) {
            return Poll::Pending;
        }
        let length = bytes.len().min(self.chunk);
        let mut capture = self.capture.lock().unwrap();
        capture.raw.extend_from_slice(&bytes[..length]);
        capture.events.push("raw-write");
        Poll::Ready(Ok(length))
    }
    fn poll_flush_direct(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if !self.ready(cx) {
            return Poll::Pending;
        }
        self.capture.lock().unwrap().events.push("raw-flush");
        Poll::Ready(Ok(()))
    }
    fn poll_shutdown_direct(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<io::Result<()>> {
        if !self.ready(cx) {
            return Poll::Pending;
        }
        self.capture.lock().unwrap().raw_shutdowns += 1;
        Poll::Ready(Ok(()))
    }
}
