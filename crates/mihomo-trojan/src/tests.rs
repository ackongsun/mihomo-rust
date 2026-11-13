use super::*;
use std::future::Future;
use std::task::Waker;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const EMPTY_HASH: &[u8] = b"d14a028c2a3a2bc9476102bb288234c415a2b01f828ea62ac5b3e42f";
const ABC_HASH: &[u8] = b"23097d223405d8228642a477bda255b32aadbce4bda0b3f7e36c9da7";

fn address() -> SocketAddr {
    "127.0.0.1:5353".parse().unwrap()
}

fn wire(target: SocketAddr, payload: &[u8]) -> Vec<u8> {
    let header = encode_socks5_udp_header(&Destination::Ip(target.ip()), target.port()).unwrap();
    let mut bytes = header.as_bytes()[3..].to_vec();
    bytes.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    bytes.extend_from_slice(b"\r\n");
    bytes.extend_from_slice(payload);
    bytes
}

fn pending<F: Future>(future: Pin<&mut F>) -> bool {
    future
        .poll(&mut Context::from_waker(Waker::noop()))
        .is_pending()
}

#[derive(Default)]
struct MemoryIo {
    input: Vec<u8>,
    position: usize,
    written: Vec<u8>,
    write_limit: Option<usize>,
    write_error: bool,
    flush_error: bool,
    flush_pending: bool,
    yield_write: bool,
    blocked: bool,
    flushes: usize,
}

impl AsyncRead for MemoryIo {
    fn poll_read(
        mut self: Pin<&mut Self>,
        _: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let length = output.remaining().min(self.input.len() - self.position);
        output.put_slice(&self.input[self.position..self.position + length]);
        self.position += length;
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for MemoryIo {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        if self.write_error {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "test writer",
            )));
        }
        if self.yield_write && !self.blocked {
            self.blocked = true;
            cx.waker().wake_by_ref();
            return Poll::Pending;
        }
        self.blocked = false;
        let length = bytes.len().min(self.write_limit.unwrap_or(usize::MAX));
        self.written.extend_from_slice(&bytes[..length]);
        Poll::Ready(Ok(length))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.flushes += 1;
        if self.flush_pending {
            self.flush_pending = false;
            cx.waker().wake_by_ref();
            return Poll::Pending;
        }
        if self.flush_error {
            Poll::Ready(Err(io::Error::new(io::ErrorKind::BrokenPipe, "test flush")))
        } else {
            Poll::Ready(Ok(()))
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

#[tokio::test]
async fn password_hashes_match_published_sha224_vectors_and_debug_is_redacted() {
    for (password, expected) in [("", EMPTY_HASH), ("abc", ABC_HASH)] {
        let config = TrojanConfig::new(password).unwrap();
        let debug = format!("{config:?}");
        assert!(!debug.contains(std::str::from_utf8(expected).unwrap()));
        if !password.is_empty() {
            assert!(!debug.contains(password));
        }
        let io = connect_tcp(
            MemoryIo::default(),
            &config,
            &Destination::Ip(address().ip()),
            5353,
        )
        .await
        .unwrap();
        assert_eq!(&io.written[..56], expected);
    }
    assert!(TrojanConfig::new(&"x".repeat(4096)).is_ok());
    assert!(TrojanConfig::new(&"x".repeat(4097)).is_err());
}

#[tokio::test]
async fn tcp_requests_have_exact_address_bytes_and_no_response_prefix() {
    for (destination, address_bytes) in [
        (
            Destination::Ip("1.2.3.4".parse().unwrap()),
            vec![1, 1, 2, 3, 4, 1, 187],
        ),
        (
            Destination::Ip("::1".parse().unwrap()),
            [vec![4], vec![0; 15], vec![1, 1, 187]].concat(),
        ),
        (
            Destination::Domain("example.com".into()),
            [vec![3, 11], b"example.com".to_vec(), vec![1, 187]].concat(),
        ),
    ] {
        let config = TrojanConfig::new("abc").unwrap();
        let mut stream = connect_tcp(
            MemoryIo {
                input: b"server first".to_vec(),
                ..Default::default()
            },
            &config,
            &destination,
            443,
        )
        .await
        .unwrap();
        let expected = [ABC_HASH, b"\r\n\x01", &address_bytes, b"\r\n"].concat();
        assert_eq!(stream.written, expected);
        assert_eq!(stream.flushes, 1);
        let mut response = Vec::new();
        stream.read_to_end(&mut response).await.unwrap();
        assert_eq!(response, b"server first");
    }
}

#[tokio::test]
async fn udp_request_uses_command_three_and_initial_target() {
    let connection = connect_udp(
        MemoryIo::default(),
        &TrojanConfig::new("abc").unwrap(),
        &Destination::Ip(address().ip()),
        address().port(),
    )
    .await
    .unwrap();
    assert_eq!(
        connection.inner.written,
        [ABC_HASH, b"\r\n\x03\x01\x7f\x00\x00\x01\x14\xe9\r\n"].concat()
    );
    assert!(!format!("{connection:?}").contains(std::str::from_utf8(ABC_HASH).unwrap()));
}

#[tokio::test]
async fn request_handles_partial_writes_backpressure_and_flush() {
    let stream = connect_tcp(
        MemoryIo {
            write_limit: Some(1),
            yield_write: true,
            ..Default::default()
        },
        &TrojanConfig::new("").unwrap(),
        &Destination::Domain("a".repeat(255)),
        65535,
    )
    .await
    .unwrap();
    assert_eq!(stream.written.len(), 320);
    assert_eq!(&stream.written[56..61], b"\r\n\x01\x03\xff");
    assert_eq!(&stream.written[316..], b"\xff\xff\r\n");
    assert_eq!(stream.flushes, 1);
}

#[tokio::test]
async fn invalid_requests_and_transport_failures_propagate() {
    for (destination, port) in [
        (Destination::Domain("".into()), 80),
        (Destination::Domain("x".repeat(256)), 80),
        (Destination::Domain("a\0b".into()), 80),
        (Destination::Domain("bad\r\nname".into()), 80),
        (Destination::Ip(address().ip()), 0),
    ] {
        let error = connect_tcp(
            MemoryIo::default(),
            &TrojanConfig::new("abc").unwrap(),
            &destination,
            port,
        )
        .await
        .err()
        .unwrap();
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
    }
    for (io, expected) in [
        (
            MemoryIo {
                write_limit: Some(0),
                ..Default::default()
            },
            io::ErrorKind::WriteZero,
        ),
        (
            MemoryIo {
                flush_error: true,
                ..Default::default()
            },
            io::ErrorKind::BrokenPipe,
        ),
        (
            MemoryIo {
                write_error: true,
                ..Default::default()
            },
            io::ErrorKind::BrokenPipe,
        ),
    ] {
        assert_eq!(
            connect_tcp(
                io,
                &TrojanConfig::new("abc").unwrap(),
                &Destination::Ip(address().ip()),
                80
            )
            .await
            .err()
            .unwrap()
            .kind(),
            expected
        );
    }
}

#[tokio::test]
async fn send_splits_at_go_limit_preserving_empty_and_multiple_targets() {
    let mut connection = TrojanDatagram::new(MemoryIo {
        write_limit: Some(7),
        yield_write: true,
        ..Default::default()
    });
    for target in [address(), "[2001:db8::1]:65535".parse().unwrap()] {
        for length in [0, 1, 8192, 8193, 16384, 65527] {
            connection.inner.written.clear();
            let payload = vec![42; length];
            connection.send(target, &payload).await.unwrap();
            let expected = if payload.is_empty() {
                wire(target, &[])
            } else {
                payload
                    .chunks(8192)
                    .flat_map(|chunk| wire(target, chunk))
                    .collect()
            };
            assert_eq!(connection.inner.written, expected);
        }
    }
}

#[tokio::test]
async fn invalid_send_does_not_poison_session() {
    let mut connection = TrojanDatagram::new(MemoryIo::default());
    for (target, payload) in [
        (SocketAddr::new(address().ip(), 0), vec![]),
        (address(), vec![0; 65528]),
    ] {
        assert_eq!(
            connection.send(target, &payload).await.unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );
    }
    assert!(connection.inner.written.is_empty());
    connection.send(address(), b"valid").await.unwrap();
    assert_eq!(connection.inner.written, wire(address(), b"valid"));
}

#[tokio::test]
async fn send_write_zero_and_flush_failure_poison_session() {
    for io in [
        MemoryIo {
            write_limit: Some(0),
            ..Default::default()
        },
        MemoryIo {
            write_error: true,
            ..Default::default()
        },
        MemoryIo {
            flush_error: true,
            ..Default::default()
        },
    ] {
        let mut connection = TrojanDatagram::new(io);
        assert!(connection.send(address(), b"first").await.is_err());
        assert!(connection.send(address(), b"second").await.is_err());
        assert!(connection.recv(&mut [0; 32]).await.is_err());
    }
}

#[tokio::test]
async fn receive_coalesced_ip_frames_empty_maximum_and_eof() {
    let source6 = "[2001:db8::2]:65535".parse().unwrap();
    let payload = vec![61; 8192];
    let mut connection = TrojanDatagram::new(MemoryIo {
        input: [
            wire(address(), b""),
            wire(source6, &payload),
            wire(address(), b"last"),
        ]
        .concat(),
        ..Default::default()
    });
    let mut output = vec![0; 8192];
    assert_eq!(
        connection.recv(&mut []).await.unwrap(),
        Some((0, address()))
    );
    assert_eq!(
        connection.recv(&mut output).await.unwrap(),
        Some((8192, source6))
    );
    assert_eq!(output, payload);
    assert_eq!(
        connection.recv(&mut output).await.unwrap(),
        Some((4, address()))
    );
    assert_eq!(&output[..4], b"last");
    assert_eq!(connection.recv(&mut output).await.unwrap(), None);
    assert_eq!(connection.recv(&mut []).await.unwrap(), None);
}

#[tokio::test]
async fn short_receive_buffer_retains_frame_for_retry() {
    let mut connection = TrojanDatagram::new(MemoryIo {
        input: wire(address(), b"answer"),
        ..Default::default()
    });
    for size in 0..6 {
        assert_eq!(
            connection
                .recv(&mut vec![0; size])
                .await
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidInput
        );
    }
    let mut output = [0; 6];
    assert_eq!(
        connection.recv(&mut output).await.unwrap(),
        Some((6, address()))
    );
    assert_eq!(&output, b"answer");
}

#[tokio::test]
async fn malformed_headers_and_domain_sources_fail_without_resynchronizing() {
    let valid = wire(address(), b"ok");
    let mut bad_cr = valid.clone();
    bad_cr[9] = 0;
    let mut bad_lf = valid.clone();
    bad_lf[10] = 0;
    let mut oversized = valid[..11].to_vec();
    oversized[7..9].copy_from_slice(&8193u16.to_be_bytes());
    let domain = [b"\x03\x01a\x00\x35\x00\x00\r\n".to_vec(), valid.clone()].concat();
    for input in [vec![2], vec![255], bad_cr, bad_lf, oversized, domain] {
        let mut connection = TrojanDatagram::new(MemoryIo {
            input,
            ..Default::default()
        });
        assert_eq!(
            connection.recv(&mut [0; 8192]).await.unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
        assert!(connection.recv(&mut [0; 8192]).await.is_err());
    }
}

#[tokio::test]
async fn eof_in_every_partial_frame_is_truncation() {
    let complete = wire(address(), b"payload");
    for end in 1..complete.len() {
        let mut connection = TrojanDatagram::new(MemoryIo {
            input: complete[..end].to_vec(),
            ..Default::default()
        });
        assert_eq!(
            connection.recv(&mut [0; 32]).await.unwrap_err().kind(),
            io::ErrorKind::UnexpectedEof,
            "prefix {end}"
        );
    }
}

#[tokio::test]
async fn cancelled_receives_preserve_every_fragment_and_following_frames() {
    let first = wire(address(), b"first");
    let second_target = "[::1]:5354".parse().unwrap();
    let second = wire(second_target, b"second");
    let (client, mut server) = tokio::io::duplex(4096);
    let mut connection = TrojanDatagram::new(client);
    let mut output = [0; 32];
    for byte in &first[..first.len() - 1] {
        server.write_all(&[*byte]).await.unwrap();
        let mut receive = Box::pin(connection.recv(&mut output));
        assert!(pending(receive.as_mut()));
        drop(receive);
    }
    server
        .write_all(&[first[first.len() - 1..].to_vec(), second].concat())
        .await
        .unwrap();
    assert_eq!(
        connection.recv(&mut output).await.unwrap(),
        Some((5, address()))
    );
    assert_eq!(&output[..5], b"first");
    assert_eq!(
        connection.recv(&mut output).await.unwrap(),
        Some((6, second_target))
    );
    assert_eq!(&output[..6], b"second");
}

#[tokio::test]
async fn cancelled_multi_frame_send_drains_owned_payload_before_next_target() {
    let (client, mut server) = tokio::io::duplex(64);
    let mut connection = TrojanDatagram::new(client);
    let original = vec![87; 16385];
    let expected_first: Vec<u8> = original
        .chunks(8192)
        .flat_map(|chunk| wire(address(), chunk))
        .collect();
    let second_target = "[::1]:5354".parse().unwrap();
    let expected = [expected_first, wire(second_target, b"next")].concat();
    let mut sending = Box::pin(connection.send(address(), &original));
    assert!(pending(sending.as_mut()));
    drop(sending);
    drop(original);
    let receive = async {
        let mut received = vec![0; expected.len()];
        server.read_exact(&mut received).await.unwrap();
        received
    };
    let (sent, received) = tokio::join!(connection.send(second_target, b"next"), receive);
    sent.unwrap();
    assert_eq!(received, expected);
}

#[tokio::test]
async fn cancelled_send_flush_is_resumed_before_accepting_next_datagram() {
    let mut connection = TrojanDatagram::new(MemoryIo {
        flush_pending: true,
        ..Default::default()
    });
    let mut send = Box::pin(connection.send(address(), b"first"));
    assert!(pending(send.as_mut()));
    drop(send);
    connection.send(address(), b"second").await.unwrap();
    assert_eq!(connection.inner.flushes, 3);
    assert_eq!(
        connection.inner.written,
        [wire(address(), b"first"), wire(address(), b"second")].concat()
    );
}
