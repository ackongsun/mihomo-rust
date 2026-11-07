use super::*;
use shadowsocks::relay::tcprelay::proxy_stream::ProxyServerStream;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

const METHODS: [&str; 3] = ["aes-128-gcm", "aes-256-gcm", "chacha20-ietf-poly1305"];
const WAIT: Duration = Duration::from_secs(10);

fn config(method: &str) -> SsConfig {
    SsConfig::new(
        &Destination::Domain("proxy.invalid".into()),
        8388,
        method,
        "synthetic-password",
    )
    .unwrap()
}

fn target() -> SocketAddr {
    "192.0.2.1:443".parse().unwrap()
}

fn authenticated_packet(config: &SsConfig, plain: &[u8]) -> Vec<u8> {
    let salt_len = config.inner.method().salt_len();
    let mut packet = vec![0; salt_len + plain.len() + 16];
    SsContext::new()
        .inner
        .generate_nonce(config.inner.method(), &mut packet[..salt_len], true);
    let mut cipher = Cipher::new(
        config.inner.method(),
        config.inner.key(),
        &packet[..salt_len],
    );
    packet[salt_len..salt_len + plain.len()].copy_from_slice(plain);
    cipher.encrypt_packet(&mut packet[salt_len..]);
    packet
}

#[test]
fn configuration_is_explicit_and_debug_hides_credentials() {
    for method in METHODS {
        let config = config(method);
        let debug = format!("{config:?}");
        assert!(!debug.contains("synthetic-password"));
        assert!(!debug.contains("proxy.invalid"));
    }
    for method in [
        "none",
        "plain",
        "aes-128-cfb",
        "2022-blake3-aes-128-gcm",
        "unknown",
    ] {
        assert_eq!(
            SsConfig::new(&Destination::Ip(target().ip()), 8388, method, "secret")
                .unwrap_err()
                .kind(),
            io::ErrorKind::Unsupported
        );
    }
    assert!(SsConfig::new(&Destination::Ip(target().ip()), 0, METHODS[0], "secret").is_err());
    for method in METHODS {
        assert_eq!(
            SsConfig::new(&Destination::Ip(target().ip()), 8388, method, "")
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidInput
        );
    }
    assert!(SsConfig::new(
        &Destination::Domain("bad:name".into()),
        8388,
        METHODS[0],
        "secret"
    )
    .is_err());
}

#[test]
fn udp_roundtrip_overlapping_offsets_empty_payload_and_address_families() {
    for method in METHODS {
        let config = config(method);
        for endpoint in [target(), "[2001:db8::1]:53".parse().unwrap()] {
            for payload in [b"".as_slice(), b"payload"] {
                for offset in [0, 3, 100] {
                    let sender = SsContext::new();
                    let receiver = SsContext::new();
                    let mut buffer = vec![0xa5; 65536];
                    let pointer = buffer.as_ptr();
                    let capacity = buffer.capacity();
                    buffer[offset..offset + payload.len()].copy_from_slice(payload);
                    let size = sender
                        .encode_udp(
                            &config,
                            endpoint,
                            &mut buffer,
                            offset,
                            offset + payload.len(),
                        )
                        .unwrap();
                    let (source, range) =
                        receiver.decode_udp(&config, &mut buffer[..size]).unwrap();
                    assert_eq!(source, endpoint);
                    assert_eq!(&buffer[range], payload);
                    assert_eq!(buffer.len(), 65536);
                    assert_eq!(buffer.capacity(), capacity);
                    assert_eq!(buffer.as_ptr(), pointer);
                }
            }
        }
    }
}

#[test]
fn udp_wire_limits_offsets_and_oversize_fail_before_mutation() {
    for method in METHODS {
        let config = config(method);
        let sender = SsContext::new();
        let receiver = SsContext::new();
        let overhead = config.inner.method().salt_len() + 7 + 16;
        let maximum = 65507 - overhead;
        let mut buffer = vec![0x5a; 65536];
        let size = sender
            .encode_udp(&config, target(), &mut buffer, 0, maximum)
            .unwrap();
        assert_eq!(size, 65507);
        let (_, range) = receiver.decode_udp(&config, &mut buffer[..size]).unwrap();
        assert_eq!(range.len(), maximum);
        assert!(buffer[range].iter().all(|byte| *byte == 0x5a));
        for (begin, end) in [
            (0, maximum + 1),
            (100, 99),
            (65536, 65537),
            (usize::MAX, usize::MAX),
        ] {
            buffer.fill(0x5a);
            assert!(sender
                .encode_udp(&config, target(), &mut buffer, begin, end)
                .is_err());
            assert!(buffer.iter().all(|byte| *byte == 0x5a));
        }
        assert!(sender
            .encode_udp(&config, "192.0.2.1:0".parse().unwrap(), &mut buffer, 0, 0)
            .is_err());
        assert!(sender
            .encode_udp(&config, target(), &mut [0; 8], 0, 0)
            .is_err());
    }
}

#[test]
fn udp_authentication_precedes_replay_and_bad_packets_do_not_poison_next_packet() {
    for method in METHODS {
        let config = config(method);
        let receiver = SsContext::new();
        let plain = [1, 192, 0, 2, 1, 1, 187, 42];
        let packet = authenticated_packet(&config, &plain);
        let mut corrupted = packet.clone();
        *corrupted.last_mut().unwrap() ^= 1;
        assert_eq!(
            receiver
                .decode_udp(&config, &mut corrupted)
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidData
        );
        let mut good = packet.clone();
        let (_, range) = receiver.decode_udp(&config, &mut good).unwrap();
        assert_eq!(&good[range], &[42]);
        let mut replay = packet.clone();
        assert!(
            receiver.clone().decode_udp(&config, &mut replay).is_err(),
            "cloned contexts share replay detection"
        );
        let wrong =
            SsConfig::new(&Destination::Ip(target().ip()), 8388, method, "wrong-key").unwrap();
        let mut packet = authenticated_packet(&wrong, &plain);
        assert!(receiver.decode_udp(&config, &mut packet).is_err());
        let mut packet = authenticated_packet(&config, &plain);
        assert!(receiver.decode_udp(&config, &mut packet).is_ok());
    }
}

#[test]
fn udp_authenticated_truncated_domain_port_unknown_address_and_zero_port_are_errors() {
    for method in METHODS {
        let config = config(method);
        let receiver = SsContext::new();
        for plain in [
            vec![],
            vec![3, 1, b'x'],
            vec![3, 1, b'x', 0],
            vec![3, 1, b'x', 0, 53],
            vec![2, 1, 2, 3],
            vec![1, 192, 0, 2, 1, 0, 0],
        ] {
            let mut packet = authenticated_packet(&config, &plain);
            assert_eq!(
                receiver
                    .decode_udp(&config, &mut packet)
                    .unwrap_err()
                    .kind(),
                io::ErrorKind::InvalidData
            );
        }
        for length in 0..config.inner.method().salt_len() + 16 {
            assert!(receiver.decode_udp(&config, &mut vec![0; length]).is_err());
        }
    }
}

/// Force the ecosystem codec through fragmented/coalesced network operations.
struct Fragmented<S>(S);

impl<S: AsyncRead + Unpin> AsyncRead for Fragmented<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        out: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let count = out.remaining().min(7);
        let (result, filled) = {
            let mut piece = ReadBuf::new(out.initialize_unfilled_to(count));
            let result = Pin::new(&mut self.get_mut().0).poll_read(cx, &mut piece);
            (result, piece.filled().len())
        };
        out.advance(filled);
        result
    }
}
impl<S: AsyncWrite + Unpin> AsyncWrite for Fragmented<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().0).poll_write(cx, &buf[..buf.len().min(5)])
    }
    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().0).poll_flush(cx)
    }
    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().0).poll_shutdown(cx)
    }
}

#[tokio::test]
async fn tcp_server_first_large_first_write_fragmentation_backpressure_and_half_close() {
    tokio::time::timeout(WAIT, async {
        for method in METHODS {
            let config = config(method);
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let endpoint = listener.local_addr().unwrap();
            let server_config = config.inner.clone();
            let server = tokio::spawn(async move {
                let (socket, _) = listener.accept().await.unwrap();
                let context = SsContext::new();
                let mut stream = ProxyServerStream::from_stream(
                    context.inner,
                    Fragmented(socket),
                    server_config.method(),
                    server_config.key(),
                );
                assert_eq!(
                    stream.handshake().await.unwrap(),
                    Address::DomainNameAddress("remote.invalid".into(), 443)
                );
                stream.write_all(b"hello first").await.unwrap();
                let mut received = Vec::new();
                (&mut stream)
                    .take(262145)
                    .read_to_end(&mut received)
                    .await
                    .unwrap();
                assert_eq!(received, vec![0x5a; 262144]);
                stream.write_all(b"after half-close").await.unwrap();
                stream.shutdown().await.unwrap();
            });
            let socket = TcpStream::connect(endpoint).await.unwrap();
            let local = socket.local_addr().unwrap();
            let mut stream = SsContext::new()
                .connect(
                    socket,
                    &config,
                    &Destination::Domain("remote.invalid".into()),
                    443,
                )
                .await
                .unwrap();
            assert_eq!(stream.local_addr().unwrap(), local);
            assert_eq!(stream.peer_addr().unwrap(), endpoint);
            let mut greeting = [0; 11];
            stream.read_exact(&mut greeting).await.unwrap();
            assert_eq!(&greeting, b"hello first");
            stream.write_all(&vec![0x5a; 262144]).await.unwrap();
            stream.shutdown().await.unwrap();
            let mut response = Vec::new();
            stream.read_to_end(&mut response).await.unwrap();
            assert_eq!(response, b"after half-close");
            server.await.unwrap();
        }
    })
    .await
    .expect("SS TCP must preserve bounds and half-close");
}

#[tokio::test]
async fn tcp_bad_target_is_rejected_without_writing_and_cancellation_closes_socket() {
    tokio::time::timeout(WAIT, async {
        let config = config(METHODS[0]);
        for destination in [
            Destination::Domain(String::new()),
            Destination::Domain("x".repeat(256)),
            Destination::Domain("bad:name".into()),
        ] {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let socket = TcpStream::connect(listener.local_addr().unwrap())
                .await
                .unwrap();
            let (mut peer, _) = listener.accept().await.unwrap();
            assert!(SsContext::new()
                .connect(socket, &config, &destination, 443)
                .await
                .is_err());
            assert_eq!(peer.read(&mut [0]).await.unwrap(), 0);
        }
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let socket = TcpStream::connect(listener.local_addr().unwrap())
            .await
            .unwrap();
        let (mut peer, _) = listener.accept().await.unwrap();
        let mut stream = SsContext::new()
            .connect(socket, &config, &Destination::Ip(target().ip()), 443)
            .await
            .unwrap();
        let mut header = vec![0; config.inner.method().salt_len() + 18 + 7 + 16];
        peer.read_exact(&mut header).await.unwrap();
        let waiting = tokio::spawn(async move { stream.read(&mut [0]).await });
        tokio::task::yield_now().await;
        waiting.abort();
        assert!(waiting.await.unwrap_err().is_cancelled());
        assert_eq!(peer.read(&mut [0]).await.unwrap(), 0);
    })
    .await
    .expect("cancelled SS reads must release the connection");
}

#[tokio::test]
async fn tcp_stalled_receiver_applies_backpressure_and_resumes_without_loss() {
    tokio::time::timeout(WAIT, async {
        let config = config(METHODS[0]);
        let listener_socket = tokio::net::TcpSocket::new_v4().unwrap();
        listener_socket.set_recv_buffer_size(4096).unwrap();
        listener_socket
            .bind("127.0.0.1:0".parse().unwrap())
            .unwrap();
        let listener = listener_socket.listen(8).unwrap();
        let socket = tokio::net::TcpSocket::new_v4().unwrap();
        socket.set_send_buffer_size(4096).unwrap();
        let socket = socket
            .connect(listener.local_addr().unwrap())
            .await
            .unwrap();
        let (peer, _) = listener.accept().await.unwrap();
        let context = SsContext::new();
        let mut server = ProxyServerStream::from_stream(
            context.inner,
            peer,
            config.inner.method(),
            config.inner.key(),
        );
        let mut stream = SsContext::new()
            .connect(socket, &config, &Destination::Ip(target().ip()), 443)
            .await
            .unwrap();
        assert_eq!(
            server.handshake().await.unwrap(),
            Address::SocketAddress(target())
        );
        let sender = tokio::spawn(async move {
            stream.write_all(&vec![0x6b; 1024 * 1024]).await.unwrap();
            stream.shutdown().await.unwrap();
        });
        tokio::time::sleep(Duration::from_millis(30)).await;
        assert!(
            !sender.is_finished(),
            "bounded socket queues must stop a stalled sender"
        );
        let mut received = Vec::new();
        (&mut server)
            .take(1024 * 1024 + 1)
            .read_to_end(&mut received)
            .await
            .unwrap();
        assert_eq!(received.len(), 1024 * 1024);
        assert!(received.iter().all(|byte| *byte == 0x6b));
        sender.await.unwrap();
    })
    .await
    .expect("SS must resume after socket backpressure");
}

fn tcp_response(config: &SsConfig, payload: &[u8], declared: Option<u16>) -> Vec<u8> {
    let salt_len = config.inner.method().salt_len();
    let mut salt = vec![0; salt_len];
    SsContext::new()
        .inner
        .generate_nonce(config.inner.method(), &mut salt, true);
    let mut cipher = Cipher::new(config.inner.method(), config.inner.key(), &salt);
    let mut length = vec![0; 18];
    length[..2].copy_from_slice(&declared.unwrap_or(payload.len() as u16).to_be_bytes());
    cipher.encrypt_packet(&mut length);
    let mut body = vec![0; payload.len() + 16];
    body[..payload.len()].copy_from_slice(payload);
    cipher.encrypt_packet(&mut body);
    salt.extend_from_slice(&length);
    salt.extend_from_slice(&body);
    salt
}

async fn read_response(
    context: &SsContext,
    config: &SsConfig,
    response: Vec<u8>,
) -> io::Result<Vec<u8>> {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let socket = TcpStream::connect(listener.local_addr().unwrap())
        .await
        .unwrap();
    let (mut peer, _) = listener.accept().await.unwrap();
    let header_size = config.inner.method().salt_len() + 18 + 7 + 16;
    let server = tokio::spawn(async move {
        let mut header = vec![0; header_size];
        peer.read_exact(&mut header).await.unwrap();
        peer.write_all(&response).await.unwrap();
        peer.shutdown().await.unwrap();
    });
    let mut stream = context
        .connect(socket, config, &Destination::Ip(target().ip()), 443)
        .await
        .unwrap();
    let mut body = Vec::new();
    let result = stream.read_to_end(&mut body).await.map(|_| body);
    server.await.unwrap();
    result
}

#[tokio::test]
async fn tcp_invalid_tags_wrong_keys_replay_truncation_and_extended_lengths_fail() {
    tokio::time::timeout(WAIT, async {
        for method in METHODS {
            let config = config(method);
            let context = SsContext::new();
            let response = tcp_response(&config, b"authenticated", None);
            let mut corrupted = response.clone();
            *corrupted.last_mut().unwrap() ^= 1;
            assert!(read_response(&context, &config, corrupted).await.is_err());
            assert_eq!(
                read_response(&context, &config, response.clone())
                    .await
                    .unwrap(),
                b"authenticated"
            );
            assert!(read_response(&context, &config, response).await.is_err());
            let wrong =
                SsConfig::new(&Destination::Ip(target().ip()), 8388, method, "wrong-key").unwrap();
            assert!(
                read_response(&context, &config, tcp_response(&wrong, b"body", None))
                    .await
                    .is_err()
            );
            assert!(read_response(
                &context,
                &config,
                tcp_response(&config, b"body", Some(0x4000))
            )
            .await
            .is_err());
            let mut truncated = tcp_response(&config, b"body", None);
            truncated.pop();
            assert!(read_response(&context, &config, truncated).await.is_err());
        }
    })
    .await
    .expect("bad SS peers must terminate without accepting unauthenticated bytes");
}
