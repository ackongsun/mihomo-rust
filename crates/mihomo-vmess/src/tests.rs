use super::*;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const USER: &str = "b831381d-6324-4d53-ad4f-8cda48b30811";
const METHODS: [&str; 5] = ["auto", "aes-128-gcm", "chacha20-poly1305", "none", "zero"];

#[derive(Default)]
struct GatedIo {
    bytes: Vec<u8>,
    allowance: usize,
    fail_write: bool,
    fail_flush: bool,
    incoming: Vec<u8>,
    read_position: usize,
}

impl AsyncRead for GatedIo {
    fn poll_read(
        mut self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        out: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.read_position == self.incoming.len() {
            return Poll::Pending;
        }
        let count = out
            .remaining()
            .min(self.incoming.len() - self.read_position);
        out.put_slice(&self.incoming[self.read_position..self.read_position + count]);
        self.read_position += count;
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for GatedIo {
    fn poll_write(
        mut self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        if self.fail_write {
            return Poll::Ready(Err(io::ErrorKind::ConnectionReset.into()));
        }
        let count = bytes.len().min(self.allowance).min(3);
        if count == 0 {
            return Poll::Pending;
        }
        self.bytes.extend_from_slice(&bytes[..count]);
        self.allowance -= count;
        Poll::Ready(Ok(count))
    }
    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.fail_flush {
            Poll::Ready(Err(io::ErrorKind::ConnectionReset.into()))
        } else {
            Poll::Ready(Ok(()))
        }
    }
    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

#[tokio::test]
async fn one_small_write_reaches_a_writable_peer_without_explicit_flush() {
    tokio::time::timeout(Duration::from_secs(5), async {
        for method in ["aes-128-gcm", "chacha20-poly1305"] {
            for padding in [false, true] {
                let config = VmessConfig::new(USER, method, 0, padding).unwrap();
                let (socket, mut peer) = tokio::io::duplex(4096);
                let target = Destination::Ip("192.0.2.1".parse().unwrap());
                let (client, (session, _)) = tokio::join!(
                    connect_tcp(socket, &config, &target, 443),
                    server_handshake(&mut peer, &config),
                );
                let mut client = client.unwrap();
                client.write_all(b"one small request").await.unwrap();
                // No client flush, next write or shutdown drives this read.
                let mut prefix = [0; 2];
                peer.read_exact(&mut prefix).await.unwrap();
                let mut receive = body::Direction::new(
                    config.security,
                    session.request_key,
                    session.request_iv,
                    true,
                    padding,
                )
                .unwrap();
                let (length, padding) = receive.decode_length(prefix).unwrap();
                let mut record = vec![0; length];
                peer.read_exact(&mut record).await.unwrap();
                let size = receive.open(&mut record, padding).unwrap();
                assert_eq!(&record[..size], b"one small request");
            }
        }
    })
    .await
    .expect("a writable peer must receive an early small request immediately");
}

#[tokio::test]
async fn pending_writes_do_not_block_reads_and_opportunistic_failures_stay_sticky() {
    let config = VmessConfig::new(USER, "aes-128-gcm", 0, true).unwrap();
    let io = GatedIo {
        allowance: usize::MAX,
        ..Default::default()
    };
    let mut stream = connect_tcp(
        io,
        &config,
        &Destination::Ip("192.0.2.1".parse().unwrap()),
        443,
    )
    .await
    .unwrap();
    stream.inner.allowance = 0;
    stream
        .write_all(b"owned while socket blocked")
        .await
        .unwrap();
    let mut response = header::response_for_test(&stream.session);
    let mut transmitter = body::Direction::new(
        config.security,
        stream.session.response_key,
        stream.session.response_iv,
        true,
        true,
    )
    .unwrap();
    let mut body = Vec::new();
    transmitter.encode(b"readable", &mut body).unwrap();
    response.extend(body);
    stream.inner.incoming = response;
    let mut incoming = [0; 8];
    stream.read_exact(&mut incoming).await.unwrap();
    assert_eq!(&incoming, b"readable");
    stream.inner.allowance = usize::MAX;
    stream.flush().await.unwrap();
    stream.inner.fail_write = true;
    assert_eq!(stream.write(b"new").await.unwrap(), 3);
    assert_eq!(
        stream.flush().await.unwrap_err().kind(),
        io::ErrorKind::ConnectionReset
    );
    assert_eq!(
        stream.write(b"after failure").await.unwrap_err().kind(),
        io::ErrorKind::ConnectionReset
    );
    assert_eq!(
        stream.writer.counter, 2,
        "a failed frame cannot consume another nonce on retry"
    );
}

#[tokio::test]
async fn first_tcp_aead_frame_fits_go_initial_read_then_large_writes_keep_all_bytes_and_nonces() {
    for method in ["aes-128-gcm", "chacha20-poly1305"] {
        for padding in [false, true] {
            let config = VmessConfig::new(USER, method, 0, padding).unwrap();
            let io = GatedIo {
                allowance: usize::MAX,
                ..Default::default()
            };
            let mut stream = connect_tcp(
                io,
                &config,
                &Destination::Ip("192.0.2.1".parse().unwrap()),
                443,
            )
            .await
            .unwrap();
            stream.inner.bytes.clear();
            let mut receive = body::Direction::new(
                config.security,
                stream.session.request_key,
                stream.session.request_iv,
                true,
                padding,
            )
            .unwrap();
            let payload: Vec<_> = (0..70_001).map(|index| (index % 251) as u8).collect();
            let first = stream.write(&payload).await.unwrap();
            assert_eq!(
                first, 4096,
                "Go's initial read must consume a complete first plaintext frame"
            );
            stream.write_all(&payload[first..]).await.unwrap();
            stream.shutdown().await.unwrap();
            let mut wire = stream.inner.bytes.as_slice();
            let mut decoded = Vec::new();
            for expected_size in [4096, 15_000, 15_000, 15_000, 15_000, 5905, 0] {
                let (length, padding) = receive
                    .decode_length(wire[..2].try_into().unwrap())
                    .unwrap();
                let mut record = wire[2..2 + length].to_vec();
                let size = receive.open(&mut record, padding).unwrap();
                assert_eq!(size, expected_size);
                decoded.extend_from_slice(&record[..size]);
                wire = &wire[2 + length..];
            }
            assert_eq!(decoded, payload);
            assert!(wire.is_empty());
            assert_eq!(stream.writer.counter, 7);
        }
    }
}

#[tokio::test]
async fn write_accepts_owned_frames_before_backpressure_and_cancelled_retries_keep_new_buffer_contract(
) {
    use std::future::Future;
    for method in ["aes-128-gcm", "chacha20-poly1305"] {
        for padding in [false, true] {
            let config = VmessConfig::new(USER, method, 0, padding).unwrap();
            let io = GatedIo {
                allowance: usize::MAX,
                ..Default::default()
            };
            let mut stream = connect_tcp(
                io,
                &config,
                &Destination::Ip("192.0.2.1".parse().unwrap()),
                443,
            )
            .await
            .unwrap();
            stream.inner.bytes.clear();
            stream.inner.allowance = 0;
            let mut receive = body::Direction::new(
                config.security,
                stream.session.request_key,
                stream.session.request_iv,
                true,
                padding,
            )
            .unwrap();
            let accepted = std::future::poll_fn(|cx| {
                let Poll::Ready(Ok(length)) =
                    Pin::new(&mut stream).poll_write(cx, b"accepted first")
                else {
                    panic!("an owned encoded frame must be accepted without socket readiness");
                };
                Poll::Ready(length)
            })
            .await;
            assert_eq!(accepted, b"accepted first".len());
            assert!(stream.inner.bytes.is_empty());
            // Start draining that accepted frame, then cancel an unaccepted
            // longer write. Retrying a short buffer must never acknowledge the
            // cancelled buffer or return a count larger than this new buffer.
            stream.inner.allowance = 1;
            let mut cancelled = Box::pin(stream.write(b"cancelled long buffer"));
            std::future::poll_fn(|cx| {
                assert!(cancelled.as_mut().poll(cx).is_pending());
                Poll::Ready(())
            })
            .await;
            drop(cancelled);
            stream.inner.allowance = usize::MAX;
            assert_eq!(stream.write(b"x").await.unwrap(), 1);
            // Shutdown cancellation must retain the pending body and encode EOF
            // once, in order, without reusing a nonce.
            stream.inner.allowance = 1;
            let mut shutdown = Box::pin(stream.shutdown());
            std::future::poll_fn(|cx| {
                assert!(shutdown.as_mut().poll(cx).is_pending());
                Poll::Ready(())
            })
            .await;
            drop(shutdown);
            stream.inner.allowance = usize::MAX;
            stream.shutdown().await.unwrap();
            stream.shutdown().await.unwrap();
            let mut wire = stream.inner.bytes.as_slice();
            for expected in [b"accepted first".as_slice(), b"x", b""] {
                let (length, padding) = receive
                    .decode_length(wire[..2].try_into().unwrap())
                    .unwrap();
                let mut record = wire[2..2 + length].to_vec();
                let plain = receive.open(&mut record, padding).unwrap();
                assert_eq!(&record[..plain], expected);
                wire = &wire[2 + length..];
            }
            assert!(
                wire.is_empty(),
                "cancelled writes and repeated shutdown cannot duplicate records"
            );
            assert_eq!(stream.writer.counter, 3);
        }
    }
}

#[tokio::test]
async fn cancelled_datagram_send_retains_one_packet_and_next_send_flushes_it_before_new_packet() {
    use std::future::Future;
    let config = VmessConfig::new(USER, "aes-128-gcm", 0, true).unwrap();
    let io = GatedIo {
        allowance: usize::MAX,
        ..Default::default()
    };
    let mut channel = connect_udp(io, &config, "192.0.2.1:53".parse().unwrap())
        .await
        .unwrap();
    channel.stream.inner.bytes.clear();
    channel.stream.inner.allowance = 1;
    let mut receive = body::Direction::new(
        config.security,
        channel.stream.session.request_key,
        channel.stream.session.request_iv,
        true,
        true,
    )
    .unwrap();
    let mut first = Box::pin(channel.send_packet(b"first packet"));
    std::future::poll_fn(|cx| {
        assert!(first.as_mut().poll(cx).is_pending());
        Poll::Ready(())
    })
    .await;
    drop(first);
    channel.stream.inner.allowance = usize::MAX;
    channel.send_packet(b"second").await.unwrap();
    let mut wire = channel.stream.inner.bytes.as_slice();
    for expected in [b"first packet".as_slice(), b"second"] {
        let (length, padding) = receive
            .decode_length(wire[..2].try_into().unwrap())
            .unwrap();
        let mut record = wire[2..2 + length].to_vec();
        let size = receive.open(&mut record, padding).unwrap();
        assert_eq!(&record[..size], expected);
        wire = &wire[2 + length..];
    }
    assert!(wire.is_empty());
    channel.stream.inner.fail_flush = true;
    assert!(channel.send_packet(b"cannot flush").await.is_err());
    assert!(channel.send_packet(b"after failure").await.is_err());
}

#[test]
fn config_methods_and_safe_debug() {
    for method in METHODS {
        let config = VmessConfig::new(USER, method, 0, false).unwrap();
        assert!(!format!("{config:?}").contains(USER));
    }
    assert!(VmessConfig::new(USER, "aes-128-cfb", 0, false).is_err());
    assert!(VmessConfig::new(USER, "unknown", 0, false).is_err());
    assert!(VmessConfig::new(USER, "AES-128-GCM", 0, false).is_ok());
    assert!(VmessConfig::new("mapped username", "aes-128-gcm", 0, false).is_ok());
    assert!(VmessConfig::new("", "aes-128-gcm", 0, false).is_err());
    assert!(VmessConfig::new(USER, "aes-128-gcm", 1, false).is_err());
}

#[test]
fn body_mask_padding_authentication_underflow_and_nonce_budget() {
    for method in [Security::Aes, Security::ChaCha, Security::None] {
        for padding in [false, true] {
            let key = [0x31; 16];
            let iv = [0x62; 16];
            let mut tx = body::Direction::new(method, key, iv, true, padding).unwrap();
            let mut rx = body::Direction::new(method, key, iv, true, padding).unwrap();
            let mut frame = Vec::new();
            for data in [b"one".as_slice(), b"second payload", b""] {
                tx.encode(data, &mut frame).unwrap();
                let (length, pad) = rx.decode_length([frame[0], frame[1]]).unwrap();
                assert_eq!(length, frame.len() - 2);
                let count = rx.open(&mut frame[2..], pad).unwrap();
                assert_eq!(&frame[2..2 + count], data);
            }
            if method != Security::None {
                let mut tx = body::Direction::new(method, key, iv, true, padding).unwrap();
                let mut rx = body::Direction::new(method, key, iv, true, padding).unwrap();
                tx.encode(b"", &mut frame).unwrap();
                let (_, pad) = rx.decode_length([frame[0], frame[1]]).unwrap();
                let tag_end = frame.len() - pad;
                frame[tag_end - 1] ^= 1;
                assert!(
                    rx.open(&mut frame[2..], pad).is_err(),
                    "EOF must be authenticated"
                );
                tx.counter = 65535;
                tx.encode(b"last nonce", &mut frame).unwrap();
                assert!(tx.encode(b"nonce reuse", &mut frame).is_err());
                let mut tx = body::Direction::new(method, key, iv, true, padding).unwrap();
                let mut rx = body::Direction::new(method, key, iv, true, padding).unwrap();
                tx.encode(b"payload", &mut frame).unwrap();
                let length = (frame.len() - 2) as u16;
                let encoded = u16::from_be_bytes([frame[0], frame[1]]);
                assert!(
                    rx.decode_length((encoded ^ length).to_be_bytes()).is_err(),
                    "forged zero length must fail before padding subtraction or allocation"
                );
            }
            let mut rx = body::Direction::new(method, key, iv, true, padding).unwrap();
            assert!(rx.open(&mut [0; 1], 63).is_err());
        }
    }
}

#[test]
fn invalid_destinations_fail_without_header_side_effects() {
    for destination in [
        Destination::Domain(String::new()),
        Destination::Domain("x".repeat(256)),
        Destination::Domain("bad:name".into()),
    ] {
        let config = VmessConfig::new(USER, "aes-128-gcm", 0, false).unwrap();
        assert!(header::request(&config, &destination, 443, Command::Tcp).is_err());
    }
}

#[tokio::test]
async fn truncated_frame_is_fatal_and_cancelling_read_releases_owned_transport() {
    tokio::time::timeout(Duration::from_secs(5), async {
        let config = VmessConfig::new(USER, "aes-128-gcm", 0, false).unwrap();
        let peer_config = config.clone();
        let (socket, mut peer) = tokio::io::duplex(97);
        let server = tokio::spawn(async move {
            server_handshake(&mut peer, &peer_config).await;
            peer.write_all(&[1]).await.unwrap();
            peer.shutdown().await.unwrap();
        });
        let mut stream = connect_tcp(
            socket,
            &config,
            &Destination::Ip("192.0.2.1".parse().unwrap()),
            443,
        )
        .await
        .unwrap();
        assert_eq!(
            stream.read(&mut [0]).await.unwrap_err().kind(),
            io::ErrorKind::UnexpectedEof
        );
        assert!(
            stream.read(&mut [0]).await.is_err(),
            "a truncated record must poison subsequent reads"
        );
        server.await.unwrap();

        let peer_config = config.clone();
        let (socket, mut peer) = tokio::io::duplex(97);
        let (ready, observed) = tokio::sync::oneshot::channel();
        let server = tokio::spawn(async move {
            server_handshake(&mut peer, &peer_config).await;
            ready.send(()).unwrap();
            assert_eq!(peer.read(&mut [0]).await.unwrap(), 0);
        });
        let mut stream = connect_tcp(
            socket,
            &config,
            &Destination::Ip("192.0.2.1".parse().unwrap()),
            443,
        )
        .await
        .unwrap();
        let task = tokio::spawn(async move { stream.read(&mut [0]).await });
        observed.await.unwrap();
        task.abort();
        assert!(task.await.unwrap_err().is_cancelled());
        server.await.unwrap();
    })
    .await
    .expect("VMess truncation and cancellation must finish promptly");
}

#[tokio::test]
async fn short_udp_receive_buffer_drops_one_record_and_recovers_next_message() {
    tokio::time::timeout(Duration::from_secs(5), async {
        let config = VmessConfig::new(USER, "aes-128-gcm", 0, true).unwrap();
        let peer_config = config.clone();
        let (socket, mut peer) = tokio::io::duplex(97);
        let server = tokio::spawn(async move {
            let (session, _) = server_handshake(&mut peer, &peer_config).await;
            let mut tx = body::Direction::new(
                Security::Aes,
                session.response_key,
                session.response_iv,
                true,
                true,
            )
            .unwrap();
            let mut frame = Vec::new();
            for message in [b"too long".as_slice(), b"ok"] {
                tx.encode(message, &mut frame).unwrap();
                peer.write_all(&frame).await.unwrap();
            }
        });
        let mut channel = connect_udp(socket, &config, "192.0.2.1:53".parse().unwrap())
            .await
            .unwrap();
        assert!(channel.recv_packet(&mut [0; 1]).await.is_err());
        let mut response = [0; 2];
        assert_eq!(channel.recv_packet(&mut response).await.unwrap(), Some(2));
        assert_eq!(&response, b"ok");
        server.await.unwrap();
    })
    .await
    .expect("a bounded UDP caller buffer must never merge or truncate messages");
}

async fn server_handshake<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    config: &VmessConfig,
) -> (header::Session, Vec<u8>) {
    let mut prefix = [0; 42];
    stream.read_exact(&mut prefix).await.unwrap();
    let auth = &prefix[..16];
    let nonce = &prefix[34..42];
    let key = kdf::kdf(&config.key, &[b"VMess Header AEAD Key_Length", auth, nonce]);
    let iv = kdf::kdf(
        &config.key,
        &[b"VMess Header AEAD Nonce_Length", auth, nonce],
    );
    let mut length = prefix[16..34].to_vec();
    header::open(&key[..16], &iv[..12], auth, &mut length).unwrap();
    let count = u16::from_be_bytes([length[0], length[1]]) as usize;
    assert!(count <= 316);
    let mut plain = vec![0; count + 16];
    stream.read_exact(&mut plain).await.unwrap();
    let key = kdf::kdf(&config.key, &[b"VMess Header AEAD Key", auth, nonce]);
    let iv = kdf::kdf(&config.key, &[b"VMess Header AEAD Nonce", auth, nonce]);
    header::open(&key[..16], &iv[..12], auth, &mut plain).unwrap();
    plain.truncate(count);
    assert_eq!(
        header::fnv(&plain[..count - 4]),
        u32::from_be_bytes(plain[count - 4..].try_into().unwrap())
    );
    let session = header::Session::from_request(
        plain[17..33].try_into().unwrap(),
        plain[1..17].try_into().unwrap(),
        plain[33],
    );
    let mut response = header::response_for_test(&session);
    stream.write_all(&response).await.unwrap();
    response.fill(0);
    (session, plain)
}

#[tokio::test]
async fn tcp_server_first_half_close_and_large_first_write_over_bounded_duplex() {
    tokio::time::timeout(Duration::from_secs(10), async {
        for method in METHODS {
            for padding in [false, true] {
                let config = VmessConfig::new(USER, method, 0, padding).unwrap();
                let peer_config = config.clone();
                let (socket, mut peer) = tokio::io::duplex(97);
                let server = tokio::spawn(async move {
                    let (session, plain) = server_handshake(&mut peer, &peer_config).await;
                    assert_eq!(plain[37], 1);
                    assert_eq!(plain[40], 2);
                    assert_eq!(&plain[42..56], b"remote.invalid");
                    let raw = peer_config.security == Security::None;
                    assert_eq!(
                        plain[34],
                        if raw {
                            0
                        } else {
                            5 | if padding { 8 } else { 0 }
                        }
                    );
                    let mut tx = body::Direction::new(
                        peer_config.security,
                        session.response_key,
                        session.response_iv,
                        !raw,
                        padding && !raw,
                    )
                    .unwrap();
                    let mut rx = body::Direction::new(
                        peer_config.security,
                        session.request_key,
                        session.request_iv,
                        !raw,
                        padding && !raw,
                    )
                    .unwrap();
                    let mut wire = Vec::new();
                    if raw {
                        peer.write_all(b"banner").await.unwrap();
                    } else {
                        tx.encode(b"banner", &mut wire).unwrap();
                        peer.write_all(&wire).await.unwrap();
                    }
                    let mut received = Vec::new();
                    if raw {
                        peer.read_to_end(&mut received).await.unwrap();
                    } else {
                        loop {
                            let mut prefix = [0; 2];
                            peer.read_exact(&mut prefix).await.unwrap();
                            let (length, pad) = rx.decode_length(prefix).unwrap();
                            wire.resize(length, 0);
                            peer.read_exact(&mut wire).await.unwrap();
                            let size = rx.open(&mut wire, pad).unwrap();
                            if size == 0 {
                                break;
                            }
                            received.extend_from_slice(&wire[..size]);
                        }
                    }
                    assert_eq!(received, vec![0x5a; 65536]);
                    if raw {
                        peer.write_all(b"after close").await.unwrap();
                    } else {
                        tx.encode(b"after close", &mut wire).unwrap();
                        peer.write_all(&wire).await.unwrap();
                        tx.encode(b"", &mut wire).unwrap();
                        peer.write_all(&wire).await.unwrap();
                    }
                    peer.shutdown().await.unwrap();
                });
                let mut stream = connect_tcp(
                    socket,
                    &config,
                    &Destination::Domain("remote.invalid".into()),
                    443,
                )
                .await
                .unwrap();
                let mut banner = [0; 6];
                stream.read_exact(&mut banner).await.unwrap();
                assert_eq!(&banner, b"banner");
                stream.write_all(&vec![0x5a; 65536]).await.unwrap();
                stream.shutdown().await.unwrap();
                let mut body = Vec::new();
                stream.read_to_end(&mut body).await.unwrap();
                assert_eq!(body, b"after close");
                server.await.unwrap();
            }
        }
    })
    .await
    .expect("VMess TCP must retain framing under partial writes and backpressure");
}

#[tokio::test]
async fn udp_preserves_datagrams_and_rejects_empty_or_oversized_payloads() {
    tokio::time::timeout(Duration::from_secs(10), async {
        for method in METHODS {
            let config = VmessConfig::new(USER, method, 0, true).unwrap();
            let peer_config = config.clone();
            let (socket, mut peer) = tokio::io::duplex(131);
            let server = tokio::spawn(async move {
                let (session, plain) = server_handshake(&mut peer, &peer_config).await;
                assert_eq!(plain[37], 2);
                assert_eq!(&plain[40..45], &[1, 192, 0, 2, 1]);
                let masked = peer_config.security != Security::None;
                let mut rx = body::Direction::new(
                    peer_config.security,
                    session.request_key,
                    session.request_iv,
                    masked,
                    masked,
                )
                .unwrap();
                let mut tx = body::Direction::new(
                    peer_config.security,
                    session.response_key,
                    session.response_iv,
                    masked,
                    masked,
                )
                .unwrap();
                let sizes: &[usize] = if peer_config.security == Security::None {
                    &[1, 65535 - 16 - 63]
                } else {
                    &[0, 1, 65535 - 16 - 63]
                };
                for &expected in sizes {
                    let mut prefix = [0; 2];
                    peer.read_exact(&mut prefix).await.unwrap();
                    let (length, pad) = rx.decode_length(prefix).unwrap();
                    let mut wire = vec![0; length];
                    peer.read_exact(&mut wire).await.unwrap();
                    let size = rx.open(&mut wire, pad).unwrap();
                    assert_eq!(size, expected);
                    assert!(wire[..size].iter().all(|byte| *byte == 0x71));
                    let payload = wire[..size].to_vec();
                    tx.encode(&payload, &mut wire).unwrap();
                    peer.write_all(&wire).await.unwrap();
                }
            });
            let mut channel = connect_udp(socket, &config, "192.0.2.1:53".parse().unwrap())
                .await
                .unwrap();
            if config.security == Security::None {
                assert!(channel.send_packet(b"").await.is_err());
            }
            assert!(channel.send_packet(&vec![0; 65536]).await.is_err());
            let sizes: &[usize] = if config.security == Security::None {
                &[1, 65535 - 16 - 63]
            } else {
                &[0, 1, 65535 - 16 - 63]
            };
            for &length in sizes {
                let payload = vec![0x71; length];
                channel.send_packet(&payload).await.unwrap();
                let mut response = vec![0; 65536];
                let size = channel.recv_packet(&mut response).await.unwrap().unwrap();
                assert_eq!(&response[..size], payload);
            }
            server.await.unwrap();
            assert_eq!(channel.recv_packet(&mut [0; 1]).await.unwrap(), None);
        }
    })
    .await
    .expect("VMess UDP must retain full packet boundaries");
}
