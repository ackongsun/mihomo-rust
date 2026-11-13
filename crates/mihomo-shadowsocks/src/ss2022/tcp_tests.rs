use super::*;
use base64::Engine as _;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

fn keys(method: &str, length: usize) -> Arc<Keys> {
    let password = base64::engine::general_purpose::STANDARD.encode(vec![0x41; length]);
    Arc::new(Keys::parse(method, &password).unwrap().unwrap())
}

fn response(keys: &Keys, request_salt: &[u8], timestamp: u64, payload: &[u8]) -> Vec<u8> {
    let salt = vec![0x23; keys.method.salt_len()];
    let mut cipher = TcpCipher::new(keys.method, keys.user_key(), &salt);
    let mut packet = salt;
    let mut header = Vec::new();
    header.push(1);
    header.extend_from_slice(&timestamp.to_be_bytes());
    header.extend_from_slice(request_salt);
    header.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    header.resize(header.len() + 16, 0);
    cipher.encrypt_packet(&mut header);
    packet.extend_from_slice(&header);
    let mut body = payload.to_vec();
    body.resize(body.len() + 16, 0);
    cipher.encrypt_packet(&mut body);
    packet.extend_from_slice(&body);
    packet
}

#[tokio::test]
async fn all_methods_server_first_and_fragmented_response() {
    for (method, len) in [
        ("2022-blake3-aes-128-gcm", 16),
        ("2022-blake3-aes-256-gcm", 32),
        ("2022-blake3-chacha20-poly1305", 32),
    ] {
        let keys = keys(method, len);
        let (client, mut server) = tokio::io::duplex(17);
        let server_keys = keys.clone();
        let peer = tokio::spawn(async move {
            let mut salt = vec![0; len];
            server.read_exact(&mut salt).await.unwrap();
            let mut cipher = TcpCipher::new(server_keys.method, server_keys.user_key(), &salt);
            let mut header = [0; 27];
            server.read_exact(&mut header).await.unwrap();
            assert!(cipher.decrypt_packet(&mut header));
            assert_eq!(header[0], 0);
            let length = u16::from_be_bytes(header[9..11].try_into().unwrap()) as usize;
            let mut body = vec![0; length + 16];
            server.read_exact(&mut body).await.unwrap();
            assert!(cipher.decrypt_packet(&mut body));
            assert_eq!(&body[..7], &[1, 192, 0, 2, 1, 0, 80]);
            let padding = u16::from_be_bytes(body[7..9].try_into().unwrap()) as usize;
            assert!((1..=900).contains(&padding));
            assert_eq!(length, 9 + padding);
            for byte in response(&server_keys, &salt, now().unwrap(), b"hello") {
                server.write_all(&[byte]).await.unwrap();
                tokio::task::yield_now().await;
            }
            let mut encrypted_len = [0; 18];
            server.read_exact(&mut encrypted_len).await.unwrap();
            assert!(cipher.decrypt_packet(&mut encrypted_len));
            let n = u16::from_be_bytes(encrypted_len[..2].try_into().unwrap()) as usize;
            let mut data = vec![0; n + 16];
            server.read_exact(&mut data).await.unwrap();
            assert!(cipher.decrypt_packet(&mut data));
            assert_eq!(&data[..n], b"reply");
            assert_eq!(server.read(&mut [0; 1]).await.unwrap(), 0);
        });
        let mut stream = Stream::connect(
            client,
            keys,
            &Address::SocketAddress("192.0.2.1:80".parse().unwrap()),
        )
        .await
        .unwrap();
        let mut greeting = [0; 5];
        stream.read_exact(&mut greeting).await.unwrap();
        assert_eq!(&greeting, b"hello");
        stream.write_all(b"reply").await.unwrap();
        stream.shutdown().await.unwrap();
        assert_eq!(stream.read(&mut [0; 1]).await.unwrap(), 0);
        peer.await.unwrap();
    }
}

#[tokio::test]
async fn response_binding_timestamp_and_truncation_fail_closed() {
    let keys = keys("2022-blake3-aes-128-gcm", 16);
    for case in 0..6 {
        let (client, mut peer) = tokio::io::duplex(4096);
        let mut stream = Stream::connect(
            client,
            keys.clone(),
            &Address::SocketAddress("192.0.2.1:80".parse().unwrap()),
        )
        .await
        .unwrap();
        let mut request = vec![0; stream.request_salt.len() + 27];
        peer.read_exact(&mut request).await.unwrap();
        let request_salt = if case == 0 {
            vec![0x99; 16]
        } else {
            stream.request_salt.clone()
        };
        let timestamp = if case == 1 {
            now().unwrap() - 31
        } else if case == 5 {
            now().unwrap() + 31
        } else {
            now().unwrap()
        };
        let mut packet = response(&keys, &request_salt, timestamp, b"payload");
        if case == 2 {
            packet.pop();
        }
        if case == 3 {
            packet[16] ^= 1;
        }
        if case == 4 {
            packet.truncate(7);
        }
        peer.write_all(&packet).await.unwrap();
        drop(peer);
        assert!(stream.read_to_end(&mut Vec::new()).await.is_err());
        assert!(stream.read(&mut [0; 1]).await.is_err());
    }
}

#[tokio::test]
async fn maximum_authenticated_frame_and_clean_boundary_eof() {
    let keys = keys("2022-blake3-aes-256-gcm", 32);
    let (client, mut peer) = tokio::io::duplex(131072);
    let mut stream = Stream::connect(
        client,
        keys.clone(),
        &Address::SocketAddress("[2001:db8::1]:80".parse().unwrap()),
    )
    .await
    .unwrap();
    let packet = response(
        &keys,
        &stream.request_salt,
        now().unwrap(),
        &vec![0x5a; 65535],
    );
    peer.write_all(&packet).await.unwrap();
    drop(peer);
    let mut plain = Vec::new();
    stream.read_to_end(&mut plain).await.unwrap();
    assert_eq!(plain, vec![0x5a; 65535]);
    assert!(stream.read_buffer.capacity() <= 65551);
}

#[tokio::test]
async fn aes_identity_chain_header_matches_the_next_key_hash() {
    use aes::cipher::BlockDecrypt;
    for (method, len) in [
        ("2022-blake3-aes-128-gcm", 16),
        ("2022-blake3-aes-256-gcm", 32),
    ] {
        let password = (1..=8)
            .map(|byte| base64::engine::general_purpose::STANDARD.encode(vec![byte; len]))
            .collect::<Vec<_>>()
            .join(":");
        let keys = Arc::new(Keys::parse(method, &password).unwrap().unwrap());
        let (client, mut peer) = tokio::io::duplex(4096);
        let stream = Stream::connect(
            client,
            keys.clone(),
            &Address::SocketAddress("192.0.2.1:80".parse().unwrap()),
        )
        .await
        .unwrap();
        let mut salt = vec![0; len];
        peer.read_exact(&mut salt).await.unwrap();
        assert_eq!(salt, stream.request_salt);
        for pair in keys.keys.windows(2) {
            let mut encrypted = [0; 16];
            peer.read_exact(&mut encrypted).await.unwrap();
            let mut material = pair[0].clone();
            material.extend_from_slice(&salt);
            let subkey = blake3::derive_key("shadowsocks 2022 identity subkey", &material);
            let block = aes::Block::from_mut_slice(&mut encrypted);
            if len == 16 {
                aes::Aes128::new_from_slice(&subkey[..16])
                    .unwrap()
                    .decrypt_block(block);
            } else {
                aes::Aes256::new_from_slice(&subkey)
                    .unwrap()
                    .decrypt_block(block);
            }
            assert_eq!(encrypted, blake3::hash(&pair[1]).as_bytes()[..16]);
        }
        let mut fixed = [0; 27];
        peer.read_exact(&mut fixed).await.unwrap();
        let mut cipher = TcpCipher::new(keys.method, keys.user_key(), &salt);
        assert!(cipher.decrypt_packet(&mut fixed));
    }
}

#[tokio::test]
async fn upstream_server_codec_large_records_and_half_close() {
    use shadowsocks::relay::tcprelay::proxy_stream::ProxyServerStream;
    use shadowsocks::{config::ServerType, context::Context as CryptoContext};
    tokio::time::timeout(std::time::Duration::from_secs(10), async {
        for (method, len) in [
            ("2022-blake3-aes-128-gcm", 16),
            ("2022-blake3-aes-256-gcm", 32),
            ("2022-blake3-chacha20-poly1305", 32),
        ] {
            let keys = keys(method, len);
            let (client, server) = tokio::io::duplex(4096);
            let remote_keys = keys.clone();
            let peer = tokio::spawn(async move {
                let mut stream = ProxyServerStream::from_stream(
                    Arc::new(CryptoContext::new(ServerType::Server)),
                    server,
                    remote_keys.method,
                    remote_keys.user_key(),
                );
                assert_eq!(
                    stream.handshake().await.unwrap(),
                    Address::DomainNameAddress("synthetic.invalid".into(), 443)
                );
                stream.write_all(b"greeting").await.unwrap();
                let mut payload = Vec::new();
                stream.read_to_end(&mut payload).await.unwrap();
                assert_eq!(payload, vec![0x55; 131071]);
                stream.write_all(&vec![0x77; 131071]).await.unwrap();
                stream.shutdown().await.unwrap();
            });
            let mut stream = Stream::connect(
                client,
                keys,
                &Address::DomainNameAddress("synthetic.invalid".into(), 443),
            )
            .await
            .unwrap();
            let mut greeting = [0; 8];
            stream.read_exact(&mut greeting).await.unwrap();
            assert_eq!(&greeting, b"greeting");
            stream.write_all(&vec![0x55; 131071]).await.unwrap();
            stream.shutdown().await.unwrap();
            let mut response = Vec::new();
            stream.read_to_end(&mut response).await.unwrap();
            assert_eq!(response, vec![0x77; 131071]);
            assert!(stream.write_buffer.capacity() <= 65569);
            assert!(stream.read_buffer.capacity() <= 65551);
            peer.await.unwrap();
        }
    })
    .await
    .expect("bounded SS2022 exchange must finish");
}

#[tokio::test]
async fn every_truncated_response_prefix_is_rejected() {
    let keys = keys("2022-blake3-aes-128-gcm", 16);
    for cut in 1..(16 + 43 + 7 + 16) {
        let (client, mut peer) = tokio::io::duplex(4096);
        let mut stream = Stream::connect(
            client,
            keys.clone(),
            &Address::SocketAddress("192.0.2.1:80".parse().unwrap()),
        )
        .await
        .unwrap();
        let mut packet = response(&keys, &stream.request_salt, now().unwrap(), b"payload");
        packet.truncate(cut);
        peer.write_all(&packet).await.unwrap();
        drop(peer);
        assert!(
            stream.read_to_end(&mut Vec::new()).await.is_err(),
            "cut {cut}"
        );
    }
}

#[tokio::test]
async fn cancellation_preserves_partial_read_and_buffered_write_suffix() {
    let keys = keys("2022-blake3-aes-128-gcm", 16);
    let (client, mut peer) = tokio::io::duplex(4096);
    let mut stream = Stream::connect(
        client,
        keys.clone(),
        &Address::SocketAddress("192.0.2.1:80".parse().unwrap()),
    )
    .await
    .unwrap();
    let packet = response(&keys, &stream.request_salt, now().unwrap(), b"payload");
    peer.write_all(&packet[..5]).await.unwrap();
    assert!(tokio::time::timeout(
        std::time::Duration::from_millis(1),
        stream.read(&mut [0; 7])
    )
    .await
    .is_err());
    peer.write_all(&packet[5..]).await.unwrap();
    let mut output = [0; 7];
    stream.read_exact(&mut output).await.unwrap();
    assert_eq!(&output, b"payload");
    assert_eq!(stream.write(&vec![0x5a; 65535]).await.unwrap(), 65535);
    assert!(
        tokio::time::timeout(std::time::Duration::from_millis(1), stream.flush())
            .await
            .is_err()
    );
    let pending = stream.write_buffer.len() - stream.write_position;
    assert!(pending > 0);
    let drain = tokio::spawn(async move {
        let mut result = Vec::new();
        peer.read_to_end(&mut result).await.unwrap();
        result
    });
    stream.shutdown().await.unwrap();
    let wire = drain.await.unwrap();
    assert!(wire.len() >= 65569);
    assert!(stream.write_buffer.is_empty());
}

#[tokio::test]
async fn aes_record_matches_independent_go_wire_vectors() {
    // Carried from mihomo-cpp's independently emitted sing-shadowsocks
    // v0.2.13 vectors. Native fixed-revision mihomo interop is a separate gate.
    for (method, len, request_hex, record_hex) in [
        (
            "2022-blake3-aes-128-gcm",
            16,
            concat!(
                "202122232425262728292a2b2c2d2e2fced439ccd5cb580032975078e09a9daddecc11f",
                "08bea1a121d966c1fa292e86be3e78a79e18517f8f76f204190c85cb7d0b3b831c7875",
                "b"
            ),
            concat!(
                "bd2d8d1bdf58ebc0ce5d5364f34e1e99941c0b4933bb9ad2ee6739f9586f4f131f0c9d5",
                "8b7a1d4"
            ),
        ),
        (
            "2022-blake3-aes-256-gcm",
            32,
            concat!(
                "202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3faa4efbd",
                "2198e0f750c8276530651e18895f747aafea4030b69ada2eb72d0ac0fea29cca0841ae4",
                "1d5929b1f3296e4d470d124baaef50c8"
            ),
            concat!(
                "1e830a086555683257980dbbed6a135fd3d4f5f61eed0e511f31a41dac4b3a73b9e4a56",
                "19900a6"
            ),
        ),
    ] {
        let unhex = |text: &str| {
            text.as_bytes()
                .as_chunks::<2>()
                .0
                .iter()
                .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
                .collect::<Vec<_>>()
        };
        let password =
            base64::engine::general_purpose::STANDARD.encode((0..len as u8).collect::<Vec<_>>());
        let keys = Arc::new(Keys::parse(method, &password).unwrap().unwrap());
        let request = unhex(request_hex);
        let salt = request[..len].to_vec();
        let mut writer = TcpCipher::new(keys.method, keys.user_key(), &salt);
        let mut header = request[len..len + 27].to_vec();
        assert!(writer.decrypt_packet(&mut header));
        let mut body = request[len + 27..].to_vec();
        assert!(writer.decrypt_packet(&mut body));
        assert_eq!(&body[..12], &[1, 127, 0, 0, 1, 1, 187, 0, 3, 1, 2, 3]);
        let (client, mut peer) = tokio::io::duplex(4096);
        let mut stream = Stream {
            stream: client,
            keys,
            request_salt: salt,
            reader: None,
            writer,
            phase: ReadPhase::Header,
            read_buffer: Vec::new(),
            read_filled: 0,
            write_buffer: Vec::new(),
            write_position: 0,
            write_failed: false,
            write_waiter: None,
        };
        stream.write_all(b"hello").await.unwrap();
        stream.shutdown().await.unwrap();
        let mut wire = Vec::new();
        peer.read_to_end(&mut wire).await.unwrap();
        assert_eq!(wire, unhex(record_hex));
    }
}

#[tokio::test]
async fn pending_upload_does_not_block_reading_a_backpressured_response() {
    tokio::time::timeout(std::time::Duration::from_secs(10), async {
        let keys = keys("2022-blake3-aes-128-gcm", 16);
        let (client, mut peer) = tokio::io::duplex(17);
        let remote_keys = keys.clone();
        let server = tokio::spawn(async move {
            let mut salt = [0; 16];
            peer.read_exact(&mut salt).await.unwrap();
            let mut cipher = TcpCipher::new(remote_keys.method, remote_keys.user_key(), &salt);
            let mut header = [0; 27];
            peer.read_exact(&mut header).await.unwrap();
            assert!(cipher.decrypt_packet(&mut header));
            let length = u16::from_be_bytes(header[9..11].try_into().unwrap()) as usize;
            let mut body = vec![0; length + TAG];
            peer.read_exact(&mut body).await.unwrap();
            assert!(cipher.decrypt_packet(&mut body));
            // The server must finish writing before it starts reading upload.
            peer.write_all(&response(
                &remote_keys,
                &salt,
                now().unwrap(),
                &vec![0x6b; 65535],
            ))
            .await
            .unwrap();
            let mut length = [0; 18];
            peer.read_exact(&mut length).await.unwrap();
            assert!(cipher.decrypt_packet(&mut length));
            assert_eq!(u16::from_be_bytes(length[..2].try_into().unwrap()), 65535);
            let mut upload = vec![0; 65535 + TAG];
            peer.read_exact(&mut upload).await.unwrap();
            assert!(cipher.decrypt_packet(&mut upload));
            assert_eq!(&upload[..65535], vec![0x5a; 65535]);
            assert_eq!(peer.read(&mut [0; 1]).await.unwrap(), 0);
        });
        let mut stream = Stream::connect(
            client,
            keys,
            &Address::SocketAddress("192.0.2.1:80".parse().unwrap()),
        )
        .await
        .unwrap();
        stream.write_all(&vec![0x5a; 65535]).await.unwrap();
        assert!(stream.write_position < stream.write_buffer.len());
        let mut output = vec![0; 65535];
        stream.read_exact(&mut output).await.unwrap();
        assert_eq!(output, vec![0x6b; 65535]);
        stream.shutdown().await.unwrap();
        server.await.unwrap();
    })
    .await
    .expect("full duplex must progress with bounded 17-byte transport buffers");
}

#[tokio::test]
async fn invalid_response_poisons_writes_without_emitting_more_data() {
    let keys = keys("2022-blake3-aes-128-gcm", 16);
    for case in 0..4 {
        let (client, mut peer) = tokio::io::duplex(4096);
        let mut stream = Stream::connect(
            client,
            keys.clone(),
            &Address::SocketAddress("192.0.2.1:80".parse().unwrap()),
        )
        .await
        .unwrap();
        let mut salt = [0; 16];
        peer.read_exact(&mut salt).await.unwrap();
        let mut cipher = TcpCipher::new(keys.method, keys.user_key(), &salt);
        let mut header = [0; 27];
        peer.read_exact(&mut header).await.unwrap();
        assert!(cipher.decrypt_packet(&mut header));
        let length = u16::from_be_bytes(header[9..11].try_into().unwrap()) as usize;
        peer.read_exact(&mut vec![0; length + TAG]).await.unwrap();
        let request_salt = if case == 1 { [0x99; 16] } else { salt };
        let timestamp = if case == 2 {
            now().unwrap() - 31
        } else {
            now().unwrap()
        };
        let mut packet = response(&keys, &request_salt, timestamp, b"payload");
        if case == 0 {
            packet[16] ^= 1;
        }
        if case == 3 {
            packet.pop();
        }
        peer.write_all(&packet).await.unwrap();
        if case == 3 {
            peer.shutdown().await.unwrap();
        }
        assert!(stream.read(&mut [0; 7]).await.is_err());
        assert!(stream.write(b"must not be emitted").await.is_err());
        assert!(
            tokio::time::timeout(std::time::Duration::from_millis(1), peer.read(&mut [0; 1]))
                .await
                .is_err()
        );
    }
}

#[derive(Default)]
struct WakeCount(std::sync::atomic::AtomicUsize);

impl std::task::Wake for WakeCount {
    fn wake(self: Arc<Self>) {
        self.wake_by_ref();
    }

    fn wake_by_ref(self: &Arc<Self>) {
        self.0.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    }
}

impl WakeCount {
    fn count(&self) -> usize {
        self.0.load(std::sync::atomic::Ordering::SeqCst)
    }
}

async fn stream_with_pending_upload() -> (Stream<tokio::io::DuplexStream>, tokio::io::DuplexStream)
{
    let keys = keys("2022-blake3-aes-128-gcm", 16);
    let (client, mut peer) = tokio::io::duplex(4096);
    let mut stream = Stream::connect(
        client,
        keys,
        &Address::SocketAddress("192.0.2.1:80".parse().unwrap()),
    )
    .await
    .unwrap();
    assert!(peer.read(&mut [0; 4096]).await.unwrap() > 0);
    assert_eq!(stream.write(&[0x5a; 4096]).await.unwrap(), 4096);
    assert_eq!(stream.write_position, 4096);
    assert_eq!(stream.write_buffer.len(), 4096 + 2 + 2 * TAG);
    (stream, peer)
}

#[tokio::test]
async fn reader_drain_wakes_a_writer_waiting_with_a_different_waker() {
    let (mut stream, mut peer) = stream_with_pending_upload().await;
    let writer = Arc::new(WakeCount::default());
    let reader = Arc::new(WakeCount::default());
    let writer_waker = std::task::Waker::from(writer.clone());
    let reader_waker = std::task::Waker::from(reader.clone());
    let mut writer_cx = Context::from_waker(&writer_waker);
    let mut reader_cx = Context::from_waker(&reader_waker);
    assert!(Pin::new(&mut stream)
        .poll_flush(&mut writer_cx)
        .is_pending());
    let mut byte = [0];
    assert!(Pin::new(&mut stream)
        .poll_read(&mut reader_cx, &mut ReadBuf::new(&mut byte))
        .is_pending());
    // The reader has replaced the transport's single pending write waker.
    peer.read_exact(&mut [0; 4096]).await.unwrap();
    assert_eq!(writer.count(), 0);
    assert!(reader.count() > 0);
    assert!(Pin::new(&mut stream)
        .poll_read(&mut reader_cx, &mut ReadBuf::new(&mut byte))
        .is_pending());
    assert!(stream.write_buffer.is_empty());
    assert!(
        writer.count() > 0,
        "reader drain must wake the waiting writer"
    );
    assert!(matches!(
        Pin::new(&mut stream).poll_flush(&mut writer_cx),
        Poll::Ready(Ok(()))
    ));
    stream.shutdown().await.unwrap();
    let mut suffix = Vec::new();
    peer.read_to_end(&mut suffix).await.unwrap();
    assert_eq!(suffix.len(), 2 + 2 * TAG);
}

#[tokio::test]
async fn reader_failure_wakes_a_writer_waiting_with_a_different_waker() {
    for truncated in [false, true] {
        let (mut stream, mut peer) = stream_with_pending_upload().await;
        let writer = Arc::new(WakeCount::default());
        let writer_waker = std::task::Waker::from(writer.clone());
        let mut writer_cx = Context::from_waker(&writer_waker);
        assert!(Pin::new(&mut stream)
            .poll_flush(&mut writer_cx)
            .is_pending());
        if truncated {
            peer.write_all(&[0x23]).await.unwrap();
            peer.shutdown().await.unwrap();
        } else {
            let mut packet = response(
                &stream.keys,
                &stream.request_salt,
                now().unwrap(),
                b"payload",
            );
            packet[16] ^= 1;
            peer.write_all(&packet).await.unwrap();
        }
        assert_eq!(writer.count(), 0);
        let reader = Arc::new(WakeCount::default());
        let reader_waker = std::task::Waker::from(reader);
        let mut reader_cx = Context::from_waker(&reader_waker);
        let mut byte = [0];
        assert!(matches!(
            Pin::new(&mut stream).poll_read(&mut reader_cx, &mut ReadBuf::new(&mut byte)),
            Poll::Ready(Err(_))
        ));
        assert!(
            writer.count() > 0,
            "reader failure must wake the waiting writer"
        );
        assert!(matches!(
            Pin::new(&mut stream).poll_flush(&mut writer_cx),
            Poll::Ready(Err(_))
        ));
        assert!(stream.write(b"must not be emitted").await.is_err());
        assert_eq!(stream.write_position, 4096);
    }
}
