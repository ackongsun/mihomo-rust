use super::*;
use crate::xudp::{encode_xudp, parse_xudp, XudpEncode, XudpHost, XudpStatus, MAX_XUDP_FRAME};
use crate::{connect_mux, connect_vision_mux, VisionTransport, VlessConfig};
use mihomo_common::Destination;
use mihomo_protocol::Parse;
use std::future::Future;
use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream};

const UUID: &str = "01010101-0101-0101-0101-010101010101";

fn address(last: u8) -> SocketAddr {
    SocketAddr::from(([127, 0, 0, last], 5300 + u16::from(last)))
}

fn wire(
    status: XudpStatus,
    session: u16,
    source: Option<SocketAddr>,
    error: bool,
    payload: Option<&[u8]>,
) -> Vec<u8> {
    let destination = source.map(|source| Destination::Ip(source.ip()));
    let target = destination
        .as_ref()
        .zip(source)
        .map(|(host, source)| (host, source.port()));
    let mut bytes = vec![0; MAX_XUDP_FRAME];
    let length = encode_xudp(
        &XudpEncode {
            session,
            status,
            error,
            target,
            global_id: None,
            payload,
        },
        &mut bytes,
    )
    .unwrap();
    bytes.truncate(length);
    bytes
}

async fn read_frame(server: &mut DuplexStream) -> Vec<u8> {
    let header_length = server.read_u16().await.unwrap();
    let mut frame = header_length.to_be_bytes().to_vec();
    frame.resize(2 + usize::from(header_length), 0);
    server.read_exact(&mut frame[2..]).await.unwrap();
    if frame[5] & 1 != 0 {
        let payload_length = server.read_u16().await.unwrap();
        frame.extend_from_slice(&payload_length.to_be_bytes());
        let offset = frame.len();
        frame.resize(offset + usize::from(payload_length), 0);
        server.read_exact(&mut frame[offset..]).await.unwrap();
    }
    frame
}

async fn plain(
    capacity: usize,
) -> (
    VlessDatagram<crate::VlessStream<DuplexStream>>,
    DuplexStream,
) {
    let (client, mut server) = tokio::io::duplex(capacity);
    let connector = tokio::spawn(async move {
        connect_mux(client, &VlessConfig::new(UUID, "").unwrap())
            .await
            .unwrap()
    });
    let mut request = [0; 19];
    server.read_exact(&mut request).await.unwrap();
    assert_eq!(
        &request[..18],
        &[0, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 0]
    );
    assert_eq!(request[18], 3);
    (connector.await.unwrap(), server)
}

#[tokio::test]
async fn mux_request_is_immediate_without_target_or_server_response_and_rejects_wrong_flow() {
    let (_connection, _server) = plain(128).await;
    let (client, mut server) = tokio::io::duplex(4096);
    let config = VlessConfig::new(UUID, "xtls-rprx-vision").unwrap();
    assert!(connect_mux(client, &config).await.is_err());
    assert_eq!(server.read(&mut [0]).await.unwrap(), 0);
}

#[tokio::test]
async fn send_uses_new_then_keep_and_preserves_targets_large_and_empty_datagrams() {
    let (mut connection, mut server) = plain(MAX_XUDP_FRAME).await;
    let large = vec![42; 9000];
    for (index, (target, payload)) in [
        (address(1), b"".as_slice()),
        ("[::1]:5353".parse().unwrap(), b"IPv6".as_slice()),
        (address(2), large.as_slice()),
    ]
    .into_iter()
    .enumerate()
    {
        connection.send(target, payload).await.unwrap();
        let bytes = read_frame(&mut server).await;
        let Parse::Ready((frame, consumed)) = parse_xudp(&bytes) else {
            panic!("outgoing mux frame")
        };
        assert_eq!(consumed, bytes.len());
        assert_eq!(frame.session, 0);
        assert_eq!(
            frame.status,
            if index == 0 {
                XudpStatus::New
            } else {
                XudpStatus::Keep
            }
        );
        assert_eq!(frame.payload, Some(payload));
        let target_wire = frame.target.unwrap();
        assert_eq!(target_wire.host, XudpHost::Ip(target.ip()));
        assert_eq!(target_wire.port, target.port());
    }
}

#[tokio::test]
async fn recv_preserves_explicit_sources_empty_datagrams_and_orderly_eof() {
    let (mut connection, mut server) = plain(MAX_XUDP_FRAME).await;
    let source6: SocketAddr = "[::1]:5353".parse().unwrap();
    server.write_all(&[0, 0]).await.unwrap();
    let large = vec![61; 9000];
    for (source, payload) in [(address(1), b"".as_slice()), (source6, large.as_slice())] {
        server
            .write_all(&wire(
                XudpStatus::Keep,
                0,
                Some(source),
                false,
                Some(payload),
            ))
            .await
            .unwrap();
        let mut output = vec![0; 10000];
        let (length, received_source) = connection.recv(&mut output).await.unwrap().unwrap();
        assert_eq!(received_source, source);
        assert_eq!(&output[..length], payload);
    }
    drop(server);
    assert_eq!(connection.recv(&mut []).await.unwrap(), None);
    assert_eq!(connection.recv(&mut []).await.unwrap(), None);
}

#[tokio::test]
async fn omitted_response_source_uses_first_target_and_not_the_latest_target() {
    let (mut connection, mut server) = plain(4096).await;
    connection.send(address(1), b"first").await.unwrap();
    read_frame(&mut server).await;
    connection.send(address(2), b"second").await.unwrap();
    read_frame(&mut server).await;
    server.write_all(&[0, 0]).await.unwrap();
    server
        .write_all(&wire(
            XudpStatus::Keep,
            0,
            Some(address(2)),
            false,
            Some(b"explicit second"),
        ))
        .await
        .unwrap();
    let mut output = [0; 32];
    assert_eq!(
        connection.recv(&mut output).await.unwrap(),
        Some((15, address(2)))
    );
    server
        .write_all(&wire(XudpStatus::Keep, 0, None, false, Some(b"answer")))
        .await
        .unwrap();
    assert_eq!(
        connection.recv(&mut output).await.unwrap(),
        Some((6, address(1)))
    );
    assert_eq!(&output[..6], b"answer");
}

#[tokio::test]
async fn cancelling_each_partial_receive_preserves_frame_progress_and_coalesced_following_packet() {
    let first = wire(XudpStatus::Keep, 0, Some(address(1)), false, Some(b"first"));
    let second = wire(
        XudpStatus::Keep,
        0,
        Some(address(2)),
        false,
        Some(b"second"),
    );
    for split in 0..first.len() {
        let (mut connection, mut server) = plain(4096).await;
        server.write_all(&[0, 0]).await.unwrap();
        server.write_all(&first[..split]).await.unwrap();
        let mut output = [0; 32];
        let mut receive = Box::pin(connection.recv(&mut output));
        std::future::poll_fn(|cx| {
            assert!(receive.as_mut().poll(cx).is_pending());
            Poll::Ready(())
        })
        .await;
        drop(receive);
        server.write_all(&first[split..]).await.unwrap();
        server.write_all(&second).await.unwrap();
        assert_eq!(
            connection.recv(&mut output).await.unwrap(),
            Some((5, address(1)))
        );
        assert_eq!(&output[..5], b"first");
        assert_eq!(
            connection.recv(&mut output).await.unwrap(),
            Some((6, address(2)))
        );
        assert_eq!(&output[..6], b"second");
    }
}

#[tokio::test]
async fn cancelled_send_finishes_the_owned_old_frame_before_a_new_target_is_encoded() {
    let (mut connection, mut server) = plain(16).await;
    let payload = vec![47; 9000];
    let mut send = Box::pin(connection.send(address(1), &payload));
    std::future::poll_fn(|cx| {
        assert!(send.as_mut().poll(cx).is_pending());
        Poll::Ready(())
    })
    .await;
    drop(send);
    let sender = connection.send(address(2), b"next");
    let reader = async {
        let first = read_frame(&mut server).await;
        let second = read_frame(&mut server).await;
        let Parse::Ready((first, _)) = parse_xudp(&first) else {
            panic!("first queued frame")
        };
        let Parse::Ready((second, _)) = parse_xudp(&second) else {
            panic!("second queued frame")
        };
        assert_eq!(first.status, XudpStatus::New);
        assert_eq!(first.payload, Some(payload.as_slice()));
        assert_eq!(first.target.unwrap().port, address(1).port());
        assert_eq!(second.status, XudpStatus::Keep);
        assert_eq!(second.payload, Some(b"next".as_slice()));
        assert_eq!(second.target.unwrap().port, address(2).port());
    };
    let (sent, ()) = tokio::join!(sender, reader);
    sent.unwrap();
}

#[tokio::test]
async fn short_output_retains_the_completed_packet_and_invalid_send_does_not_touch_the_stream() {
    let (mut connection, mut server) = plain(4096).await;
    server.write_all(&[0, 0]).await.unwrap();
    server
        .write_all(&wire(
            XudpStatus::Keep,
            0,
            Some(address(1)),
            false,
            Some(b"large"),
        ))
        .await
        .unwrap();
    assert_eq!(
        connection.recv(&mut [0; 2]).await.unwrap_err().kind(),
        io::ErrorKind::InvalidInput
    );
    let mut output = [0; 5];
    assert_eq!(
        connection.recv(&mut output).await.unwrap(),
        Some((5, address(1)))
    );
    assert_eq!(&output, b"large");
    assert!(connection
        .send(SocketAddr::from(([127, 0, 0, 1], 0)), b"bad")
        .await
        .is_err());
    assert!(connection.send(address(1), &vec![0; 65536]).await.is_err());
    connection.send(address(1), b"valid").await.unwrap();
    let valid = read_frame(&mut server).await;
    let Parse::Ready((frame, _)) = parse_xudp(&valid) else {
        panic!("valid frame")
    };
    assert_eq!(frame.status, XudpStatus::New);
    assert_eq!(frame.payload, Some(b"valid".as_slice()));
}

#[tokio::test]
async fn truncated_frames_unknown_sessions_server_new_and_remote_errors_are_terminal() {
    let valid = wire(XudpStatus::Keep, 0, Some(address(1)), false, Some(b"body"));
    let mut malformed = Vec::new();
    for end in 1..valid.len() {
        malformed.push(valid[..end].to_vec());
    }
    malformed.push(wire(
        XudpStatus::Keep,
        1,
        Some(address(1)),
        false,
        Some(b"wrong session"),
    ));
    malformed.push(wire(
        XudpStatus::New,
        0,
        Some(address(1)),
        false,
        Some(b"server new"),
    ));
    malformed.push(wire(XudpStatus::End, 0, None, true, None));
    malformed.push(vec![0xff, 0xff]);
    malformed.push(wire(
        XudpStatus::Keep,
        0,
        None,
        false,
        Some(b"no default source"),
    ));
    for bytes in malformed {
        let (mut connection, mut server) = plain(4096).await;
        server.write_all(&[0, 0]).await.unwrap();
        server.write_all(&bytes).await.unwrap();
        drop(server);
        assert!(connection.recv(&mut [0; 32]).await.is_err());
        assert!(connection.recv(&mut [0; 32]).await.is_err());
        assert!(connection.send(address(1), b"after error").await.is_err());
    }
}

#[tokio::test]
async fn control_frames_are_skipped_with_a_poll_budget_and_remote_end_is_eof() {
    let (mut connection, mut server) = plain(4096).await;
    server.write_all(&[0, 0]).await.unwrap();
    for _ in 0..20 {
        server
            .write_all(&wire(XudpStatus::KeepAlive, 0, None, false, None))
            .await
            .unwrap();
    }
    server
        .write_all(&wire(
            XudpStatus::Keep,
            0,
            Some(address(1)),
            false,
            Some(b"data"),
        ))
        .await
        .unwrap();
    server
        .write_all(&wire(XudpStatus::End, 0, None, false, None))
        .await
        .unwrap();
    let mut output = [0; 32];
    let mut receive = Box::pin(connection.recv(&mut output));
    std::future::poll_fn(|cx| {
        assert!(receive.as_mut().poll(cx).is_pending());
        Poll::Ready(())
    })
    .await;
    assert_eq!(receive.await.unwrap(), Some((4, address(1))));
    assert_eq!(&output[..4], b"data");
    assert_eq!(connection.recv(&mut output).await.unwrap(), None);
}

#[tokio::test]
async fn vision_mux_uses_command3_and_carries_xudp_inside_real_padding_frames() {
    let (client, mut server) = tokio::io::duplex(4096);
    let config = VlessConfig::new(UUID, "xtls-rprx-vision").unwrap();
    let mut connection = connect_vision_mux(RawDuplex(client), &config)
        .await
        .unwrap();
    let mut request = [0; 37];
    server.read_exact(&mut request).await.unwrap();
    assert_eq!(&request[18..36], b"\x0a\x10xtls-rprx-vision");
    assert_eq!(request[36], 3);
    let mut padding_header = [0; 21];
    server.read_exact(&mut padding_header).await.unwrap();
    assert_eq!(&padding_header[..16], &[1; 16]);
    let length = usize::from(u16::from_be_bytes([padding_header[19], padding_header[20]]));
    assert!((900..1400).contains(&length));
    server.read_exact(&mut vec![0; length]).await.unwrap();
    connection.send(address(1), b"upload").await.unwrap();
    let mut upload_header = [0; 5];
    server.read_exact(&mut upload_header).await.unwrap();
    let content = usize::from(u16::from_be_bytes([upload_header[1], upload_header[2]]));
    let padding = usize::from(u16::from_be_bytes([upload_header[3], upload_header[4]]));
    let mut upload = vec![0; content];
    server.read_exact(&mut upload).await.unwrap();
    server.read_exact(&mut vec![0; padding]).await.unwrap();
    let Parse::Ready((upload, _)) = parse_xudp(&upload) else {
        panic!("Vision mux upload")
    };
    assert_eq!(upload.payload, Some(b"upload".as_slice()));
    let down = wire(
        XudpStatus::Keep,
        0,
        Some(address(1)),
        false,
        Some(b"download"),
    );
    let mut reply = vec![0, 0];
    reply.extend_from_slice(&[1; 16]);
    reply.push(1); // end Vision padding, retain TLS
    reply.extend_from_slice(&(down.len() as u16).to_be_bytes());
    reply.extend_from_slice(&3_u16.to_be_bytes());
    reply.extend_from_slice(&down);
    reply.extend_from_slice(&[0; 3]);
    let mut output = [0; 32];
    server.write_all(&reply[..11]).await.unwrap();
    let mut receive = Box::pin(connection.recv(&mut output));
    std::future::poll_fn(|cx| {
        assert!(receive.as_mut().poll(cx).is_pending());
        Poll::Ready(())
    })
    .await;
    drop(receive);
    server.write_all(&reply[11..]).await.unwrap();
    assert_eq!(
        connection.recv(&mut output).await.unwrap(),
        Some((8, address(1)))
    );
    assert_eq!(&output[..8], b"download");
}

struct RawDuplex(DuplexStream);

impl AsyncRead for RawDuplex {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_read(cx, output)
    }
}
impl AsyncWrite for RawDuplex {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.0).poll_write(cx, bytes)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_shutdown(cx)
    }
}
impl VisionTransport for RawDuplex {
    fn poll_read_direct(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        self.poll_read(cx, output)
    }
    fn poll_write_direct(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.poll_write(cx, bytes)
    }
    fn poll_flush_direct(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.poll_flush(cx)
    }
    fn poll_shutdown_direct(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.poll_shutdown(cx)
    }
}
