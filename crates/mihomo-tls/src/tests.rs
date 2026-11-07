use super::*;
use std::future::{poll_fn, Future};
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicUsize, Ordering};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream};

const WAIT: Duration = Duration::from_secs(3);

type Client = TlsRecordStream<ControlledIo>;
type Server = tokio_rustls::server::TlsStream<DuplexStream>;

#[derive(Default)]
struct Control {
    block_write: AtomicBool,
    block_flush: AtomicBool,
    block_shutdown: AtomicBool,
    shutdown_started: AtomicBool,
    overwrite_on_read: AtomicBool,
    waiter: Mutex<Option<Waker>>,
    fail_write: AtomicU8,
    writes_before_fault: AtomicUsize,
    fail_flush: AtomicBool,
    fail_shutdown: AtomicBool,
    write_polls: AtomicUsize,
    flush_polls: AtomicUsize,
    shutdown_polls: AtomicUsize,
}

impl Control {
    fn register(&self, cx: &Context<'_>) {
        *self.waiter.lock().unwrap() = Some(cx.waker().clone());
    }
    fn wake(&self) {
        if let Some(waiter) = self.waiter.lock().unwrap().take() {
            waiter.wake();
        }
    }
}

struct ControlledIo {
    inner: DuplexStream,
    control: Arc<Control>,
}

impl AsyncRead for ControlledIo {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.control.overwrite_on_read.load(Ordering::Acquire) {
            // Some layered transports share readiness between both directions.
            self.control.register(cx);
        }
        let mut bytes = [0; 3];
        let length = output.remaining().min(bytes.len());
        let mut part = ReadBuf::new(&mut bytes[..length]);
        ready!(Pin::new(&mut self.inner).poll_read(cx, &mut part))?;
        output.put_slice(part.filled());
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for ControlledIo {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.control.write_polls.fetch_add(1, Ordering::Relaxed);
        if self.control.fail_write.load(Ordering::Acquire) != 0 {
            if self.control.writes_before_fault.load(Ordering::Acquire) == 0 {
                match self.control.fail_write.swap(0, Ordering::AcqRel) {
                    1 => return Poll::Ready(Err(io::ErrorKind::ConnectionReset.into())),
                    2 => return Poll::Ready(Ok(0)),
                    _ => unreachable!(),
                }
            }
            self.control
                .writes_before_fault
                .fetch_sub(1, Ordering::AcqRel);
        }
        if self.control.block_write.load(Ordering::Acquire) {
            self.control.register(cx);
            return Poll::Pending;
        }
        let length = bytes.len().min(7);
        Pin::new(&mut self.inner).poll_write(cx, &bytes[..length])
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.control.flush_polls.fetch_add(1, Ordering::Relaxed);
        if self.control.fail_flush.swap(false, Ordering::AcqRel) {
            return Poll::Ready(Err(io::ErrorKind::ConnectionReset.into()));
        }
        assert!(
            !self.control.shutdown_started.load(Ordering::Acquire),
            "TLS must not flush the underlying IO after shutdown has begun"
        );
        if self.control.block_flush.load(Ordering::Acquire) {
            self.control.register(cx);
            return Poll::Pending;
        }
        Pin::new(&mut self.inner).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.control.shutdown_polls.fetch_add(1, Ordering::Relaxed);
        if self.control.fail_shutdown.swap(false, Ordering::AcqRel) {
            return Poll::Ready(Err(io::ErrorKind::ConnectionReset.into()));
        }
        self.control.shutdown_started.store(true, Ordering::Release);
        if self.control.block_shutdown.load(Ordering::Acquire) {
            self.control.register(cx);
            return Poll::Pending;
        }
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

struct Material {
    cert: rustls::pki_types::CertificateDer<'static>,
    key: rustls::pki_types::PrivateKeyDer<'static>,
}
impl Material {
    fn new() -> Self {
        let rcgen::CertifiedKey { cert, signing_key } =
            rcgen::generate_simple_self_signed(vec!["example.test".into()]).unwrap();
        Self {
            cert: cert.der().clone(),
            key: rustls::pki_types::PrivatePkcs8KeyDer::from(signing_key.serialize_der()).into(),
        }
    }
    fn client(
        &self,
        version: &'static rustls::SupportedProtocolVersion,
        trusted: bool,
        name: &'static str,
    ) -> ClientConnection {
        let mut roots = rustls::RootCertStore::empty();
        if trusted {
            roots.add(self.cert.clone()).unwrap();
        }
        let config = rustls::ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_protocol_versions(&[version])
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
        ClientConnection::new(Arc::new(config), name.try_into().unwrap()).unwrap()
    }
    fn server(&self, version: &'static rustls::SupportedProtocolVersion) -> rustls::ServerConfig {
        let mut config = rustls::ServerConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_protocol_versions(&[version])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![self.cert.clone()], self.key.clone_key())
        .unwrap();
        // Make record/tail assertions independent of optional TLS 1.3 tickets.
        config.send_tls13_tickets = 0;
        config
    }
}

async fn pair(
    version: &'static rustls::SupportedProtocolVersion,
) -> (Client, Server, Arc<Control>) {
    let material = Material::new();
    let (socket, peer) = tokio::io::duplex(65536);
    let control = Arc::new(Control::default());
    let client = connect(
        ControlledIo {
            inner: socket,
            control: control.clone(),
        },
        material.client(version, true, "example.test"),
    );
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(material.server(version)));
    let (client, server) =
        tokio::time::timeout(WAIT, async { tokio::join!(client, acceptor.accept(peer)) })
            .await
            .unwrap();
    (client.unwrap(), server.unwrap(), control)
}

#[tokio::test]
async fn ordinary_roots_authenticate_tls12_and_tls13_with_partial_io_and_half_close() {
    for (version, expected) in [
        (&rustls::version::TLS12, rustls::ProtocolVersion::TLSv1_2),
        (&rustls::version::TLS13, rustls::ProtocolVersion::TLSv1_3),
    ] {
        let (mut client, mut server, _) = pair(version).await;
        assert_eq!(client.protocol_version(), Some(expected));
        client.write_all(b"request").await.unwrap();
        client.shutdown().await.unwrap();
        let mut request = Vec::new();
        server.read_to_end(&mut request).await.unwrap();
        assert_eq!(request, b"request");
        server.write_all(b"response").await.unwrap();
        server.shutdown().await.unwrap();
        let mut response = Vec::new();
        client.read_to_end(&mut response).await.unwrap();
        assert_eq!(response, b"response");
        assert_eq!(client.read(&mut [0; 1]).await.unwrap(), 0);
    }
}

#[tokio::test]
async fn ordinary_roots_reject_unknown_certificate_and_wrong_name() {
    for (trusted, name) in [(false, "example.test"), (true, "other.test")] {
        let material = Material::new();
        let (socket, peer) = tokio::io::duplex(65536);
        let server_config = Arc::new(material.server(&rustls::version::TLS13));
        let server = tokio::spawn(async move {
            tokio_rustls::TlsAcceptor::from(server_config)
                .accept(peer)
                .await
        });
        let result = tokio::time::timeout(
            WAIT,
            connect(
                socket,
                material.client(&rustls::version::TLS13, trusted, name),
            ),
        )
        .await
        .unwrap();
        assert!(matches!(result, Err(error) if error.kind() == io::ErrorKind::InvalidData));
        assert!(tokio::time::timeout(WAIT, server)
            .await
            .unwrap()
            .unwrap()
            .is_err());
    }
}

#[tokio::test]
async fn cancelled_handshake_does_not_expose_a_stream() {
    let material = Material::new();
    let (socket, _peer) = tokio::io::duplex(65536);
    let mut handshake = Box::pin(connect(
        socket,
        material.client(&rustls::version::TLS13, true, "example.test"),
    ));
    poll_fn(|cx| {
        assert!(handshake.as_mut().poll(cx).is_pending());
        Poll::Ready(())
    })
    .await;
    drop(handshake);
}

#[tokio::test]
async fn record_boundary_preserves_decrypted_tail_and_following_raw_bytes() {
    let (mut client, mut server, _) = pair(&rustls::version::TLS13).await;
    server.write_all(b"prefix-tail").await.unwrap();
    server.flush().await.unwrap();
    let (mut peer, _) = server.into_inner();
    peer.write_all(b"raw-after-record").await.unwrap();
    peer.shutdown().await.unwrap();
    let mut prefix = [0; 6];
    client.read_exact(&mut prefix).await.unwrap();
    assert_eq!(&prefix, b"prefix");
    let mut tail = Vec::new();
    let mut bytes = [0; 5];
    loop {
        let mut output = ReadBuf::new(&mut bytes);
        poll_fn(|cx| Pin::new(&mut client).poll_read_direct(cx, &mut output))
            .await
            .unwrap();
        if output.filled().is_empty() {
            break;
        }
        tail.extend_from_slice(output.filled());
    }
    assert_eq!(tail, b"-tailraw-after-record");
}

#[tokio::test]
async fn cancelled_partial_record_read_can_switch_to_raw_without_losing_bytes() {
    let (mut client, server, _) = pair(&rustls::version::TLS13).await;
    let (mut peer, _) = server.into_inner();
    let record_prefix = [23, 3, 3, 0, 32, 1, 2, 3];
    peer.write_all(&record_prefix).await.unwrap();
    let mut bytes = [0; 32];
    let mut read = Box::pin(client.read(&mut bytes));
    poll_fn(|cx| {
        assert!(read.as_mut().poll(cx).is_pending());
        Poll::Ready(())
    })
    .await;
    drop(read);
    peer.write_all(b"raw-tail").await.unwrap();
    peer.shutdown().await.unwrap();
    let mut received = Vec::new();
    loop {
        let mut output = ReadBuf::new(&mut bytes);
        poll_fn(|cx| Pin::new(&mut client).poll_read_direct(cx, &mut output))
            .await
            .unwrap();
        if output.filled().is_empty() {
            break;
        }
        received.extend_from_slice(output.filled());
    }
    assert_eq!(received, [record_prefix.as_slice(), b"raw-tail"].concat());
}

#[tokio::test]
async fn cancelled_flush_retains_encrypted_output_and_allows_incoming_plaintext() {
    let (mut client, mut server, control) = pair(&rustls::version::TLS13).await;
    control.block_write.store(true, Ordering::Release);
    client.write_all(b"queued").await.unwrap();
    let mut flush = Box::pin(client.flush());
    poll_fn(|cx| {
        assert!(flush.as_mut().poll(cx).is_pending());
        Poll::Ready(())
    })
    .await;
    drop(flush);
    server.write_all(b"reply").await.unwrap();
    server.flush().await.unwrap();
    let mut reply = [0; 5];
    tokio::time::timeout(WAIT, client.read_exact(&mut reply))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&reply, b"reply");
    control.block_write.store(false, Ordering::Release);
    control.wake();
    client.flush().await.unwrap();
    let mut sent = [0; 6];
    server.read_exact(&mut sent).await.unwrap();
    assert_eq!(&sent, b"queued");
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

#[tokio::test]
async fn underlying_read_does_not_replace_a_pending_flush_waker() {
    let (mut client, _server, control) = pair(&rustls::version::TLS13).await;
    control.block_flush.store(true, Ordering::Release);
    control.overwrite_on_read.store(true, Ordering::Release);
    let writer = Arc::new(CountWake::default());
    let reader = Arc::new(CountWake::default());
    assert!(Pin::new(&mut client)
        .poll_flush(&mut Context::from_waker(&Waker::from(writer.clone())))
        .is_pending());
    assert!(Pin::new(&mut client)
        .poll_read(
            &mut Context::from_waker(&Waker::from(reader.clone())),
            &mut ReadBuf::new(&mut [0; 1]),
        )
        .is_pending());
    control.wake();
    assert!(writer.0.load(Ordering::Relaxed) > 0);
    assert!(reader.0.load(Ordering::Relaxed) > 0);
}

#[tokio::test]
async fn cancelled_shutdown_resumes_without_flushing_after_transport_shutdown() {
    for direct in [false, true] {
        let (mut client, mut server, control) = pair(&rustls::version::TLS13).await;
        client.write_all(b"last").await.unwrap();
        control.block_shutdown.store(true, Ordering::Release);
        let mut shutdown = Box::pin(poll_fn(|cx| {
            if direct {
                Pin::new(&mut client).poll_shutdown_direct(cx)
            } else {
                Pin::new(&mut client).poll_shutdown(cx)
            }
        }));
        poll_fn(|cx| {
            assert!(shutdown.as_mut().poll(cx).is_pending());
            Poll::Ready(())
        })
        .await;
        drop(shutdown);
        control.block_shutdown.store(false, Ordering::Release);
        control.wake();
        poll_fn(|cx| {
            if direct {
                Pin::new(&mut client).poll_shutdown_direct(cx)
            } else {
                Pin::new(&mut client).poll_shutdown(cx)
            }
        })
        .await
        .unwrap();
        client.flush().await.unwrap();
        assert_eq!(
            client.write(b"late").await.unwrap_err().kind(),
            io::ErrorKind::BrokenPipe
        );
        let mut last = [0; 4];
        server.read_exact(&mut last).await.unwrap();
        assert_eq!(&last, b"last");
        if !direct {
            assert_eq!(server.read(&mut [0; 1]).await.unwrap(), 0);
        }
    }
}

#[tokio::test]
async fn oversized_or_invalid_record_is_rejected_before_payload_allocation() {
    for header in [[23, 3, 3, 255, 255], [24, 3, 3, 0, 1]] {
        let (mut client, server, _) = pair(&rustls::version::TLS13).await;
        let (mut peer, _) = server.into_inner();
        peer.write_all(&header).await.unwrap();
        let error = tokio::time::timeout(WAIT, client.read(&mut [0; 1]))
            .await
            .unwrap()
            .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
    }
}

#[derive(Clone, Copy, Debug)]
enum WriteFault {
    Io,
    Zero,
    Flush,
    Shutdown,
}

fn poll_counts(control: &Control) -> [usize; 3] {
    [
        control.write_polls.load(Ordering::Relaxed),
        control.flush_polls.load(Ordering::Relaxed),
        control.shutdown_polls.load(Ordering::Relaxed),
    ]
}

async fn assert_writer_retired(client: &mut Client, kind: io::ErrorKind, control: &Control) {
    let before = poll_counts(control);
    assert_eq!(client.write(b"retry").await.unwrap_err().kind(), kind);
    assert_eq!(client.flush().await.unwrap_err().kind(), kind);
    assert_eq!(client.shutdown().await.unwrap_err().kind(), kind);
    assert_eq!(
        poll_fn(|cx| Pin::new(&mut *client).poll_write_direct(cx, b"raw retry"))
            .await
            .unwrap_err()
            .kind(),
        kind,
    );
    assert_eq!(
        poll_fn(|cx| Pin::new(&mut *client).poll_flush_direct(cx))
            .await
            .unwrap_err()
            .kind(),
        kind,
    );
    assert_eq!(
        poll_fn(|cx| Pin::new(&mut *client).poll_shutdown_direct(cx))
            .await
            .unwrap_err()
            .kind(),
        kind,
    );
    assert_eq!(
        poll_counts(control),
        before,
        "failed writes must not repoll underlying IO"
    );
}

#[tokio::test]
async fn one_shot_write_zero_flush_and_shutdown_failures_retire_all_writer_entry_points() {
    for direct in [false, true] {
        for fault in [
            WriteFault::Io,
            WriteFault::Zero,
            WriteFault::Flush,
            WriteFault::Shutdown,
        ] {
            let (mut client, _server, control) = pair(&rustls::version::TLS13).await;
            if direct {
                poll_fn(|cx| Pin::new(&mut client).poll_flush_direct(cx))
                    .await
                    .unwrap();
            } else {
                client.write_all(b"owned pending TLS bytes").await.unwrap();
            }
            if !direct {
                // Submit a prefix before the error, retaining a ciphertext tail.
                control.writes_before_fault.store(1, Ordering::Release);
            }
            match fault {
                WriteFault::Io => control.fail_write.store(1, Ordering::Release),
                WriteFault::Zero => control.fail_write.store(2, Ordering::Release),
                WriteFault::Flush => control.fail_flush.store(true, Ordering::Release),
                WriteFault::Shutdown => control.fail_shutdown.store(true, Ordering::Release),
            }
            let error = match fault {
                WriteFault::Io | WriteFault::Zero if direct => {
                    client.write(b"raw bytes").await.unwrap_err()
                }
                WriteFault::Shutdown => client.shutdown().await.unwrap_err(),
                _ => client.flush().await.unwrap_err(),
            };
            let kind = if matches!(fault, WriteFault::Zero) {
                io::ErrorKind::WriteZero
            } else {
                io::ErrorKind::ConnectionReset
            };
            assert_eq!(error.kind(), kind, "direct={direct}, fault={fault:?}");
            assert_writer_retired(&mut client, kind, &control).await;
        }
    }
}

#[tokio::test]
async fn read_side_ciphertext_drain_failure_also_retires_writer_without_retransmission() {
    let (mut client, _server, control) = pair(&rustls::version::TLS13).await;
    client.write_all(b"owned ciphertext").await.unwrap();
    control.writes_before_fault.store(1, Ordering::Release);
    control.fail_write.store(1, Ordering::Release);
    let error = client.read(&mut [0; 1]).await.unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::ConnectionReset);
    assert_writer_retired(&mut client, error.kind(), &control).await;
}

#[tokio::test]
async fn failed_raw_transition_cannot_resume_remaining_ciphertext_or_accept_raw_bytes() {
    for fault in [WriteFault::Io, WriteFault::Zero, WriteFault::Flush] {
        let (mut client, _server, control) = pair(&rustls::version::TLS13).await;
        client
            .write_all(b"last TLS record before raw")
            .await
            .unwrap();
        control.writes_before_fault.store(1, Ordering::Release);
        match fault {
            WriteFault::Io => control.fail_write.store(1, Ordering::Release),
            WriteFault::Zero => control.fail_write.store(2, Ordering::Release),
            WriteFault::Flush => control.fail_flush.store(true, Ordering::Release),
            WriteFault::Shutdown => unreachable!(),
        }
        let error = poll_fn(|cx| Pin::new(&mut client).poll_write_direct(cx, b"raw"))
            .await
            .unwrap_err();
        let kind = if matches!(fault, WriteFault::Zero) {
            io::ErrorKind::WriteZero
        } else {
            io::ErrorKind::ConnectionReset
        };
        assert_eq!(error.kind(), kind);
        assert_writer_retired(&mut client, kind, &control).await;
    }
}
