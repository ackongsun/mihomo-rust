use super::*;
use crate::{auth, RealityConfig};
use base64::Engine;
use std::future::{poll_fn, Future};
use std::io;
use std::pin::Pin;
use std::sync::atomic::Ordering;
use std::sync::atomic::{AtomicBool, AtomicUsize};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::task::{Wake, Waker};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

#[derive(Default)]
struct Gate {
    blocked: AtomicBool,
    polls: AtomicUsize,
    waiter: Mutex<Option<Waker>>,
}

impl Gate {
    fn unblock(&self) {
        self.blocked.store(false, Ordering::Release);
        if let Some(waiter) = self.waiter.lock().unwrap().take() {
            waiter.wake();
        }
    }
}

struct GatedSocket {
    socket: TcpStream,
    gate: Arc<Gate>,
}

impl AsyncRead for GatedSocket {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.socket).poll_read(cx, output)
    }
}
impl AsyncWrite for GatedSocket {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        if self.gate.blocked.load(Ordering::Acquire) {
            self.gate.polls.fetch_add(1, Ordering::Relaxed);
            *self.gate.waiter.lock().unwrap() = Some(cx.waker().clone());
            Poll::Pending
        } else {
            // Exercise partial writes for handshake, TLS output and raw IO.
            let length = bytes.len().min(7);
            Pin::new(&mut self.socket).poll_write(cx, &bytes[..length])
        }
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.socket).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.socket).poll_shutdown(cx)
    }
}

fn config() -> RealityConfig {
    let key = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(
        x25519_dalek::PublicKey::from(&x25519_dalek::StaticSecret::from([7; 32])).as_bytes(),
    );
    RealityConfig::new("example.test", &key, "ab12", "firefox120").unwrap()
}

async fn pair() -> (
    RealityStream<GatedSocket>,
    tokio_rustls::server::TlsStream<crate::tests::PrefixSocket>,
    Arc<Gate>,
) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let socket = TcpStream::connect(listener.local_addr().unwrap())
        .await
        .unwrap();
    let (mut server, _) = listener.accept().await.unwrap();
    let gate = Arc::new(Gate::default());
    let (tls, authentication) = auth::connection(&config()).unwrap();
    let client_socket = GatedSocket {
        socket,
        gate: gate.clone(),
    };
    let client_handshake = async {
        let client = mihomo_tls::connect(client_socket, tls).await.unwrap();
        assert!(authentication.authenticated.load(Ordering::Acquire));
        client
    };
    let server_handshake = async {
        let (prefix, config) = crate::tests::server_config(&mut server, false, false, false)
            .await
            .unwrap();
        tokio_rustls::TlsAcceptor::from(Arc::new(config))
            .accept(crate::tests::PrefixSocket {
                socket: server,
                prefix,
                position: 0,
            })
            .await
            .unwrap()
    };
    let (client, server) = tokio::time::timeout(Duration::from_secs(3), async {
        tokio::join!(client_handshake, server_handshake)
    })
    .await
    .unwrap();
    (client, server, gate)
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
async fn incoming_tls_data_progresses_under_write_backpressure_and_both_waiters_are_woken() {
    let (mut client, mut server, gate) = pair().await;
    gate.blocked.store(true, Ordering::Release);
    client.write_all(b"queued application data").await.unwrap();
    let write_wake = Arc::new(CountWake::default());
    let read_wake = Arc::new(CountWake::default());
    let write_waker = Waker::from(write_wake.clone());
    let read_waker = Waker::from(read_wake.clone());
    assert!(Pin::new(&mut client)
        .poll_flush(&mut Context::from_waker(&write_waker))
        .is_pending());
    let mut scratch = [0; 4];
    assert!(Pin::new(&mut client)
        .poll_read(
            &mut Context::from_waker(&read_waker),
            &mut ReadBuf::new(&mut scratch)
        )
        .is_pending());
    // The read-side attempt to flush must not replace the pending writer's
    // notification with only its own task's waker.
    gate.unblock();
    assert!(write_wake.0.load(Ordering::Relaxed) > 0);
    assert!(read_wake.0.load(Ordering::Relaxed) > 0);
    gate.blocked.store(true, Ordering::Release);
    server
        .write_all(b"reply before upload drains")
        .await
        .unwrap();
    server.flush().await.unwrap();
    let mut reply = [0; 26];
    tokio::time::timeout(Duration::from_secs(1), client.read_exact(&mut reply))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&reply, b"reply before upload drains");
    assert!(gate.polls.load(Ordering::Relaxed) > 0);
    gate.unblock();
    client.flush().await.unwrap();
    let mut upload = [0; 23];
    server.read_exact(&mut upload).await.unwrap();
    assert_eq!(&upload, b"queued application data");
}

#[tokio::test]
async fn truncated_tls_eof_remains_an_error_on_repeated_reads() {
    for partial in [b"".as_slice(), &[23, 3], &[23, 3, 3, 0, 4, 1, 2]] {
        let (mut client, server, _) = pair().await;
        let (mut raw, _) = server.into_inner();
        raw.socket.write_all(partial).await.unwrap();
        raw.socket.shutdown().await.unwrap();
        for _ in 0..2 {
            let error = tokio::time::timeout(Duration::from_secs(1), client.read(&mut [0; 16]))
                .await
                .unwrap()
                .unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::UnexpectedEof);
        }
    }
}

#[tokio::test]
async fn clean_tls_eof_is_repeatable_and_raw_reads_accept_plain_tcp_eof() {
    let (mut client, mut server, _) = pair().await;
    server.shutdown().await.unwrap();
    for _ in 0..2 {
        assert_eq!(client.read(&mut [0; 8]).await.unwrap(), 0);
    }
    let (mut client, mut server, _) = pair().await;
    // Consume any legitimate post-handshake TLS records before the
    // application commits its read direction to raw bytes.
    server.write_all(b"ready").await.unwrap();
    server.flush().await.unwrap();
    client.read_exact(&mut [0; 5]).await.unwrap();
    let (mut raw, _) = server.into_inner();
    raw.socket.shutdown().await.unwrap();
    let mut output = [0; 8];
    for _ in 0..2 {
        let mut buffer = ReadBuf::new(&mut output);
        poll_fn(|cx| Pin::new(&mut client).poll_read_direct(cx, &mut buffer))
            .await
            .unwrap();
        assert!(buffer.filled().is_empty());
    }
}

#[tokio::test]
async fn cancelled_raw_write_transition_flushes_once_before_raw_and_keeps_reads_live() {
    let (mut client, mut server, gate) = pair().await;
    gate.blocked.store(true, Ordering::Release);
    client.write_all(b"encrypted").await.unwrap();
    let mut transition = Box::pin(poll_fn(|cx| {
        Pin::new(&mut client).poll_write_direct(cx, b"raw")
    }));
    poll_fn(|cx| {
        assert!(transition.as_mut().poll(cx).is_pending());
        Poll::Ready(())
    })
    .await;
    drop(transition);
    assert_eq!(
        client
            .write(b"must not become TLS")
            .await
            .unwrap_err()
            .kind(),
        io::ErrorKind::InvalidInput
    );
    server.write_all(b"inbound").await.unwrap();
    server.flush().await.unwrap();
    let mut inbound = [0; 7];
    tokio::time::timeout(Duration::from_secs(1), client.read_exact(&mut inbound))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&inbound, b"inbound");
    gate.unblock();
    let mut sent = 0;
    while sent < 3 {
        sent += poll_fn(|cx| Pin::new(&mut client).poll_write_direct(cx, &b"raw"[sent..]))
            .await
            .unwrap();
    }
    let mut encrypted = [0; 9];
    server.read_exact(&mut encrypted).await.unwrap();
    assert_eq!(&encrypted, b"encrypted");
    let (mut raw, _) = server.into_inner();
    let mut bytes = [0; 3];
    raw.socket.read_exact(&mut bytes).await.unwrap();
    assert_eq!(&bytes, b"raw");
}
