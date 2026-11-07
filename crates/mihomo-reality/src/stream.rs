use std::io::{self, Read, Write};
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};
use std::task::{ready, Context, Poll, Wake, Waker};

use rustls::ClientConnection;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpStream;

use crate::{auth, RealityConfig};

const RECORD_CAPACITY: usize = 5 + 16_384 + 256;
const OUTPUT_CAPACITY: usize = 64 * 1024;
const HANDSHAKE_BUDGET: usize = 64 * 1024;
const WRITE_CAPACITY: usize = 16 * 1024;

#[derive(Clone, Copy, PartialEq, Eq)]
enum WriteMode {
    Tls,
    Switching,
    Raw,
}

/// A record-preserving TLS stream. Read and write can independently switch to
/// raw TCP for Vision. No read submits more than one complete record to rustls.
pub struct RealityStream<S = TcpStream> {
    socket: S,
    tls: ClientConnection,
    record: Vec<u8>,
    record_filled: usize,
    record_length: usize,
    raw_record_position: usize,
    output: Vec<u8>,
    output_position: usize,
    read_raw: bool,
    write_mode: WriteMode,
    peer_eof: bool,
    truncated_eof: bool,
    closed: bool,
    failed: bool,
    handshake_bytes: usize,
    write_wake: Arc<WriteWake>,
}

/// Opportunistic read-side output draining shares write readiness with a
/// pending writer. A read task must not replace that writer's socket waker.
#[derive(Default)]
struct WriteWake {
    waiters: Mutex<(Option<Waker>, Option<Waker>)>,
}

impl WriteWake {
    fn register(&self, reader: bool, waker: &Waker) {
        let mut waiters = self
            .waiters
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        let slot = if reader {
            &mut waiters.0
        } else {
            &mut waiters.1
        };
        if slot
            .as_ref()
            .is_none_or(|previous| !previous.will_wake(waker))
        {
            *slot = Some(waker.clone());
        }
    }

    fn notify(&self) {
        let (reader, writer) = {
            let waiters = self
                .waiters
                .lock()
                .unwrap_or_else(|error| error.into_inner());
            (waiters.0.clone(), waiters.1.clone())
        };
        if let Some(reader) = &reader {
            reader.wake_by_ref();
        }
        if let Some(writer) = writer {
            if reader
                .as_ref()
                .is_none_or(|reader| !reader.will_wake(&writer))
            {
                writer.wake();
            }
        }
    }
}

impl Wake for WriteWake {
    fn wake(self: Arc<Self>) {
        self.notify();
    }
    fn wake_by_ref(self: &Arc<Self>) {
        self.notify();
    }
}

impl RealityStream<TcpStream> {
    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.socket.local_addr()
    }
    pub fn peer_addr(&self) -> io::Result<SocketAddr> {
        self.socket.peer_addr()
    }
}

pub async fn connect(socket: TcpStream, config: &RealityConfig) -> io::Result<RealityStream> {
    let (tls, authentication) = auth::connection(config)?;
    let mut stream = RealityStream::new(socket, tls);
    std::future::poll_fn(|context| stream.poll_handshake(context)).await?;
    if !authentication.authenticated.load(Ordering::Acquire)
        || stream.tls.protocol_version() != Some(rustls::ProtocolVersion::TLSv1_3)
    {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "Reality server was not authenticated",
        ));
    }
    Ok(stream)
}

impl<S: AsyncRead + AsyncWrite + Unpin> RealityStream<S> {
    fn new(socket: S, tls: ClientConnection) -> Self {
        Self {
            socket,
            tls,
            record: vec![0; RECORD_CAPACITY],
            record_filled: 0,
            record_length: 5,
            raw_record_position: 0,
            output: Vec::with_capacity(OUTPUT_CAPACITY),
            output_position: 0,
            read_raw: false,
            write_mode: WriteMode::Tls,
            peer_eof: false,
            truncated_eof: false,
            closed: false,
            failed: false,
            handshake_bytes: 0,
            write_wake: Arc::default(),
        }
    }

    fn fill_output(&mut self) -> io::Result<()> {
        if self.output_position == self.output.len() {
            self.output.clear();
            self.output_position = 0;
            if self.tls.wants_write() {
                self.tls.write_tls(&mut BoundedWriter(&mut self.output))?;
            }
        }
        Ok(())
    }

    fn poll_drain_output(&mut self, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.write_wake.register(false, context.waker());
        self.poll_drain_output_shared()
    }

    fn poll_drain_output_read(&mut self, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.write_wake.register(true, context.waker());
        self.poll_drain_output_shared()
    }

    fn poll_drain_output_shared(&mut self) -> Poll<io::Result<()>> {
        let waker = Waker::from(self.write_wake.clone());
        let mut context = Context::from_waker(&waker);
        loop {
            self.fill_output()?;
            if self.output_position == self.output.len() {
                return Poll::Ready(Ok(()));
            }
            let written = ready!(Pin::new(&mut self.socket)
                .poll_write(&mut context, &self.output[self.output_position..]))?;
            if written == 0 {
                return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
            }
            self.output_position += written;
        }
    }

    fn poll_flush_tls(&mut self, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        ready!(self.poll_drain_output(context))?;
        Pin::new(&mut self.socket).poll_flush(context)
    }

    fn poll_record(&mut self, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.peer_eof || self.truncated_eof {
            return Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into()));
        }
        loop {
            if self.record_filled == 5 && self.record_length == 5 {
                let payload = u16::from_be_bytes([self.record[3], self.record[4]]) as usize;
                if payload > RECORD_CAPACITY - 5 || !(20..=23).contains(&self.record[0]) {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "Reality TLS record exceeds its bound or has an invalid type",
                    )));
                }
                self.record_length += payload;
            }
            if self.record_filled == self.record_length {
                break;
            }
            let mut buffer = ReadBuf::new(&mut self.record[self.record_filled..self.record_length]);
            ready!(Pin::new(&mut self.socket).poll_read(context, &mut buffer))?;
            let read = buffer.filled().len();
            if read == 0 {
                self.truncated_eof = true;
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "Reality TLS socket closed before close_notify",
                )));
            }
            self.record_filled += read;
        }
        if self.tls.is_handshaking() {
            self.handshake_bytes += self.record_filled;
            if self.handshake_bytes > HANDSHAKE_BUDGET {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "Reality handshake exceeds 64 KiB",
                )));
            }
        }
        let mut input = &self.record[..self.record_filled];
        while !input.is_empty() {
            if self.tls.read_tls(&mut input)? == 0 {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "Reality TLS record was not consumed",
                )));
            }
        }
        self.record_filled = 0;
        self.record_length = 5;
        match self.tls.process_new_packets() {
            Ok(state) => {
                self.peer_eof = state.peer_has_closed();
                Poll::Ready(Ok(()))
            }
            Err(_) => {
                self.failed = true;
                Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "Reality TLS authentication or record validation failed",
                )))
            }
        }
    }

    fn poll_handshake(&mut self, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        for _ in 0..32 {
            ready!(self.poll_flush_tls(context))?;
            if !self.tls.is_handshaking() {
                return Poll::Ready(Ok(()));
            }
            ready!(self.poll_record(context))?;
        }
        context.waker().wake_by_ref();
        Poll::Pending
    }

    fn read_plaintext(&mut self, buffer: &mut ReadBuf<'_>) -> io::Result<bool> {
        match self.tls.reader().read(buffer.initialize_unfilled()) {
            Ok(length) => {
                buffer.advance(length);
                Ok(true)
            }
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => Ok(false),
            Err(error) => Err(error),
        }
    }

    /// Commit the read direction to raw TCP, draining any already-decrypted
    /// plaintext and partially read record bytes first. Cancellation is safe.
    pub fn poll_read_direct(
        self: Pin<&mut Self>,
        context: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if buffer.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        if this.failed {
            return Poll::Ready(Err(io::ErrorKind::ConnectionAborted.into()));
        }
        this.read_raw = true;
        // A clean TLS close_notify does not close Vision's raw TCP direction.
        match this.tls.reader().read(buffer.initialize_unfilled()) {
            Ok(length) if length > 0 => {
                buffer.advance(length);
                return Poll::Ready(Ok(()));
            }
            Ok(_) => {}
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::UnexpectedEof
                ) => {}
            Err(error) => return Poll::Ready(Err(error)),
        }
        if this.raw_record_position < this.record_filled {
            let count = buffer
                .remaining()
                .min(this.record_filled - this.raw_record_position);
            buffer.put_slice(
                &this.record[this.raw_record_position..this.raw_record_position + count],
            );
            this.raw_record_position += count;
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut this.socket).poll_read(context, buffer)
    }

    fn poll_start_raw_write(&mut self, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.failed {
            return Poll::Ready(Err(io::ErrorKind::ConnectionAborted.into()));
        }
        if self.write_mode != WriteMode::Raw {
            self.write_mode = WriteMode::Switching;
            ready!(self.poll_flush_tls(context))?;
            self.write_mode = WriteMode::Raw;
        }
        Poll::Ready(Ok(()))
    }

    /// Flush the final TLS record before accepting any raw bytes. Once a
    /// transition starts, ordinary writes cannot enqueue more TLS plaintext.
    pub fn poll_write_direct(
        self: Pin<&mut Self>,
        context: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if this.closed {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        ready!(this.poll_start_raw_write(context))?;
        Pin::new(&mut this.socket).poll_write(context, bytes)
    }

    pub fn poll_flush_direct(
        self: Pin<&mut Self>,
        context: &mut Context<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        ready!(this.poll_start_raw_write(context))?;
        Pin::new(&mut this.socket).poll_flush(context)
    }

    /// Shut down raw TCP without adding TLS close_notify after the transition.
    pub fn poll_shutdown_direct(
        self: Pin<&mut Self>,
        context: &mut Context<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        ready!(this.poll_start_raw_write(context))?;
        this.closed = true;
        Pin::new(&mut this.socket).poll_shutdown(context)
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncRead for RealityStream<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        context: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.read_raw {
            return Pin::new(this).poll_read_direct(context, buffer);
        }
        if buffer.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        if this.failed {
            return Poll::Ready(Err(io::ErrorKind::ConnectionAborted.into()));
        }
        for _ in 0..32 {
            if this.read_plaintext(buffer)? {
                return Poll::Ready(Ok(()));
            }
            if this.truncated_eof {
                return Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into()));
            }
            if this.peer_eof {
                return Poll::Ready(Ok(()));
            }
            // Keep inbound progress independent of a blocked upload. Both
            // tasks retain their write-readiness notifications while Pending.
            if let Poll::Ready(Err(error)) = this.poll_drain_output_read(context) {
                return Poll::Ready(Err(error));
            }
            ready!(this.poll_record(context))?;
        }
        context.waker().wake_by_ref();
        Poll::Pending
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncWrite for RealityStream<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        context: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if this.write_mode == WriteMode::Raw {
            return Pin::new(this).poll_write_direct(context, bytes);
        }
        if this.closed || this.failed {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        if this.write_mode == WriteMode::Switching {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "Reality raw write transition is in progress",
            )));
        }
        if bytes.is_empty() {
            return Poll::Ready(Ok(0));
        }
        ready!(this.poll_drain_output(context))?;
        let count = this
            .tls
            .writer()
            .write(&bytes[..bytes.len().min(WRITE_CAPACITY)])?;
        this.fill_output()?;
        Poll::Ready(Ok(count))
    }

    fn poll_flush(self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.write_mode != WriteMode::Tls {
            return Pin::new(this).poll_flush_direct(context);
        }
        this.poll_flush_tls(context)
    }

    fn poll_shutdown(self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.write_mode != WriteMode::Tls {
            return Pin::new(this).poll_shutdown_direct(context);
        }
        if !this.closed {
            this.tls.send_close_notify();
            this.closed = true;
        }
        ready!(this.poll_flush_tls(context))?;
        Pin::new(&mut this.socket).poll_shutdown(context)
    }
}

struct BoundedWriter<'a>(&'a mut Vec<u8>);
impl Write for BoundedWriter<'_> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        let count = bytes.len().min(OUTPUT_CAPACITY - self.0.len());
        if count == 0 {
            return Err(io::ErrorKind::WouldBlock.into());
        }
        self.0.extend_from_slice(&bytes[..count]);
        Ok(count)
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[cfg(test)]
mod stream_tests {
    use super::*;
    use base64::Engine;
    use std::future::{poll_fn, Future};
    use std::sync::atomic::{AtomicBool, AtomicUsize};
    use std::sync::{Arc, Mutex};
    use std::task::{Wake, Waker};
    use std::time::Duration;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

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
        let mut client = RealityStream::new(
            GatedSocket {
                socket,
                gate: gate.clone(),
            },
            tls,
        );
        let client_handshake = async {
            poll_fn(|cx| client.poll_handshake(cx)).await.unwrap();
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
}
