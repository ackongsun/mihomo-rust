//! Bounded TLS records over caller-owned IO, with independent raw directions
//! for VLESS Vision. Authentication remains rustls's configured responsibility.

use std::io::{self, Read, Write};
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{ready, Context, Poll, Wake, Waker};

use rustls::ClientConnection;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpStream;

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
pub struct TlsRecordStream<S = TcpStream> {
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
    shutdown_transport_started: bool,
    shutdown_done: bool,
    failed: bool,
    write_failed: Option<io::ErrorKind>,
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

impl TlsRecordStream<TcpStream> {
    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.socket.local_addr()
    }
    pub fn peer_addr(&self) -> io::Result<SocketAddr> {
        self.socket.peer_addr()
    }
}

/// Complete the caller-configured TLS handshake before exposing application IO.
/// Certificate policy belongs to the supplied rustls connection. Pending
/// plaintext and encrypted output are bounded to 16 KiB and 64 KiB respectively.
pub async fn connect<S: AsyncRead + AsyncWrite + Unpin>(
    socket: S,
    mut tls: ClientConnection,
) -> io::Result<TlsRecordStream<S>> {
    tls.set_buffer_limit(Some(WRITE_CAPACITY));
    let mut stream = TlsRecordStream::new(socket, tls);
    std::future::poll_fn(|context| stream.poll_handshake(context)).await?;
    Ok(stream)
}

impl<S: AsyncRead + AsyncWrite + Unpin> TlsRecordStream<S> {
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
            shutdown_transport_started: false,
            shutdown_done: false,
            failed: false,
            write_failed: None,
            handshake_bytes: 0,
            write_wake: Arc::default(),
        }
    }

    /// Negotiated version after a completed, authenticated rustls handshake.
    pub fn protocol_version(&self) -> Option<rustls::ProtocolVersion> {
        self.tls.protocol_version()
    }

    fn io_waker(&self, context: &Context<'_>, reader: bool) -> Waker {
        self.write_wake.register(reader, context.waker());
        Waker::from(self.write_wake.clone())
    }

    fn check_writer(&self) -> io::Result<()> {
        if let Some(kind) = self.write_failed {
            return Err(io::Error::new(kind, "TLS writer is unusable"));
        }
        if self.failed {
            return Err(io::ErrorKind::ConnectionAborted.into());
        }
        Ok(())
    }

    fn record_write<T>(&mut self, result: Poll<io::Result<T>>) -> Poll<io::Result<T>> {
        if let Poll::Ready(Err(error)) = &result {
            self.write_failed.get_or_insert(error.kind());
        }
        result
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
        self.check_writer()?;
        let waker = Waker::from(self.write_wake.clone());
        let mut context = Context::from_waker(&waker);
        loop {
            let result = self.fill_output();
            ready!(self.record_write(Poll::Ready(result)))?;
            if self.output_position == self.output.len() {
                return Poll::Ready(Ok(()));
            }
            let result = Pin::new(&mut self.socket)
                .poll_write(&mut context, &self.output[self.output_position..]);
            let result = match result {
                Poll::Ready(Ok(0)) => Poll::Ready(Err(io::ErrorKind::WriteZero.into())),
                other => other,
            };
            let written = ready!(self.record_write(result))?;
            self.output_position += written;
        }
    }

    fn poll_flush_tls(&mut self, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.check_writer()?;
        if self.shutdown_transport_started {
            return Poll::Ready(Ok(()));
        }
        ready!(self.poll_drain_output(context))?;
        let waker = self.io_waker(context, false);
        let result = Pin::new(&mut self.socket).poll_flush(&mut Context::from_waker(&waker));
        self.record_write(result)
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
                        "TLS record exceeds its bound or has an invalid type",
                    )));
                }
                self.record_length += payload;
            }
            if self.record_filled == self.record_length {
                break;
            }
            let waker = self.io_waker(context, true);
            let mut buffer = ReadBuf::new(&mut self.record[self.record_filled..self.record_length]);
            ready!(
                Pin::new(&mut self.socket).poll_read(&mut Context::from_waker(&waker), &mut buffer)
            )?;
            let read = buffer.filled().len();
            if read == 0 {
                self.truncated_eof = true;
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "TLS socket closed before close_notify",
                )));
            }
            self.record_filled += read;
        }
        if self.tls.is_handshaking() {
            self.handshake_bytes += self.record_filled;
            if self.handshake_bytes > HANDSHAKE_BUDGET {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "TLS handshake exceeds 64 KiB",
                )));
            }
        }
        let mut input = &self.record[..self.record_filled];
        while !input.is_empty() {
            if self.tls.read_tls(&mut input)? == 0 {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "TLS record was not consumed",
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
                    "TLS authentication or record validation failed",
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
        let waker = this.io_waker(context, true);
        Pin::new(&mut this.socket).poll_read(&mut Context::from_waker(&waker), buffer)
    }

    fn poll_start_raw_write(&mut self, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.check_writer()?;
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
        this.check_writer()?;
        if this.closed {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        ready!(this.poll_start_raw_write(context))?;
        let waker = this.io_waker(context, false);
        let result = Pin::new(&mut this.socket).poll_write(&mut Context::from_waker(&waker), bytes);
        let result = match result {
            Poll::Ready(Ok(0)) if !bytes.is_empty() => {
                Poll::Ready(Err(io::ErrorKind::WriteZero.into()))
            }
            other => other,
        };
        this.record_write(result)
    }

    pub fn poll_flush_direct(
        self: Pin<&mut Self>,
        context: &mut Context<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        ready!(this.poll_start_raw_write(context))?;
        if this.shutdown_transport_started {
            return Poll::Ready(Ok(()));
        }
        let waker = this.io_waker(context, false);
        let result = Pin::new(&mut this.socket).poll_flush(&mut Context::from_waker(&waker));
        this.record_write(result)
    }

    /// Shut down raw TCP without adding TLS close_notify after the transition.
    pub fn poll_shutdown_direct(
        self: Pin<&mut Self>,
        context: &mut Context<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        this.check_writer()?;
        if this.shutdown_done {
            return Poll::Ready(Ok(()));
        }
        ready!(this.poll_start_raw_write(context))?;
        this.closed = true;
        this.shutdown_transport_started = true;
        let waker = this.io_waker(context, false);
        let result = Pin::new(&mut this.socket).poll_shutdown(&mut Context::from_waker(&waker));
        ready!(this.record_write(result))?;
        this.shutdown_done = true;
        Poll::Ready(Ok(()))
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncRead for TlsRecordStream<S> {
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
            if !this.shutdown_transport_started {
                if let Poll::Ready(Err(error)) = this.poll_drain_output_read(context) {
                    return Poll::Ready(Err(error));
                }
            }
            ready!(this.poll_record(context))?;
        }
        context.waker().wake_by_ref();
        Poll::Pending
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncWrite for TlsRecordStream<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        context: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        this.check_writer()?;
        if this.write_mode == WriteMode::Raw {
            return Pin::new(this).poll_write_direct(context, bytes);
        }
        if this.closed {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        if this.write_mode == WriteMode::Switching {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "TLS raw write transition is in progress",
            )));
        }
        if bytes.is_empty() {
            return Poll::Ready(Ok(0));
        }
        ready!(this.poll_drain_output(context))?;
        let result = this
            .tls
            .writer()
            .write(&bytes[..bytes.len().min(WRITE_CAPACITY)]);
        let count = ready!(this.record_write(Poll::Ready(result)))?;
        let result = this.fill_output();
        ready!(this.record_write(Poll::Ready(result)))?;
        Poll::Ready(Ok(count))
    }

    fn poll_flush(self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        this.check_writer()?;
        if this.write_mode != WriteMode::Tls {
            return Pin::new(this).poll_flush_direct(context);
        }
        this.poll_flush_tls(context)
    }

    fn poll_shutdown(self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        this.check_writer()?;
        if this.write_mode != WriteMode::Tls {
            return Pin::new(this).poll_shutdown_direct(context);
        }
        if this.shutdown_done {
            return Poll::Ready(Ok(()));
        }
        if !this.closed {
            this.tls.send_close_notify();
            this.closed = true;
        }
        if !this.shutdown_transport_started {
            ready!(this.poll_flush_tls(context))?;
            this.shutdown_transport_started = true;
        }
        let waker = this.io_waker(context, false);
        let result = Pin::new(&mut this.socket).poll_shutdown(&mut Context::from_waker(&waker));
        ready!(this.record_write(result))?;
        this.shutdown_done = true;
        Poll::Ready(Ok(()))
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
mod tests;

#[cfg(test)]
mod finished_tests;
