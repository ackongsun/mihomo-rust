use super::{invalid_data, truncated};
use std::fmt;
use std::io;
use std::pin::Pin;
use std::task::{ready, Context, Poll};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf};

mod inspector;
use inspector::Inspector;

const CAPACITY: usize = 8192;
const CONTENT_LIMIT: usize = 4096;
const CONTROL_BUDGET: usize = 16;

/// An already authenticated TLS1.3 transport with independent directional
/// handoffs. Implementations must retain ownership of all buffered bytes.
///
/// The first direct read drains remaining decoded TLS plaintext, then any
/// already-read raw tail, then the socket. It must never interpret raw bytes as
/// new outer TLS records. The first direct write/flush/shutdown must first
/// flush all accepted outer TLS plaintext and ciphertext, without close_notify.
/// Direct shutdown sends only the raw write FIN and leaves reads usable.
///
/// Every method must be safe to retry after Pending and cancellation; normal
/// and direct modes must not allocate unbounded buffers or spawn watcher tasks.
pub trait VisionTransport: AsyncRead + AsyncWrite + Unpin {
    fn poll_read_direct(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>>;

    fn poll_write_direct(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>>;

    fn poll_flush_direct(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>>;

    fn poll_shutdown_direct(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>>;
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Mode {
    Framed,
    Tls,
    Direct,
}

/// One serially polled connection. Payload writes are copied into one fixed
/// 8192-byte heap buffer and acknowledged only once; subsequent writes, flush,
/// and shutdown drain it before doing anything else. Read-side payload is
/// delivered directly to the caller, with only a 21-byte header retained.
pub struct VisionStream<S> {
    inner: S,
    uuid: [u8; 16],
    read_mode: Mode,
    read_header: [u8; 21],
    read_have: usize,
    read_first: bool,
    read_content: usize,
    read_padding: usize,
    read_command: u8,
    read_frame: bool,
    read_eof: bool,
    write_mode: Mode,
    write_buffer: Vec<u8>,
    write_length: usize,
    write_offset: usize,
    write_after: Mode,
    write_first: bool,
    write_observations: usize,
    write_closed: bool,
    shutdown_done: bool,
    inspector: Inspector,
    failed: bool,
}

impl<S> fmt::Debug for VisionStream<S> {
    fn fmt(&self, output: &mut fmt::Formatter<'_>) -> fmt::Result {
        output.debug_struct("VisionStream").finish_non_exhaustive()
    }
}

impl<S: VisionTransport> VisionStream<S> {
    pub(crate) fn new(inner: S, uuid: [u8; 16]) -> Self {
        Self {
            inner,
            uuid,
            read_mode: Mode::Framed,
            read_header: [0; 21],
            read_have: 0,
            read_first: true,
            read_content: 0,
            read_padding: 0,
            read_command: 0,
            read_frame: false,
            read_eof: false,
            write_mode: Mode::Framed,
            write_buffer: vec![0; CAPACITY],
            write_length: 0,
            write_offset: 0,
            write_after: Mode::Framed,
            write_first: true,
            write_observations: 8,
            write_closed: false,
            shutdown_done: false,
            inspector: Inspector::new(),
            failed: false,
        }
    }

    pub(crate) async fn send_initial(&mut self) -> io::Result<()> {
        self.queue_frame(&[], 0, true)?;
        self.flush().await
    }

    fn queue_frame(&mut self, bytes: &[u8], command: u8, long: bool) -> io::Result<()> {
        let padding = if bytes.len() < 900 {
            if long {
                900 - bytes.len() + random_below(500)?
            } else {
                random_below(256)?
            }
        } else {
            0
        };
        let offset = if self.write_first { 16 } else { 0 };
        if self.write_first {
            self.write_buffer[..16].copy_from_slice(&self.uuid);
        }
        self.write_buffer[offset] = command;
        self.write_buffer[offset + 1..offset + 3]
            .copy_from_slice(&(bytes.len() as u16).to_be_bytes());
        self.write_buffer[offset + 3..offset + 5].copy_from_slice(&(padding as u16).to_be_bytes());
        let content_start = offset + 5;
        self.write_buffer[content_start..content_start + bytes.len()].copy_from_slice(bytes);
        self.write_length = content_start + bytes.len() + padding;
        self.write_buffer[content_start + bytes.len()..self.write_length].fill(0);
        self.write_offset = 0;
        self.write_after = match command {
            0 => Mode::Framed,
            1 => Mode::Tls,
            2 => Mode::Direct,
            _ => unreachable!(),
        };
        self.write_first = false;
        Ok(())
    }

    fn poll_drain(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.failed {
            return Poll::Ready(Err(invalid_data("Vision connection failed")));
        }
        if self.write_length == 0 {
            return Poll::Ready(Ok(()));
        }
        while self.write_offset < self.write_length {
            let result = ready!(Pin::new(&mut self.inner)
                .poll_write(cx, &self.write_buffer[self.write_offset..self.write_length],));
            match result {
                Ok(0) => {
                    self.failed = true;
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "Vision frame could not be written",
                    )));
                }
                Ok(length) => self.write_offset += length,
                Err(error) => {
                    self.failed = true;
                    return Poll::Ready(Err(error));
                }
            }
        }
        if self.write_after == Mode::Direct {
            // Retain the completed pending frame until every outer TLS byte
            // is flushed. Cancellation cannot acknowledge the handoff early.
            if let Err(error) = ready!(Pin::new(&mut self.inner).poll_flush(cx)) {
                self.failed = true;
                return Poll::Ready(Err(error));
            }
        }
        self.write_mode = self.write_after;
        self.write_length = 0;
        self.write_offset = 0;
        Poll::Ready(Ok(()))
    }

    fn poll_read_inner(
        &mut self,
        cx: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.failed {
            return Poll::Ready(Err(invalid_data("Vision connection failed")));
        }
        if output.remaining() == 0 || self.read_eof {
            return Poll::Ready(Ok(()));
        }
        for _ in 0..CONTROL_BUDGET {
            match self.read_mode {
                Mode::Tls => return Pin::new(&mut self.inner).poll_read(cx, output),
                Mode::Direct => {
                    return Pin::new(&mut self.inner).poll_read_direct(cx, output);
                }
                Mode::Framed => {}
            }
            if !self.read_frame {
                let needed = if self.read_first { 21 } else { 5 };
                while self.read_have < needed {
                    let mut part = ReadBuf::new(&mut self.read_header[self.read_have..needed]);
                    ready!(Pin::new(&mut self.inner).poll_read(cx, &mut part))?;
                    let length = part.filled().len();
                    if length == 0 {
                        if self.read_have == 0 {
                            self.read_eof = true;
                            return Poll::Ready(Ok(()));
                        }
                        return Poll::Ready(Err(truncated("Vision header is truncated")));
                    }
                    self.read_have += length;
                }
                let offset = if self.read_first { 16 } else { 0 };
                if self.read_first && self.read_header[..16] != self.uuid {
                    return Poll::Ready(Err(invalid_data("Vision response identity is invalid")));
                }
                self.read_command = self.read_header[offset];
                if self.read_command > 2 {
                    return Poll::Ready(Err(invalid_data("Vision command is invalid")));
                }
                self.read_content = usize::from(u16::from_be_bytes([
                    self.read_header[offset + 1],
                    self.read_header[offset + 2],
                ]));
                self.read_padding = usize::from(u16::from_be_bytes([
                    self.read_header[offset + 3],
                    self.read_header[offset + 4],
                ]));
                self.read_first = false;
                self.read_have = 0;
                self.read_frame = true;
            }
            if self.read_content != 0 {
                let capacity = self.read_content.min(output.remaining());
                let mut part = ReadBuf::new(&mut output.initialize_unfilled()[..capacity]);
                ready!(Pin::new(&mut self.inner).poll_read(cx, &mut part))?;
                let length = part.filled().len();
                if length == 0 {
                    return Poll::Ready(Err(truncated("Vision content is truncated")));
                }
                self.inspector.observe_server(part.filled());
                self.read_content -= length;
                output.advance(length);
                // Never return Pending after putting application bytes in the
                // caller buffer. Padding and the handoff progress on next read.
                return Poll::Ready(Ok(()));
            }
            let mut padding = [0; 512];
            while self.read_padding != 0 {
                let capacity = self.read_padding.min(padding.len());
                let mut part = ReadBuf::new(&mut padding[..capacity]);
                ready!(Pin::new(&mut self.inner).poll_read(cx, &mut part))?;
                let length = part.filled().len();
                if length == 0 {
                    return Poll::Ready(Err(truncated("Vision padding is truncated")));
                }
                self.read_padding -= length;
            }
            self.read_frame = false;
            self.read_mode = match self.read_command {
                0 => Mode::Framed,
                1 => Mode::Tls,
                2 if self.inspector.direct_allowed() => Mode::Direct,
                2 => {
                    return Poll::Ready(Err(invalid_data(
                        "Vision direct mode requires inner TLS1.3",
                    )));
                }
                _ => unreachable!(),
            };
        }
        // A peer sending only empty/control frames cannot monopolize a poll.
        cx.waker().wake_by_ref();
        Poll::Pending
    }
}

impl<S: VisionTransport> AsyncRead for VisionStream<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let result = this.poll_read_inner(cx, output);
        if matches!(result, Poll::Ready(Err(_))) {
            this.failed = true;
        }
        result
    }
}

impl<S: VisionTransport> AsyncWrite for VisionStream<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if this.write_closed {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "Vision write half is closed",
            )));
        }
        ready!(this.poll_drain(cx))?;
        if bytes.is_empty() {
            return Poll::Ready(Ok(0));
        }
        match this.write_mode {
            Mode::Tls => return Pin::new(&mut this.inner).poll_write(cx, bytes),
            Mode::Direct => return Pin::new(&mut this.inner).poll_write_direct(cx, bytes),
            Mode::Framed => {}
        }
        let length = bytes.len().min(CONTENT_LIMIT);
        let bytes = &bytes[..length];
        this.inspector.observe_client(bytes);
        this.write_observations = this.write_observations.saturating_sub(1);
        let application = bytes.len() > 6 && bytes.starts_with(&[23, 3, 3]);
        let command = if this.inspector.is_tls() && application {
            if this.inspector.direct_allowed() {
                2
            } else {
                1
            }
        } else if !this.inspector.is_tls() && this.write_observations == 0 {
            1
        } else {
            0
        };
        this.queue_frame(bytes, command, this.inspector.is_tls())?;
        Poll::Ready(Ok(length))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        ready!(this.poll_drain(cx))?;
        if this.write_mode == Mode::Direct {
            Pin::new(&mut this.inner).poll_flush_direct(cx)
        } else {
            Pin::new(&mut this.inner).poll_flush(cx)
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.shutdown_done {
            return Poll::Ready(Ok(()));
        }
        this.write_closed = true;
        ready!(this.poll_drain(cx))?;
        let result = if this.write_mode == Mode::Direct {
            Pin::new(&mut this.inner).poll_shutdown_direct(cx)
        } else {
            Pin::new(&mut this.inner).poll_shutdown(cx)
        };
        if matches!(result, Poll::Ready(Ok(()))) {
            this.shutdown_done = true;
        }
        result
    }
}

fn random_below(bound: usize) -> io::Result<usize> {
    let threshold = u16::MAX - (u16::MAX % bound as u16);
    loop {
        let mut bytes = [0; 2];
        getrandom::fill(&mut bytes)
            .map_err(|_| io::Error::other("Vision padding randomness is unavailable"))?;
        let value = u16::from_ne_bytes(bytes);
        if value < threshold {
            return Ok(usize::from(value) % bound);
        }
    }
}
