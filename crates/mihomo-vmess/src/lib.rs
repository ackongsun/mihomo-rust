//! Bounded VMess AEAD client over caller-owned asynchronous streams.
//! Protocol layout/framing is adapted from shoes 0.3.2; see UPSTREAM.md and
//! LICENSE-shoes. Cryptographic primitives come from ring and RustCrypto.
//! This crate performs no DNS, dialing, runtime creation or task spawning.

use mihomo_common::Destination;
use std::fmt;
use std::future::poll_fn;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::task::{Context, Poll};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf};

mod body;
mod header;
mod kdf;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Security {
    Aes,
    ChaCha,
    None,
}
impl Security {
    fn wire(self) -> u8 {
        match self {
            Self::Aes => 3,
            Self::ChaCha => 4,
            Self::None => 5,
        }
    }
    fn auto() -> Self {
        if cfg!(any(
            target_arch = "x86_64",
            target_arch = "s390x",
            target_arch = "aarch64"
        )) {
            Self::Aes
        } else {
            Self::ChaCha
        }
    }
}
#[derive(Clone, Copy, PartialEq, Eq)]
enum Command {
    Tcp = 1,
    Udp = 2,
}

/// Compiled user key and protocol options. Legacy alterId is isolated; both
/// `none` and `zero` retain AEAD headers while using Go's unencrypted body.
#[derive(Clone)]
pub struct VmessConfig {
    key: [u8; 16],
    security: Security,
    padding: bool,
}
impl fmt::Debug for VmessConfig {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        out.debug_struct("VmessConfig")
            .field("security", &self.security)
            .field("padding", &self.padding)
            .finish_non_exhaustive()
    }
}
impl VmessConfig {
    pub fn new(uuid: &str, security: &str, alter_id: u32, padding: bool) -> io::Result<Self> {
        if alter_id != 0 {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "legacy VMess alterId is not supported",
            ));
        }
        if uuid.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "VMess UUID is missing",
            ));
        }
        let security = match security.to_ascii_lowercase().as_str() {
            "auto" => Security::auto(),
            "aes-128-gcm" => Security::Aes,
            "chacha20-poly1305" => Security::ChaCha,
            "none" | "zero" => Security::None,
            _ => {
                return Err(io::Error::new(
                    io::ErrorKind::Unsupported,
                    "VMess security is not supported",
                ))
            }
        };
        let uuid = uuid::Uuid::parse_str(uuid)
            .unwrap_or_else(|_| uuid::Uuid::new_v5(&uuid::Uuid::nil(), uuid.as_bytes()));
        Ok(Self {
            key: header::cmd_key(uuid.as_bytes()),
            security,
            padding,
        })
    }
}

/// Send a complete AEAD request without waiting for the first server payload.
/// The caller owns connection deadlines and must drop the socket if setup is
/// cancelled. Accepted body writes remain owned by the codec. Domains stay remote.
pub async fn connect_tcp<S: AsyncRead + AsyncWrite + Unpin>(
    stream: S,
    config: &VmessConfig,
    target: &Destination,
    port: u16,
) -> io::Result<VmessStream<S>> {
    connect(stream, config, target, port, Command::Tcp).await
}

/// A standard CommandUDP tunnel has one fixed target. Different destinations
/// require different tunnels; this is not packetaddr, XUDP or a mux session.
pub async fn connect_udp<S: AsyncRead + AsyncWrite + Unpin>(
    stream: S,
    config: &VmessConfig,
    target: SocketAddr,
) -> io::Result<VmessDatagram<S>> {
    Ok(VmessDatagram {
        stream: connect(
            stream,
            config,
            &Destination::Ip(target.ip()),
            target.port(),
            Command::Udp,
        )
        .await?,
    })
}

async fn connect<S: AsyncRead + AsyncWrite + Unpin>(
    mut stream: S,
    config: &VmessConfig,
    target: &Destination,
    port: u16,
    command: Command,
) -> io::Result<VmessStream<S>> {
    let (request, session) = header::request(config, target, port, command)?;
    let masked = config.security != Security::None;
    let reader = body::Direction::new(
        config.security,
        session.response_key,
        session.response_iv,
        masked,
        config.padding,
    )?;
    let writer = body::Direction::new(
        config.security,
        session.request_key,
        session.request_iv,
        masked,
        config.padding,
    )?;
    stream.write_all(&request).await?;
    stream.flush().await?;
    Ok(VmessStream {
        inner: stream,
        session,
        reader,
        writer,
        raw: !masked && command == Command::Tcp,
        udp: command == Command::Udp,
        phase: ReadPhase::HeaderLength,
        read_buffer: Vec::new(),
        read_filled: 0,
        write_buffer: Vec::new(),
        write_offset: 0,
        shutdown_started: false,
        write_failed: None,
    })
}

#[derive(Clone, Copy)]
enum ReadPhase {
    HeaderLength,
    Header(usize),
    Length,
    Data { length: usize, padding: usize },
    Ready { size: usize, offset: usize },
    Eof,
    Failed,
}

/// Serial connection state. Read storage grows at most to a 65535-byte wire
/// record; TCP writes consume at most 15000 plaintext bytes per record. Both
/// buffers are reused. There are no channels, queues or detached tasks.
pub struct VmessStream<S> {
    inner: S,
    session: header::Session,
    reader: body::Direction,
    writer: body::Direction,
    raw: bool,
    udp: bool,
    phase: ReadPhase,
    read_buffer: Vec<u8>,
    read_filled: usize,
    write_buffer: Vec<u8>,
    write_offset: usize,
    shutdown_started: bool,
    write_failed: Option<io::ErrorKind>,
}
impl<S> fmt::Debug for VmessStream<S> {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        out.debug_struct("VmessStream").finish_non_exhaustive()
    }
}

fn fill<S: AsyncRead + Unpin>(
    inner: &mut S,
    cx: &mut Context<'_>,
    buffer: &mut [u8],
    filled: &mut usize,
) -> Poll<io::Result<bool>> {
    while *filled < buffer.len() {
        let mut read = ReadBuf::new(&mut buffer[*filled..]);
        match Pin::new(&mut *inner).poll_read(cx, &mut read) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
            Poll::Ready(Ok(())) if read.filled().is_empty() => {
                return Poll::Ready(if *filled == 0 {
                    Ok(false)
                } else {
                    Err(io::ErrorKind::UnexpectedEof.into())
                })
            }
            Poll::Ready(Ok(())) => *filled += read.filled().len(),
        }
    }
    Poll::Ready(Ok(true))
}

impl<S: AsyncRead + AsyncWrite + Unpin> VmessStream<S> {
    fn resize_read(&mut self, length: usize) {
        if length > self.read_buffer.capacity() {
            self.read_buffer
                .reserve_exact(length - self.read_buffer.len());
        }
        self.read_buffer.resize(length, 0);
    }

    fn poll_header(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        loop {
            let length = match self.phase {
                ReadPhase::HeaderLength => 18,
                ReadPhase::Header(length) => length + 16,
                ReadPhase::Failed => return Poll::Ready(Err(invalid("VMess stream is unusable"))),
                _ => return Poll::Ready(Ok(())),
            };
            self.resize_read(length);
            match fill(
                &mut self.inner,
                cx,
                &mut self.read_buffer,
                &mut self.read_filled,
            ) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(error)) => {
                    self.phase = ReadPhase::Failed;
                    return Poll::Ready(Err(error));
                }
                Poll::Ready(Ok(false)) => {
                    self.phase = ReadPhase::Failed;
                    return Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into()));
                }
                Poll::Ready(Ok(true)) => {}
            }
            let next = match self.phase {
                ReadPhase::HeaderLength => self
                    .session
                    .response_length(&mut self.read_buffer)
                    .map(ReadPhase::Header),
                ReadPhase::Header(_) => self
                    .session
                    .response_header(&mut self.read_buffer)
                    .map(|_| ReadPhase::Length),
                _ => unreachable!(),
            };
            match next {
                Ok(phase) => {
                    self.phase = phase;
                    self.read_filled = 0;
                }
                Err(error) => {
                    self.phase = ReadPhase::Failed;
                    return Poll::Ready(Err(error));
                }
            }
        }
    }

    fn poll_record(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<Option<usize>>> {
        loop {
            match self.phase {
                ReadPhase::Eof => return Poll::Ready(Ok(None)),
                ReadPhase::Failed => return Poll::Ready(Err(invalid("VMess stream is unusable"))),
                ReadPhase::Ready { size, .. } => return Poll::Ready(Ok(Some(size))),
                ReadPhase::Length | ReadPhase::Data { .. } => {}
                _ => unreachable!(),
            }
            let length = match self.phase {
                ReadPhase::Length => 2,
                ReadPhase::Data { length, .. } => length,
                _ => unreachable!(),
            };
            self.resize_read(length);
            match fill(
                &mut self.inner,
                cx,
                &mut self.read_buffer,
                &mut self.read_filled,
            ) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(error)) => {
                    self.phase = ReadPhase::Failed;
                    return Poll::Ready(Err(error));
                }
                Poll::Ready(Ok(false)) => {
                    let clean = matches!(self.phase, ReadPhase::Length);
                    self.phase = if clean {
                        ReadPhase::Eof
                    } else {
                        ReadPhase::Failed
                    };
                    return Poll::Ready(if clean {
                        Ok(None)
                    } else {
                        Err(io::ErrorKind::UnexpectedEof.into())
                    });
                }
                Poll::Ready(Ok(true)) => {}
            }
            let result = match self.phase {
                ReadPhase::Length => self
                    .reader
                    .decode_length([self.read_buffer[0], self.read_buffer[1]])
                    .map(|(length, padding)| ReadPhase::Data { length, padding }),
                ReadPhase::Data { padding, .. } => self
                    .reader
                    .open(&mut self.read_buffer, padding)
                    .map(|size| {
                        if size == 0 && (!self.udp || self.writer.tag_len() == 0) {
                            ReadPhase::Eof
                        } else {
                            ReadPhase::Ready { size, offset: 0 }
                        }
                    }),
                _ => unreachable!(),
            };
            match result {
                Ok(phase) => {
                    self.phase = phase;
                    self.read_filled = 0;
                }
                Err(error) => {
                    self.phase = ReadPhase::Failed;
                    return Poll::Ready(Err(error));
                }
            }
        }
    }

    fn poll_drain(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while self.write_offset < self.write_buffer.len() {
            match Pin::new(&mut self.inner).poll_write(cx, &self.write_buffer[self.write_offset..])
            {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(error)) => {
                    self.write_failed = Some(error.kind());
                    self.write_buffer.clear();
                    return Poll::Ready(Err(error));
                }
                Poll::Ready(Ok(0)) => {
                    self.write_failed = Some(io::ErrorKind::WriteZero);
                    self.write_buffer.clear();
                    return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
                }
                Poll::Ready(Ok(count)) => self.write_offset += count,
            }
        }
        self.write_offset = 0;
        self.write_buffer.clear();
        Poll::Ready(Ok(()))
    }

    fn poll_frame(&mut self, cx: &mut Context<'_>, data: &[u8]) -> Poll<io::Result<usize>> {
        if let Some(kind) = self.write_failed {
            return Poll::Ready(Err(io::Error::new(kind, "VMess writer is unusable")));
        }
        // Drain the previously accepted frame before touching this input.
        // Pending therefore never retains or acknowledges this caller's bytes.
        std::task::ready!(self.poll_drain(cx))?;
        if let Err(error) = self.writer.encode(data, &mut self.write_buffer) {
            // A caller-side size error has no protocol side effect and can
            // be retried. Crypto/nonce failures permanently retire writes.
            if error.kind() != io::ErrorKind::InvalidInput {
                self.write_failed = Some(error.kind());
                self.write_buffer.clear();
            }
            return Poll::Ready(Err(error));
        }
        // The frame now owns a bounded copy. Make progress while the socket is
        // writable so a small request does not wait for a later flush/read.
        // Pending still acknowledges accepted input; any drain error is sticky
        // and is reported by the next write, flush or shutdown.
        let _ = self.poll_drain(cx);
        Poll::Ready(Ok(data.len()))
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncRead for VmessStream<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        out: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if out.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        let this = self.get_mut();
        std::task::ready!(this.poll_header(cx))?;
        if this.raw {
            return Pin::new(&mut this.inner).poll_read(cx, out);
        }
        if std::task::ready!(this.poll_record(cx))?.is_none() {
            return Poll::Ready(Ok(()));
        }
        let ReadPhase::Ready { size, offset } = this.phase else {
            unreachable!()
        };
        let count = (size - offset).min(out.remaining());
        out.put_slice(&this.read_buffer[offset..offset + count]);
        this.phase = if offset + count == size {
            ReadPhase::Length
        } else {
            ReadPhase::Ready {
                size,
                offset: offset + count,
            }
        };
        Poll::Ready(Ok(()))
    }
}
impl<S: AsyncRead + AsyncWrite + Unpin> AsyncWrite for VmessStream<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if this.shutdown_started {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        if let Some(kind) = this.write_failed {
            return Poll::Ready(Err(io::Error::new(kind, "VMess writer is unusable")));
        }
        if this.raw {
            return Pin::new(&mut this.inner).poll_write(cx, data);
        }
        if data.is_empty() {
            return Poll::Ready(Ok(0));
        }
        // Go's native VMess inbound can consume only 4 KiB from its initial
        // decrypted frame before replacing the handshake reader. Keeping that
        // first frame within the initial read avoids losing its buffered tail.
        // Later TCP frames retain the ordinary 15 KiB limit; UDP is separate.
        let limit = if this.writer.counter == 0 {
            4096
        } else {
            15000
        };
        this.poll_frame(cx, &data[..data.len().min(limit)])
    }
    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if let Some(kind) = this.write_failed {
            return Poll::Ready(Err(io::Error::new(kind, "VMess writer is unusable")));
        }
        std::task::ready!(this.poll_drain(cx))?;
        let result = Pin::new(&mut this.inner).poll_flush(cx);
        if let Poll::Ready(Err(error)) = &result {
            this.write_failed = Some(error.kind());
        }
        result
    }
    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if let Some(kind) = this.write_failed {
            return Poll::Ready(Err(io::Error::new(kind, "VMess writer is unusable")));
        }
        std::task::ready!(this.poll_drain(cx))?;
        if !this.shutdown_started {
            this.shutdown_started = true;
            if !this.raw {
                if let Err(error) = this.writer.encode(&[], &mut this.write_buffer) {
                    this.write_failed = Some(error.kind());
                    this.write_buffer.clear();
                    return Poll::Ready(Err(error));
                }
            }
        }
        std::task::ready!(this.poll_drain(cx))?;
        Pin::new(&mut this.inner).poll_shutdown(cx)
    }
}

/// Datagram framing is separate from AsyncRead so no message can be split,
/// coalesced or silently truncated by stream-copy helpers.
pub struct VmessDatagram<S> {
    stream: VmessStream<S>,
}
impl<S> fmt::Debug for VmessDatagram<S> {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        out.debug_struct("VmessDatagram").finish_non_exhaustive()
    }
}
impl<S: AsyncRead + AsyncWrite + Unpin> VmessDatagram<S> {
    /// Partial records remain owned by the channel across cancellation. A later
    /// send completes the accepted old packet before accepting the next one;
    /// cancellation does not guarantee that the old packet was unsent.
    pub async fn send_packet(&mut self, payload: &[u8]) -> io::Result<()> {
        if payload.is_empty() && self.stream.writer.tag_len() == 0 {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "empty VMess none/zero UDP packets are indistinguishable from EOF",
            ));
        }
        poll_fn(|cx| self.stream.poll_frame(cx, payload)).await?;
        self.stream.flush().await
    }
    pub async fn recv_packet(&mut self, out: &mut [u8]) -> io::Result<Option<usize>> {
        poll_fn(|cx| {
            std::task::ready!(self.stream.poll_header(cx))?;
            let Some(size) = std::task::ready!(self.stream.poll_record(cx))? else {
                return Poll::Ready(Ok(None));
            };
            self.stream.phase = ReadPhase::Length;
            if size > out.len() {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "VMess receive buffer is smaller than its datagram",
                )));
            }
            out[..size].copy_from_slice(&self.stream.read_buffer[..size]);
            Poll::Ready(Ok(Some(size)))
        })
        .await
    }
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

#[cfg(test)]
mod tests;
