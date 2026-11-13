//! Trojan TCP and UDP framing over caller-owned authenticated TLS or WSS IO.
//!
//! The caller owns TLS verification, DNS, dialing, deadlines and peer policy.
//! There are no additional tasks, queues, runtimes or hidden network operations.

use mihomo_common::{BoundedBuffer, Destination};
use mihomo_protocol::{
    encode_socks5_udp_header, parse_socks_address, socks_address_to_destination, Parse, ATYP_IPV4,
    ATYP_IPV6,
};
use sha2::{Digest, Sha224};
use std::fmt;
use std::future::poll_fn;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::task::{ready, Context, Poll};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf};

const MAX_FRAME_PAYLOAD: usize = 8192;
// Maximum IPv6 UDP payload, matching mihomo-cpp's explicit datagram bound.
// Go's wire writer splits each larger datagram into independent 8192B frames.
const MAX_DATAGRAM_PAYLOAD: usize = 65527;
const MAX_READ_FRAME: usize = 259 + 4 + MAX_FRAME_PAYLOAD;
// Eight IPv6-addressed frames cover the maximum accepted outgoing datagram.
const MAX_WRITE_WIRE: usize = MAX_DATAGRAM_PAYLOAD + 8 * (19 + 4);

/// Precomputed lowercase SHA224 authentication key. Debug omits credentials.
#[derive(Clone)]
pub struct TrojanConfig {
    key: [u8; 56],
}

impl TrojanConfig {
    /// Hash exact password bytes, including an empty password, without trimming.
    pub fn new(password: &str) -> io::Result<Self> {
        if password.len() > 4096 {
            return Err(invalid_input("Trojan password exceeds its size limit"));
        }
        let digest = Sha224::digest(password.as_bytes());
        let mut key = [0; 56];
        const HEX: &[u8; 16] = b"0123456789abcdef";
        for (index, byte) in digest.iter().copied().enumerate() {
            key[index * 2] = HEX[usize::from(byte >> 4)];
            key[index * 2 + 1] = HEX[usize::from(byte & 15)];
        }
        Ok(Self { key })
    }
}

impl fmt::Debug for TrojanConfig {
    fn fmt(&self, output: &mut fmt::Formatter<'_>) -> fmt::Result {
        output.debug_struct("TrojanConfig").finish_non_exhaustive()
    }
}

async fn write_request<S: AsyncWrite + Unpin>(
    transport: &mut S,
    config: &TrojanConfig,
    command: u8,
    destination: &Destination,
    port: u16,
) -> io::Result<()> {
    if port == 0
        || matches!(destination, Destination::Domain(host) if host.bytes().any(|byte| byte <= 32 || byte >= 127))
    {
        return Err(invalid_input("Trojan target is invalid"));
    }
    let address = encode_socks5_udp_header(destination, port)
        .ok_or_else(|| invalid_input("Trojan target is invalid"))?;
    let mut request = Vec::with_capacity(320);
    request.extend_from_slice(&config.key);
    request.extend_from_slice(b"\r\n");
    request.push(command);
    request.extend_from_slice(&address.as_bytes()[3..]);
    request.extend_from_slice(b"\r\n");
    transport.write_all(&request).await?;
    transport.flush().await
}

/// Write and flush CONNECT immediately. Trojan has no server response prefix;
/// the returned stream preserves server-first bytes and its half-close behavior.
/// Dropping this handshake future also drops the owned transport.
pub async fn connect_tcp<S>(
    mut transport: S,
    config: &TrojanConfig,
    destination: &Destination,
    port: u16,
) -> io::Result<S>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    write_request(&mut transport, config, 1, destination, port).await?;
    Ok(transport)
}

/// Write UDP ASSOCIATE with the initial target, as Go mihomo does. Individual
/// frames can address different targets; this does not pin the association.
pub async fn connect_udp<S>(
    mut transport: S,
    config: &TrojanConfig,
    destination: &Destination,
    port: u16,
) -> io::Result<TrojanDatagram<S>>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    write_request(&mut transport, config, 3, destination, port).await?;
    Ok(TrojanDatagram::new(transport))
}

/// One UDP-over-stream association with fixed reusable heap buffers. Receive
/// progress and a whole pending outgoing datagram survive future cancellation.
/// The fixed outgoing capacity includes at most eight framing headers; neither
/// peer lengths nor per-packet traffic cause buffer growth or new allocations.
pub struct TrojanDatagram<S> {
    inner: S,
    read_buffer: BoundedBuffer,
    read_want: usize,
    read_address_size: usize,
    read_payload_size: Option<usize>,
    write_buffer: BoundedBuffer,
    write_pending: bool,
    failed: bool,
    eof: bool,
}

impl<S> fmt::Debug for TrojanDatagram<S> {
    fn fmt(&self, output: &mut fmt::Formatter<'_>) -> fmt::Result {
        output
            .debug_struct("TrojanDatagram")
            .finish_non_exhaustive()
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> TrojanDatagram<S> {
    fn new(inner: S) -> Self {
        Self {
            inner,
            read_buffer: BoundedBuffer::with_capacity(MAX_READ_FRAME),
            read_want: 1,
            read_address_size: 0,
            read_payload_size: None,
            write_buffer: BoundedBuffer::with_capacity(MAX_WRITE_WIRE),
            write_pending: false,
            failed: false,
            eof: false,
        }
    }

    /// Send to an already-resolved IP. Payloads over 8192 bytes become separate
    /// datagrams, matching Go rather than inventing a reassembly mechanism.
    /// A cancelled send retains all remaining frames. The next send drains
    /// those owned bytes before accepting its new datagram.
    pub async fn send(&mut self, target: SocketAddr, payload: &[u8]) -> io::Result<()> {
        if target.port() == 0 || payload.len() > MAX_DATAGRAM_PAYLOAD {
            return Err(invalid_input("Trojan UDP target or payload is invalid"));
        }
        poll_fn(|cx| self.poll_flush_send(cx)).await?;
        let address = encode_socks5_udp_header(&Destination::Ip(target.ip()), target.port())
            .expect("IP targets always fit SOCKS address storage");
        let address = &address.as_bytes()[3..];
        // At least one frame represents an empty datagram. The checked payload
        // bound proves the total fits MAX_WRITE_WIRE, even for eight IPv6 frames.
        for chunk in payload
            .chunks(MAX_FRAME_PAYLOAD)
            .chain(payload.is_empty().then_some(&[][..]))
        {
            let length = (chunk.len() as u16).to_be_bytes();
            for bytes in [address, length.as_slice(), b"\r\n", chunk] {
                self.write_buffer
                    .append(bytes)
                    .expect("bounded datagram and headers fit write storage");
            }
        }
        self.write_pending = true;
        poll_fn(|cx| self.poll_flush_send(cx)).await
    }

    /// Receive one complete IP-source frame. None is orderly EOF, while
    /// Some((0, source)) is an empty datagram. A short output returns InvalidInput
    /// and retains the frame for retry. Domain sources fail, matching Go's
    /// UDPAddr conversion; this layer never resolves a server-provided name.
    pub async fn recv(&mut self, output: &mut [u8]) -> io::Result<Option<(usize, SocketAddr)>> {
        poll_fn(|cx| {
            let result = self.poll_recv(cx, output);
            if let Poll::Ready(Err(error)) = &result {
                if error.kind() != io::ErrorKind::InvalidInput {
                    self.failed = true;
                }
            }
            result
        })
        .await
    }

    fn poll_flush_send(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.failed || self.eof {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "Trojan UDP session is closed",
            )));
        }
        if !self.write_pending {
            return Poll::Ready(Ok(()));
        }
        while !self.write_buffer.is_empty() {
            match ready!(Pin::new(&mut self.inner).poll_write(cx, self.write_buffer.readable())) {
                Ok(0) => {
                    self.failed = true;
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "Trojan UDP frame could not be written",
                    )));
                }
                Ok(length) => self
                    .write_buffer
                    .consume(length)
                    .expect("writer cannot consume more than its input"),
                Err(error) => {
                    self.failed = true;
                    return Poll::Ready(Err(error));
                }
            }
        }
        if let Err(error) = ready!(Pin::new(&mut self.inner).poll_flush(cx)) {
            self.failed = true;
            return Poll::Ready(Err(error));
        }
        self.write_pending = false;
        Poll::Ready(Ok(()))
    }

    fn poll_recv(
        &mut self,
        cx: &mut Context<'_>,
        output: &mut [u8],
    ) -> Poll<io::Result<Option<(usize, SocketAddr)>>> {
        if self.failed {
            return Poll::Ready(Err(invalid_data("Trojan UDP session failed")));
        }
        if self.eof {
            return Poll::Ready(Ok(None));
        }
        loop {
            while self.read_buffer.len() < self.read_want {
                let remaining = self.read_want - self.read_buffer.len();
                let mut part = ReadBuf::new(&mut self.read_buffer.tail_mut()[..remaining]);
                ready!(Pin::new(&mut self.inner).poll_read(cx, &mut part))?;
                let length = part.filled().len();
                if length == 0 {
                    if self.read_buffer.is_empty() {
                        self.eof = true;
                        return Poll::Ready(Ok(None));
                    }
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "Trojan UDP frame is truncated",
                    )));
                }
                self.read_buffer
                    .commit(length)
                    .expect("read is bounded by available buffer storage");
            }
            if self.read_address_size == 0 {
                self.read_address_size = match self.read_buffer.readable()[0] {
                    ATYP_IPV4 => 7,
                    ATYP_IPV6 => 19,
                    _ => return Poll::Ready(Err(invalid_data("Trojan UDP source must be an IP"))),
                };
                self.read_want = self.read_address_size + 4;
                continue;
            }
            if self.read_payload_size.is_none() {
                let bytes = self.read_buffer.readable();
                let size = self.read_address_size;
                let length = usize::from(u16::from_be_bytes([bytes[size], bytes[size + 1]]));
                if length > MAX_FRAME_PAYLOAD || &bytes[size + 2..size + 4] != b"\r\n" {
                    return Poll::Ready(Err(invalid_data("Trojan UDP length or CRLF is invalid")));
                }
                self.read_payload_size = Some(length);
                self.read_want += length;
                continue;
            }
            let bytes = self.read_buffer.readable();
            let Parse::Ready((address, _)) = parse_socks_address(bytes) else {
                return Poll::Ready(Err(invalid_data("Trojan UDP source is invalid")));
            };
            let Some(Destination::Ip(ip)) = socks_address_to_destination(&address) else {
                return Poll::Ready(Err(invalid_data("Trojan UDP source must be an IP")));
            };
            let source = SocketAddr::new(ip, address.port);
            let payload = &bytes[self.read_address_size + 4..];
            if payload.len() > output.len() {
                return Poll::Ready(Err(invalid_input("Trojan UDP receive buffer is too small")));
            }
            let length = payload.len();
            output[..length].copy_from_slice(payload);
            self.read_buffer
                .consume(self.read_want)
                .expect("complete frame consumes the read buffer");
            self.read_want = 1;
            self.read_address_size = 0;
            self.read_payload_size = None;
            return Poll::Ready(Ok(Some((length, source))));
        }
    }
}

fn invalid_input(reason: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, reason)
}

fn invalid_data(reason: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, reason)
}

#[cfg(test)]
mod tests;
