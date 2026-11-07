//! VLESS v0 TCP and Vision framing over a caller-owned, authenticated stream.
//! This crate does not resolve names, dial sockets, authenticate Reality, or
//! create tasks. Browser fingerprints and TLS/raw ownership stay in transport.

use std::fmt;
use std::io;
use std::pin::Pin;
use std::task::{ready, Context, Poll};

use mihomo_common::Destination;
use mihomo_protocol::valid_endpoint_host;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf};

mod vision;
pub use vision::{VisionStream, VisionTransport};
mod datagram;
pub mod xudp;
pub use datagram::VlessDatagram;

const VISION: &str = "xtls-rprx-vision";

/// Parsed UUID or Go-compatible UUIDv5-mapped text identity and exact supported
/// flow. Debug omits the identity.
#[derive(Clone)]
pub struct VlessConfig {
    uuid: [u8; 16],
    vision: bool,
}

impl VlessConfig {
    pub fn new(uuid: &str, flow: &str) -> io::Result<Self> {
        if uuid.is_empty() {
            return Err(invalid_input("VLESS UUID is missing"));
        }
        let uuid = uuid::Uuid::parse_str(uuid)
            .unwrap_or_else(|_| uuid::Uuid::new_v5(&uuid::Uuid::nil(), uuid.as_bytes()));
        let vision = match flow {
            "" => false,
            VISION => true,
            _ => return Err(invalid_input("VLESS flow is not supported")),
        };
        Ok(Self {
            uuid: *uuid.as_bytes(),
            vision,
        })
    }

    pub fn is_vision(&self) -> bool {
        self.vision
    }
}

impl fmt::Debug for VlessConfig {
    fn fmt(&self, output: &mut fmt::Formatter<'_>) -> fmt::Result {
        output
            .debug_struct("VlessConfig")
            .field("vision", &self.vision)
            .finish_non_exhaustive()
    }
}

fn encode_request(
    config: &VlessConfig,
    destination: &Destination,
    port: u16,
) -> io::Result<Vec<u8>> {
    if port == 0 {
        return Err(invalid_input("VLESS target port is zero"));
    }
    if let Destination::Domain(host) = destination {
        if host.len() > 255 || !valid_endpoint_host(host) {
            return Err(invalid_input("VLESS target name is invalid"));
        }
    }
    let mut request = request_prefix(config);
    request.push(1); // TCP
    request.extend_from_slice(&port.to_be_bytes());
    match destination {
        Destination::Ip(std::net::IpAddr::V4(ip)) => {
            request.push(1);
            request.extend_from_slice(&ip.octets());
        }
        Destination::Ip(std::net::IpAddr::V6(ip)) => {
            request.push(3);
            request.extend_from_slice(&ip.octets());
        }
        Destination::Domain(host) => {
            request.extend_from_slice(&[2, host.len() as u8]);
            request.extend_from_slice(host.as_bytes());
        }
    }
    Ok(request)
}

fn request_prefix(config: &VlessConfig) -> Vec<u8> {
    // Maximum TCP request: base18 + addon18 + command/port/type4 + domain256.
    let mut request = Vec::with_capacity(296);
    request.push(0);
    request.extend_from_slice(&config.uuid);
    if config.vision {
        request.extend_from_slice(&[18, 0x0a, 16]);
        request.extend_from_slice(VISION.as_bytes());
    } else {
        request.push(0);
    }
    request
}

/// Open one XUDP session over VLESS command3. Destinations are carried by
/// individual datagrams, so the initial request deliberately has no target.
pub async fn connect_mux<S>(
    mut transport: S,
    config: &VlessConfig,
) -> io::Result<VlessDatagram<VlessStream<S>>>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    if config.vision {
        return Err(invalid_input("Vision requires a raw-capable TLS transport"));
    }
    let mut request = request_prefix(config);
    request.push(3);
    transport.write_all(&request).await?;
    transport.flush().await?;
    Ok(VlessDatagram::new(VlessStream::new(transport)))
}

/// Open XUDP over an authenticated TLS1.3 Vision transport. The empty initial
/// Vision frame is sent immediately, just as for the TCP connector.
pub async fn connect_vision_mux<S>(
    mut transport: S,
    config: &VlessConfig,
) -> io::Result<VlessDatagram<VisionStream<VlessStream<S>>>>
where
    S: VisionTransport,
{
    if !config.vision {
        return Err(invalid_input("Vision connector requires the Vision flow"));
    }
    let mut request = request_prefix(config);
    request.push(3);
    transport.write_all(&request).await?;
    let mut stream = VisionStream::new(VlessStream::new(transport), config.uuid);
    stream.send_initial().await?;
    Ok(VlessDatagram::new(stream))
}

/// Send the request immediately, without waiting for server application data.
/// Vision requires [`connect_vision_tcp`] and an explicit raw-capable transport.
pub async fn connect_tcp<S>(
    mut transport: S,
    config: &VlessConfig,
    destination: &Destination,
    port: u16,
) -> io::Result<VlessStream<S>>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    if config.vision {
        return Err(invalid_input("Vision requires a raw-capable TLS transport"));
    }
    let request = encode_request(config, destination, port)?;
    transport.write_all(&request).await?;
    transport.flush().await?;
    Ok(VlessStream::new(transport))
}

/// The caller must complete and authenticate TLS1.3 before calling this
/// connector. Both the VLESS request and initial empty padding are flushed so
/// server-first traffic does not depend on a client application write.
pub async fn connect_vision_tcp<S>(
    mut transport: S,
    config: &VlessConfig,
    destination: &Destination,
    port: u16,
) -> io::Result<VisionStream<VlessStream<S>>>
where
    S: VisionTransport,
{
    if !config.vision {
        return Err(invalid_input("Vision connector requires the Vision flow"));
    }
    let request = encode_request(config, destination, port)?;
    transport.write_all(&request).await?;
    let mut stream = VisionStream::new(VlessStream::new(transport), config.uuid);
    stream.send_initial().await?;
    Ok(stream)
}

/// Removes exactly one bounded response header before exposing application
/// bytes. Header and addon progress survives Pending and cancelled reads.
pub struct VlessStream<S> {
    inner: S,
    header: [u8; 2],
    header_have: usize,
    addon_left: usize,
    response_ready: bool,
    failed: bool,
}

impl<S> fmt::Debug for VlessStream<S> {
    fn fmt(&self, output: &mut fmt::Formatter<'_>) -> fmt::Result {
        output
            .debug_struct("VlessStream")
            .field("response_ready", &self.response_ready)
            .finish_non_exhaustive()
    }
}

impl<S> VlessStream<S> {
    fn new(inner: S) -> Self {
        Self {
            inner,
            header: [0; 2],
            header_have: 0,
            addon_left: 0,
            response_ready: false,
            failed: false,
        }
    }
}

impl<S: AsyncRead + Unpin> VlessStream<S> {
    fn poll_response(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.failed {
            return Poll::Ready(Err(invalid_data("VLESS response is invalid")));
        }
        if self.response_ready {
            return Poll::Ready(Ok(()));
        }
        while self.header_have < 2 {
            let mut output = ReadBuf::new(&mut self.header[self.header_have..]);
            if let Err(error) = ready!(Pin::new(&mut self.inner).poll_read(cx, &mut output)) {
                self.failed = true;
                return Poll::Ready(Err(error));
            }
            let length = output.filled().len();
            if length == 0 {
                self.failed = true;
                return Poll::Ready(Err(truncated("VLESS response header is truncated")));
            }
            self.header_have += length;
            if self.header_have == 2 {
                if self.header[0] != 0 {
                    self.failed = true;
                    return Poll::Ready(Err(invalid_data("VLESS response version is invalid")));
                }
                self.addon_left = usize::from(self.header[1]);
            }
        }
        let mut scratch = [0; 255];
        while self.addon_left != 0 {
            let mut output = ReadBuf::new(&mut scratch[..self.addon_left]);
            if let Err(error) = ready!(Pin::new(&mut self.inner).poll_read(cx, &mut output)) {
                self.failed = true;
                return Poll::Ready(Err(error));
            }
            let length = output.filled().len();
            if length == 0 {
                self.failed = true;
                return Poll::Ready(Err(truncated("VLESS response addons are truncated")));
            }
            self.addon_left -= length;
        }
        self.response_ready = true;
        Poll::Ready(Ok(()))
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for VlessStream<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if output.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        ready!(this.poll_response(cx))?;
        Pin::new(&mut this.inner).poll_read(cx, output)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for VlessStream<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().inner).poll_write(cx, bytes)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}

impl<S: VisionTransport> VisionTransport for VlessStream<S> {
    fn poll_read_direct(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        ready!(this.poll_response(cx))?;
        Pin::new(&mut this.inner).poll_read_direct(cx, output)
    }

    fn poll_write_direct(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().inner).poll_write_direct(cx, bytes)
    }

    fn poll_flush_direct(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_flush_direct(cx)
    }

    fn poll_shutdown_direct(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown_direct(cx)
    }
}

fn invalid_input(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message)
}

fn invalid_data(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

fn truncated(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::UnexpectedEof, message)
}

#[cfg(test)]
mod tests;
#[cfg(test)]
mod xudp_tests;
