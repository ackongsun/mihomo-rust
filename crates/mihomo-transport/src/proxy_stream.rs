//! Owned async streams shared by proxy protocols.

use std::fmt;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::task::{Context, Poll};

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpStream;

/// An owned codec layer. Protocol crates can wrap a transport without
/// depending on this crate or adding a second runtime.
pub trait ProxyIo: AsyncRead + AsyncWrite + Unpin + Send {}

impl<T: AsyncRead + AsyncWrite + Unpin + Send> ProxyIo for T {}

/// An owned plain, TLS or Shadowsocks proxy transport. Dropping a handshake or stream
/// closes its socket; deadlines and cancellation belong to the caller.
pub enum ProxyStream {
    Plain(TcpStream),
    Tls(Box<tokio_rustls::client::TlsStream<TcpStream>>),
    Shadowsocks(Box<mihomo_shadowsocks::SsStream>),
    Codec {
        inner: Box<dyn ProxyIo>,
        local: SocketAddr,
        peer: SocketAddr,
    },
}

impl fmt::Debug for ProxyStream {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ProxyStream")
            .field(
                "kind",
                &match self {
                    Self::Plain(_) => "tcp",
                    Self::Tls(_) => "tls",
                    Self::Shadowsocks(_) => "shadowsocks",
                    Self::Codec { .. } => "codec",
                },
            )
            .finish_non_exhaustive()
    }
}

impl From<TcpStream> for ProxyStream {
    fn from(stream: TcpStream) -> Self {
        Self::Plain(stream)
    }
}

impl ProxyStream {
    /// Keep the actual socket endpoints while owning an arbitrary bounded
    /// codec. Its Debug is deliberately never delegated to the inner layer.
    pub fn with_codec(inner: impl ProxyIo + 'static, local: SocketAddr, peer: SocketAddr) -> Self {
        Self::Codec {
            inner: Box::new(inner),
            local,
            peer,
        }
    }

    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        match self {
            Self::Plain(stream) => stream.local_addr(),
            Self::Tls(stream) => stream.get_ref().0.local_addr(),
            Self::Shadowsocks(stream) => stream.local_addr(),
            Self::Codec { local, .. } => Ok(*local),
        }
    }

    pub fn peer_addr(&self) -> io::Result<SocketAddr> {
        match self {
            Self::Plain(stream) => stream.peer_addr(),
            Self::Tls(stream) => stream.get_ref().0.peer_addr(),
            Self::Shadowsocks(stream) => stream.peer_addr(),
            Self::Codec { peer, .. } => Ok(*peer),
        }
    }
}

impl AsyncRead for ProxyStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        out: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Plain(stream) => Pin::new(stream).poll_read(cx, out),
            Self::Tls(stream) => Pin::new(stream.as_mut()).poll_read(cx, out),
            Self::Shadowsocks(stream) => Pin::new(stream.as_mut()).poll_read(cx, out),
            Self::Codec { inner, .. } => Pin::new(inner.as_mut()).poll_read(cx, out),
        }
    }
}

impl AsyncWrite for ProxyStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        match self.get_mut() {
            Self::Plain(stream) => Pin::new(stream).poll_write(cx, bytes),
            Self::Tls(stream) => Pin::new(stream.as_mut()).poll_write(cx, bytes),
            Self::Shadowsocks(stream) => Pin::new(stream.as_mut()).poll_write(cx, bytes),
            Self::Codec { inner, .. } => Pin::new(inner.as_mut()).poll_write(cx, bytes),
        }
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        match self.get_mut() {
            Self::Plain(stream) => Pin::new(stream).poll_write_vectored(cx, bytes),
            Self::Tls(stream) => Pin::new(stream.as_mut()).poll_write_vectored(cx, bytes),
            Self::Shadowsocks(stream) => Pin::new(stream.as_mut()).poll_write_vectored(cx, bytes),
            Self::Codec { inner, .. } => Pin::new(inner.as_mut()).poll_write_vectored(cx, bytes),
        }
    }

    fn is_write_vectored(&self) -> bool {
        match self {
            Self::Plain(stream) => stream.is_write_vectored(),
            Self::Tls(stream) => stream.is_write_vectored(),
            Self::Shadowsocks(stream) => stream.is_write_vectored(),
            Self::Codec { inner, .. } => inner.is_write_vectored(),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Plain(stream) => Pin::new(stream).poll_flush(cx),
            Self::Tls(stream) => Pin::new(stream.as_mut()).poll_flush(cx),
            Self::Shadowsocks(stream) => Pin::new(stream.as_mut()).poll_flush(cx),
            Self::Codec { inner, .. } => Pin::new(inner.as_mut()).poll_flush(cx),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Plain(stream) => Pin::new(stream).poll_shutdown(cx),
            Self::Tls(stream) => Pin::new(stream.as_mut()).poll_shutdown(cx),
            Self::Shadowsocks(stream) => Pin::new(stream.as_mut()).poll_shutdown(cx),
            Self::Codec { inner, .. } => Pin::new(inner.as_mut()).poll_shutdown(cx),
        }
    }
}
