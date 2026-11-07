//! An established outbound tunnel: a connected [`ProxyStream`] plus any bytes a
//! dial handshake read beyond its protocol reply.
//!
//! cpp keeps such over-read bytes in the channel's internal buffer and drains
//! them before the socket; a dial that hands back a stream replays them the
//! same way, so early tunnel payload is never lost.

use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};

use mihomo_transport::ProxyStream;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

/// A connected TCP stream with an optional handshake over-read prefix.
///
/// Reads serve [`prefix`](Self::prefix) first and fall through to the socket
/// once it is exhausted; writes go straight to the socket.
#[derive(Debug)]
pub struct TunnelStream {
    inner: ProxyStream,
    prefix: Vec<u8>,
    prefix_offset: usize,
}

impl TunnelStream {
    /// The local endpoint of the established outbound socket (SOCKS BND).
    pub fn local_addr(&self) -> io::Result<std::net::SocketAddr> {
        self.inner.local_addr()
    }

    /// Wrap `inner`, replaying `prefix` before any socket bytes.
    pub fn new(inner: impl Into<ProxyStream>, prefix: Vec<u8>) -> Self {
        Self {
            inner: inner.into(),
            prefix,
            prefix_offset: 0,
        }
    }

    /// Bytes read beyond the handshake reply, served before the socket.
    pub fn prefix(&self) -> &[u8] {
        &self.prefix
    }

    /// Number of prefix bytes not yet delivered to readers.
    pub fn prefix_remaining(&self) -> usize {
        self.prefix.len() - self.prefix_offset
    }
}

impl AsyncRead for TunnelStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let remaining = &this.prefix[this.prefix_offset..];
        if !remaining.is_empty() {
            let take = remaining.len().min(buf.remaining());
            buf.put_slice(&remaining[..take]);
            this.prefix_offset += take;
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut this.inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for TunnelStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().inner).poll_write(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};

    #[tokio::test]
    async fn prefix_is_served_before_socket_bytes() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let server_addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            socket.write_all(b"from-socket").await.unwrap();
            let mut echo = [0u8; 4];
            socket.read_exact(&mut echo).await.unwrap();
            assert_eq!(&echo, b"echo");
        });
        let stream = TcpStream::connect(server_addr).await.unwrap();
        let mut tunnel = TunnelStream::new(stream, b"prefix-".to_vec());
        assert_eq!(tunnel.prefix(), b"prefix-");
        assert_eq!(tunnel.prefix_remaining(), 7);

        let mut data = [0u8; 18];
        tunnel.read_exact(&mut data).await.unwrap();
        assert_eq!(&data, b"prefix-from-socket");
        assert_eq!(tunnel.prefix_remaining(), 0);
        tunnel.write_all(b"echo").await.unwrap();
        server.await.unwrap();
    }

    #[tokio::test]
    async fn empty_prefix_reads_the_socket_directly() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let server_addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            socket.write_all(b"hello").await.unwrap();
        });
        let stream = TcpStream::connect(server_addr).await.unwrap();
        let mut tunnel = TunnelStream::new(stream, Vec::new());
        let mut data = [0u8; 5];
        tunnel.read_exact(&mut data).await.unwrap();
        assert_eq!(&data, b"hello");
        server.await.unwrap();
    }
}
