//! An established outbound tunnel: a connected [`ProxyStream`] plus any bytes a
//! dial handshake read beyond its protocol reply.
//!
//! cpp keeps such over-read bytes in the channel's internal buffer and drains
//! them before the socket; a dial that hands back a stream replays them the
//! same way, so early tunnel payload is never lost.

use std::fmt;
use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};

use mihomo_transport::ProxyStream;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

/// A connected TCP stream with an optional handshake over-read prefix.
///
/// Reads serve [`prefix`](Self::prefix) first and fall through to the socket
/// once it is exhausted; writes go straight to the socket.
pub struct TunnelStream {
    inner: ProxyStream,
    prefix: Vec<u8>,
    prefix_offset: usize,
    on_error: Option<Box<dyn FnOnce(io::ErrorKind) + Send + Sync>>,
}

impl fmt::Debug for TunnelStream {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TunnelStream")
            .field("inner", &self.inner)
            .field("prefix_remaining", &self.prefix_remaining())
            .finish_non_exhaustive()
    }
}

impl TunnelStream {
    /// The local endpoint of the established outbound socket (SOCKS BND).
    pub fn local_addr(&self) -> io::Result<std::net::SocketAddr> {
        self.inner.local_addr()
    }

    pub fn peer_addr(&self) -> io::Result<std::net::SocketAddr> {
        self.inner.peer_addr()
    }

    /// Wrap `inner`, replaying `prefix` before any socket bytes.
    pub fn new(inner: impl Into<ProxyStream>, prefix: Vec<u8>) -> Self {
        Self {
            inner: inner.into(),
            prefix: if prefix.is_empty() {
                Vec::new()
            } else {
                prefix
            },
            prefix_offset: 0,
            on_error: None,
        }
    }

    /// Original over-read bytes while replay is in progress.
    ///
    /// Partial reads retain the complete prefix here. Once the final byte is
    /// delivered, this returns an empty slice and the allocation is released.
    pub fn prefix(&self) -> &[u8] {
        &self.prefix
    }

    /// Number of prefix bytes not yet delivered to readers.
    pub fn prefix_remaining(&self) -> usize {
        self.prefix.len() - self.prefix_offset
    }

    /// Report the first actual stream I/O failure. EOF and successful
    /// half-close do not report an error, and no background task is added.
    pub fn with_error_callback(
        mut self,
        on_error: impl FnOnce(io::ErrorKind) + Send + Sync + 'static,
    ) -> Self {
        self.on_error = Some(Box::new(on_error));
        self
    }

    fn report_error<T>(&mut self, result: Poll<io::Result<T>>) -> Poll<io::Result<T>> {
        if let Poll::Ready(Err(error)) = &result {
            if let Some(on_error) = self.on_error.take() {
                on_error(error.kind());
            }
        }
        result
    }
}

impl AsyncRead for TunnelStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        let this = self.get_mut();
        let remaining = &this.prefix[this.prefix_offset..];
        if !remaining.is_empty() {
            let take = remaining.len().min(buf.remaining());
            buf.put_slice(&remaining[..take]);
            this.prefix_offset += take;
            if this.prefix_offset == this.prefix.len() {
                this.prefix = Vec::new();
                this.prefix_offset = 0;
            }
            return Poll::Ready(Ok(()));
        }
        let result = Pin::new(&mut this.inner).poll_read(cx, buf);
        this.report_error(result)
    }
}

impl AsyncWrite for TunnelStream {
    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buffers: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        let result = Pin::new(&mut this.inner).poll_write_vectored(cx, buffers);
        this.report_error(result)
    }

    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }

    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        let result = Pin::new(&mut this.inner).poll_write(cx, buf);
        this.report_error(result)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let result = Pin::new(&mut this.inner).poll_flush(cx);
        this.report_error(result)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let result = Pin::new(&mut this.inner).poll_shutdown(cx);
        this.report_error(result)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{
        atomic::{AtomicUsize, Ordering},
        Arc,
    };
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};

    struct FailedIo;
    impl AsyncRead for FailedIo {
        fn poll_read(
            self: Pin<&mut Self>,
            _: &mut Context<'_>,
            _: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            Poll::Ready(Err(io::ErrorKind::ConnectionReset.into()))
        }
    }
    impl AsyncWrite for FailedIo {
        fn poll_write(
            self: Pin<&mut Self>,
            _: &mut Context<'_>,
            _: &[u8],
        ) -> Poll<io::Result<usize>> {
            Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()))
        }
        fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()))
        }
        fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()))
        }
    }

    #[tokio::test]
    async fn buffered_prefix_survives_and_stream_failure_reports_only_once() {
        let endpoint = "127.0.0.1:1".parse().unwrap();
        let count = Arc::new(AtomicUsize::new(0));
        let observed = Arc::clone(&count);
        let mut stream = TunnelStream::new(
            ProxyStream::with_codec(FailedIo, endpoint, endpoint),
            b"hello".to_vec(),
        )
        .with_error_callback(move |kind| {
            assert_eq!(kind, io::ErrorKind::ConnectionReset);
            observed.fetch_add(1, Ordering::Relaxed);
        });
        let mut buffer = [0; 5];
        stream.read_exact(&mut buffer).await.unwrap();
        assert_eq!(&buffer, b"hello");
        assert_eq!(count.load(Ordering::Relaxed), 0);
        assert_eq!(
            stream.read(&mut buffer).await.unwrap_err().kind(),
            io::ErrorKind::ConnectionReset
        );
        assert!(stream.write_all(b"payload").await.is_err());
        assert!(stream.flush().await.is_err());
        assert!(stream.shutdown().await.is_err());
        assert_eq!(count.load(Ordering::Relaxed), 1);
    }

    #[tokio::test]
    async fn eof_and_half_close_do_not_report_failure() {
        let (local, remote) = tokio::io::duplex(32);
        let endpoint = "127.0.0.1:1".parse().unwrap();
        let mut stream = TunnelStream::new(
            ProxyStream::with_codec(local, endpoint, endpoint),
            Vec::new(),
        )
        .with_error_callback(|_| panic!("ordinary EOF or half-close is not a failure"));
        stream.shutdown().await.unwrap();
        drop(remote);
        assert_eq!(stream.read(&mut [0; 1]).await.unwrap(), 0);
    }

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

    #[tokio::test]
    async fn replay_allocation_is_released_with_the_final_partial_read() {
        let endpoint = "127.0.0.1:1".parse().unwrap();
        let mut prefix = Vec::with_capacity(4096);
        prefix.extend_from_slice(b"early");
        let count = Arc::new(AtomicUsize::new(0));
        let observed = count.clone();
        let mut stream = TunnelStream::new(
            ProxyStream::with_codec(FailedIo, endpoint, endpoint),
            prefix,
        )
        .with_error_callback(move |kind| {
            assert_eq!(kind, io::ErrorKind::ConnectionReset);
            observed.fetch_add(1, Ordering::Relaxed);
        });
        let capacity = stream.prefix.capacity();
        assert!(capacity >= 4096);
        let mut first = [0; 2];
        assert_eq!(stream.read(&mut first).await.unwrap(), 2);
        assert_eq!(&first, b"ea");
        assert_eq!(stream.prefix(), b"early");
        assert_eq!(stream.prefix_remaining(), 3);
        assert_eq!(stream.prefix.capacity(), capacity);
        let mut last = [0; 16];
        assert_eq!(stream.read(&mut last).await.unwrap(), 3);
        assert_eq!(&last[..3], b"rly");
        // Free the allocation in this poll, even though the stream stays live.
        // clear() alone would retain all 4096 bytes.
        assert_eq!(stream.prefix.capacity(), 0);
        assert_eq!(stream.prefix_offset, 0);
        assert!(stream.prefix().is_empty());
        assert_eq!(stream.prefix_remaining(), 0);
        assert_eq!(count.load(Ordering::Relaxed), 0);
        assert_eq!(
            stream.read(&mut last).await.unwrap_err().kind(),
            io::ErrorKind::ConnectionReset
        );
        assert_eq!(count.load(Ordering::Relaxed), 1);
    }

    #[test]
    fn empty_replay_allocation_is_released_during_construction() {
        let endpoint = "127.0.0.1:1".parse().unwrap();
        let prefix = Vec::with_capacity(4096);
        assert!(prefix.capacity() >= 4096);
        let stream = TunnelStream::new(
            ProxyStream::with_codec(FailedIo, endpoint, endpoint),
            prefix,
        );
        assert_eq!(stream.prefix.capacity(), 0);
        assert!(stream.prefix().is_empty());
        assert_eq!(stream.prefix_remaining(), 0);
    }

    #[test]
    fn zero_capacity_read_preserves_replay_and_does_not_report_a_socket_failure() {
        let endpoint = "127.0.0.1:1".parse().unwrap();
        for prefix in [Vec::new(), b"early".to_vec()] {
            let expected = prefix.clone();
            let capacity = prefix.capacity();
            let count = Arc::new(AtomicUsize::new(0));
            let observed = count.clone();
            let mut stream = TunnelStream::new(
                ProxyStream::with_codec(FailedIo, endpoint, endpoint),
                prefix,
            )
            .with_error_callback(move |_| {
                observed.fetch_add(1, Ordering::Relaxed);
            });
            let mut context = Context::from_waker(std::task::Waker::noop());
            let mut empty = [];
            let mut empty = ReadBuf::new(&mut empty);
            assert!(matches!(
                Pin::new(&mut stream).poll_read(&mut context, &mut empty),
                Poll::Ready(Ok(()))
            ));
            assert_eq!(stream.prefix(), expected);
            assert_eq!(stream.prefix_remaining(), expected.len());
            assert_eq!(stream.prefix.capacity(), capacity);
            assert_eq!(stream.prefix_offset, 0);
            if !expected.is_empty() {
                let mut bytes = [0; 16];
                let mut bytes = ReadBuf::new(&mut bytes);
                assert!(matches!(
                    Pin::new(&mut stream).poll_read(&mut context, &mut bytes),
                    Poll::Ready(Ok(()))
                ));
                assert_eq!(bytes.filled(), expected);
            }
            assert!(matches!(
                Pin::new(&mut stream).poll_read(&mut context, &mut empty),
                Poll::Ready(Ok(()))
            ));
            assert_eq!(count.load(Ordering::Relaxed), 0);
            let mut bytes = [0; 1];
            let mut bytes = ReadBuf::new(&mut bytes);
            assert!(
                matches!(Pin::new(&mut stream).poll_read(&mut context, &mut bytes), Poll::Ready(Err(error)) if error.kind() == io::ErrorKind::ConnectionReset)
            );
            assert_eq!(count.load(Ordering::Relaxed), 1);
        }
    }

    #[tokio::test]
    async fn replay_release_keeps_writes_and_reads_after_half_close_usable() {
        let endpoint = "127.0.0.1:1".parse().unwrap();
        let (local, mut remote) = tokio::io::duplex(32);
        let mut stream = TunnelStream::new(
            ProxyStream::with_codec(local, endpoint, endpoint),
            b"early".to_vec(),
        )
        .with_error_callback(|_| panic!("ordinary replay and half-close are not failures"));
        stream.write_all(b"upload").await.unwrap();
        stream.flush().await.unwrap();
        stream.shutdown().await.unwrap();
        let mut upload = [0; 6];
        remote.read_exact(&mut upload).await.unwrap();
        assert_eq!(&upload, b"upload");
        assert_eq!(remote.read(&mut [0; 1]).await.unwrap(), 0);
        remote.write_all(b"later").await.unwrap();
        remote.shutdown().await.unwrap();
        let mut prefix = [0; 5];
        stream.read_exact(&mut prefix).await.unwrap();
        assert_eq!(&prefix, b"early");
        assert_eq!(stream.prefix.capacity(), 0);
        assert!(stream.prefix().is_empty());
        let mut tail = Vec::new();
        stream.read_to_end(&mut tail).await.unwrap();
        assert_eq!(tail, b"later");
    }
}
