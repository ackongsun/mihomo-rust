//! One IO owner sharing its TCP socket with an ERROR-only observer.
use std::io;
use std::net::Shutdown;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{ready, Context, Poll};

use socket2::SockRef;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpStream;

/// Share ownership without duplicating the socket or its reactor registration.
/// A single IO driver uses this adapter while another future observes ERROR.
pub struct SharedTcpStream(Arc<TcpStream>);

impl SharedTcpStream {
    pub fn new(stream: Arc<TcpStream>) -> Self {
        Self(stream)
    }
}

impl AsyncRead for SharedTcpStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        out: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if out.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        loop {
            ready!(self.0.poll_read_ready(cx))?;
            match self.0.try_read_buf(out) {
                Ok(_) => return Poll::Ready(Ok(())),
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {}
                Err(error) => return Poll::Ready(Err(error)),
            }
        }
    }
}

impl AsyncWrite for SharedTcpStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        if bytes.is_empty() {
            return Poll::Ready(Ok(0));
        }
        loop {
            ready!(self.0.poll_write_ready(cx))?;
            match self.0.try_write(bytes) {
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {}
                result => return Poll::Ready(result),
            }
        }
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        if bytes.iter().all(|slice| slice.is_empty()) {
            return Poll::Ready(Ok(0));
        }
        loop {
            ready!(self.0.poll_write_ready(cx))?;
            match self.0.try_write_vectored(bytes) {
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {}
                result => return Poll::Ready(result),
            }
        }
    }

    fn is_write_vectored(&self) -> bool {
        true
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(SockRef::from(self.0.as_ref()).shutdown(Shutdown::Write))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    async fn pair() -> (TcpStream, Arc<TcpStream>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let client = TcpStream::connect(listener.local_addr().unwrap())
            .await
            .unwrap();
        let (socket, _) = listener.accept().await.unwrap();
        (client, Arc::new(socket))
    }

    #[tokio::test]
    async fn zero_capacity_read_never_waits_or_consumes_socket_errors() {
        let (peer, socket) = pair().await;
        let mut io = SharedTcpStream::new(socket.clone());
        empty_read(&mut io).await;
        peer.set_zero_linger().unwrap();
        drop(peer);
        tokio::time::timeout(
            std::time::Duration::from_secs(3),
            socket.ready(tokio::io::Interest::ERROR),
        )
        .await
        .unwrap()
        .unwrap();
        empty_read(&mut io).await;
        assert_eq!(
            socket.take_error().unwrap().unwrap().kind(),
            io::ErrorKind::ConnectionReset
        );
    }

    async fn empty_read(io: &mut SharedTcpStream) {
        std::future::poll_fn(|cx| {
            let mut out = ReadBuf::new(&mut []);
            assert!(matches!(
                Pin::new(&mut *io).poll_read(cx, &mut out),
                Poll::Ready(Ok(()))
            ));
            Poll::Ready(())
        })
        .await;
    }

    #[tokio::test]
    async fn buffered_and_vectored_io_keep_full_bytes_and_independent_half_close() {
        tokio::time::timeout(std::time::Duration::from_secs(3), async {
            let (mut peer, socket) = pair().await;
            let payload: Vec<_> = (0..65537).map(|n| (n % 251) as u8).collect();
            let expected = payload.clone();
            let mut jobs = tokio::task::JoinSet::new();
            jobs.spawn(async move {
                peer.write_all(&payload).await.unwrap();
                peer.shutdown().await.unwrap();
                let mut tail = Vec::new();
                peer.read_to_end(&mut tail).await.unwrap();
                assert_eq!(tail, b"tail-after-fin");
            });
            let mut io = SharedTcpStream::new(socket);
            let mut actual = Vec::new();
            io.read_to_end(&mut actual).await.unwrap();
            assert_eq!(actual, expected);
            let bytes = [io::IoSlice::new(b"tail-"), io::IoSlice::new(b"after-fin")];
            let written = io.write_vectored(&bytes).await.unwrap();
            assert!((1..=14).contains(&written));
            io.write_all(&b"tail-after-fin"[written..]).await.unwrap();
            io.flush().await.unwrap();
            io.shutdown().await.unwrap();
            jobs.join_next().await.unwrap().unwrap();
        })
        .await
        .unwrap();
    }
}
