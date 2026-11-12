//! Bound a blocked controller write, including Hyper's streamed body writes.
//! Read waits retain the header/owner policy rather than a duplex idle timer.
use std::future::Future;
use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::time::Sleep;

pub(super) struct WriteTimeoutIo<T> {
    inner: T,
    blocked: Option<Pin<Box<Sleep>>>,
}
impl<T> WriteTimeoutIo<T> {
    pub(super) fn new(inner: T) -> Self {
        Self {
            inner,
            blocked: None,
        }
    }

    fn pending_write(&mut self, cx: &mut Context<'_>) -> Poll<io::Error> {
        let timer = self
            .blocked
            .get_or_insert_with(|| Box::pin(tokio::time::sleep(Duration::from_secs(5))));
        match timer.as_mut().poll(cx) {
            Poll::Ready(()) => Poll::Ready(io::Error::new(
                io::ErrorKind::TimedOut,
                "controller write timed out",
            )),
            Poll::Pending => Poll::Pending,
        }
    }

    fn observe<R>(
        &mut self,
        result: Poll<io::Result<R>>,
        cx: &mut Context<'_>,
    ) -> Poll<io::Result<R>> {
        match result {
            Poll::Ready(result) => {
                self.blocked = None;
                Poll::Ready(result)
            }
            Poll::Pending => self.pending_write(cx).map(Err),
        }
    }
}
impl<T: AsyncRead + Unpin> AsyncRead for WriteTimeoutIo<T> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_read(cx, buffer)
    }
}
impl<T: AsyncWrite + Unpin> AsyncWrite for WriteTimeoutIo<T> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buffer: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        let result = Pin::new(&mut this.inner).poll_write(cx, buffer);
        this.observe(result, cx)
    }
    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buffers: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        let result = Pin::new(&mut this.inner).poll_write_vectored(cx, buffers);
        this.observe(result, cx)
    }
    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }
    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let result = Pin::new(&mut this.inner).poll_flush(cx);
        this.observe(result, cx)
    }
    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let result = Pin::new(&mut this.inner).poll_shutdown(cx);
        this.observe(result, cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::AsyncWriteExt;

    #[tokio::test(start_paused = true)]
    async fn stalled_write_has_a_five_second_limit_without_waiting_for_another_frame() {
        let (writer, _reader) = tokio::io::duplex(1);
        let mut writer = WriteTimeoutIo::new(writer);
        let owner = tokio::spawn(async move { writer.write_all(b"blocked").await });
        tokio::task::yield_now().await;
        tokio::time::advance(Duration::from_secs(4)).await;
        assert!(!owner.is_finished());
        tokio::time::advance(Duration::from_secs(1)).await;
        assert_eq!(
            owner.await.unwrap().unwrap_err().kind(),
            io::ErrorKind::TimedOut
        );
    }
}
