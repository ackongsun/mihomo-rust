//! Per-driver-poll IO limits, including TLS traffic without HTTP plaintext.
use std::io;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

#[derive(Clone, Copy)]
enum Direction {
    RawRead,
    RawWrite,
    PlainRead,
}
#[derive(Clone, Copy)]
struct Remaining {
    bytes: usize,
    calls: usize,
}
impl Remaining {
    fn new(bytes: usize) -> Self {
        Self { bytes, calls: 4 }
    }
}
struct Limits {
    raw_read: Remaining,
    raw_write: Remaining,
    plain_read: Remaining,
}
impl Limits {
    fn get(&mut self, direction: Direction) -> &mut Remaining {
        match direction {
            Direction::RawRead => &mut self.raw_read,
            Direction::RawWrite => &mut self.raw_write,
            Direction::PlainRead => &mut self.plain_read,
        }
    }
}
#[derive(Default)]
pub(super) struct Budget {
    // Disabled during TLS/HTTP handshake. The driver enables/reset it per poll.
    limits: Mutex<Option<Limits>>,
    read_bytes: AtomicU64,
}
impl Budget {
    pub(super) fn begin_poll(&self) {
        *self
            .limits
            .lock()
            .unwrap_or_else(|error| error.into_inner()) = Some(Limits {
            raw_read: Remaining::new(16 * 1024),
            raw_write: Remaining::new(16 * 1024),
            plain_read: Remaining::new(8 * 1024),
        });
    }
    pub(super) fn read_bytes(&self) -> u64 {
        self.read_bytes.load(Ordering::Relaxed)
    }
    fn allowance(&self, direction: Direction, length: usize, cx: &Context<'_>) -> Option<usize> {
        let mut limits = self
            .limits
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        let Some(limits) = limits.as_mut() else {
            return Some(length);
        };
        let remaining = limits.get(direction);
        if remaining.calls == 0 || remaining.bytes == 0 {
            cx.waker().wake_by_ref();
            return None;
        }
        remaining.calls -= 1;
        Some(length.min(remaining.bytes))
    }
    fn consumed(&self, direction: Direction, bytes: usize) {
        if let Some(limits) = self
            .limits
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .as_mut()
        {
            let remaining = limits.get(direction);
            remaining.bytes -= bytes;
        }
        if matches!(direction, Direction::PlainRead) {
            self.read_bytes.fetch_add(bytes as u64, Ordering::Relaxed);
        }
    }
}

pub(super) struct Io<T> {
    inner: T,
    budget: Arc<Budget>,
    plaintext: bool,
}
impl<T> Io<T> {
    pub(super) fn raw(inner: T, budget: Arc<Budget>) -> Self {
        Self {
            inner,
            budget,
            plaintext: false,
        }
    }
    pub(super) fn plaintext(inner: T, budget: Arc<Budget>) -> Self {
        Self {
            inner,
            budget,
            plaintext: true,
        }
    }
}
impl<T: AsyncRead + Unpin> AsyncRead for Io<T> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if buffer.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        let this = self.get_mut();
        let direction = if this.plaintext {
            Direction::PlainRead
        } else {
            Direction::RawRead
        };
        let Some(limit) = this.budget.allowance(direction, buffer.remaining(), cx) else {
            return Poll::Pending;
        };
        let mut limited = ReadBuf::new(buffer.initialize_unfilled_to(limit));
        let result = Pin::new(&mut this.inner).poll_read(cx, &mut limited);
        let filled = limited.filled().len();
        buffer.advance(filled);
        this.budget.consumed(direction, filled);
        result
    }
}
impl<T: AsyncWrite + Unpin> AsyncWrite for Io<T> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if this.plaintext || bytes.is_empty() {
            return Pin::new(&mut this.inner).poll_write(cx, bytes);
        }
        let Some(limit) = this.budget.allowance(Direction::RawWrite, bytes.len(), cx) else {
            return Poll::Pending;
        };
        let result = Pin::new(&mut this.inner).poll_write(cx, &bytes[..limit]);
        if let Poll::Ready(Ok(written)) = result {
            this.budget.consumed(Direction::RawWrite, written);
        }
        result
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
    use std::sync::atomic::AtomicUsize;
    use std::task::{Wake, Waker};

    #[derive(Default)]
    struct WakeCount(AtomicUsize);
    impl Wake for WakeCount {
        fn wake(self: Arc<Self>) {
            self.0.fetch_add(1, Ordering::Relaxed);
        }
        fn wake_by_ref(self: &Arc<Self>) {
            self.0.fetch_add(1, Ordering::Relaxed);
        }
    }
    struct ReadyIo;
    impl AsyncRead for ReadyIo {
        fn poll_read(
            self: Pin<&mut Self>,
            _: &mut Context<'_>,
            buffer: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            let size = buffer.remaining();
            buffer.initialize_unfilled().fill(7);
            buffer.advance(size);
            Poll::Ready(Ok(()))
        }
    }
    impl AsyncWrite for ReadyIo {
        fn poll_write(
            self: Pin<&mut Self>,
            _: &mut Context<'_>,
            bytes: &[u8],
        ) -> Poll<io::Result<usize>> {
            Poll::Ready(Ok(bytes.len()))
        }
        fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
        fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }
    fn read<T: AsyncRead + Unpin>(io: &mut T, cx: &mut Context<'_>, size: usize) -> Option<usize> {
        let mut bytes = vec![0; size];
        let mut buffer = ReadBuf::new(&mut bytes);
        match Pin::new(io).poll_read(cx, &mut buffer) {
            Poll::Ready(Ok(())) => Some(buffer.filled().len()),
            Poll::Ready(Err(error)) => panic!("synthetic read failed: {error}"),
            Poll::Pending => None,
        }
    }

    #[test]
    fn raw_driver_poll_limits_bytes_and_calls_separately_and_reset_restores_progress() {
        let budget = Arc::new(Budget::default());
        let mut io = Io::raw(ReadyIo, budget.clone());
        let wakes = Arc::new(WakeCount::default());
        let waker = Waker::from(wakes.clone());
        let mut cx = Context::from_waker(&waker);
        // TLS handshake traffic is unlimited until the first explicit driver poll.
        for _ in 0..8 {
            assert_eq!(read(&mut io, &mut cx, 32768), Some(32768));
        }
        budget.begin_poll();
        assert_eq!(read(&mut io, &mut cx, 32768), Some(16384));
        assert_eq!(read(&mut io, &mut cx, 1), None);
        assert!(wakes.0.load(Ordering::Relaxed) > 0);
        for _ in 0..4 {
            assert!(matches!(
                Pin::new(&mut io).poll_write(&mut cx, &[1; 4096]),
                Poll::Ready(Ok(4096))
            ));
        }
        assert!(Pin::new(&mut io).poll_write(&mut cx, &[1]).is_pending());
        budget.begin_poll();
        for _ in 0..4 {
            assert_eq!(read(&mut io, &mut cx, 1), Some(1));
        }
        assert_eq!(
            read(&mut io, &mut cx, 1),
            None,
            "read call limit is independent of bytes"
        );
        for _ in 0..4 {
            assert!(matches!(
                Pin::new(&mut io).poll_write(&mut cx, &[1]),
                Poll::Ready(Ok(1))
            ));
        }
        assert!(Pin::new(&mut io).poll_write(&mut cx, &[1]).is_pending());
        budget.begin_poll();
        assert!(matches!(
            Pin::new(&mut io).poll_write(&mut cx, &[1; 32768]),
            Poll::Ready(Ok(16384))
        ));
        assert_eq!(
            budget.read_bytes(),
            0,
            "raw TLS bytes are not HTTP progress"
        );
    }

    #[test]
    fn plaintext_driver_poll_limits_reads_and_counts_only_actual_progress() {
        let budget = Arc::new(Budget::default());
        let mut io = Io::plaintext(ReadyIo, budget.clone());
        let wakes = Arc::new(WakeCount::default());
        let waker = Waker::from(wakes.clone());
        let mut cx = Context::from_waker(&waker);
        budget.begin_poll();
        assert_eq!(read(&mut io, &mut cx, 16384), Some(8192));
        assert_eq!(read(&mut io, &mut cx, 1), None);
        assert_eq!(budget.read_bytes(), 8192);
        budget.begin_poll();
        for _ in 0..4 {
            assert_eq!(read(&mut io, &mut cx, 1024), Some(1024));
        }
        assert_eq!(read(&mut io, &mut cx, 1), None);
        assert_eq!(budget.read_bytes(), 12288);
        assert!(wakes.0.load(Ordering::Relaxed) >= 2);
        budget.begin_poll();
        assert_eq!(read(&mut io, &mut cx, 1), Some(1));
        assert_eq!(budget.read_bytes(), 12289);
    }
}
