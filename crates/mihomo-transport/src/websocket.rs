//! WebSocket byte streams over caller-owned IO. Handshake futures and all frame
//! progress remain owned by the stream; no tasks, DNS or TLS connectors are made.

use std::fmt;
use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{ready, Context, Poll, Waker};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

mod frame;
mod handshake;
pub use handshake::WebSocketConfig;

type Handshake<S> = Pin<Box<dyn Future<Output = io::Result<frame::Framed<S>>> + Send>>;

enum State<S> {
    Waiting(Option<(S, WebSocketConfig)>),
    Connecting {
        future: Handshake<S>,
        waiters: Arc<frame::WriteWake>,
    },
    Open(Box<frame::Framed<S>>),
    Failed,
}

pub struct WebSocketStream<S> {
    state: State<S>,
}

impl<S> fmt::Debug for WebSocketStream<S> {
    fn fmt(&self, output: &mut fmt::Formatter<'_>) -> fmt::Result {
        output
            .debug_struct("WebSocketStream")
            .finish_non_exhaustive()
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin + Send + 'static> WebSocketStream<S> {
    /// Construction performs no IO. The first application write may be queued
    /// as owned early data; flush/read/subsequent writes drive the handshake.
    pub fn new(stream: S, config: &WebSocketConfig) -> Self {
        Self {
            state: State::Waiting(Some((stream, config.clone()))),
        }
    }

    fn start(&mut self, first: &[u8]) -> usize {
        let State::Waiting(waiting) = &mut self.state else {
            return 0;
        };
        let (stream, config) = waiting.take().expect("WebSocket waiting stream is owned");
        let length = first.len().min(config.early_max());
        let early = first[..length].to_vec();
        self.state = State::Connecting {
            future: Box::pin(handshake::connect(stream, config, early)),
            waiters: Arc::default(),
        };
        length
    }

    fn poll_open(&mut self, cx: &mut Context<'_>, reader: bool) -> Poll<io::Result<()>> {
        self.start(&[]);
        if let State::Connecting { future, waiters } = &mut self.state {
            // One handshake can be driven by independently scheduled halves.
            // Its IO must wake both directions, regardless of the last poller.
            waiters.register(reader, cx.waker());
            let waker = Waker::from(waiters.clone());
            let result = ready!(future.as_mut().poll(&mut Context::from_waker(&waker)));
            let waiters = waiters.clone();
            match result {
                Ok(stream) => self.state = State::Open(Box::new(stream)),
                Err(error) => {
                    self.state = State::Failed;
                    waiters.finish();
                    return Poll::Ready(Err(error));
                }
            }
            waiters.finish();
        }
        if matches!(self.state, State::Failed) {
            return Poll::Ready(Err(invalid_data("WebSocket transport failed")));
        }
        Poll::Ready(Ok(()))
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin + Send + 'static> AsyncRead for WebSocketStream<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if output.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        let this = self.get_mut();
        ready!(this.poll_open(cx, true))?;
        match &mut this.state {
            State::Open(stream) => stream.poll_read(cx, output),
            _ => unreachable!(),
        }
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin + Send + 'static> AsyncWrite for WebSocketStream<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if bytes.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let accepted = this.start(bytes);
        if accepted != 0 {
            // Accepted bytes live in the owned handshake, even if this caller
            // drops its write future. They are never accepted a second time.
            return Poll::Ready(Ok(accepted));
        }
        ready!(this.poll_open(cx, false))?;
        match &mut this.state {
            State::Open(stream) => stream.poll_write(cx, bytes),
            _ => unreachable!(),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        ready!(this.poll_open(cx, false))?;
        match &mut this.state {
            State::Open(stream) => stream.poll_flush(cx),
            _ => unreachable!(),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        ready!(this.poll_open(cx, false))?;
        match &mut this.state {
            State::Open(stream) => stream.poll_shutdown(cx),
            _ => unreachable!(),
        }
    }
}

fn invalid_data(reason: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, reason)
}
fn invalid_input(reason: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, reason)
}

#[cfg(test)]
#[path = "websocket_tests.rs"]
mod tests;
