use std::collections::HashMap;
use std::future::{pending, Future};
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};

use smoltcp::iface::{SocketHandle, SocketSet};
use smoltcp::socket::tcp::{Socket, State};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::{watch, Notify, OwnedSemaphorePermit};
use tokio::time::Instant;

#[derive(Clone, Copy, Debug, Hash, Eq, PartialEq)]
pub(crate) struct FlowKey {
    pub source: SocketAddr,
    pub destination: SocketAddr,
}

pub(crate) struct Entry {
    pub handle: SocketHandle,
    pub generation: u64,
    pub _permit: OwnedSemaphorePermit,
    pub created: Instant,
    pub closing: Option<Instant>,
    pub abandoned: bool,
    pub published: bool,
    pub abort: watch::Sender<bool>,
}

pub(crate) struct Shared {
    pub sockets: SocketSet<'static>,
    pub entries: HashMap<FlowKey, Entry>,
    pub next_generation: u64,
    pub stopped: bool,
    pub notify: Arc<Notify>,
}
impl Shared {
    fn handle(&self, key: FlowKey, generation: u64) -> Option<SocketHandle> {
        self.entries
            .get(&key)
            .filter(|entry| entry.generation == generation)
            .map(|entry| entry.handle)
    }
    pub fn stop(&mut self) {
        self.stopped = true;
        for entry in self.entries.values() {
            entry.abort.send_replace(true);
            self.sockets.get_mut::<Socket>(entry.handle).abort();
        }
        self.entries.clear();
        self.sockets = SocketSet::new(Vec::new());
        self.notify.notify_waiters();
    }
}

/// One TCP flow. No task is spawned by this stream. Its smoltcp buffers and
/// connection permit remain with the driver until the TCB is actually retired.
pub struct TunStream {
    pub(crate) shared: Arc<Mutex<Shared>>,
    pub(crate) key: FlowKey,
    pub(crate) generation: u64,
    pub(crate) shutdown: bool,
    pub(crate) abort: watch::Receiver<bool>,
}

impl TunStream {
    /// A cancellation signal independent of stream ownership. Orderly FINs
    /// never complete it, including after the normally closed TCB is retired.
    pub fn aborted(&self) -> impl Future<Output = ()> + Send + 'static {
        let mut signal = self.abort.clone();
        async move {
            loop {
                if *signal.borrow_and_update() {
                    return;
                }
                if signal.changed().await.is_err() {
                    pending::<()>().await;
                }
            }
        }
    }
}

fn poisoned() -> io::Error {
    io::Error::other("TUN socket state poisoned")
}

impl AsyncRead for TunStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if output.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        let mut shared = match self.shared.lock() {
            Ok(shared) => shared,
            Err(_) => return Poll::Ready(Err(poisoned())),
        };
        if shared.stopped {
            return Poll::Ready(Err(io::ErrorKind::ConnectionAborted.into()));
        }
        let Some(handle) = shared.handle(self.key, self.generation) else {
            return Poll::Ready(Ok(()));
        };
        let socket = shared.sockets.get_mut::<Socket>(handle);
        if socket.can_recv() {
            let count = socket
                .recv_slice(output.initialize_unfilled())
                .map_err(|_| io::Error::from(io::ErrorKind::ConnectionReset))?;
            output.advance(count);
            shared.notify.notify_one();
            Poll::Ready(Ok(()))
        } else if matches!(
            socket.state(),
            State::Listen | State::SynReceived | State::SynSent
        ) || socket.may_recv()
        {
            socket.register_recv_waker(cx.waker());
            Poll::Pending
        } else {
            Poll::Ready(Ok(()))
        }
    }
}

impl AsyncWrite for TunStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        if bytes.is_empty() {
            return Poll::Ready(Ok(0));
        }
        if self.shutdown {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        let mut shared = match self.shared.lock() {
            Ok(shared) => shared,
            Err(_) => return Poll::Ready(Err(poisoned())),
        };
        if shared.stopped {
            return Poll::Ready(Err(io::ErrorKind::ConnectionAborted.into()));
        }
        let Some(handle) = shared.handle(self.key, self.generation) else {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        };
        let socket = shared.sockets.get_mut::<Socket>(handle);
        if socket.can_send() {
            let count = socket
                .send_slice(bytes)
                .map_err(|_| io::Error::from(io::ErrorKind::BrokenPipe))?;
            shared.notify.notify_one();
            Poll::Ready(Ok(count))
        } else if matches!(
            socket.state(),
            State::Listen | State::SynReceived | State::SynSent
        ) || socket.may_send()
        {
            socket.register_send_waker(cx.waker());
            Poll::Pending
        } else {
            Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()))
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let mut shared = match self.shared.lock() {
            Ok(shared) => shared,
            Err(_) => return Poll::Ready(Err(poisoned())),
        };
        if shared.stopped {
            return Poll::Ready(Err(io::ErrorKind::ConnectionAborted.into()));
        }
        let Some(handle) = shared.handle(self.key, self.generation) else {
            return Poll::Ready(Ok(()));
        };
        let socket = shared.sockets.get_mut::<Socket>(handle);
        if socket.send_queue() == 0 {
            Poll::Ready(Ok(()))
        } else {
            socket.register_send_waker(cx.waker());
            Poll::Pending
        }
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.shutdown {
            return Poll::Ready(Ok(()));
        }
        {
            let mut shared = match self.shared.lock() {
                Ok(shared) => shared,
                Err(_) => return Poll::Ready(Err(poisoned())),
            };
            if shared.stopped {
                return Poll::Ready(Err(io::ErrorKind::ConnectionAborted.into()));
            }
            if let Some(handle) = shared.handle(self.key, self.generation) {
                // smoltcp sends queued bytes before FIN. Waiting for peer FIN
                // here would deadlock upstream-first half-close relays.
                shared.sockets.get_mut::<Socket>(handle).close();
                shared.notify.notify_one();
            }
        }
        self.shutdown = true;
        Poll::Ready(Ok(()))
    }
}

impl Drop for TunStream {
    fn drop(&mut self) {
        if let Ok(mut shared) = self.shared.lock() {
            if let Some(handle) = shared.handle(self.key, self.generation) {
                let socket = shared.sockets.get_mut::<Socket>(handle);
                // Both FINs may have completed already. Only an unfinished
                // flow needs an abort; cancellation never leaves an ownerless TCB.
                let gracefully_finished = self.shutdown && !socket.may_recv();
                let cancelled = !gracefully_finished
                    && !matches!(socket.state(), State::Closed | State::TimeWait);
                if cancelled {
                    socket.abort();
                }
                if let Some(entry) = shared.entries.get_mut(&self.key) {
                    entry.abandoned = true;
                    entry.closing.get_or_insert(Instant::now());
                }
                if cancelled {
                    if let Some(entry) = shared.entries.get(&self.key) {
                        entry.abort.send_replace(true);
                    }
                }
                shared.notify.notify_one();
            }
        }
    }
}
