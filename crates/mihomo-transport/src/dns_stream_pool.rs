//! Exclusive idle streams owned by one immutable DNS client. Active attempts
//! retain their existing network-work permit; idle descriptors use a separate
//! budget shared only by clients constructed with the same DnsBudget.
use std::{
    future::{poll_fn, Future},
    io,
    net::SocketAddr,
    sync::Arc,
    task::{Context, Poll},
    time::Duration,
};

use tokio::{
    sync::{Mutex, Notify, OwnedSemaphorePermit, Semaphore},
    task::JoinHandle,
    time::{sleep_until, Instant},
};

use super::{DnsStream, DohEndpoint, DotEndpoint};
use crate::doh::Session;

const IDLE_TIMEOUT: Duration = Duration::from_secs(30);

#[derive(Clone, PartialEq, Eq)]
pub(super) struct StreamKey {
    pub address: SocketAddr,
    pub tls: Option<Arc<DotEndpoint>>,
    pub route: Option<u64>,
    pub https: Option<Arc<DohEndpoint>>,
}

enum Connection {
    Framed(Box<dyn DnsStream>),
    Https(Session),
}
impl Connection {
    fn poll_idle(&mut self, cx: &mut Context<'_>) -> Poll<()> {
        match self {
            Self::Framed(_) => Poll::Pending,
            Self::Https(session) => session.poll_idle(cx),
        }
    }
}

struct Idle {
    key: StreamKey,
    connection: Connection,
    expires: Instant,
    _permit: OwnedSemaphorePermit,
}
#[derive(Default)]
struct Entries {
    idle: Vec<Idle>,
    closed: bool,
}
#[derive(Default)]
struct Shared {
    entries: std::sync::Mutex<Entries>,
    changed: Notify,
}
impl Shared {
    fn close(&self) {
        let mut entries = self
            .entries
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        entries.closed = true;
        entries.idle.clear();
        drop(entries);
        self.changed.notify_one();
    }
}

pub(super) struct StreamPool {
    shared: Arc<Shared>,
    budget: Arc<Semaphore>,
    worker: Mutex<Option<JoinHandle<()>>>,
}
impl StreamPool {
    pub fn new(budget: Arc<Semaphore>) -> Self {
        Self {
            shared: Arc::new(Shared::default()),
            budget,
            worker: Mutex::new(None),
        }
    }
    fn take_connection(&self, key: &StreamKey) -> Option<Connection> {
        let mut entries = self
            .shared
            .entries
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        entries.idle.retain(|entry| entry.expires > Instant::now());
        let index = entries.idle.iter().position(|entry| &entry.key == key)?;
        let entry = entries.idle.swap_remove(index);
        drop(entries);
        self.shared.changed.notify_one();
        Some(entry.connection)
    }
    pub fn take(&self, key: &StreamKey) -> Option<Box<dyn DnsStream>> {
        match self.take_connection(key)? {
            Connection::Framed(stream) => Some(stream),
            Connection::Https(_) => None,
        }
    }
    pub fn take_http(&self, key: &StreamKey) -> Option<Session> {
        match self.take_connection(key)? {
            Connection::Https(session) => Some(session),
            Connection::Framed(_) => None,
        }
    }
    pub async fn put(&self, key: StreamKey, stream: Box<dyn DnsStream>) {
        self.put_connection(key, Connection::Framed(stream)).await;
    }
    pub async fn put_http(&self, key: StreamKey, session: Session) {
        if session.reusable() {
            self.put_connection(key, Connection::Https(session)).await;
        }
    }
    async fn put_connection(&self, key: StreamKey, connection: Connection) {
        // No await between inserting a descriptor and owning its maintenance
        // task: cancellation cannot leave an idle stream without expiry work.
        let mut worker = self.worker.lock().await;
        let mut entries = self
            .shared
            .entries
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        entries.idle.retain(|entry| entry.expires > Instant::now());
        if entries.closed || entries.idle.iter().any(|entry| entry.key == key) {
            return;
        }
        let Ok(permit) = self.budget.clone().try_acquire_owned() else {
            return;
        };
        entries.idle.push(Idle {
            key,
            connection,
            expires: Instant::now() + IDLE_TIMEOUT,
            _permit: permit,
        });
        if worker.is_none() {
            let shared = self.shared.clone();
            *worker = Some(tokio::spawn(maintain(shared)));
        }
        drop(entries);
        self.shared.changed.notify_one();
    }
    pub fn close(&self) {
        self.shared.close();
    }
    pub async fn shutdown(&self) {
        self.close();
        let mut worker = self.worker.lock().await;
        if let Some(task) = worker.as_mut() {
            task.abort();
            // Keep ownership in the slot across await. Another shutdown can
            // still join the worker if this shutdown caller is cancelled.
            let _ = task.await;
        }
        worker.take();
    }
}
impl Drop for StreamPool {
    fn drop(&mut self) {
        self.close();
        if let Some(task) = self.worker.get_mut().take() {
            task.abort();
        }
    }
}
async fn maintain(shared: Arc<Shared>) {
    loop {
        let changed = shared.changed.notified();
        tokio::pin!(changed);
        let deadline = {
            let entries = shared
                .entries
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if entries.closed {
                return;
            }
            entries.idle.iter().map(|entry| entry.expires).min()
        };
        let timer = deadline.map(sleep_until);
        tokio::pin!(timer);
        let closed = poll_fn(|cx| {
            let mut entries = shared
                .entries
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if entries.closed {
                return Poll::Ready(true);
            }
            let now = Instant::now();
            let before = entries.idle.len();
            // HTTP drivers are polled on every wake, including wakes originating
            // from their sockets. Each Session bounds IO work per driver poll.
            entries.idle.retain_mut(|entry| {
                entry.expires > now && entry.connection.poll_idle(cx).is_pending()
            });
            let removed = before != entries.idle.len();
            drop(entries);
            let notified = changed.as_mut().poll(cx).is_ready();
            let expired = timer
                .as_mut()
                .as_pin_mut()
                .is_some_and(|timer| timer.poll(cx).is_ready());
            if removed || notified || expired {
                Poll::Ready(false)
            } else {
                Poll::Pending
            }
        })
        .await;
        if closed {
            return;
        }
    }
}

pub(super) fn stale_transport(error: &io::Error) -> bool {
    matches!(
        error.kind(),
        io::ErrorKind::UnexpectedEof
            | io::ErrorKind::ConnectionReset
            | io::ErrorKind::BrokenPipe
            | io::ErrorKind::ConnectionAborted
            | io::ErrorKind::NotConnected
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        future::{poll_fn, Future},
        task::Poll,
    };
    use tokio::io::AsyncReadExt;

    fn key() -> StreamKey {
        StreamKey {
            address: "127.0.0.1:53".parse().unwrap(),
            tls: None,
            route: None,
            https: None,
        }
    }

    #[tokio::test]
    async fn cancelled_shutdown_keeps_worker_owned_for_the_next_shutdown() {
        let budget = Arc::new(Semaphore::new(8));
        let pool = StreamPool::new(budget.clone());
        let (stream, mut peer) = tokio::io::duplex(64);
        pool.put(key(), Box::new(stream)).await;
        assert_eq!(budget.available_permits(), 7);
        {
            let shutdown = pool.shutdown();
            tokio::pin!(shutdown);
            // Poll through abort into the worker join, then cancel this caller
            // before the scheduler can complete that join.
            assert!(poll_fn(|cx| Poll::Ready(shutdown.as_mut().poll(cx)))
                .await
                .is_pending());
        }
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(5), peer.read(&mut [0; 1]))
                .await
                .expect("closed idle stream must reach EOF")
                .unwrap(),
            0
        );
        assert!(
            pool.worker.try_lock().unwrap().is_some(),
            "cancelled shutdown must retain worker ownership"
        );
        pool.shutdown().await;
        assert_eq!(budget.available_permits(), 8);
        assert!(pool.worker.lock().await.is_none());
    }

    #[tokio::test]
    async fn close_rejects_a_return_queued_behind_the_worker_lock() {
        let budget = Arc::new(Semaphore::new(8));
        let pool = Arc::new(StreamPool::new(budget.clone()));
        let (stream, mut peer) = tokio::io::duplex(64);
        let guard = pool.worker.lock().await;
        let returning = pool.put(key(), Box::new(stream));
        tokio::pin!(returning);
        assert!(poll_fn(|cx| Poll::Ready(returning.as_mut().poll(cx)))
            .await
            .is_pending());
        pool.close();
        drop(guard);
        returning.await;
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(5), peer.read(&mut [0; 1]))
                .await
                .expect("closed idle stream must reach EOF")
                .unwrap(),
            0
        );
        assert_eq!(budget.available_permits(), 8);
        assert!(pool.worker.lock().await.is_none());
        pool.shutdown().await;
    }
}
