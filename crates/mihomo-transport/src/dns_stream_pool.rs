//! Exclusive idle streams owned by one immutable DNS client. Active attempts
//! retain their existing network-work permit; idle descriptors use a separate
//! budget shared only by clients constructed with the same DnsBudget.
use std::{io, net::SocketAddr, sync::Arc, time::Duration};

use tokio::{
    sync::{Mutex, Notify, OwnedSemaphorePermit, Semaphore},
    task::JoinHandle,
    time::{sleep_until, Instant},
};

use super::{DnsStream, DotEndpoint};

const IDLE_TIMEOUT: Duration = Duration::from_secs(30);

#[derive(Clone, PartialEq, Eq)]
pub(super) struct StreamKey {
    pub address: SocketAddr,
    pub tls: Option<Arc<DotEndpoint>>,
    pub route: Option<u64>,
}

struct Idle {
    key: StreamKey,
    stream: Box<dyn DnsStream>,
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
    pub fn take(&self, key: &StreamKey) -> Option<Box<dyn DnsStream>> {
        let mut entries = self
            .shared
            .entries
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        entries.idle.retain(|entry| entry.expires > Instant::now());
        let index = entries.idle.iter().position(|entry| &entry.key == key)?;
        let entry = entries.idle.swap_remove(index);
        Some(entry.stream)
    }
    pub async fn put(&self, key: StreamKey, stream: Box<dyn DnsStream>) {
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
            stream,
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
        let deadline = {
            let mut entries = shared
                .entries
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if entries.closed {
                return;
            }
            let now = Instant::now();
            entries.idle.retain(|entry| entry.expires > now);
            entries.idle.iter().map(|entry| entry.expires).min()
        };
        match deadline {
            Some(deadline) => tokio::select! { _ = changed => {}, _ = sleep_until(deadline) => {} },
            None => changed.await,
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
