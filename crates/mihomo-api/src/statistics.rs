//! One owned sampling window shared by all controller subscriptions.
use std::io;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use mihomo_core::ConnectionRegistry;
use tokio::sync::watch;
use tokio::time::{Instant, MissedTickBehavior};

#[path = "rss.rs"]
mod rss;

const SAMPLE_INTERVAL: Duration = Duration::from_secs(1);

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct TrafficSample {
    pub(crate) up: u64,
    pub(crate) down: u64,
    pub(crate) up_total: u64,
    pub(crate) down_total: u64,
}

pub(crate) struct Statistics {
    registry: Arc<ConnectionRegistry>,
    current: watch::Sender<TrafficSample>,
    running: AtomicBool,
}

impl Statistics {
    pub(crate) fn new(registry: Arc<ConnectionRegistry>) -> io::Result<Self> {
        // Required platform support is checked before accepting clients. The
        // public cache remains unsampled until the first runtime tick.
        rss::resident_bytes()?;
        let (up_total, down_total) = registry.traffic_totals();
        let (current, _) = watch::channel(TrafficSample {
            up_total,
            down_total,
            ..TrafficSample::default()
        });
        Ok(Self {
            registry,
            current,
            running: AtomicBool::new(false),
        })
    }

    pub(crate) fn current(&self) -> TrafficSample {
        let mut sample = *self.current.borrow();
        // Go reads its last shared rate window and its live cumulative
        // counters separately for every frame. Views do not consume either.
        (sample.up_total, sample.down_total) = self.registry.traffic_totals();
        sample
    }

    pub(crate) async fn run(self: Arc<Self>) -> io::Result<()> {
        self.run_with_reader(rss::resident_bytes).await
    }

    async fn run_with_reader(
        self: Arc<Self>,
        mut read_memory: impl FnMut() -> io::Result<u64> + Send,
    ) -> io::Result<()> {
        self.running
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .map_err(|_| {
                io::Error::new(
                    io::ErrorKind::AlreadyExists,
                    "statistics sampler is running",
                )
            })?;
        let _running = Running(&self.running);
        // The stored sample is the preceding tick's baseline. A live view
        // would swallow bytes arriving since construction or the last tick.
        let mut previous = *self.current.borrow();
        let mut ticks = tokio::time::interval_at(Instant::now() + SAMPLE_INTERVAL, SAMPLE_INTERVAL);
        ticks.set_missed_tick_behavior(MissedTickBehavior::Skip);
        loop {
            ticks.tick().await;
            let memory = read_memory()?;
            let (up_total, down_total) = self.registry.traffic_totals();
            let sample = TrafficSample {
                up: up_total.saturating_sub(previous.up_total),
                down: down_total.saturating_sub(previous.down_total),
                up_total,
                down_total,
            };
            self.registry.set_memory_usage(memory);
            self.current.send_replace(sample);
            previous = sample;
        }
    }
}

struct Running<'a>(&'a AtomicBool);
impl Drop for Running<'_> {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Release);
    }
}

#[cfg(test)]
#[path = "statistics_tests.rs"]
mod tests;
