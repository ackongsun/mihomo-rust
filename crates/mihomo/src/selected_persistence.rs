use std::{io, sync::Arc, time::Duration};

use mihomo_core::RuntimeSnapshot;
use tokio::{
    sync::watch,
    time::{Instant, MissedTickBehavior},
};

pub(crate) async fn flush(snapshot: Arc<RuntimeSnapshot>) -> io::Result<()> {
    tokio::task::spawn_blocking(move || snapshot.flush_selected())
        .await
        .map_err(|_| io::Error::other("selected-group writer failed"))?
}

pub(crate) async fn serve(
    snapshot: Arc<RuntimeSnapshot>,
    mut stopped: watch::Receiver<bool>,
) -> io::Result<()> {
    let period = Duration::from_secs(5);
    let mut interval = tokio::time::interval_at(Instant::now() + period, period);
    interval.set_missed_tick_behavior(MissedTickBehavior::Skip);
    let mut last_warning: Option<Instant> = None;
    loop {
        tokio::select! {
            _ = stopped.changed() => return Ok(()),
            _ = interval.tick() => {
                if snapshot.selected_dirty() {
                    // Exactly one writer awaits its blocking operation; live
                    // selection is never held behind a file operation.
                    if let Err(error) = flush(snapshot.clone()).await {
                        if last_warning.is_none_or(|last| last.elapsed() >= Duration::from_secs(60)) {
                            tracing::warn!(kind = ?error.kind(), "cannot save selected groups; live choices remain active");
                            last_warning = Some(Instant::now());
                        }
                    }
                }
            }
        }
    }
}
