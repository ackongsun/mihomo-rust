//! One bounded scheduler for all automatic proxy-group health checks.
//!
//! Plans are compiled without network access. Only the serving lifecycle starts
//! probes, and shutdown cancels and drains every in-flight check.

use std::{io, sync::Arc, time::Duration};

use mihomo_api::{HealthProbe, HealthProbeUrl};
use mihomo_core::RuntimeSnapshot;
use tokio::{sync::watch, task::JoinSet, time::Instant};

const MAX_PROBES: usize = 8;
const MAX_TIMEOUT: Duration = Duration::from_secs(5);

struct Progress {
    next: Instant,
    cursor: usize,
    running: usize,
    active: bool,
}

/// Required URL and TLS resources, prepared before any listener starts.
/// Construction performs no DNS query or network connection.
pub(crate) struct Prepared {
    snapshot: Arc<RuntimeSnapshot>,
    urls: Vec<Arc<HealthProbeUrl>>,
    probe: Arc<HealthProbe>,
}

impl Prepared {
    pub(crate) fn new(snapshot: Arc<RuntimeSnapshot>) -> io::Result<Self> {
        let urls = snapshot
            .automatic_group_plans()
            .iter()
            .map(|plan| HealthProbeUrl::parse(&plan.url).map(Arc::new))
            .collect::<io::Result<Vec<_>>>()?;
        let require_https = urls.iter().any(|url| url.is_https());
        let probe = Arc::new(HealthProbe::new(snapshot.clone(), require_https)?);
        Ok(Self {
            snapshot,
            urls,
            probe,
        })
    }

    pub(crate) async fn serve(self, mut stopped: watch::Receiver<bool>) -> io::Result<()> {
        let Self {
            snapshot,
            urls,
            probe,
        } = self;
        if *stopped.borrow() {
            return Ok(());
        }
        let plans = snapshot.automatic_group_plans();
        if plans.is_empty() {
            while !*stopped.borrow() && stopped.changed().await.is_ok() {}
            return Ok(());
        }
        let mut progress = plans
            .iter()
            .map(|_| Progress {
                next: Instant::now(),
                cursor: 0,
                running: 0,
                active: false,
            })
            .collect::<Vec<_>>();
        let mut tasks = JoinSet::new();
        let mut round_robin = 0;
        let mut result = Ok(());
        loop {
            if *stopped.borrow() {
                break;
            }
            let now = Instant::now();
            for state in &mut progress {
                if !state.active && state.next <= now {
                    state.active = true;
                    state.cursor = 0;
                }
            }
            while tasks.len() < MAX_PROBES {
                let ready = (0..plans.len())
                    .map(|offset| (round_robin + offset) % plans.len())
                    .find(|&index| {
                        progress[index].active
                            && progress[index].cursor < plans[index].members.len()
                    });
                let Some(index) = ready else { break };
                let state = &mut progress[index];
                let member_index = state.cursor;
                state.cursor += 1;
                state.running += 1;
                round_robin = (index + 1) % plans.len();
                let member = plans[index].members[member_index].clone();
                let url = urls[index].clone();
                let probe = probe.clone();
                let deadline = Instant::now() + plans[index].timeout.min(MAX_TIMEOUT);
                tasks.spawn(async move {
                    let delay = probe.check(&member, &url, deadline).await.ok();
                    (index, member_index, delay)
                });
            }
            let wake = progress
                .iter()
                .filter(|state| !state.active)
                .map(|state| state.next)
                .min()
                .unwrap_or_else(|| Instant::now() + Duration::from_secs(86_400));
            tokio::select! {
                biased;
                changed = stopped.changed() => {
                    if changed.is_err() || *stopped.borrow() {
                        break;
                    }
                }
                finished = tasks.join_next(), if !tasks.is_empty() => {
                    match finished {
                        Some(Ok((index, member_index, delay))) => {
                            let plan = &plans[index];
                            snapshot.record_group_probe(&plan.name, &plan.members[member_index], delay);
                            let state = &mut progress[index];
                            state.running -= 1;
                            if state.cursor == plan.members.len() && state.running == 0 {
                                state.active = false;
                                state.next = Instant::now() + plan.interval;
                            }
                        }
                        Some(Err(_)) => {
                            result = Err(io::Error::other("automatic group health task failed"));
                            break;
                        }
                        None => {}
                    }
                }
                _ = tokio::time::sleep_until(wake) => {}
            }
        }
        tasks.abort_all();
        while tasks.join_next().await.is_some() {}
        result
    }
}

#[cfg(test)]
mod tests;
