//! One bounded scheduler for all automatic proxy-group health checks.
//!
//! Plans are compiled without network access. Only the serving lifecycle starts
//! probes, and shutdown cancels and drains every in-flight check.

use std::{collections::HashMap, io, num::NonZeroUsize, sync::Arc, time::Duration};

use lru::LruCache;
use mihomo_api::{HealthProbe, HealthProbeUrl};
use mihomo_core::{AutomaticGroupPlan, RuntimeSnapshot};
use tokio::{
    sync::{oneshot, watch},
    task::JoinSet,
    time::Instant,
};

const MAX_PROBES: usize = 8;
const MAX_TIMEOUT: Duration = Duration::from_secs(5);
const STALE_CHECK_INTERVAL: Duration = Duration::from_secs(5);
const RECENT_RESULT_TTL: Duration = Duration::from_secs(5);
const MAX_RECENT_RESULTS: usize = 512;

struct Progress {
    next: Instant,
    cursor: usize,
    running: usize,
    active: bool,
    refresh: bool,
    fresh_after: Option<Instant>,
}

impl Progress {
    fn accepts_measurement(&self, started: Instant) -> bool {
        self.fresh_after.is_none_or(|cutoff| started >= cutoff)
    }
}

struct ProbeSpec {
    member: String,
    url: Arc<HealthProbeUrl>,
    timeout: Duration,
}

#[derive(Clone, Copy)]
struct Subscriber {
    group: usize,
    member: usize,
}

struct InFlight {
    started: Instant,
    subscribers: Vec<Subscriber>,
}

struct RecentResult {
    started: Instant,
    finished: Instant,
    delay: Option<Duration>,
    // One bit per configured group. A result can be shared by late groups,
    // but a group's next round must obtain a new measurement.
    used_groups: Vec<u64>,
}

impl RecentResult {
    fn usable_by(&self, state: &Progress) -> bool {
        self.finished.elapsed() < RECENT_RESULT_TTL && state.accepts_measurement(self.started)
    }

    fn consumed_by(&self, group: usize) -> bool {
        self.used_groups[group / 64] & (1 << (group % 64)) != 0
    }

    fn consume(&mut self, group: usize) {
        self.used_groups[group / 64] |= 1 << (group % 64);
    }
}

fn publish(
    snapshot: &RuntimeSnapshot,
    plans: &[AutomaticGroupPlan],
    progress: &mut [Progress],
    subscriber: Subscriber,
    delay: Option<Duration>,
) {
    let plan = &plans[subscriber.group];
    snapshot.record_group_probe(&plan.name, &plan.members[subscriber.member], delay);
    let state = &mut progress[subscriber.group];
    state.running -= 1;
    if state.cursor == plan.members.len() && state.running == 0 {
        state.active = false;
        state.next = Instant::now()
            + if state.refresh {
                Duration::ZERO
            } else {
                plan.interval
            };
    }
}

/// Required URL and TLS resources, prepared before any listener starts.
/// Construction performs no DNS query or network connection.
pub(crate) struct Prepared {
    snapshot: Arc<RuntimeSnapshot>,
    specs: Vec<ProbeSpec>,
    keys: Vec<Vec<usize>>,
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
        // Share URL identity storage per group instead of cloning a possibly
        // 2 KiB URL for every edge of the bounded group graph.
        let url_keys: Vec<Arc<str>> = snapshot
            .automatic_group_plans()
            .iter()
            .map(|plan| Arc::from(plan.url.as_str()))
            .collect();
        let mut identities = HashMap::new();
        let mut specs = Vec::new();
        let keys = snapshot
            .automatic_group_plans()
            .iter()
            .enumerate()
            .map(|(index, plan)| {
                plan.members
                    .iter()
                    .map(|member| {
                        let identity = (member.clone(), url_keys[index].clone(), plan.timeout);
                        *identities.entry(identity).or_insert_with(|| {
                            let key = specs.len();
                            specs.push(ProbeSpec {
                                member: member.clone(),
                                url: urls[index].clone(),
                                timeout: plan.timeout.min(MAX_TIMEOUT),
                            });
                            key
                        })
                    })
                    .collect()
            })
            .collect();
        Ok(Self {
            snapshot,
            specs,
            keys,
            probe,
        })
    }

    #[cfg(test)]
    pub(crate) async fn serve(self, stopped: watch::Receiver<bool>) -> io::Result<()> {
        let (retired, _receipt) = oneshot::channel();
        self.serve_retiring(stopped.clone(), stopped, retired).await
    }

    /// Retirement stops admission immediately, then lets admitted probes use
    /// their original deadlines. Process shutdown still cancels all probes.
    pub(crate) async fn serve_retiring(
        self,
        mut retiring: watch::Receiver<bool>,
        mut stopped: watch::Receiver<bool>,
        retired: oneshot::Sender<()>,
    ) -> io::Result<()> {
        let Self {
            snapshot,
            specs,
            keys,
            probe,
        } = self;
        let plans = snapshot.automatic_group_plans();
        if *stopped.borrow() || *retiring.borrow() || plans.is_empty() {
            let _ = retired.send(());
            return Ok(());
        }
        let mut progress = plans
            .iter()
            .map(|_| Progress {
                next: Instant::now(),
                cursor: 0,
                running: 0,
                active: false,
                refresh: false,
                fresh_after: None,
            })
            .collect::<Vec<_>>();
        let mut tasks = JoinSet::new();
        // Each edge can subscribe at most once in its active round. Shared
        // checks consume one task regardless of how many groups use a member.
        let mut subscribers = HashMap::<usize, InFlight>::new();
        let mut recent =
            LruCache::<usize, RecentResult>::new(NonZeroUsize::new(MAX_RECENT_RESULTS).unwrap());
        let concurrency = snapshot.health_probe_concurrency().clamp(1, MAX_PROBES);
        let budget = snapshot.health_probe_budget();
        // Retain one admission waiter across wakeups to preserve semaphore
        // fairness without spawning a probe or consuming its network deadline.
        let mut admission = Box::pin(budget.clone().acquire_owned());
        let mut reserved_permit = None;
        let mut stale_tick =
            tokio::time::interval_at(Instant::now() + STALE_CHECK_INTERVAL, STALE_CHECK_INTERVAL);
        stale_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        let mut round_robin = 0;
        let mut result = Ok(());
        let mut cancelling = false;
        loop {
            if *stopped.borrow() || stopped.has_changed().is_err() {
                cancelling = true;
                break;
            }
            if *retiring.borrow() || retiring.has_changed().is_err() {
                break;
            }
            let now = Instant::now();
            let requests = snapshot.take_group_probe_requests();
            if !requests.is_empty() {
                tracing::info!(
                    groups = requests.len(),
                    "automatic group health refresh requested"
                );
            }
            for group in requests {
                if let Some(index) = plans.iter().position(|plan| plan.name == group) {
                    let state = &mut progress[index];
                    state.refresh = true;
                    state.fresh_after = Some(now);
                    if !state.active {
                        state.next = now;
                    }
                }
            }
            for (index, state) in progress.iter_mut().enumerate() {
                if !state.active && state.next <= now {
                    // Reuse recent work only across groups or within this
                    // round. Short explicit intervals still require new probes.
                    for key in &keys[index] {
                        if state.refresh
                            || recent
                                .peek(key)
                                .is_some_and(|cached| cached.consumed_by(index))
                        {
                            recent.pop(key);
                        }
                    }
                    state.refresh = false;
                    state.active = true;
                    state.cursor = 0;
                }
            }
            let mut budget_blocked = false;
            loop {
                if *retiring.borrow() || *stopped.borrow() {
                    break;
                }
                let ready = (0..plans.len())
                    .map(|offset| (round_robin + offset) % plans.len())
                    .find(|&index| {
                        let state = &progress[index];
                        if !state.active || state.cursor == plans[index].members.len() {
                            return false;
                        }
                        let key = keys[index][state.cursor];
                        (!budget_blocked && tasks.len() < concurrency)
                            || subscribers.contains_key(&key)
                            || recent
                                .peek(&key)
                                .is_some_and(|cached| cached.usable_by(state))
                    });
                let Some(index) = ready else { break };
                let member_index = progress[index].cursor;
                let key = keys[index][member_index];
                let cached = recent
                    .get_mut(&key)
                    .filter(|cached| cached.usable_by(&progress[index]))
                    .map(|cached| {
                        cached.consume(index);
                        cached.delay
                    });
                let shared = subscribers.contains_key(&key) || cached.is_some();
                if !shared && tasks.len() >= concurrency {
                    continue;
                }
                let permit = if shared {
                    None
                } else {
                    match reserved_permit
                        .take()
                        .or_else(|| budget.clone().try_acquire_owned().ok())
                    {
                        Some(permit) => Some(permit),
                        None => {
                            budget_blocked = true;
                            continue;
                        }
                    }
                };
                let state = &mut progress[index];
                state.cursor += 1;
                state.running += 1;
                round_robin = (index + 1) % plans.len();
                let subscriber = Subscriber {
                    group: index,
                    member: member_index,
                };
                if let Some(delay) = cached {
                    publish(&snapshot, plans, &mut progress, subscriber, delay);
                    continue;
                }
                if let Some(waiters) = subscribers.get_mut(&key) {
                    if !progress[index].accepts_measurement(waiters.started) {
                        // An older shared check may finish after the recovery
                        // request. Deliver it, then retain one genuinely fresh
                        // round instead of letting it swallow the request.
                        progress[index].refresh = true;
                    }
                    waiters.subscribers.push(subscriber);
                    continue;
                }
                let started = Instant::now();
                subscribers.insert(
                    key,
                    InFlight {
                        started,
                        subscribers: vec![subscriber],
                    },
                );
                let spec = &specs[key];
                let member = spec.member.clone();
                let url = spec.url.clone();
                let probe = probe.clone();
                let permit = permit.expect("new health probe has an admission permit");
                let deadline = started + spec.timeout;
                tasks.spawn(async move {
                    let delay = probe
                        .check_with_permit(&member, &url, deadline, permit)
                        .await
                        .ok();
                    (key, delay)
                });
            }
            // A cache hit or subscription may consume the last ready edge.
            // Never hold unused global capacity while the scheduler is idle.
            drop(reserved_permit.take());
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
                        cancelling = true;
                        break;
                    }
                }
                changed = retiring.changed() => {
                    if changed.is_err() || *retiring.borrow() {
                        break;
                    }
                }
                _ = snapshot.wait_group_probe_request() => {}
                permit = &mut admission, if budget_blocked => {
                    match permit {
                        Ok(permit) => reserved_permit = Some(permit),
                        Err(_) => {
                            result = Err(io::Error::other("automatic group health budget closed"));
                            break;
                        }
                    }
                    admission = Box::pin(budget.clone().acquire_owned());
                }
                _ = stale_tick.tick() => {
                    for (index, state) in progress.iter_mut().enumerate() {
                        if !state.active && snapshot.group_probe_stale(&plans[index].name) {
                            state.next = Instant::now();
                        }
                    }
                }
                finished = tasks.join_next(), if !tasks.is_empty() => {
                    match finished {
                        Some(Ok((key, delay))) => {
                            let completed = subscribers.remove(&key).expect("completed health probe is in flight");
                            let mut cached = RecentResult {
                                started: completed.started,
                                finished: Instant::now(),
                                delay,
                                used_groups: vec![0; plans.len().div_ceil(64)],
                            };
                            for subscriber in completed.subscribers {
                                cached.consume(subscriber.group);
                                publish(&snapshot, plans, &mut progress, subscriber, delay);
                            }
                            recent.put(key, cached);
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
        // The ACK is an admission barrier, not a network completion barrier.
        // A pending acquire can already own capacity, so dispose it too before
        // allowing the next generation's scheduler to start admitting work.
        drop(admission);
        drop(reserved_permit);
        if result.is_ok() {
            let _ = retired.send(());
        } else {
            // A known scheduling failure is not a successful retirement ACK.
            // The owner joins this task and reports the original failure.
            drop(retired);
        }
        while !cancelling && result.is_ok() && !tasks.is_empty() {
            if *stopped.borrow() || stopped.has_changed().is_err() {
                break;
            }
            tokio::select! {
                biased;
                changed = stopped.changed() => {
                    if changed.is_err() || *stopped.borrow() { break; }
                }
                finished = tasks.join_next() => {
                    match finished {
                        Some(Ok((key, delay))) => {
                            let completed = subscribers.remove(&key).expect("drained health probe is in flight");
                            for subscriber in completed.subscribers {
                                publish(&snapshot, plans, &mut progress, subscriber, delay);
                            }
                        }
                        Some(Err(_)) => result = Err(io::Error::other("automatic group health task failed")),
                        None => {}
                    }
                }
            }
        }
        tasks.abort_all();
        while tasks.join_next().await.is_some() {}
        result
    }
}

#[cfg(test)]
mod tests;
