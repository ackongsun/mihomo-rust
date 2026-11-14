use std::collections::VecDeque;
use std::time::{Duration, Instant};

use crate::{GroupKind, RouteId};

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum LoadBalanceStrategy {
    #[default]
    ConsistentHashing,
    RoundRobin,
    StickySessions,
}

/// Destination identity and source/destination session identity. Neither key
/// contains a source port, so HTTP reconnects retain session affinity.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RouteFlowKey {
    pub destination: u64,
    pub session: u64,
}

#[derive(Debug, Clone, Copy)]
enum Health {
    Unknown,
    Alive(u32),
    Dead,
}

#[derive(Debug, Clone, Copy)]
struct Measurement {
    health: Health,
    measured: Option<Instant>,
}

#[derive(Debug)]
pub(crate) struct AutomaticState {
    health: Vec<Measurement>,
    pub(crate) max_age: Duration,
    pending_refresh: bool,
    last_refresh_request: Option<Instant>,
    pub(crate) tolerance: u16,
    pub(crate) strategy: LoadBalanceStrategy,
    manual_override: Option<usize>,
    selected: usize,
    round_robin: usize,
    sessions: VecDeque<(u64, usize, Instant)>,
}

impl AutomaticState {
    pub(crate) fn new(count: usize) -> Self {
        Self {
            health: vec![
                Measurement {
                    health: Health::Unknown,
                    measured: None
                };
                count
            ],
            max_age: Duration::from_secs(600),
            pending_refresh: false,
            last_refresh_request: None,
            tolerance: 0,
            strategy: LoadBalanceStrategy::ConsistentHashing,
            manual_override: None,
            selected: 0,
            round_robin: 0,
            sessions: VecDeque::new(),
        }
    }

    pub(crate) fn record(&mut self, kind: GroupKind, member: usize, delay: Option<u32>) -> bool {
        let recovered = self.record_at(member, delay, Instant::now());
        // Go clears a failed fallback override on its next selection lookup.
        // Clear on the authoritative measurement instead, keeping peeks pure.
        if kind == GroupKind::Fallback && delay.is_none() && self.manual_override == Some(member) {
            self.manual_override = None;
        }
        recovered
    }

    pub(crate) fn manual_override(&self) -> Option<usize> {
        self.manual_override
    }

    pub(crate) fn set_manual_override(&mut self, kind: GroupKind, member: Option<usize>) {
        self.manual_override = member;
        if kind == GroupKind::Fallback
            && member.is_some_and(|index| matches!(self.health[index].health, Health::Dead))
        {
            // Rust schedules its bounded asynchronous probe instead of Go's
            // synchronous five-second test of a known-dead chosen member.
            self.request_refresh();
        }
    }

    pub(crate) fn record_at(&mut self, member: usize, delay: Option<u32>, now: Instant) -> bool {
        let all_dead = self
            .health
            .iter()
            .all(|entry| matches!(entry.health, Health::Dead));
        self.health[member] = Measurement {
            health: delay.map_or(Health::Dead, Health::Alive),
            measured: Some(now),
        };
        all_dead && delay.is_some()
    }

    fn effective_health(&self, index: usize, now: Instant) -> Health {
        let entry = self.health[index];
        match entry.health {
            Health::Alive(_)
                if entry
                    .measured
                    .is_none_or(|time| now.saturating_duration_since(time) >= self.max_age) =>
            {
                Health::Unknown
            }
            health => health,
        }
    }

    pub(crate) fn stale(&self) -> bool {
        let now = Instant::now();
        self.health.iter().any(|entry| {
            entry
                .measured
                .is_none_or(|time| now.saturating_duration_since(time) >= self.max_age)
        })
    }

    pub(crate) fn last_probe_age(&self) -> Option<Duration> {
        self.health
            .iter()
            .filter_map(|entry| entry.measured)
            .max()
            .map(|time| time.elapsed())
    }

    pub(crate) fn request_refresh(&mut self) -> bool {
        if self.pending_refresh {
            return false;
        }
        self.pending_refresh = true;
        true
    }

    pub(crate) fn take_refresh(&mut self) -> bool {
        self.take_refresh_at(Instant::now())
    }

    pub(crate) fn take_refresh_at(&mut self, now: Instant) -> bool {
        if !self.pending_refresh
            || self
                .last_refresh_request
                .is_some_and(|time| now.saturating_duration_since(time) < Duration::from_secs(30))
        {
            return false;
        }
        self.pending_refresh = false;
        self.last_refresh_request = Some(now);
        true
    }

    pub(crate) fn candidates(
        &self,
        kind: GroupKind,
        members: &[RouteId],
        names: &[String],
        key: RouteFlowKey,
    ) -> Vec<usize> {
        let mut candidates: Vec<_> = self
            .health
            .iter()
            .enumerate()
            .filter_map(|(index, entry)| (!matches!(entry.health, Health::Dead)).then_some(index))
            .collect();
        if candidates.is_empty() {
            return candidates;
        }
        let now = Instant::now();
        match kind {
            GroupKind::UrlTest => {
                candidates.sort_by_key(|&index| match self.effective_health(index, now) {
                    Health::Alive(delay) => delay,
                    _ => u32::MAX,
                });
                let best = candidates[0];
                let previous = self.selected;
                let retain = match (
                    self.effective_health(previous, now),
                    self.effective_health(best, now),
                ) {
                    (Health::Alive(old), Health::Alive(new)) => {
                        old <= new.saturating_add(self.tolerance.into())
                    }
                    (Health::Unknown, Health::Unknown) => true,
                    _ => false,
                };
                if retain {
                    if let Some(position) = candidates.iter().position(|&index| index == previous) {
                        candidates.remove(position);
                        candidates.insert(0, previous);
                    }
                }
            }
            GroupKind::Fallback => {}
            GroupKind::LoadBalance => match self.strategy {
                LoadBalanceStrategy::ConsistentHashing => {
                    // Rendezvous hashing keeps existing destination assignments
                    // stable when an unrelated member is added or removed.
                    candidates.sort_by_key(|&index| {
                        std::cmp::Reverse(score(
                            key.destination,
                            names[members[index] as usize].as_bytes(),
                        ))
                    });
                }
                LoadBalanceStrategy::RoundRobin => {
                    let start = self.round_robin % members.len();
                    candidates
                        .sort_by_key(|&index| (index + members.len() - start) % members.len());
                }
                LoadBalanceStrategy::StickySessions => {
                    let now = Instant::now();
                    let cached = self.sessions.iter().position(|&(session, index, expires)| {
                        session == key.session && expires > now && candidates.contains(&index)
                    });
                    let selected = if let Some(position) = cached {
                        self.sessions[position].1
                    } else {
                        candidates[self.round_robin % candidates.len()]
                    };
                    let position = candidates
                        .iter()
                        .position(|&index| index == selected)
                        .expect("healthy sticky member");
                    candidates.swap(0, position);
                }
            },
            GroupKind::Select => {}
        }
        // Preserve the policy's ordering within each freshness tier. A stale
        // success can still be used, but never outranks a fresh successful edge.
        candidates
            .sort_by_key(|&index| !matches!(self.effective_health(index, now), Health::Alive(_)));
        if let Some(position) = self
            .manual_override
            .and_then(|member| candidates.iter().position(|&index| index == member))
        {
            let member = candidates.remove(position);
            candidates.insert(0, member);
        }
        candidates
    }

    /// Publish the member actually reached by a successful graph walk. Merely
    /// inspecting candidates or rejecting an unavailable edge changes no policy.
    pub(crate) fn commit(&mut self, kind: GroupKind, member: usize, key: RouteFlowKey) {
        self.selected = member;
        if kind != GroupKind::LoadBalance {
            return;
        }
        match self.strategy {
            LoadBalanceStrategy::RoundRobin => {
                self.round_robin = (member + 1) % self.health.len();
            }
            LoadBalanceStrategy::StickySessions => {
                let now = Instant::now();
                self.sessions
                    .retain(|&(session, _, expires)| session != key.session && expires > now);
                if self.sessions.len() == 1000 {
                    self.sessions.pop_back();
                }
                self.sessions
                    .push_front((key.session, member, now + Duration::from_secs(600)));
                self.round_robin = (member + 1) % self.health.len();
            }
            LoadBalanceStrategy::ConsistentHashing => {}
        }
    }
}

fn score(key: u64, name: &[u8]) -> u64 {
    let mut hash = 0xcbf29ce484222325u64 ^ key;
    for byte in name {
        hash ^= u64::from(*byte);
        hash = hash.wrapping_mul(0x100000001b3);
    }
    // Mix the FNV state: adjacent names must not produce adjacent scores.
    hash ^= hash >> 30;
    hash = hash.wrapping_mul(0xbf58476d1ce4e5b9);
    hash ^= hash >> 27;
    hash = hash.wrapping_mul(0x94d049bb133111eb);
    hash ^ (hash >> 31)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fresh_success_outranks_stale_low_latency_and_dead_stays_closed() {
        let mut state = AutomaticState::new(3);
        state.max_age = Duration::from_secs(30);
        let now = Instant::now();
        state.record_at(0, Some(1), now - Duration::from_secs(31));
        state.record_at(1, Some(200), now);
        state.record_at(2, None, now - Duration::from_secs(31));
        let names = vec!["a".into(), "b".into(), "c".into()];
        for kind in [
            GroupKind::UrlTest,
            GroupKind::Fallback,
            GroupKind::LoadBalance,
        ] {
            assert_eq!(
                state.candidates(kind, &[0, 1, 2], &names, RouteFlowKey::default()),
                [1, 0]
            );
        }
        assert!(state.stale());
    }

    #[test]
    fn refresh_coalesces_and_cooldown_expires_monotonically() {
        let mut state = AutomaticState::new(1);
        let now = Instant::now();
        assert!(state.request_refresh());
        assert!(!state.request_refresh());
        assert!(state.take_refresh_at(now));
        assert!(state.request_refresh());
        assert!(!state.take_refresh_at(now + Duration::from_secs(29)));
        assert!(!state.request_refresh());
        assert!(state.take_refresh_at(now + Duration::from_secs(30)));
    }
}
