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

#[derive(Debug)]
pub(crate) struct AutomaticState {
    health: Vec<Health>,
    pub(crate) tolerance: u16,
    pub(crate) strategy: LoadBalanceStrategy,
    selected: usize,
    round_robin: usize,
    sessions: VecDeque<(u64, usize, Instant)>,
}

impl AutomaticState {
    pub(crate) fn new(count: usize) -> Self {
        Self {
            health: vec![Health::Unknown; count],
            tolerance: 0,
            strategy: LoadBalanceStrategy::ConsistentHashing,
            selected: 0,
            round_robin: 0,
            sessions: VecDeque::new(),
        }
    }

    pub(crate) fn record(&mut self, member: usize, delay: Option<u32>) {
        self.health[member] = delay.map_or(Health::Dead, Health::Alive);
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
            .filter_map(|(index, health)| (!matches!(health, Health::Dead)).then_some(index))
            .collect();
        if candidates.is_empty() {
            return candidates;
        }
        match kind {
            GroupKind::UrlTest => {
                candidates.sort_by_key(|&index| match self.health[index] {
                    Health::Alive(delay) => delay,
                    _ => u32::MAX,
                });
                let best = candidates[0];
                let previous = self.selected;
                let retain = match (self.health.get(previous), self.health[best]) {
                    (Some(Health::Alive(old)), Health::Alive(new)) => {
                        *old <= new.saturating_add(self.tolerance.into())
                    }
                    (Some(Health::Unknown), Health::Unknown) => true,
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
