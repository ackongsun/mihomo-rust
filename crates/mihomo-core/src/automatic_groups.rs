//! Automatic policy plans and bounded routing health publication. The app owns
//! probe scheduling; configuration compilation never opens a network connection.
use std::fmt;
use std::io;
use std::time::Duration;

use mihomo_common::{Destination, FlowMetadata};
use mihomo_config::{Config, ConfigError};
use mihomo_outbound::RouteId;
use mihomo_routing::{LoadBalanceStrategy, RouteFlowKey, RouteTable};

use crate::RuntimeSnapshot;

#[derive(Clone)]
pub struct AutomaticGroupPlan {
    pub name: String,
    pub members: Vec<String>,
    pub url: String,
    pub interval: Duration,
    pub timeout: Duration,
}

impl fmt::Debug for AutomaticGroupPlan {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AutomaticGroupPlan")
            .field("member_count", &self.members.len())
            .field("interval", &self.interval)
            .field("timeout", &self.timeout)
            .finish_non_exhaustive()
    }
}

impl RuntimeSnapshot {
    pub(super) fn compile_automatic_groups(
        config: &Config,
        routes: &RouteTable,
    ) -> Result<Vec<AutomaticGroupPlan>, ConfigError> {
        let mut plans = Vec::new();
        for group in &config.proxy_groups {
            let Some(options) = group.automatic_options()? else {
                continue;
            };
            let strategy = match options.strategy.as_str() {
                "consistent-hashing" => LoadBalanceStrategy::ConsistentHashing,
                "round-robin" => LoadBalanceStrategy::RoundRobin,
                "sticky-sessions" => LoadBalanceStrategy::StickySessions,
                _ => {
                    return Err(ConfigError::validation(
                        "proxy-groups.strategy",
                        "unsupported load-balance strategy",
                    ))
                }
            };
            if !routes.configure_automatic(&group.name, options.tolerance, strategy) {
                return Err(ConfigError::validation(
                    "proxy-groups",
                    "automatic group is absent from the compiled graph",
                ));
            }
            let interval = Duration::from_secs(
                config
                    .runtime
                    .health_check_interval
                    .unwrap_or(options.interval),
            );
            let timeout = Duration::from_millis(options.timeout);
            routes.configure_automatic_health(
                &group.name,
                interval.saturating_mul(2).saturating_add(timeout),
            );
            plans.push(AutomaticGroupPlan {
                name: group.name.clone(),
                members: group.proxies.clone(),
                url: options.url,
                interval,
                timeout,
            });
        }
        Ok(plans)
    }

    pub fn automatic_group_plans(&self) -> &[AutomaticGroupPlan] {
        &self.automatic_groups
    }

    pub fn record_group_probe(&self, group: &str, member: &str, delay: Option<Duration>) -> bool {
        let (recorded, requested) = self.routes.record_probe_with_refresh(
            group,
            member,
            delay.map(|delay| delay.as_millis().min(u32::MAX.into()) as u32),
        );
        if requested {
            self.group_probe_notify.notify_one();
        }
        recorded
    }

    pub fn take_group_probe_requests(&self) -> Vec<String> {
        self.routes.take_group_probe_requests()
    }

    pub async fn wait_group_probe_request(&self) {
        self.group_probe_notify.notified().await;
    }

    pub fn group_probe_stale(&self, group: &str) -> bool {
        self.routes.group_probe_stale(group)
    }

    pub fn group_last_probe_age(&self, group: &str) -> Option<Duration> {
        self.routes.group_last_probe_age(group)
    }

    pub fn report_outbound_failure(&self, leaf: RouteId, kind: io::ErrorKind) {
        if self.routes.report_outbound_failure(leaf, kind) {
            self.group_probe_notify.notify_one();
        }
    }

    pub fn health_probe_concurrency(&self) -> usize {
        self.health_check_concurrency
    }

    pub fn health_probe_budget(&self) -> std::sync::Arc<tokio::sync::Semaphore> {
        std::sync::Arc::clone(&self.health_probe_budget)
    }
}

pub(super) fn flow_key(flow: &FlowMetadata) -> RouteFlowKey {
    let mut destination = 0xcbf29ce484222325;
    if let Some(host) = flow.routing_host() {
        for byte in host.bytes() {
            add_byte(&mut destination, byte.to_ascii_lowercase());
        }
    } else if let Destination::Ip(ip) = &flow.destination {
        for byte in ip.to_canonical().to_string().bytes() {
            add_byte(&mut destination, byte);
        }
    }
    let mut session = destination;
    if let Some(ip) = flow.source_ip {
        for byte in ip.to_canonical().to_string().bytes() {
            add_byte(&mut session, byte);
        }
    }
    RouteFlowKey {
        destination,
        session,
    }
}

fn add_byte(hash: &mut u64, byte: u8) {
    *hash ^= u64::from(byte);
    *hash = hash.wrapping_mul(0x100000001b3);
}
