//! Automatic policy plans and bounded routing health publication. The app owns
//! probe scheduling; configuration compilation never opens a network connection.
use std::fmt;
use std::time::Duration;

use mihomo_common::{Destination, FlowMetadata};
use mihomo_config::{Config, ConfigError};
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
            plans.push(AutomaticGroupPlan {
                name: group.name.clone(),
                members: group.proxies.clone(),
                url: options.url,
                interval: Duration::from_secs(options.interval),
                timeout: Duration::from_millis(options.timeout),
            });
        }
        Ok(plans)
    }

    pub fn automatic_group_plans(&self) -> &[AutomaticGroupPlan] {
        &self.automatic_groups
    }

    pub fn record_group_probe(&self, group: &str, member: &str, delay: Option<Duration>) -> bool {
        self.routes.record_probe(
            group,
            member,
            delay.map(|delay| delay.as_millis().min(u32::MAX.into()) as u32),
        )
    }
}

pub(super) fn flow_key(flow: &FlowMetadata) -> RouteFlowKey {
    let mut destination = 0xcbf29ce484222325;
    match &flow.destination {
        Destination::Domain(host) => {
            for byte in host.bytes() {
                add_byte(&mut destination, byte.to_ascii_lowercase());
            }
        }
        Destination::Ip(ip) => {
            for byte in ip.to_canonical().to_string().bytes() {
                add_byte(&mut destination, byte);
            }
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
