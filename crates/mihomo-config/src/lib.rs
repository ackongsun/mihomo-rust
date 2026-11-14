//! mihomo configuration model, YAML deserialization and semantic validation.
//!
//! Mirrors the mihomo-cpp `//src/config` contract for the subset it models:
//! structural/malformed errors are rejected strictly, and features that are
//! recognized-but-not-yet-implemented surface a precise `Unsupported` reason
//! (e.g. `dns.nameserver-policy`) instead of a generic parse failure.
//!
//! General listener options use the Go top-level layout. TCP proxy options,
//! inbound authentication and select-group structure are modeled here; rule
//! semantics and supported outbound capabilities are compiled by the runtime.
//! DNS models bounded normal/fake-IP/redir-host services; advanced transports,
//! policies and providers remain outside this subset.

mod controller;
mod dns;
pub mod error;
mod fake_ip_rule;
mod logging;
pub mod model;
pub mod parse;
mod rule_provider;
mod runtime;
mod sniffer;
mod tun;
mod ui;

pub use controller::{Controller, ControllerCors, Secret};
pub use dns::{
    fake_ip_geosite_payload, fake_ip_rule_set_names, fake_ip_rule_set_payload, valid_policy_domain,
    DnsFallbackFilter, DnsTransport, DnsUpstream, FakeIpFilterMode, NameserverPolicy, Profile,
};
pub use error::{ConfigError, YamlConfigError};
pub use fake_ip_rule::{
    fake_ip_rule_provider_names, parse_fake_ip_rule, validate_fake_ip_rules, FakeIpRule,
    FakeIpRuleAction, FakeIpRuleKind,
};
pub use logging::{LogConfig, LogLevel};
pub use mihomo_hosts::{HostMatch, Hosts};
pub use model::{Config, Dns, EnhancedMode, General, ProxyGroup, ProxyNode};
pub use parse::{load_config_file, parse_config_str};
pub use rule_provider::{
    RuleProviderBehavior, RuleProviderConfig, RuleProviderFormat, RuleProviderType,
};
pub use runtime::RuntimeOptions;
pub use sniffer::{SniffPlan, Sniffer};
pub use tun::{Tun, TunDnsHijack};
pub use ui::UiOptions;

#[cfg(test)]
mod dns_tests;

#[cfg(test)]
mod fallback_config_tests;

#[cfg(test)]
mod controller_tests;

#[cfg(test)]
mod tun_tests;

#[cfg(test)]
mod ui_tests;

#[cfg(test)]
mod rule_provider_tests;

#[cfg(test)]
mod geosite_config_tests;

#[cfg(test)]
mod diagnostic_tests;

#[cfg(test)]
mod fake_ip_rule_set_tests;

#[cfg(test)]
mod fake_ip_rule_tests;

#[cfg(test)]
mod dns_field_context_tests;

#[cfg(test)]
mod hosts_tests;
