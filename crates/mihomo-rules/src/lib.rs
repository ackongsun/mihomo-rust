//! Rule engine for mihomo-rust: textual rule parsing and first-match
//! resolution of flows against an ordered rule list.
//!
//! See [`parse_rule`] for the supported `TYPE,ARGUMENT,TARGET[,no-resolve]`
//! grammar and [`RuleSet::resolve`] for evaluation semantics.

mod ip_suffix;
mod matcher;
mod ports;
mod rule;

pub use ip_suffix::IpSuffix;
pub use matcher::RuleSet;
pub use ports::{PortKind, PortRanges};
pub use rule::{parse_rule, Rule, RuleError};

#[cfg(test)]
mod geoip_tests;

#[cfg(test)]
mod port_network_tests;

#[cfg(test)]
mod provider_rule_tests;

#[cfg(test)]
mod geosite_tests;

#[cfg(test)]
mod ip_suffix_tests;
