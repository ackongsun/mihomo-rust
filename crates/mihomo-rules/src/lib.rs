//! Rule engine for mihomo-rust: textual rule parsing and first-match
//! resolution of flows against an ordered rule list.
//!
//! See [`parse_rule`] for the supported `TYPE,ARGUMENT,TARGET[,no-resolve]`
//! grammar and [`RuleSet::resolve`] for evaluation semantics.

mod matcher;
mod rule;

pub use matcher::RuleSet;
pub use rule::{parse_rule, Rule, RuleError};

#[cfg(test)]
mod geoip_tests;
