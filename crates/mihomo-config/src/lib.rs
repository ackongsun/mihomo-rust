//! mihomo configuration model, YAML deserialization and semantic validation.
//!
//! Mirrors the mihomo-cpp `//src/config` contract for the subset it models:
//! structural/malformed errors are rejected strictly, and features that are
//! recognized-but-not-yet-implemented surface a precise `Unsupported` reason
//! (e.g. `dns.enhanced-mode: redir-host`) instead of a generic parse failure.
//!
//! General listener options use the Go top-level layout. TCP proxy options,
//! inbound authentication and select-group structure are modeled here; rule
//! semantics and supported outbound capabilities are compiled by the runtime.
//! Full DNS and providers remain outside this subset.

pub mod error;
pub mod model;
pub mod parse;

pub use error::ConfigError;
pub use model::{Config, Dns, EnhancedMode, General, ProxyGroup, ProxyNode};
pub use parse::{load_config_file, parse_config_str};
