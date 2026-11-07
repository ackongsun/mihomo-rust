//! mihomo configuration model, YAML deserialization and semantic validation.
//!
//! Mirrors the mihomo-cpp `//src/config` contract for the subset it models:
//! structural/malformed errors are rejected strictly, and features that are
//! recognized-but-not-yet-implemented surface a precise `Unsupported` reason
//! (e.g. `dns.enhanced-mode: redir-host`) instead of a generic parse failure.
//!
//! Scope of this batch: general listeners, a DNS stub, and the proxy-node list
//! structure. Rule semantics, providers, full DNS and per-protocol options land
//! in later batches; the support matrix lives in COMPATIBILITY.md.

pub mod error;
pub mod model;
pub mod parse;

pub use error::ConfigError;
pub use model::{Config, Dns, EnhancedMode, General, ProxyNode};
pub use parse::{load_config_file, parse_config_str};
