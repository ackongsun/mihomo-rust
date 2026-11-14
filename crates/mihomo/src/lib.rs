//! TCP proxy runtime assembled from independently testable protocol layers.

mod capacity;
#[cfg(test)]
mod capacity_reload_tests;
#[cfg(test)]
mod connection_api_tests;
#[cfg(all(test, unix))]
mod dns_reload_tests;
mod generation_resources;
mod generation_source;
mod group_health;
mod http_compat_io;
mod http_forward;
mod http_reload;
#[cfg(all(test, unix))]
mod http_reload_tests;
#[cfg(test)]
mod listener_plan_tests;
#[cfg(test)]
mod log_patch_tests;
#[cfg(test)]
mod log_reload_tests;
mod log_resources;
#[cfg(test)]
mod log_sink_reload_tests;
pub mod logging;
mod logging_sink;
mod preparation;
mod provider_http;
mod provider_store;
#[cfg(test)]
mod provider_store_tests;
mod reject_drop;
mod reload;
mod reload_diagnostics;
mod reload_policy;
mod rule_providers;
mod runtime;
mod selected_persistence;
mod service_diagnostics;
mod tcp_listeners;
mod tcp_sniff;
mod transparent_tcp;
mod transparent_udp;
mod tun_device;
mod tun_runtime;
mod udp_channel;
#[cfg(test)]
mod udp_connection_api_tests;
mod udp_flow;
mod udp_relay;

pub use reload::{ReloadError, ReloadHandle, ReloadReceipt};
pub use runtime::ProxyServer;
pub use service_diagnostics::{runtime_failure, RuntimeFailure};
