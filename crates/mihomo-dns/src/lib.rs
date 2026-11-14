//! Bounded DNS service and shared Fake-IP state. Real address resolution uses
//! separate upstream clients; synthesized addresses never enter those clients.

mod compiled;
mod diagnostics;
mod fake_filter;
mod fakeip;
mod fallback;
mod filter;
mod listener_manager;
pub mod policy;
mod redir_host;
mod runtime;
mod server;
pub mod wire;

pub use compiled::CompiledDns;
pub use diagnostics::{compile_diagnostic, CompileDiagnostic, CompileReason};
pub use fakeip::FakeIpPool;
pub use listener_manager::{
    DnsListenerControl, DnsListenerManager, DnsListenerReceipt, PreparedDnsListeners,
};
pub use runtime::{DnsRuntime, DnsRuntimeResources};
pub use server::{DnsRuntimeSource, DnsServer};

#[cfg(test)]
mod runtime_source_tests;

#[cfg(test)]
mod geosite_tests;

#[cfg(test)]
mod fake_ip_rule_set_tests;

#[cfg(test)]
mod compiled_tests;

#[cfg(test)]
mod compile_diagnostic_tests;

#[cfg(test)]
mod fake_filter_tests;

#[cfg(test)]
mod fake_rule_runtime_tests;

#[cfg(test)]
mod hosts_lifecycle_tests;
