//! Bounded DNS service and shared Fake-IP state. Real address resolution uses
//! separate upstream clients; synthesized addresses never enter those clients.

mod fakeip;
mod fallback;
mod filter;
mod redir_host;
mod runtime;
mod server;
pub mod wire;

pub use fakeip::FakeIpPool;
pub use runtime::DnsRuntime;
pub use server::DnsServer;
