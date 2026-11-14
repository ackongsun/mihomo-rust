//! Transport primitives for mihomo-rust.
//!
//! The async equivalents of mihomo-cpp `//src/transport` data-plane pieces:
//! bidirectional stream relay with half-close propagation, destination-aware
//! TCP dialing, and a bounded-concurrency accept loop. Where cpp drives
//! non-blocking sockets through explicit Fiber pumps, this crate uses
//! `tokio`'s async primitives for the same behavioral semantics — bounded
//! buffers and concurrency, orderly half-close — without translating the pump
//! mechanics.

pub mod address_resolver;
mod dns_cache;
mod dns_endpoint;
pub mod dns_exchange;
mod dns_provider;
mod doh;
pub mod proxy_stream;
mod shared_tcp;
pub mod stream_relay;
pub mod tcp_dial;
mod tcp_liveness;
pub mod tcp_server;
pub mod tls;
pub mod transparent;
mod udp_buffers;
pub mod websocket;

pub use address_resolver::AddressResolver;
pub use shared_tcp::SharedTcpStream;
pub use stream_relay::{relay_bidirectional, RelayStats};
pub use tcp_dial::connect_destination;
pub use tcp_liveness::configure as configure_tcp_liveness;
pub use tcp_liveness::wait_for_error as wait_for_tcp_error;
pub use tcp_server::{serve, serve_with_shutdown};
pub use tls::{valid_tls_server_name, ProxyStream, TlsClient, VerifiedTls};
pub use udp_buffers::configure as configure_udp_buffers;
pub use websocket::{WebSocketConfig, WebSocketStream};
