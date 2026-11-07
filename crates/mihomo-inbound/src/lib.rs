//! Inbound protocol handshakes for mihomo-rust.
//!
//! Value-oriented, incremental handshake state machines for the proxy entry
//! points, mirroring mihomo-cpp's compact `InboundHandshake`. A handshake
//! borrows the connection's input buffer only for the duration of one
//! [`socks5::Socks5Handshake::advance`] call; every returned byte is owned and
//! no view survives the call, so a listener can drive it over a single reusable
//! buffer.
//!
//! This first slice covers the SOCKS5 server handshake: method negotiation,
//! RFC 1929 username/password authentication (via [`mihomo_auth`]), and
//! CONNECT / UDP ASSOCIATE request parsing (via [`mihomo_protocol`]). Mixed-port
//! protocol detection, HTTP and SOCKS4 land in later batches.

pub mod socks5;

pub use socks5::{Advance, Socks5Handshake};
