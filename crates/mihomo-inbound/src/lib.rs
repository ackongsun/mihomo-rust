//! Inbound protocol handshakes for mihomo-rust.
//!
//! Value-oriented, incremental handshake state machines for the proxy entry
//! points, mirroring mihomo-cpp's compact `InboundHandshake`. A handshake
//! borrows the connection's input buffer only for the duration of one
//! [`socks5::Socks5Handshake::advance`] call; every returned byte is owned and
//! no view survives the call, so a listener can drive it over a single reusable
//! buffer.
//!
//! This slice covers the SOCKS entry points: a SOCKS5 server handshake (method
//! negotiation, RFC 1929 username/password authentication via [`mihomo_auth`],
//! and CONNECT / UDP ASSOCIATE request parsing via [`mihomo_protocol`]), a
//! SOCKS4 / SOCKS4a CONNECT handshake, a mixed-port first-byte protocol
//! classifier, and an HTTP CONNECT handshake (authority parsing, Basic
//! authentication, version-preserving success reply framing via [`http`]). The
//! HTTP absolute-form forward proxy (body, keep-alive, upgrade rewriting) and
//! the redir/TPROXY/TUN inbounds land in later batches.

pub mod detect;
pub mod http;
pub mod socks4;
pub mod socks5;

pub use detect::{detect, InboundProtocol};
pub use http::{
    connect_established_reply, HttpAdvance, HttpHandshake, CONNECT_ESTABLISHED_REPLY,
    CONNECT_FAILED_REPLY,
};
pub use socks4::{Socks4Advance, Socks4Handshake};
pub use socks5::{Advance, Socks5Handshake};
