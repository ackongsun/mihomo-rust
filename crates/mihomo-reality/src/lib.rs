//! Authenticated Reality TLS 1.3 over a caller-owned TCP socket.
//!
//! Browser aliases select fixed Chrome 120 and Firefox 120 ClientHello profiles.
//! The TLS engine retains rustls CertificateVerify, Finished and record checks.

mod auth;
mod profile;
mod stream;

pub use auth::{RealityConfig, RealityConfigError};
pub use stream::{connect, RealityStream};

#[cfg(test)]
mod tests;
