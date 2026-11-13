//! Protocol sniffing for mihomo-rust.
//!
//! Inspects the first bytes of a TCP stream to recover the destination host
//! for rule routing before the connection is established, mirroring the Go
//! mihomo sniffer. Two protocols are supported:
//!
//! - TLS: the `server_name` (SNI) extension of a ClientHello.
//! - HTTP: HTTP/1 authority and HTTP/2 prior-knowledge pseudo-headers.
//!
//! [`Inspector`] distinguishes incomplete prefixes from definitive misses.
//! Parsers are bounded and inspect only; the caller owns TCP reads, deadlines,
//! cancellation and replay. QUIC and other UDP transports are out of scope.

mod http;
mod http2;
mod inspector;
mod tls;

pub use http::sniff_http_host;
pub use inspector::{Inspector, Probe};
pub use tls::sniff_tls_sni;

/// The protocol a host was sniffed from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SniffProtocol {
    Tls,
    Http,
}

impl SniffProtocol {
    /// Lowercase protocol name, matching the Go sniffer's protocol labels.
    pub fn as_str(&self) -> &'static str {
        match self {
            SniffProtocol::Tls => "tls",
            SniffProtocol::Http => "http",
        }
    }
}

/// A sniffed destination: the detected protocol and the recovered host.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Sniff {
    pub protocol: SniffProtocol,
    pub host: String,
}

/// Sniff the leading bytes of a TCP stream and return the first host found.
///
/// TLS is attempted before HTTP; the two shapes are mutually exclusive in
/// practice. Returns [`None`] when neither protocol matches or no host can be
/// recovered. Never panics regardless of input.
pub fn sniff(bytes: &[u8]) -> Option<Sniff> {
    match Inspector::new(true, true).inspect(bytes) {
        Probe::Found(sniff) => Some(sniff),
        Probe::NeedMore | Probe::Miss => None,
    }
}

fn domain(host: &str) -> Option<String> {
    if host.is_empty()
        || host.len() > 253
        || !host.is_ascii()
        || host.parse::<std::net::IpAddr>().is_ok()
        || host.split('.').any(|label| {
            label.is_empty()
                || label.len() > 63
                || !label.as_bytes()[0].is_ascii_alphanumeric()
                || !label.as_bytes()[label.len() - 1].is_ascii_alphanumeric()
                || !label
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
        })
    {
        return None;
    }
    Some(host.to_ascii_lowercase())
}

#[cfg(test)]
mod inspector_tests;

#[cfg(test)]
mod http2_tests;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::http::build_request;
    use crate::tls::build_client_hello;

    #[test]
    fn test_tls_stream_is_detected_as_tls() {
        let record = build_client_hello("secure.example");
        let sniffed = sniff(&record).expect("tls stream should sniff");
        assert_eq!(sniffed.protocol, SniffProtocol::Tls);
        assert_eq!(sniffed.host, "secure.example");
        assert_eq!(sniffed.protocol.as_str(), "tls");
    }

    #[test]
    fn test_http_stream_is_detected_as_http() {
        let req = build_request("GET", "/index.html", Some("plain.example"));
        let sniffed = sniff(&req).expect("http stream should sniff");
        assert_eq!(sniffed.protocol, SniffProtocol::Http);
        assert_eq!(sniffed.host, "plain.example");
        assert_eq!(sniffed.protocol.as_str(), "http");
    }

    #[test]
    fn test_unknown_stream_returns_none() {
        assert_eq!(sniff(&[]), None);
        assert_eq!(sniff(&[0x00, 0x01, 0x02, 0x03]), None);
        assert_eq!(sniff(b"not a protocol at all\r\n\r\n"), None);
    }

    #[test]
    fn test_garbage_never_panics() {
        let mut state: u32 = 0x0BAD_F00D;
        for _ in 0..512 {
            let mut buf = Vec::with_capacity(96);
            for _ in 0..96 {
                state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
                buf.push((state >> 24) as u8);
            }
            let _ = sniff(&buf);
        }
    }
}
