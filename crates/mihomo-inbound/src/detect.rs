//! Mixed-port inbound protocol detection.
//!
//! Mirrors the detection branch of mihomo-cpp `//src/transport/inbound_handshake`:
//! a connection's protocol is implied by its first byte. This classifier is
//! kind-agnostic; enforcing that a pure HTTP or pure SOCKS listener rejects a
//! mismatched first byte is the listener's job (a later transport batch).

/// The inbound protocol implied by a connection's first byte.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InboundProtocol {
    /// SOCKS5 (first byte 0x05).
    Socks5,
    /// SOCKS4 / SOCKS4a (first byte 0x04).
    Socks4,
    /// An HTTP request (any other first byte, i.e. a method token).
    Http,
}

/// Classify the protocol from the first buffered byte.
///
/// Returns `None` when no bytes have arrived yet (feed more and retry). SOCKS5
/// begins with 0x05, SOCKS4 with 0x04; anything else is treated as the start of
/// an HTTP method token. The HTTP handshake itself lands in a later batch.
pub fn detect(input: &[u8]) -> Option<InboundProtocol> {
    match input.first()? {
        0x05 => Some(InboundProtocol::Socks5),
        0x04 => Some(InboundProtocol::Socks4),
        _ => Some(InboundProtocol::Http),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_input_needs_more() {
        assert_eq!(detect(&[]), None);
    }

    #[test]
    fn detects_socks5() {
        assert_eq!(detect(&[0x05, 0x01, 0x00]), Some(InboundProtocol::Socks5));
    }

    #[test]
    fn detects_socks4() {
        assert_eq!(
            detect(&[0x04, 0x01, 0x00, 0x50]),
            Some(InboundProtocol::Socks4)
        );
    }

    #[test]
    fn detects_http_from_method_token() {
        assert_eq!(detect(b"GET / HTTP/1.1\r\n"), Some(InboundProtocol::Http));
        assert_eq!(detect(b"CONNECT host:443"), Some(InboundProtocol::Http));
        assert_eq!(detect(b"POST / HTTP/1.1\r\n"), Some(InboundProtocol::Http));
    }

    #[test]
    fn any_other_first_byte_is_http() {
        assert_eq!(detect(&[0x00]), Some(InboundProtocol::Http));
        assert_eq!(detect(&[0xff]), Some(InboundProtocol::Http));
        assert_eq!(detect(&[0x16, 0x03, 0x01]), Some(InboundProtocol::Http));
    }

    #[test]
    fn only_first_byte_matters() {
        assert_eq!(detect(&[0x05, 0xff, 0xff]), Some(InboundProtocol::Socks5));
        assert_eq!(detect(&[0x04, 0xff]), Some(InboundProtocol::Socks4));
    }
}
