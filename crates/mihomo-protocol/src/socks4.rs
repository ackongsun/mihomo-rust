//! SOCKS4 / SOCKS4a CONNECT request parsing and reply encoding.
//!
//! Mirrors mihomo-cpp `//src/protocol/socks4`. Parsing is incremental and
//! borrow-based for the userid; each NUL-terminated field is capped at 256 bytes
//! (matching Go's `readUntilNull`). Only CONNECT (CD 0x01) is accepted; BIND is
//! unsupported. The reply echoes the request's `DSTPORT + DSTIP` bytes verbatim,
//! including the `0.0.0.x` marker for SOCKS4a.

use std::net::{IpAddr, Ipv4Addr};

use mihomo_common::Destination;

use crate::Parse;

/// SOCKS4 protocol version byte.
pub const SOCKS4_VERSION: u8 = 0x04;
/// SOCKS4 command: CONNECT. BIND (0x02) is intentionally unsupported.
pub const SOCKS4_CONNECT: u8 = 0x01;
/// SOCKS4 reply code: request granted.
pub const SOCKS4_GRANTED: u8 = 90;
/// SOCKS4 reply code: request rejected or failed.
pub const SOCKS4_REJECTED: u8 = 93;

/// Maximum length of one NUL-terminated field (userid or SOCKS4a domain).
const MAX_FIELD: usize = 256;

/// A parsed SOCKS4/4a CONNECT request.
///
/// `destination` is an [`IpAddr`] for plain SOCKS4 (or a SOCKS4a frame with an
/// empty domain, matching cpp's fallback to the marker address) and a
/// [`Destination::Domain`] for SOCKS4a with a non-empty domain. `endpoint` holds
/// the six request bytes (`DSTPORT + DSTIP`) echoed verbatim in the reply.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Socks4Request<'a> {
    pub destination: Destination,
    pub port: u16,
    pub user: &'a [u8],
    pub endpoint: [u8; 6],
}

/// Parse a SOCKS4/4a CONNECT request.
///
/// `VN CD DSTPORT DSTIP USERID\0 [DOMAIN\0]`. Returns [`Parse::NeedMore`] for a
/// valid truncated prefix, [`Parse::Error`] on a wrong version, a command other
/// than CONNECT, an over-long field, or a non-UTF-8 SOCKS4a domain, otherwise
/// [`Parse::Ready`] with the request and the number of bytes consumed. Never
/// panics regardless of input.
pub fn parse_socks4_connect(input: &[u8]) -> Parse<(Socks4Request<'_>, usize)> {
    if input.len() < 8 {
        return Parse::NeedMore;
    }
    if input[0] != SOCKS4_VERSION || input[1] != SOCKS4_CONNECT {
        return Parse::Error;
    }
    let port = u16::from_be_bytes([input[2], input[3]]);
    let mut endpoint = [0u8; 6];
    endpoint.copy_from_slice(&input[2..8]);

    let (user, mut next) = match field(input, 8) {
        Parse::Ready((field, next)) => (field, next),
        Parse::NeedMore => return Parse::NeedMore,
        Parse::Error => return Parse::Error,
    };

    // SOCKS4a: DSTIP is 0.0.0.x (x nonzero) and a domain follows the userid.
    let socks4a = input[4] == 0 && input[5] == 0 && input[6] == 0 && input[7] != 0;
    let mut domain: &[u8] = &[];
    if socks4a {
        match field(input, next) {
            Parse::Ready((field, after)) => {
                domain = field;
                next = after;
            }
            Parse::NeedMore => return Parse::NeedMore,
            Parse::Error => return Parse::Error,
        }
    }

    // An empty domain (plain SOCKS4, or SOCKS4a with no name) resolves to the
    // four DSTIP bytes, matching cpp's `domain.empty()` fallback.
    let destination = if domain.is_empty() {
        Destination::Ip(IpAddr::V4(Ipv4Addr::new(
            input[4], input[5], input[6], input[7],
        )))
    } else {
        // Unlike cpp, which stores raw bytes, a domain must be valid UTF-8; a
        // non-UTF-8 name is rejected rather than passed through to routing.
        match std::str::from_utf8(domain) {
            Ok(name) => Destination::Domain(name.to_string()),
            Err(_) => return Parse::Error,
        }
    };

    Parse::Ready((
        Socks4Request {
            destination,
            port,
            user,
            endpoint,
        },
        next,
    ))
}

/// Encode the 8-byte SOCKS4 reply: `0x00 CD` followed by the echoed endpoint.
pub fn encode_socks4_reply(endpoint: &[u8; 6], accepted: bool) -> [u8; 8] {
    let mut reply = [0u8; 8];
    reply[1] = if accepted {
        SOCKS4_GRANTED
    } else {
        SOCKS4_REJECTED
    };
    reply[2..8].copy_from_slice(endpoint);
    reply
}

/// Read one NUL-terminated field starting at `start`.
///
/// Returns [`Parse::Ready`] with the field bytes (excluding the NUL) and the
/// offset just past the NUL, [`Parse::NeedMore`] while the terminator has not
/// arrived and the field is still within the length cap, or [`Parse::Error`]
/// once the field exceeds [`MAX_FIELD`] bytes without a terminator.
fn field(input: &[u8], start: usize) -> Parse<(&[u8], usize)> {
    let remaining = match input.get(start..) {
        Some(remaining) => remaining,
        None => return Parse::Error,
    };
    let limit = remaining.len().min(MAX_FIELD + 1);
    match remaining[..limit].iter().position(|&byte| byte == 0) {
        Some(end) => Parse::Ready((&remaining[..end], start + end + 1)),
        None => {
            if remaining.len() > MAX_FIELD {
                Parse::Error
            } else {
                Parse::NeedMore
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Build a SOCKS4 CONNECT frame: header + userid NUL (+ optional domain NUL).
    fn frame_v4(port: u16, ip: [u8; 4], user: &[u8]) -> Vec<u8> {
        let mut frame = vec![SOCKS4_VERSION, SOCKS4_CONNECT];
        frame.extend_from_slice(&port.to_be_bytes());
        frame.extend_from_slice(&ip);
        frame.extend_from_slice(user);
        frame.push(0x00);
        frame
    }

    fn frame_v4a(port: u16, marker_last: u8, user: &[u8], domain: &[u8]) -> Vec<u8> {
        let mut frame = vec![SOCKS4_VERSION, SOCKS4_CONNECT];
        frame.extend_from_slice(&port.to_be_bytes());
        frame.extend_from_slice(&[0, 0, 0, marker_last]);
        frame.extend_from_slice(user);
        frame.push(0x00);
        frame.extend_from_slice(domain);
        frame.push(0x00);
        frame
    }

    #[test]
    fn parses_plain_socks4_ipv4() {
        let frame = frame_v4(443, [1, 2, 3, 4], b"alice");
        match parse_socks4_connect(&frame) {
            Parse::Ready((request, consumed)) => {
                assert_eq!(consumed, frame.len());
                assert_eq!(
                    request.destination,
                    Destination::Ip(Ipv4Addr::new(1, 2, 3, 4).into())
                );
                assert_eq!(request.port, 443);
                assert_eq!(request.user, b"alice");
                assert_eq!(request.endpoint, [0x01, 0xBB, 1, 2, 3, 4]);
            }
            other => panic!("expected Ready, got {other:?}"),
        }
    }

    #[test]
    fn parses_socks4a_domain() {
        let frame = frame_v4a(80, 0x01, b"bob", b"example.com");
        match parse_socks4_connect(&frame) {
            Parse::Ready((request, consumed)) => {
                assert_eq!(consumed, frame.len());
                assert_eq!(
                    request.destination,
                    Destination::Domain("example.com".to_string())
                );
                assert_eq!(request.port, 80);
                assert_eq!(request.user, b"bob");
                // The reply echoes the 0.0.0.x marker verbatim, not the domain.
                assert_eq!(request.endpoint, [0x00, 0x50, 0, 0, 0, 0x01]);
            }
            other => panic!("expected Ready, got {other:?}"),
        }
    }

    #[test]
    fn empty_userid_is_allowed() {
        let frame = frame_v4(1080, [10, 0, 0, 1], b"");
        match parse_socks4_connect(&frame) {
            Parse::Ready((request, _)) => {
                assert!(request.user.is_empty());
                assert_eq!(request.port, 1080);
            }
            other => panic!("expected Ready, got {other:?}"),
        }
    }

    #[test]
    fn socks4a_with_empty_domain_falls_back_to_marker_ip() {
        // 0.0.0.7 marker but an empty domain: cpp resolves to 0.0.0.7.
        let frame = frame_v4a(53, 0x07, b"u", b"");
        match parse_socks4_connect(&frame) {
            Parse::Ready((request, _)) => {
                assert_eq!(
                    request.destination,
                    Destination::Ip(Ipv4Addr::new(0, 0, 0, 7).into())
                );
            }
            other => panic!("expected Ready, got {other:?}"),
        }
    }

    #[test]
    fn trailing_bytes_after_userid_are_ignored_for_consumed() {
        // A plain SOCKS4 frame with early payload after the userid NUL: only the
        // request bytes count as consumed.
        let mut frame = frame_v4(443, [1, 1, 1, 1], b"u");
        let request_len = frame.len();
        frame.extend_from_slice(b"GET / HTTP/1.1\r\n\r\n");
        match parse_socks4_connect(&frame) {
            Parse::Ready((_, consumed)) => assert_eq!(consumed, request_len),
            other => panic!("expected Ready, got {other:?}"),
        }
    }

    #[test]
    fn needs_more_on_short_header() {
        assert_eq!(parse_socks4_connect(&[]), Parse::NeedMore);
        assert_eq!(parse_socks4_connect(&[SOCKS4_VERSION]), Parse::NeedMore);
        assert_eq!(
            parse_socks4_connect(&[SOCKS4_VERSION, SOCKS4_CONNECT, 0, 80, 1, 2, 3]),
            Parse::NeedMore
        );
    }

    #[test]
    fn needs_more_until_userid_terminator() {
        // Eight-byte header + userid bytes but no NUL yet.
        let mut frame = vec![SOCKS4_VERSION, SOCKS4_CONNECT, 0x00, 0x50, 1, 2, 3, 4];
        frame.extend_from_slice(b"alice");
        assert_eq!(parse_socks4_connect(&frame), Parse::NeedMore);
        frame.push(0x00);
        assert!(parse_socks4_connect(&frame).is_ready());
    }

    #[test]
    fn needs_more_until_socks4a_domain_terminator() {
        let mut frame = frame_v4a(80, 0x01, b"u", b"example.com");
        frame.pop(); // drop the domain NUL
        assert_eq!(parse_socks4_connect(&frame), Parse::NeedMore);
        frame.push(0x00);
        assert!(parse_socks4_connect(&frame).is_ready());
    }

    #[test]
    fn rejects_wrong_version() {
        let frame = frame_v4(443, [1, 2, 3, 4], b"u");
        let mut bad = frame.clone();
        bad[0] = 0x05;
        assert_eq!(parse_socks4_connect(&bad), Parse::Error);
    }

    #[test]
    fn rejects_bind_command() {
        let mut frame = frame_v4(443, [1, 2, 3, 4], b"u");
        frame[1] = 0x02; // BIND
        assert_eq!(parse_socks4_connect(&frame), Parse::Error);
    }

    #[test]
    fn rejects_overlong_userid() {
        let mut frame = vec![SOCKS4_VERSION, SOCKS4_CONNECT, 0x00, 0x50, 1, 2, 3, 4];
        frame.extend_from_slice(&vec![b'a'; MAX_FIELD + 1]); // 257 bytes, no NUL
        assert_eq!(parse_socks4_connect(&frame), Parse::Error);
    }

    #[test]
    fn accepts_max_length_userid() {
        let mut frame = vec![SOCKS4_VERSION, SOCKS4_CONNECT, 0x00, 0x50, 1, 2, 3, 4];
        frame.extend_from_slice(&vec![b'a'; MAX_FIELD]); // 256 bytes
        frame.push(0x00);
        match parse_socks4_connect(&frame) {
            Parse::Ready((request, _)) => assert_eq!(request.user.len(), MAX_FIELD),
            other => panic!("expected Ready, got {other:?}"),
        }
    }

    #[test]
    fn rejects_non_utf8_socks4a_domain() {
        let frame = frame_v4a(80, 0x01, b"u", &[0xff, 0xfe, 0xfd]);
        assert_eq!(parse_socks4_connect(&frame), Parse::Error);
    }

    #[test]
    fn encodes_granted_and_rejected_replies() {
        let endpoint = [0x01, 0xBB, 1, 2, 3, 4];
        assert_eq!(
            encode_socks4_reply(&endpoint, true),
            [0x00, SOCKS4_GRANTED, 0x01, 0xBB, 1, 2, 3, 4]
        );
        assert_eq!(
            encode_socks4_reply(&endpoint, false),
            [0x00, SOCKS4_REJECTED, 0x01, 0xBB, 1, 2, 3, 4]
        );
    }
}
