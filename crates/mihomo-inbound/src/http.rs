//! HTTP proxy CONNECT handshake.
//!
//! Mirrors the HTTP branch of mihomo-cpp `//src/transport/inbound_handshake`
//! and `//src/protocol/http_proxy_request`. Header parsing uses [`httparse`]
//! (the Rust equivalent of cpp's picohttpparser), bounded at 64 fields and
//! 8 KiB per request like cpp's `kHttp1MaximumFields` / `kHttp1MaximumHeadBytes`.
//!
//! This slice covers the CONNECT tunnel: authority-form target parsing
//! (host:port, including bracketed IPv6), `Proxy-Authorization` authentication
//! via [`mihomo_auth`], and the 407 challenge / 403 forbidden split of cpp's
//! `HttpStatus`. Absolute-form forwarding (body framing, header rewrite,
//! keep-alive, upgrades) is not wired yet; a non-CONNECT request closes
//! without a reply, matching cpp when no rewrite buffer is available.
//!
//! Reply-byte ownership follows the SOCKS5 split: the 407/403 auth replies are
//! intrinsic and carried in [`HttpAdvance::CloseWithReply`], while the
//! caller owns CONNECT success replies. [`connect_established_reply`] preserves
//! the parsed HTTP version and Go's exact wire bytes. Legacy C++-style 200/502
//! constants remain available to existing callers.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use httparse::{Request, Status};
use mihomo_auth::Authenticator;
use mihomo_common::Destination;

/// Maximum request-header bytes, including the terminating CRLF CRLF.
pub const MAX_HEADER_BYTES: usize = 8192;
/// Maximum number of header fields per request.
const MAX_HEADERS: usize = 64;

/// Legacy C++-style success reply; new callers should use [`connect_established_reply`].
pub const CONNECT_ESTABLISHED_REPLY: &str =
    "HTTP/1.1 200 Connection Established\r\nProxy-Agent: mihomo-rust\r\n\r\n";
/// Sent by the caller after a failed upstream dial (cpp `kHttpBadGatewayReply`).
pub const CONNECT_FAILED_REPLY: &str =
    "HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\nContent-Length: 0\r\n\r\n";

/// Go-compatible CONNECT success reply for an HTTP minor version of 0 or 1.
/// Other values defensively use HTTP/1.1; accepted handshakes only report 0/1.
pub fn connect_established_reply(version: u8) -> &'static str {
    match version {
        0 => "HTTP/1.0 200 Connection established\r\n\r\n",
        _ => "HTTP/1.1 200 Connection established\r\n\r\n",
    }
}

/// Sent when authentication is required but missing or not a Basic header.
const CHALLENGE_REPLY: &str = "HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic\r\nConnection: close\r\nContent-Length: 0\r\n\r\n";
const CHALLENGE_REPLY_HTTP_10: &str = "HTTP/1.0 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic\r\nConnection: close\r\nContent-Length: 0\r\n\r\n";
/// Sent when credentials were well-formed but rejected.
const FORBIDDEN_REPLY: &str =
    "HTTP/1.1 403 Forbidden\r\nConnection: close\r\nContent-Length: 0\r\n\r\n";
const FORBIDDEN_REPLY_HTTP_10: &str =
    "HTTP/1.0 403 Forbidden\r\nConnection: close\r\nContent-Length: 0\r\n\r\n";

const STATUS_OK: u16 = 200;
const STATUS_CHALLENGE: u16 = 407;
const STATUS_FORBIDDEN: u16 = 403;

/// Handshake progress. Byte-sized so the machine stays `Copy`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Stage {
    /// Awaiting the request head.
    Request,
    /// Terminal: the handshake produced its final outcome.
    Done,
}

/// Outcome of one [`HttpHandshake::advance`] call.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HttpAdvance {
    /// The input is a valid but truncated header; feed more bytes and retry.
    NeedMore,
    /// The request was malformed, not HTTP/1.x, or not a CONNECT (absolute-form
    /// forwarding is not wired yet); close without a reply.
    Close,
    /// Authentication failed; send `reply` (407 challenge, or 403 when a Basic
    /// header was present but rejected) and close.
    CloseWithReply { reply: &'static str },
    /// CONNECT accepted. `consumed` input bytes were the request header; any
    /// remaining input is early tunnel payload. `version` is the HTTP minor
    /// version (0 or 1) for the caller's [`connect_established_reply`].
    Connect {
        destination: Destination,
        port: u16,
        consumed: usize,
        version: u8,
    },
}

/// Incremental HTTP proxy handshake.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HttpHandshake {
    stage: Stage,
}

impl Default for HttpHandshake {
    fn default() -> Self {
        Self::new()
    }
}

impl HttpHandshake {
    /// A fresh handshake awaiting the request head.
    pub fn new() -> Self {
        Self {
            stage: Stage::Request,
        }
    }

    /// `true` once a terminal outcome was produced; further [`advance`](Self::advance)
    /// calls return [`HttpAdvance::Close`].
    pub fn is_done(&self) -> bool {
        self.stage == Stage::Done
    }

    /// Drive the handshake with the currently buffered `input`.
    pub fn advance(&mut self, input: &[u8], auth: &Authenticator) -> HttpAdvance {
        if self.stage == Stage::Done {
            return HttpAdvance::Close;
        }
        let mut headers = [httparse::EMPTY_HEADER; MAX_HEADERS];
        let mut request = Request::new(&mut headers);
        let consumed = match request.parse(input) {
            Ok(Status::Complete(consumed)) => consumed,
            Ok(Status::Partial) => {
                // No complete header within the cap: reject, like cpp.
                if input.len() >= MAX_HEADER_BYTES {
                    self.stage = Stage::Done;
                    return HttpAdvance::Close;
                }
                return HttpAdvance::NeedMore;
            }
            Err(_) => {
                self.stage = Stage::Done;
                return HttpAdvance::Close;
            }
        };
        if consumed > MAX_HEADER_BYTES {
            self.stage = Stage::Done;
            return HttpAdvance::Close;
        }
        // Only HTTP/1.0 and HTTP/1.1 (httparse reports the minor version).
        let Some(version @ (0 | 1)) = request.version else {
            self.stage = Stage::Done;
            return HttpAdvance::Close;
        };
        if request.method != Some("CONNECT") {
            // Absolute-form forwarding is not wired yet; cpp closes without a
            // reply when no rewrite buffer is available.
            self.stage = Stage::Done;
            return HttpAdvance::Close;
        }
        let Some(target) = request.path else {
            self.stage = Stage::Done;
            return HttpAdvance::Close;
        };
        // The authority is validated before authentication, matching cpp, which
        // parses the target inside ParseHttpProxyRequest and only then checks
        // HttpStatus.
        let Some((destination, port)) = parse_authority(target) else {
            self.stage = Stage::Done;
            return HttpAdvance::Close;
        };
        self.stage = Stage::Done;
        match http_auth_status(auth, request.headers) {
            STATUS_OK => HttpAdvance::Connect {
                destination,
                port,
                consumed,
                version,
            },
            STATUS_CHALLENGE => HttpAdvance::CloseWithReply {
                reply: if version == 0 {
                    CHALLENGE_REPLY_HTTP_10
                } else {
                    CHALLENGE_REPLY
                },
            },
            _ => HttpAdvance::CloseWithReply {
                reply: if version == 0 {
                    FORBIDDEN_REPLY_HTTP_10
                } else {
                    FORBIDDEN_REPLY
                },
            },
        }
    }
}

/// Resolve the `Proxy-Authorization` header like cpp's `HttpStatus`: 200 when
/// anonymous access is allowed or credentials verify; 407 when the header is
/// missing or not a well-formed Basic header (challenge); 403 when a Basic
/// header was present but its credentials were rejected.
fn http_auth_status(auth: &Authenticator, headers: &[httparse::Header<'_>]) -> u16 {
    if auth.is_empty() {
        return STATUS_OK;
    }
    let Some(value) = find_header_value(headers, "Proxy-Authorization") else {
        return STATUS_CHALLENGE;
    };
    if !is_basic_header(value) {
        return STATUS_CHALLENGE;
    }
    match std::str::from_utf8(value) {
        Ok(text) => {
            if auth.authenticate_http_basic(text) {
                STATUS_OK
            } else {
                STATUS_FORBIDDEN
            }
        }
        // A non-UTF-8 Basic header cannot encode valid credentials.
        Err(_) => STATUS_FORBIDDEN,
    }
}

/// The value of the first header whose name matches `name` (case-insensitive).
fn find_header_value<'a>(headers: &'a [httparse::Header<'_>], name: &str) -> Option<&'a [u8]> {
    headers
        .iter()
        .find(|header| header.name.eq_ignore_ascii_case(name))
        .map(|header| header.value)
}

/// Whether the header value is `Basic <non-empty token>` after trimming.
fn is_basic_header(value: &[u8]) -> bool {
    let trimmed = trim_ascii(value);
    trimmed.len() > 6 && trimmed[..6].eq_ignore_ascii_case(b"Basic ")
}

fn trim_ascii(mut bytes: &[u8]) -> &[u8] {
    while bytes.first().is_some_and(u8::is_ascii_whitespace) {
        bytes = &bytes[1..];
    }
    while bytes.last().is_some_and(u8::is_ascii_whitespace) {
        bytes = &bytes[..bytes.len() - 1];
    }
    bytes
}

/// Parse a CONNECT authority-form target into a destination and port.
///
/// Mirrors cpp `ParseAuthority` with `port_required`: rejects an empty
/// authority, userinfo (`@`), a bare (unbracketed) IPv6 literal, an invalid
/// host, a missing or empty port, and port 0. A bracketed host must be a
/// literal IPv6 address. Unlike cpp, which keeps every host as text, a dotted
/// IPv4 literal becomes [`Destination::Ip`] (equivalent for routing and
/// consistent with the SOCKS address conversion).
fn parse_authority(authority: &str) -> Option<(Destination, u16)> {
    if authority.is_empty() || authority.contains('@') {
        return None;
    }
    let (destination, port_text): (Destination, &str) =
        if let Some(rest) = authority.strip_prefix('[') {
            let (host, rest) = rest.split_once(']')?;
            if host.is_empty() {
                return None;
            }
            // A bracketed host must be a literal IPv6 address (cpp inet_pton).
            let address: Ipv6Addr = host.parse().ok()?;
            (
                Destination::Ip(IpAddr::V6(address)),
                rest.strip_prefix(':').unwrap_or(""),
            )
        } else {
            match authority.rfind(':') {
                Some(colon) => {
                    // A bare IPv6 literal (several colons, no brackets) is rejected.
                    if authority[..colon].contains(':') {
                        return None;
                    }
                    let host = &authority[..colon];
                    if !valid_host_text(host) {
                        return None;
                    }
                    (destination_from_host(host), &authority[colon + 1..])
                }
                None => {
                    if !valid_host_text(authority) {
                        return None;
                    }
                    (destination_from_host(authority), "")
                }
            }
        };
    Some((destination, parse_port(port_text)?))
}

fn destination_from_host(host: &str) -> Destination {
    let host = host.trim_end_matches('.');
    match host.parse::<Ipv4Addr>() {
        Ok(address) => Destination::Ip(IpAddr::V4(address)),
        Err(_) => Destination::Domain(host.to_string()),
    }
}

/// cpp `ValidHostText`: non-empty and free of control bytes, space, DEL, and
/// the `/?@#` delimiters.
fn valid_host_text(host: &str) -> bool {
    !host.trim_end_matches('.').is_empty()
        && !host.bytes().any(|value| {
            value <= 32
                || value == 127
                || value == b'/'
                || value == b'@'
                || value == b'?'
                || value == b'#'
        })
}

/// cpp `ParsePort`: decimal, nonzero, at most 65535.
fn parse_port(text: &str) -> Option<u16> {
    let port: u16 = text.parse().ok()?;
    if port == 0 {
        None
    } else {
        Some(port)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv6Addr;

    #[test]
    fn fqdn_authorities_normalize_the_destination_before_routing() {
        assert_eq!(
            parse_authority("Example.test...:443"),
            Some((Destination::Domain("Example.test".into()), 443))
        );
        assert_eq!(
            parse_authority("127.0.0.1...:443"),
            Some((Destination::Ip("127.0.0.1".parse().unwrap()), 443))
        );
        assert!(parse_authority("...:443").is_none());
    }

    fn open() -> Authenticator {
        Authenticator::new()
    }

    fn guarded() -> Authenticator {
        Authenticator::from_credentials(["alice:secret"]).unwrap()
    }

    fn connect_request(authority: &str, headers: &[(&str, &str)]) -> Vec<u8> {
        let mut frame = format!("CONNECT {authority} HTTP/1.1\r\n");
        for (name, value) in headers {
            frame.push_str(name);
            frame.push_str(": ");
            frame.push_str(value);
            frame.push_str("\r\n");
        }
        frame.push_str("\r\n");
        frame.into_bytes()
    }

    /// base64("alice:secret").
    const VALID_BASIC: &str = "Basic YWxpY2U6c2VjcmV0";

    #[test]
    fn new_handshake_is_not_done() {
        let handshake = HttpHandshake::new();
        assert!(!handshake.is_done());
        assert_eq!(handshake, HttpHandshake::default());
    }

    #[test]
    fn connects_domain_authority() {
        let mut handshake = HttpHandshake::new();
        let frame = connect_request("example.com:443", &[]);
        assert_eq!(
            handshake.advance(&frame, &open()),
            HttpAdvance::Connect {
                destination: Destination::Domain("example.com".to_string()),
                port: 443,
                consumed: frame.len(),
                version: 1,
            }
        );
        assert!(handshake.is_done());
    }

    #[test]
    fn connects_ipv4_authority_as_ip() {
        let mut handshake = HttpHandshake::new();
        assert_eq!(
            handshake.advance(&connect_request("1.2.3.4:8443", &[]), &open()),
            HttpAdvance::Connect {
                destination: Destination::Ip(IpAddr::V4(Ipv4Addr::new(1, 2, 3, 4))),
                port: 8443,
                consumed: connect_request("1.2.3.4:8443", &[]).len(),
                version: 1,
            }
        );
    }

    #[test]
    fn connects_ipv6_authority() {
        let mut handshake = HttpHandshake::new();
        let frame = connect_request("[::1]:443", &[]);
        assert_eq!(
            handshake.advance(&frame, &open()),
            HttpAdvance::Connect {
                destination: Destination::Ip(IpAddr::V6(Ipv6Addr::LOCALHOST)),
                port: 443,
                consumed: frame.len(),
                version: 1,
            }
        );
    }

    #[test]
    fn accepts_http_1_0() {
        let mut handshake = HttpHandshake::new();
        let frame = b"CONNECT example.com:443 HTTP/1.0\r\n\r\n".to_vec();
        assert_eq!(
            handshake.advance(&frame, &open()),
            HttpAdvance::Connect {
                destination: Destination::Domain("example.com".to_string()),
                port: 443,
                consumed: frame.len(),
                version: 0,
            }
        );
    }

    #[test]
    fn preserves_http_version_through_fragmentation_authentication_and_early_payload() {
        for version in [0, 1] {
            for auth in [open(), guarded()] {
                let head = format!("CONNECT example.com:443 HTTP/1.{version}\r\nProxy-Authorization: {VALID_BASIC}\r\n\r\n");
                let mut handshake = HttpHandshake::new();
                for split in 1..head.len() {
                    assert_eq!(
                        handshake.advance(&head.as_bytes()[..split], &auth),
                        HttpAdvance::NeedMore
                    );
                }
                let mut frame = head.as_bytes().to_vec();
                frame.extend_from_slice(b"early-payload");
                assert_eq!(
                    handshake.advance(&frame, &auth),
                    HttpAdvance::Connect {
                        destination: Destination::Domain("example.com".into()),
                        port: 443,
                        consumed: head.len(),
                        version,
                    }
                );
            }
        }
    }

    #[test]
    fn connect_success_reply_matches_go_wire_bytes_for_each_http_version() {
        assert_eq!(
            connect_established_reply(0),
            "HTTP/1.0 200 Connection established\r\n\r\n"
        );
        assert_eq!(
            connect_established_reply(1),
            "HTTP/1.1 200 Connection established\r\n\r\n"
        );
        assert_eq!(connect_established_reply(255), connect_established_reply(1));
    }

    #[test]
    fn rejects_bare_ipv6_authority() {
        let mut handshake = HttpHandshake::new();
        assert_eq!(
            handshake.advance(&connect_request("::1:443", &[]), &open()),
            HttpAdvance::Close
        );
    }

    #[test]
    fn rejects_authority_without_port() {
        let mut handshake = HttpHandshake::new();
        assert_eq!(
            handshake.advance(&connect_request("example.com", &[]), &open()),
            HttpAdvance::Close
        );
        assert_eq!(
            handshake.advance(&connect_request("[::1]", &[]), &open()),
            HttpAdvance::Close
        );
    }

    #[test]
    fn rejects_empty_port() {
        let mut handshake = HttpHandshake::new();
        assert_eq!(
            handshake.advance(&connect_request("example.com:", &[]), &open()),
            HttpAdvance::Close
        );
    }

    #[test]
    fn rejects_port_zero() {
        let mut handshake = HttpHandshake::new();
        assert_eq!(
            handshake.advance(&connect_request("example.com:0", &[]), &open()),
            HttpAdvance::Close
        );
    }

    #[test]
    fn rejects_userinfo_authority() {
        let mut handshake = HttpHandshake::new();
        assert_eq!(
            handshake.advance(&connect_request("user@example.com:443", &[]), &open()),
            HttpAdvance::Close
        );
    }

    #[test]
    fn rejects_invalid_host_text() {
        let mut handshake = HttpHandshake::new();
        assert_eq!(
            handshake.advance(&connect_request("exa/mple.com:443", &[]), &open()),
            HttpAdvance::Close
        );
        assert_eq!(
            handshake.advance(&connect_request("example.com#x:443", &[]), &open()),
            HttpAdvance::Close
        );
    }

    #[test]
    fn rejects_bracketed_non_ipv6_host() {
        let mut handshake = HttpHandshake::new();
        assert_eq!(
            handshake.advance(&connect_request("[example.com]:443", &[]), &open()),
            HttpAdvance::Close
        );
    }

    #[test]
    fn closes_on_non_connect_method() {
        let mut handshake = HttpHandshake::new();
        // Absolute-form forwarding is not wired yet: close without a reply.
        let frame = b"GET http://example.com/ HTTP/1.1\r\nHost: example.com\r\n\r\n".to_vec();
        assert_eq!(handshake.advance(&frame, &open()), HttpAdvance::Close);
        assert!(handshake.is_done());
    }

    #[test]
    fn closes_on_http_0_9() {
        let mut handshake = HttpHandshake::new();
        let frame = b"CONNECT example.com:443\r\n\r\n".to_vec();
        assert_eq!(handshake.advance(&frame, &open()), HttpAdvance::Close);
    }

    #[test]
    fn closes_on_malformed_request_line() {
        let mut handshake = HttpHandshake::new();
        assert_eq!(
            handshake.advance(b"CONNECT  HTTP/1.1\r\n\r\n", &open()),
            HttpAdvance::Close
        );
        assert_eq!(
            handshake.advance(b"CONNECT example.com:443 HTTP/2.0\r\n\r\n", &open()),
            HttpAdvance::Close
        );
    }

    #[test]
    fn open_inbound_accepts_without_credentials() {
        let mut handshake = HttpHandshake::new();
        assert!(matches!(
            handshake.advance(&connect_request("example.com:443", &[]), &open()),
            HttpAdvance::Connect { .. }
        ));
    }

    #[test]
    fn guarded_inbound_accepts_valid_basic() {
        let mut handshake = HttpHandshake::new();
        let frame = connect_request("example.com:443", &[("Proxy-Authorization", VALID_BASIC)]);
        assert!(matches!(
            handshake.advance(&frame, &guarded()),
            HttpAdvance::Connect { .. }
        ));
    }

    #[test]
    fn guarded_inbound_challenges_missing_header() {
        let mut handshake = HttpHandshake::new();
        assert_eq!(
            handshake.advance(&connect_request("example.com:443", &[]), &guarded()),
            HttpAdvance::CloseWithReply {
                reply: CHALLENGE_REPLY,
            }
        );
        assert!(handshake.is_done());
    }

    #[test]
    fn guarded_inbound_challenges_non_basic_scheme() {
        let mut handshake = HttpHandshake::new();
        let frame = connect_request("example.com:443", &[("Proxy-Authorization", "Bearer xyz")]);
        assert_eq!(
            handshake.advance(&frame, &guarded()),
            HttpAdvance::CloseWithReply {
                reply: CHALLENGE_REPLY,
            }
        );
    }

    #[test]
    fn guarded_inbound_forbids_bad_base64() {
        let mut handshake = HttpHandshake::new();
        let frame = connect_request("example.com:443", &[("Proxy-Authorization", "Basic !!!")]);
        assert_eq!(
            handshake.advance(&frame, &guarded()),
            HttpAdvance::CloseWithReply {
                reply: FORBIDDEN_REPLY,
            }
        );
    }

    #[test]
    fn guarded_inbound_forbids_wrong_password() {
        let mut handshake = HttpHandshake::new();
        // base64("alice:wrong").
        let frame = connect_request(
            "example.com:443",
            &[("Proxy-Authorization", "Basic YWxpY2U6d3Jvbmc=")],
        );
        assert_eq!(
            handshake.advance(&frame, &guarded()),
            HttpAdvance::CloseWithReply {
                reply: FORBIDDEN_REPLY,
            }
        );
    }

    #[test]
    fn authentication_failures_preserve_http_version() {
        for version in [0, 1] {
            for (authorization, status, fields) in [
                (
                    "",
                    "407 Proxy Authentication Required",
                    "Proxy-Authenticate: Basic\r\n",
                ),
                (
                    "Proxy-Authorization: Bearer xyz\r\n",
                    "407 Proxy Authentication Required",
                    "Proxy-Authenticate: Basic\r\n",
                ),
                ("Proxy-Authorization: Basic !!!\r\n", "403 Forbidden", ""),
                (
                    "Proxy-Authorization: Basic YWxpY2U6d3Jvbmc=\r\n",
                    "403 Forbidden",
                    "",
                ),
            ] {
                let frame =
                    format!("CONNECT example.com:443 HTTP/1.{version}\r\n{authorization}\r\n");
                let mut handshake = HttpHandshake::new();
                let HttpAdvance::CloseWithReply { reply } =
                    handshake.advance(frame.as_bytes(), &guarded())
                else {
                    panic!("expected authentication failure for HTTP/1.{version}");
                };
                assert_eq!(reply, format!("HTTP/1.{version} {status}\r\n{fields}Connection: close\r\nContent-Length: 0\r\n\r\n"));
                assert!(handshake.is_done());
            }
        }
    }

    #[test]
    fn auth_header_name_is_case_insensitive() {
        let mut handshake = HttpHandshake::new();
        let frame = connect_request("example.com:443", &[("proxy-authorization", VALID_BASIC)]);
        assert!(matches!(
            handshake.advance(&frame, &guarded()),
            HttpAdvance::Connect { .. }
        ));
    }

    #[test]
    fn first_auth_header_wins() {
        let mut handshake = HttpHandshake::new();
        let frame = connect_request(
            "example.com:443",
            &[
                ("Proxy-Authorization", "Basic YWxpY2U6d3Jvbmc="),
                ("Proxy-Authorization", VALID_BASIC),
            ],
        );
        assert_eq!(
            handshake.advance(&frame, &guarded()),
            HttpAdvance::CloseWithReply {
                reply: FORBIDDEN_REPLY,
            }
        );
    }

    #[test]
    fn reports_early_payload_via_consumed() {
        let mut handshake = HttpHandshake::new();
        let request = connect_request("example.com:443", &[]);
        let request_len = request.len();
        let mut frame = request;
        frame.extend_from_slice(b"GET / HTTP/1.1\r\n\r\n");
        match handshake.advance(&frame, &open()) {
            HttpAdvance::Connect { consumed, .. } => assert_eq!(consumed, request_len),
            other => panic!("expected Connect, got {other:?}"),
        }
    }

    #[test]
    fn incremental_feed_reaches_connect() {
        let mut handshake = HttpHandshake::new();
        let frame = connect_request("example.com:443", &[]);
        for split in 1..frame.len() {
            assert_eq!(
                handshake.advance(&frame[..split], &open()),
                HttpAdvance::NeedMore,
                "split at {split} should be incomplete"
            );
        }
        assert!(matches!(
            handshake.advance(&frame, &open()),
            HttpAdvance::Connect { .. }
        ));
    }

    #[test]
    fn rejects_too_many_headers() {
        let mut handshake = HttpHandshake::new();
        let mut frame = String::from("CONNECT example.com:443 HTTP/1.1\r\n");
        // One past the 64-field cap (64 alone must remain accepted).
        for i in 0..=MAX_HEADERS {
            frame.push_str(&format!("X-Extra-{i}: v\r\n"));
        }
        frame.push_str("\r\n");
        assert_eq!(
            handshake.advance(frame.as_bytes(), &open()),
            HttpAdvance::Close
        );
    }

    #[test]
    fn accepts_exactly_max_headers() {
        let mut handshake = HttpHandshake::new();
        let mut frame = String::from("CONNECT example.com:443 HTTP/1.1\r\n");
        for i in 0..MAX_HEADERS {
            frame.push_str(&format!("X-Extra-{i}: v\r\n"));
        }
        frame.push_str("\r\n");
        assert!(matches!(
            handshake.advance(frame.as_bytes(), &open()),
            HttpAdvance::Connect { .. }
        ));
    }

    #[test]
    fn rejects_oversized_header() {
        let mut handshake = HttpHandshake::new();
        // A valid request line followed by one unterminated header at 8191
        // bytes: still within the 8 KiB cap.
        let mut partial = b"CONNECT example.com:443 HTTP/1.1\r\nX-Pad: ".to_vec();
        partial.resize(8191, b'a');
        assert_eq!(partial.len(), 8191);
        assert_eq!(handshake.advance(&partial, &open()), HttpAdvance::NeedMore);
        // One more byte pushes the incomplete header over the cap.
        partial.push(b'a');
        assert_eq!(handshake.advance(&partial, &open()), HttpAdvance::Close);
        assert!(handshake.is_done());
    }

    #[test]
    fn terminal_handshake_closes_further_input() {
        let mut handshake = HttpHandshake::new();
        handshake.advance(&connect_request("example.com:443", &[]), &open());
        assert!(handshake.is_done());
        assert_eq!(
            handshake.advance(&connect_request("other.com:80", &[]), &open()),
            HttpAdvance::Close
        );
    }
}
