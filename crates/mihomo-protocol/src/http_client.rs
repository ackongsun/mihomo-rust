//! HTTP CONNECT client-side (outbound) codecs.
//!
//! Mirrors the wire construction of mihomo-cpp `//src/outbound/http_outbound.cc`:
//! endpoint host validation (`ValidHost`/`ValidEndpointHost`), bracketed IPv6
//! authority building, a CONNECT request with `Host`/`Proxy-Connection`/
//! `User-Agent` defaults that user headers override case-insensitively, Basic
//! `Proxy-Authorization` value encoding, and a strict three-state response
//! header check. All 2xx establish a tunnel; informational heads can be skipped
//! by the caller. Final denials retain cpp's numeric `rejected_status` without
//! interpreting response bodies.

use base64::{engine::general_purpose::STANDARD, Engine as _};
use mihomo_common::Destination;

use crate::Parse;

/// Maximum CONNECT request or response header size, matching cpp.
pub const MAX_HEADER_BYTES: usize = 8192;
/// Maximum custom header name length, matching cpp.
pub const MAX_HEADER_NAME_BYTES: usize = 128;
/// Maximum custom header value length, matching cpp.
pub const MAX_HEADER_VALUE_BYTES: usize = 4096;

/// Whether `host` is a valid outbound endpoint host, matching cpp's
/// `ValidHost` + `ValidEndpointHost`: 1-253 bytes, no control bytes or DEL, no
/// `/ ? # @ \ [ ] %`, and a host containing `:` must parse as an IPv6 literal.
pub fn valid_endpoint_host(host: &str) -> bool {
    if host.is_empty() || host.len() > 253 {
        return false;
    }
    if host.bytes().any(|byte| {
        byte <= 32
            || byte >= 127
            || matches!(byte, b'/' | b'?' | b'#' | b'@' | b'\\' | b'[' | b']' | b'%')
    }) {
        return false;
    }
    if host.contains(':') {
        return host.parse::<std::net::Ipv6Addr>().is_ok();
    }
    true
}

/// Build the CONNECT authority-form `host:port`, bracketing IPv6 literals.
///
/// Port zero and hosts failing [`valid_endpoint_host`] yield `None`, matching
/// cpp's constructor guard.
pub fn connect_authority(destination: &Destination, port: u16) -> Option<String> {
    if port == 0 {
        return None;
    }
    let host = match destination {
        Destination::Ip(ip) => ip.to_string(),
        Destination::Domain(name) => name.clone(),
    };
    if !valid_endpoint_host(&host) {
        return None;
    }
    let mut authority = String::with_capacity(host.len() + 8);
    if host.contains(':') {
        authority.push('[');
        authority.push_str(&host);
        authority.push(']');
    } else {
        authority.push_str(&host);
    }
    authority.push(':');
    authority.push_str(&port.to_string());
    Some(authority)
}

/// Build the `Proxy-Authorization: Basic <base64(user:pass)>` header value.
///
/// Empty or oversized credentials (either side over [`MAX_HEADER_VALUE_BYTES`],
/// or the encoded value over `MAX_HEADER_VALUE_BYTES - 6`) yield `None`,
/// matching cpp's `BasicAuthorization`.
pub fn basic_authorization(user: &str, pass: &str) -> Option<String> {
    if user.is_empty() || pass.is_empty() {
        return None;
    }
    if user.len() > MAX_HEADER_VALUE_BYTES || pass.len() > MAX_HEADER_VALUE_BYTES {
        return None;
    }
    let plain = format!("{user}:{pass}");
    let encoded = STANDARD.encode(&plain);
    if encoded.len() > MAX_HEADER_VALUE_BYTES - 6 {
        return None;
    }
    Some(format!("Basic {encoded}"))
}

/// Whether `byte` is a valid HTTP header-name token character, matching cpp's
/// `HeaderToken`.
fn header_token(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&byte)
}

/// Validate and append one `Name: value\r\n` header line, matching cpp's
/// `ValidateHeader` (name non-empty, at most [`MAX_HEADER_NAME_BYTES`], all
/// token bytes; value at most [`MAX_HEADER_VALUE_BYTES`], no control bytes
/// except tab, no DEL). Returns `None` on violation.
fn append_header(request: &mut String, name: &str, value: &str) -> Option<()> {
    if name.is_empty() || name.len() > MAX_HEADER_NAME_BYTES {
        return None;
    }
    if !name.bytes().all(header_token) {
        return None;
    }
    if value.len() > MAX_HEADER_VALUE_BYTES {
        return None;
    }
    if value
        .bytes()
        .any(|byte| (byte < 32 && byte != b'\t') || byte == 127)
    {
        return None;
    }
    request.push_str(name);
    request.push_str(": ");
    request.push_str(value);
    request.push_str("\r\n");
    Some(())
}

/// Build a CONNECT request head for `destination:port`.
///
/// The request line uses the authority form; `Host`, `Proxy-Connection:
/// Keep-Alive` and `User-Agent: Go-http-client/1.1` are emitted as defaults,
/// each overridable (case-insensitively) by a custom header which is then not
/// repeated. Any other custom header is appended in order. Returns `None` when
/// the destination is invalid, a header fails validation, or the result
/// exceeds [`MAX_HEADER_BYTES`] — all cpp constructor throws.
pub fn encode_connect_request(
    destination: &Destination,
    port: u16,
    headers: &[(&str, &str)],
) -> Option<String> {
    let authority = connect_authority(destination, port)?;
    let mut request = String::with_capacity(MAX_HEADER_BYTES);
    request.push_str("CONNECT ");
    request.push_str(&authority);
    request.push_str(" HTTP/1.1\r\n");

    for (default_name, fallback) in [
        ("Host", authority.as_str()),
        ("Proxy-Connection", "Keep-Alive"),
        ("User-Agent", "Go-http-client/1.1"),
    ] {
        let (name, value) = match headers
            .iter()
            .find(|(name, _)| name.eq_ignore_ascii_case(default_name))
        {
            Some((name, value)) => (*name, *value),
            None => (default_name, fallback),
        };
        append_header(&mut request, name, value)?;
    }
    for &(name, value) in headers {
        if name.eq_ignore_ascii_case("Host")
            || name.eq_ignore_ascii_case("Proxy-Connection")
            || name.eq_ignore_ascii_case("User-Agent")
        {
            continue;
        }
        append_header(&mut request, name, value)?;
    }
    request.push_str("\r\n");
    if request.len() > MAX_HEADER_BYTES {
        return None;
    }
    Some(request)
}

/// Outcome of a parsed CONNECT response head.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConnectResponse {
    /// Any 2xx status: the tunnel is established.
    Success,
    /// A non-2xx head. Callers may continue after validated 1xx heads except
    /// 101; all other statuses reject the CONNECT exchange.
    Rejected { status: u16 },
}

/// Index just past the terminating `\r\n\r\n`, or `None` when absent.
fn find_header_end(input: &[u8]) -> Option<usize> {
    input
        .windows(4)
        .position(|window| window == b"\r\n\r\n")
        .map(|index| index + 4)
}

/// Whether a response header line is well formed, matching cpp's
/// `ValidResponseHeaderLine`: a non-empty token name before the first colon,
/// and a value free of control bytes (except tab) and DEL.
fn valid_response_header_line(line: &[u8]) -> bool {
    let Some(colon) = line.iter().position(|&byte| byte == b':') else {
        return false;
    };
    if colon == 0 || !line[..colon].iter().all(|&byte| header_token(byte)) {
        return false;
    }
    line[colon + 1..]
        .iter()
        .all(|&byte| (byte >= 32 || byte == b'\t') && byte != 127)
}

/// Parse a CONNECT response head, three-state.
///
/// - [`Parse::NeedMore`]: no complete head yet and [`MAX_HEADER_BYTES`] is not
///   exceeded; feed more bytes.
/// - [`Parse::Error`]: structurally invalid (bad status line, malformed success
///   or informational headers, or the head exceeds the byte cap).
/// - [`Parse::Ready`]: a complete head; `consumed` includes the terminator.
///   All 2xx are [`ConnectResponse::Success`]. Non-2xx heads return their status;
///   1xx other than 101 have validated headers so a bounded caller may skip
///   them. Final denials retain cpp's early status return. Content-Length and
///   Transfer-Encoding never frame a successful CONNECT body. Bytes after this
///   head are not consumed or charged against its limit.
pub fn parse_connect_response(input: &[u8]) -> Parse<(ConnectResponse, usize)> {
    let Some(header_end) = find_header_end(input) else {
        return if input.len() >= MAX_HEADER_BYTES {
            Parse::Error
        } else {
            Parse::NeedMore
        };
    };
    if header_end > MAX_HEADER_BYTES {
        return Parse::Error;
    }
    let header = &input[..header_end];

    // Status line: "HTTP/1.0 " or "HTTP/1.1 " + 3 digits + space/tab/end.
    let Some(line_end) = header.windows(2).position(|window| window == b"\r\n") else {
        return Parse::Error;
    };
    let status_line = &header[..line_end];
    if status_line.len() < 12
        || !(status_line.starts_with(b"HTTP/1.0 ") || status_line.starts_with(b"HTTP/1.1 "))
    {
        return Parse::Error;
    }
    let code = &status_line[9..12];
    if !code.iter().all(u8::is_ascii_digit) {
        return Parse::Error;
    }
    if status_line.len() > 12 && status_line[12] != b' ' && status_line[12] != b'\t' {
        return Parse::Error;
    }
    if !status_line[12..]
        .iter()
        .all(|&byte| (byte >= 32 || byte == b'\t') && byte != 127)
    {
        return Parse::Error;
    }
    let status = u16::from(code[0] - b'0') * 100
        + u16::from(code[1] - b'0') * 10
        + u16::from(code[2] - b'0');
    let success = (200..300).contains(&status);
    let informational = (100..200).contains(&status) && status != 101;
    if !success && !informational {
        return Parse::Ready((ConnectResponse::Rejected { status }, header_end));
    }

    let mut begin = line_end + 2;
    while begin < header.len() {
        let Some(end) = header[begin..]
            .windows(2)
            .position(|window| window == b"\r\n")
        else {
            return Parse::Error;
        };
        let end = begin + end;
        if end == begin {
            // Empty line: the head must end exactly here (the terminator's
            // final CRLF follows).
            return if end + 2 == header.len() {
                Parse::Ready((
                    if success {
                        ConnectResponse::Success
                    } else {
                        ConnectResponse::Rejected { status }
                    },
                    header_end,
                ))
            } else {
                Parse::Error
            };
        }
        if !valid_response_header_line(&header[begin..end]) {
            return Parse::Error;
        }
        begin = end + 2;
    }
    Parse::Error
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::IpAddr;

    fn ip(octets: [u8; 4]) -> Destination {
        Destination::Ip(IpAddr::V4(octets.into()))
    }

    fn domain(name: &str) -> Destination {
        Destination::Domain(name.to_string())
    }

    #[test]
    fn endpoint_host_accepts_domains_and_ips() {
        assert!(valid_endpoint_host("example.com"));
        assert!(valid_endpoint_host("1.2.3.4"));
        assert!(valid_endpoint_host("2001:db8::1"));
        assert!(valid_endpoint_host("a"));
        assert!(valid_endpoint_host(&"x".repeat(253)));
    }

    #[test]
    fn endpoint_host_rejects_bad_text() {
        assert!(!valid_endpoint_host(""));
        assert!(!valid_endpoint_host(&"x".repeat(254)));
        for host in [
            "exa mple.com",
            "example.com\n",
            "del\x7f",
            "a/b",
            "a?b",
            "a#b",
            "a@b",
            "a\\b",
            "[v6]",
            "a%b",
        ] {
            assert!(!valid_endpoint_host(host), "host {host:?}");
        }
    }

    #[test]
    fn endpoint_host_requires_valid_ipv6_when_colon_present() {
        assert!(valid_endpoint_host("2001:db8::1"));
        assert!(!valid_endpoint_host("example.com:8080"));
        assert!(!valid_endpoint_host("1:2:3"));
    }

    #[test]
    fn authority_builds_plain_and_bracketed_forms() {
        assert_eq!(
            connect_authority(&domain("example.com"), 443).as_deref(),
            Some("example.com:443")
        );
        assert_eq!(
            connect_authority(&ip([1, 2, 3, 4]), 1080).as_deref(),
            Some("1.2.3.4:1080")
        );
        let v6 = Destination::Ip(IpAddr::V6("2001:db8::1".parse().unwrap()));
        assert_eq!(
            connect_authority(&v6, 443).as_deref(),
            Some("[2001:db8::1]:443")
        );
    }

    #[test]
    fn authority_rejects_port_zero_and_bad_host() {
        assert_eq!(connect_authority(&domain("example.com"), 0), None);
        assert_eq!(connect_authority(&domain("bad host"), 80), None);
    }

    #[test]
    fn connect_request_emits_defaults() {
        let request = encode_connect_request(&domain("example.com"), 443, &[]).unwrap();
        assert_eq!(
            request,
            "CONNECT example.com:443 HTTP/1.1\r\n\
             Host: example.com:443\r\n\
             Proxy-Connection: Keep-Alive\r\n\
             User-Agent: Go-http-client/1.1\r\n\
             \r\n"
        );
    }

    #[test]
    fn connect_request_appends_custom_headers() {
        let request = encode_connect_request(
            &domain("example.com"),
            443,
            &[("X-Custom", "yes"), ("X-Empty", "")],
        )
        .unwrap();
        assert!(request.ends_with("X-Custom: yes\r\nX-Empty: \r\n\r\n"));
    }

    #[test]
    fn connect_request_custom_headers_override_defaults_case_insensitively() {
        let request = encode_connect_request(
            &domain("example.com"),
            443,
            &[("hOsT", "override:80"), ("user-agent", "custom-agent")],
        )
        .unwrap();
        assert!(request.contains("hOsT: override:80\r\n"));
        assert!(request.contains("user-agent: custom-agent\r\n"));
        assert!(!request.contains("Host: example.com:443\r\n"));
        assert!(!request.contains("User-Agent: Go-http-client/1.1\r\n"));
        assert!(request.contains("Proxy-Connection: Keep-Alive\r\n"));
        // Overridden names appear exactly once.
        assert_eq!(request.matches("hOsT:").count(), 1);
        assert_eq!(request.matches("user-agent:").count(), 1);
    }

    #[test]
    fn connect_request_rejects_invalid_destination() {
        assert_eq!(encode_connect_request(&domain("bad host"), 80, &[]), None);
        assert_eq!(encode_connect_request(&domain("example.com"), 0, &[]), None);
    }

    #[test]
    fn connect_request_rejects_invalid_header_names_and_values() {
        assert_eq!(
            encode_connect_request(&domain("example.com"), 443, &[("", "v")]),
            None
        );
        assert_eq!(
            encode_connect_request(&domain("example.com"), 443, &[("Bad Name", "v")]),
            None
        );
        assert_eq!(
            encode_connect_request(&domain("example.com"), 443, &[("X", "bad\nvalue")]),
            None
        );
        assert_eq!(
            encode_connect_request(&domain("example.com"), 443, &[("X", "del\x7f")]),
            None
        );
        // Tabs are the one permitted control byte.
        assert!(encode_connect_request(&domain("example.com"), 443, &[("X", "a\tb")]).is_some());
        // Oversized name / value.
        let long_name = "n".repeat(MAX_HEADER_NAME_BYTES + 1);
        assert_eq!(
            encode_connect_request(&domain("example.com"), 443, &[(&long_name, "v")]),
            None
        );
        let long_value = "v".repeat(MAX_HEADER_VALUE_BYTES + 1);
        assert_eq!(
            encode_connect_request(&domain("example.com"), 443, &[("X", &long_value)]),
            None
        );
    }

    #[test]
    fn connect_request_enforces_8k_cap() {
        // 64 headers of ~132 bytes each exceed 8192.
        let value = "v".repeat(120);
        let headers: Vec<(String, String)> = (0..64)
            .map(|index| (format!("X-Header-{index:02}"), value.clone()))
            .collect();
        let borrowed: Vec<(&str, &str)> = headers
            .iter()
            .map(|(n, v)| (n.as_str(), v.as_str()))
            .collect();
        assert_eq!(
            encode_connect_request(&domain("example.com"), 443, &borrowed),
            None
        );
    }

    #[test]
    fn basic_authorization_encodes_credentials() {
        assert_eq!(
            basic_authorization("alice", "secret").as_deref(),
            Some("Basic YWxpY2U6c2VjcmV0")
        );
    }

    #[test]
    fn basic_authorization_rejects_empty_or_oversized() {
        assert_eq!(basic_authorization("", "p"), None);
        assert_eq!(basic_authorization("u", ""), None);
        let huge = "x".repeat(MAX_HEADER_VALUE_BYTES + 1);
        assert_eq!(basic_authorization(&huge, "p"), None);
        // Encoded value overflowing the header cap.
        let big = "x".repeat(4000);
        assert_eq!(basic_authorization(&big, "p"), None);
    }

    fn success_head() -> &'static [u8] {
        b"HTTP/1.1 200 Connection Established\r\nProxy-Agent: test\r\n\r\n"
    }

    #[test]
    fn response_200_succeeds_with_consumed() {
        assert_eq!(
            parse_connect_response(success_head()),
            Parse::Ready((ConnectResponse::Success, success_head().len()))
        );
    }

    #[test]
    fn response_non_200_reports_status_without_line_validation() {
        // A malformed header line after a non-200 status is still reported,
        // matching cpp's early rejected_status return.
        let head = b"HTTP/1.0 407 Proxy Authentication Required\r\nbad line\r\n\r\n";
        assert_eq!(
            parse_connect_response(head),
            Parse::Ready((ConnectResponse::Rejected { status: 407 }, head.len()))
        );
        let redirect = b"HTTP/1.1 302 Found\r\n\r\n";
        assert_eq!(
            parse_connect_response(redirect),
            Parse::Ready((ConnectResponse::Rejected { status: 302 }, redirect.len()))
        );
    }

    #[test]
    fn response_requires_http_1x_status_line() {
        assert_eq!(
            parse_connect_response(b"HTTP/2 200 OK\r\n\r\n"),
            Parse::Error
        );
        assert_eq!(
            parse_connect_response(b"HTTP/1.1 20X OK\r\n\r\n"),
            Parse::Error
        );
        assert_eq!(
            parse_connect_response(b"HTTP/1.1 200OK\r\n\r\n"),
            Parse::Error
        );
        assert_eq!(
            parse_connect_response(b"HTTP/1.1 200 \r\n\r\n"),
            Parse::Ready((ConnectResponse::Success, b"HTTP/1.1 200 \r\n\r\n".len()))
        );
    }

    #[test]
    fn response_validates_success_header_lines() {
        assert_eq!(
            parse_connect_response(b"HTTP/1.1 200 OK\r\nBad Line\r\n\r\n"),
            Parse::Error
        );
        assert_eq!(
            parse_connect_response(b"HTTP/1.1 200 OK\r\n: no-name\r\n\r\n"),
            Parse::Error
        );
        assert_eq!(
            parse_connect_response(b"HTTP/1.1 200 OK\r\nX: bad\nvalue\r\n\r\n"),
            Parse::Error
        );
        assert_eq!(
            parse_connect_response(b"HTTP/1.1 200 OK\r\nextra\r\njunk\r\n\r\n"),
            Parse::Error
        );
    }

    #[test]
    fn response_is_incremental() {
        let head = success_head();
        for split in 0..head.len() - 1 {
            assert_eq!(
                parse_connect_response(&head[..split]),
                Parse::NeedMore,
                "split at {split}"
            );
        }
    }

    #[test]
    fn response_does_not_consume_early_payload() {
        let mut input = success_head().to_vec();
        input.extend_from_slice(b"GET / HTTP/1.1\r\n");
        assert_eq!(
            parse_connect_response(&input),
            Parse::Ready((ConnectResponse::Success, success_head().len()))
        );
    }

    #[test]
    fn response_hits_byte_cap_without_terminator() {
        let mut input = b"HTTP/1.1 200 OK\r\nX-Pad: ".to_vec();
        input.resize(MAX_HEADER_BYTES, b'a');
        assert_eq!(parse_connect_response(&input), Parse::Error);
        input.truncate(MAX_HEADER_BYTES - 1);
        assert_eq!(parse_connect_response(&input), Parse::NeedMore);
    }

    #[test]
    fn connect_response_accepts_every_success_status_without_body_framing() {
        for status in [200, 201, 204, 206, 299] {
            let head = format!("HTTP/1.1 {status} Connected\r\nContent-Length: 999\r\nTransfer-Encoding: chunked\r\n\r\n");
            let mut input = head.as_bytes().to_vec();
            input.extend_from_slice(b"raw tunnel, not a chunked body");
            assert_eq!(
                parse_connect_response(&input),
                Parse::Ready((ConnectResponse::Success, head.len())),
                "successful CONNECT must switch at the final head for {status}"
            );
        }
    }

    #[test]
    fn connect_response_validates_informational_and_non_200_success_headers() {
        for status in [100, 102, 103, 199, 201, 204, 299] {
            for fields in ["Bad Line", ": no-name", "X: bad\nvalue"] {
                let head = format!("HTTP/1.1 {status} Response\r\n{fields}\r\n\r\n");
                assert_eq!(
                    parse_connect_response(head.as_bytes()),
                    Parse::Error,
                    "{status}/{fields:?}"
                );
            }
        }
        let switched = b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: other\r\n\r\n";
        assert_eq!(
            parse_connect_response(switched),
            Parse::Ready((ConnectResponse::Rejected { status: 101 }, switched.len()))
        );
    }

    #[test]
    fn connect_response_complete_header_cap_excludes_following_payload() {
        for status in [103, 200, 204, 407] {
            for size in [MAX_HEADER_BYTES, MAX_HEADER_BYTES + 1] {
                let mut head = format!("HTTP/1.1 {status} Response\r\nX-Pad: ").into_bytes();
                head.resize(size - 4, b'x');
                head.extend_from_slice(b"\r\n\r\n");
                assert_eq!(head.len(), size);
                head.extend_from_slice(&vec![0x5a; MAX_HEADER_BYTES + 17]);
                let expected = if size > MAX_HEADER_BYTES {
                    Parse::Error
                } else {
                    Parse::Ready((
                        if (200..300).contains(&status) {
                            ConnectResponse::Success
                        } else {
                            ConnectResponse::Rejected { status }
                        },
                        size,
                    ))
                };
                assert_eq!(
                    parse_connect_response(&head),
                    expected,
                    "status {status}, head bytes {size}"
                );
            }
        }
    }

    #[test]
    fn connect_response_interim_head_is_incremental_and_consumes_only_itself() {
        for status in [100, 102, 103, 199] {
            let head = format!("HTTP/1.1 {status} Interim\r\nX-Trace: synthetic\r\n\r\n");
            for split in 0..head.len() {
                assert_eq!(
                    parse_connect_response(&head.as_bytes()[..split]),
                    Parse::NeedMore
                );
            }
            let mut input = head.as_bytes().to_vec();
            input.extend_from_slice(b"HTTP/1.1 204 Connected\r\n\r\nearly");
            assert_eq!(
                parse_connect_response(&input),
                Parse::Ready((ConnectResponse::Rejected { status }, head.len()))
            );
        }
    }

    #[test]
    fn connect_response_rejects_control_bytes_in_status_reason() {
        for status in [100, 103, 200, 204, 407] {
            for reason in ["bad\nreason", "bad\0reason", "bad\x7freason"] {
                let head = format!("HTTP/1.1 {status} {reason}\r\n\r\n");
                assert_eq!(
                    parse_connect_response(head.as_bytes()),
                    Parse::Error,
                    "{status}/{reason:?}"
                );
            }
            let valid = format!("HTTP/1.0 {status} valid\tmessage\r\n\r\n");
            assert!(matches!(
                parse_connect_response(valid.as_bytes()),
                Parse::Ready(_)
            ));
        }
    }
}
