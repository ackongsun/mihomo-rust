//! HTTP request `Host` sniffing.
//!
//! Parses the leading bytes of a TCP stream as the start of an HTTP/1.x
//! request and extracts the authority from the `Host` header. The input is
//! untrusted and possibly truncated: the header block must be complete
//! (terminated by `\r\n\r\n`) before a host is returned, and every access is
//! bounds-checked. The parser never panics regardless of input.

/// HTTP methods recognized in a request line. Kept to the well-known set
/// (plus the HTTP/2 connection preface method `PRI`) so arbitrary text is not
/// mistaken for an HTTP request.
const KNOWN_METHODS: &[&[u8]] = &[
    b"GET", b"POST", b"HEAD", b"PUT", b"DELETE", b"CONNECT", b"OPTIONS", b"TRACE", b"PATCH", b"PRI",
];

/// Parse the start of an HTTP request and return the `Host` authority, or
/// `None`.
///
/// Returns `None` if `bytes` is not a well-formed HTTP request start, if the
/// header block is not yet complete, or if no usable `Host` header is present.
/// Any port suffix is stripped; a bracketed IPv6 literal yields the bare
/// address. Never panics regardless of input.
pub fn sniff_http_host(bytes: &[u8]) -> Option<String> {
    // Require a complete header block before trusting any host value.
    let head_end = find_subsequence(bytes, b"\r\n\r\n")?;
    let head = bytes.get(..head_end)?;

    let first_line_end = find_subsequence(head, b"\r\n")?;
    let request_line = head.get(..first_line_end)?;
    if !valid_request_line(request_line) {
        return None;
    }

    let headers = head.get(first_line_end + 2..)?;
    find_host(headers)
}

/// Validate an HTTP request line: `METHOD SP REQUEST-TARGET SP HTTP-VERSION`.
fn valid_request_line(line: &[u8]) -> bool {
    let mut parts = line.split(|&b| b == b' ');
    let Some(method) = parts.next() else {
        return false;
    };
    let Some(target) = parts.next() else {
        return false;
    };
    let Some(version) = parts.next() else {
        return false;
    };
    // Reject a request line with more than the two required spaces.
    if parts.next().is_some() {
        return false;
    }
    if target.is_empty() || !KNOWN_METHODS.contains(&method) {
        return false;
    }
    version.starts_with(b"HTTP/")
}

/// Scan header lines for the first case-insensitive `Host` header and return
/// its authority with any port stripped.
fn find_host(headers: &[u8]) -> Option<String> {
    for raw_line in headers.split(|&b| b == b'\n') {
        let line = strip_trailing_cr(raw_line);
        let Some(colon) = line.iter().position(|&b| b == b':') else {
            continue;
        };
        if !eq_ignore_ascii_case(&line[..colon], b"Host") {
            continue;
        }
        let value = trim_ascii(&line[colon + 1..]);
        return strip_port(value);
    }
    None
}

/// Strip an optional `:port` suffix from an authority. A bracketed IPv6
/// literal yields the bare address; a non-bracketed value with a single `:`
/// followed by digits is treated as `host:port`.
fn strip_port(value: &[u8]) -> Option<String> {
    if value.is_empty() {
        return None;
    }
    if value[0] == b'[' {
        let end = value.iter().position(|&b| b == b']')?;
        let host = value.get(1..end)?;
        if host.is_empty() {
            return None;
        }
        return String::from_utf8(host.to_vec()).ok();
    }
    let colon_count = value.iter().filter(|&&b| b == b':').count();
    if colon_count == 1 {
        let idx = value.iter().position(|&b| b == b':').unwrap();
        let (host, port) = value.split_at(idx);
        let port = &port[1..];
        if !host.is_empty() && !port.is_empty() && port.iter().all(|b| b.is_ascii_digit()) {
            return String::from_utf8(host.to_vec()).ok();
        }
    }
    String::from_utf8(value.to_vec()).ok()
}

fn find_subsequence(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || haystack.len() < needle.len() {
        return None;
    }
    haystack.windows(needle.len()).position(|w| w == needle)
}

fn strip_trailing_cr(line: &[u8]) -> &[u8] {
    if line.last() == Some(&b'\r') {
        &line[..line.len() - 1]
    } else {
        line
    }
}

fn trim_ascii(value: &[u8]) -> &[u8] {
    let start = value.iter().position(|b| !b.is_ascii_whitespace());
    let Some(start) = start else {
        return &[];
    };
    let end = value
        .iter()
        .rposition(|b| !b.is_ascii_whitespace())
        .unwrap()
        + 1;
    &value[start..end]
}

fn eq_ignore_ascii_case(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).all(|(x, y)| x.eq_ignore_ascii_case(y))
}

/// Test helper: build a minimal, complete HTTP request with the given `Host`
/// header value and optional extra header lines.
#[cfg(test)]
pub(crate) fn build_request(method: &str, target: &str, host_value: Option<&str>) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(format!("{method} {target} HTTP/1.1\r\n").as_bytes());
    if let Some(host) = host_value {
        out.extend_from_slice(format!("Host: {host}\r\n").as_bytes());
    }
    out.extend_from_slice(b"User-Agent: test\r\n\r\n");
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::SniffProtocol;

    #[test]
    fn test_plain_host() {
        let req = build_request("GET", "/", Some("example.com"));
        assert_eq!(sniff_http_host(&req), Some("example.com".to_string()));
    }

    #[test]
    fn test_host_with_port_is_stripped() {
        let req = build_request("GET", "/", Some("example.com:8080"));
        assert_eq!(sniff_http_host(&req), Some("example.com".to_string()));
    }

    #[test]
    fn test_ipv6_literal_host_is_unbracketed() {
        let req = build_request("GET", "/", Some("[2001:db8::1]:443"));
        assert_eq!(sniff_http_host(&req), Some("2001:db8::1".to_string()));
    }

    #[test]
    fn test_ipv6_literal_without_port() {
        let req = build_request("GET", "/", Some("[::1]"));
        assert_eq!(sniff_http_host(&req), Some("::1".to_string()));
    }

    #[test]
    fn test_host_header_is_case_insensitive() {
        let mut req = Vec::new();
        req.extend_from_slice(b"GET / HTTP/1.1\r\n");
        req.extend_from_slice(b"hOsT: Example.COM\r\n\r\n");
        assert_eq!(sniff_http_host(&req), Some("Example.COM".to_string()));
    }

    #[test]
    fn test_first_host_header_wins() {
        let mut req = Vec::new();
        req.extend_from_slice(b"GET / HTTP/1.1\r\n");
        req.extend_from_slice(b"Accept: */*\r\n");
        req.extend_from_slice(b"Host: first.example\r\n");
        req.extend_from_slice(b"Host: second.example\r\n\r\n");
        assert_eq!(sniff_http_host(&req), Some("first.example".to_string()));
    }

    #[test]
    fn test_connect_method_supported() {
        let req = build_request("CONNECT", "example.com:443", Some("example.com:443"));
        assert_eq!(sniff_http_host(&req), Some("example.com".to_string()));
    }

    #[test]
    fn test_incomplete_headers_return_none() {
        let mut req = build_request("GET", "/", Some("example.com"));
        // Drop the final CRLF that terminates the header block.
        req.truncate(req.len() - 2);
        assert_eq!(sniff_http_host(&req), None);
    }

    #[test]
    fn test_missing_host_header_returns_none() {
        let req = build_request("GET", "/", None);
        assert_eq!(sniff_http_host(&req), None);
    }

    #[test]
    fn test_empty_host_header_returns_none() {
        let req = build_request("GET", "/", Some(""));
        assert_eq!(sniff_http_host(&req), None);
    }

    #[test]
    fn test_unknown_method_returns_none() {
        let req = build_request("FETCH", "/", Some("example.com"));
        assert_eq!(sniff_http_host(&req), None);
    }

    #[test]
    fn test_bad_version_returns_none() {
        let mut req = Vec::new();
        req.extend_from_slice(b"GET / FTP/1.1\r\n");
        req.extend_from_slice(b"Host: example.com\r\n\r\n");
        assert_eq!(sniff_http_host(&req), None);
    }

    #[test]
    fn test_extra_spaces_in_request_line_returns_none() {
        let mut req = Vec::new();
        req.extend_from_slice(b"GET / index HTTP/1.1\r\n");
        req.extend_from_slice(b"Host: example.com\r\n\r\n");
        assert_eq!(sniff_http_host(&req), None);
    }

    #[test]
    fn test_non_http_bytes_return_none() {
        assert_eq!(sniff_http_host(&[]), None);
        assert_eq!(sniff_http_host(b"GET"), None);
        assert_eq!(sniff_http_host(&[0x16, 0x03, 0x01, 0x00, 0x05]), None);
    }

    #[test]
    fn test_garbage_inputs_never_panic() {
        let mut state: u32 = 0x1234_5678;
        for _ in 0..512 {
            let mut buf = Vec::with_capacity(64);
            for _ in 0..64 {
                state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
                buf.push((state >> 24) as u8);
            }
            let _ = sniff_http_host(&buf);
        }
    }

    #[test]
    fn test_sniff_dispatch_falls_back_to_http() {
        let req = build_request("GET", "/", Some("example.com"));
        assert_eq!(
            crate::sniff(&req),
            Some(crate::Sniff {
                protocol: SniffProtocol::Http,
                host: "example.com".to_string(),
            })
        );
    }
}
