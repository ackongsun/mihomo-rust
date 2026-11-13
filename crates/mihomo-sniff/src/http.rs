//! Bounded HTTP/1 and prior-knowledge HTTP/2 authority inspection.

use crate::{domain, Inspector, Probe, Sniff, SniffProtocol};

const MAX_HEADER_BYTES: usize = 8192;
const MAX_HEADERS: usize = 64;
const METHODS: &[&[u8]] = &[
    b"GET", b"POST", b"HEAD", b"PUT", b"DELETE", b"CONNECT", b"OPTIONS", b"TRACE", b"PATCH",
];

/// Recover a legal non-IP authority from HTTP/1 or prior-knowledge HTTP/2.
/// Values are lowercased, optional ports removed and trailing dots stripped,
/// matching Go's HTTP sniffer. Incomplete, malformed and unsupported input
/// returns None; use Inspector when an incomplete prefix must be distinguished.
pub fn sniff_http_host(bytes: &[u8]) -> Option<String> {
    match Inspector::new(true, false).inspect(bytes) {
        Probe::Found(sniff) => Some(sniff.host),
        Probe::NeedMore | Probe::Miss => None,
    }
}

pub(crate) struct HttpInspector {
    selected: Option<Protocol>,
}

enum Protocol {
    Http1(Http1Inspector),
    Http2(Box<crate::http2::Http2Inspector>),
}

impl HttpInspector {
    pub(crate) fn new() -> Self {
        Self { selected: None }
    }

    pub(crate) fn inspect(&mut self, prefix: &[u8]) -> Probe {
        const PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
        if self.selected.is_none() {
            if prefix.len() < PREFACE.len() && PREFACE.starts_with(prefix) {
                return Probe::NeedMore;
            }
            self.selected = Some(if prefix.starts_with(PREFACE) {
                Protocol::Http2(Box::new(crate::http2::Http2Inspector::new()))
            } else {
                Protocol::Http1(Http1Inspector { scanned: 0 })
            });
        }
        match self.selected.as_mut().unwrap() {
            Protocol::Http1(inspector) => inspector.inspect(prefix),
            Protocol::Http2(inspector) => inspector.inspect(prefix),
        }
    }
}

struct Http1Inspector {
    scanned: usize,
}
impl Http1Inspector {
    fn inspect(&mut self, prefix: &[u8]) -> Probe {
        let method_end = prefix.iter().take(8).position(|byte| *byte == b' ');
        match method_end {
            Some(end)
                if !METHODS
                    .iter()
                    .any(|method| method.eq_ignore_ascii_case(&prefix[..end])) =>
            {
                return Probe::Miss
            }
            None => {
                return if METHODS.iter().any(|method| {
                    prefix.len() <= method.len()
                        && method[..prefix.len()].eq_ignore_ascii_case(prefix)
                }) {
                    Probe::NeedMore
                } else {
                    Probe::Miss
                };
            }
            Some(_) => {}
        }
        // Check only newly supplied bytes plus delimiter overlap. A slow peer
        // cannot cause the complete httparse/header scan once per input byte.
        let end = prefix.len().min(MAX_HEADER_BYTES);
        let start = self.scanned.saturating_sub(3);
        let head_end = prefix[start..end]
            .windows(4)
            .position(|part| part == b"\r\n\r\n")
            .map(|offset| start + offset + 4);
        self.scanned = end;
        let Some(head_end) = head_end else {
            return if prefix.len() >= MAX_HEADER_BYTES {
                Probe::Miss
            } else {
                Probe::NeedMore
            };
        };
        match parse(&prefix[..head_end]) {
            Some(host) => Probe::Found(Sniff {
                protocol: SniffProtocol::Http,
                host,
            }),
            None => Probe::Miss,
        }
    }
}

fn parse(head: &[u8]) -> Option<String> {
    let mut headers = [httparse::EMPTY_HEADER; MAX_HEADERS];
    let mut request = httparse::Request::new(&mut headers);
    if !request.parse(head).ok()?.is_complete() || !matches!(request.version, Some(0 | 1)) {
        return None;
    }
    let method = request.method?;
    let target = request.path?;
    let target_authority = if method.eq_ignore_ascii_case("CONNECT") {
        Some(target)
    } else if target.starts_with('/') || target == "*" {
        None
    } else {
        let authority = target.split_once("://").map_or(target, |(_, rest)| rest);
        Some(authority.split(['/', '?', '#']).next().unwrap_or(""))
    };
    if let Some(authority) = target_authority {
        // Go considers absolute-form/CONNECT authority before the Host field.
        let value = authority
            .split_once('@')
            .map_or(authority, |(_, host)| host);
        if let Some(host) = authority_host(value) {
            return Some(host);
        }
    }
    let host = request
        .headers
        .iter()
        .find(|header| header.name.eq_ignore_ascii_case("host"))?;
    authority_host(
        std::str::from_utf8(host.value)
            .ok()?
            .trim_matches([' ', '\t']),
    )
}

pub(crate) fn authority_host(value: &str) -> Option<String> {
    if value.starts_with('[') {
        return None;
    }
    let host = if let Some((host, port)) = value.split_once(':') {
        if port.is_empty()
            || !port.bytes().all(|byte| byte.is_ascii_digit())
            || port.parse::<u16>().is_err()
        {
            return None;
        }
        host
    } else {
        value
    };
    domain(host.trim_end_matches('.'))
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
    fn test_ipv6_literal_host_is_not_a_sniffed_domain() {
        let req = build_request("GET", "/", Some("[2001:db8::1]:443"));
        assert_eq!(sniff_http_host(&req), None);
    }

    #[test]
    fn test_ipv6_literal_without_port_is_not_a_sniffed_domain() {
        let req = build_request("GET", "/", Some("[::1]"));
        assert_eq!(sniff_http_host(&req), None);
    }

    #[test]
    fn test_host_header_is_case_insensitive() {
        let mut req = Vec::new();
        req.extend_from_slice(b"GET / HTTP/1.1\r\n");
        req.extend_from_slice(b"hOsT: Example.COM\r\n\r\n");
        assert_eq!(sniff_http_host(&req), Some("example.com".to_string()));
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
