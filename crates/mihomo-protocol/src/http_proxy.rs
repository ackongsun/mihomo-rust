//! HTTP/1.x head parsing, proxy request/response rewriting and body framing.
//!
//! Mirrors mihomo-cpp `//src/protocol/http1_message` and
//! `//src/protocol/http_proxy_request`: bounded (8 KiB / 64 fields) head
//! parsing with body-descriptor analysis, ordinary proxy requests in
//! absolute-form rewritten to origin-form with proxy and hop-by-hop fields
//! stripped, response heads rewritten with downstream persistence advertised
//! only for explicitly requested, self-delimited exchanges, and an incremental
//! body framer over the original wire representation that never copies payload.
//!
//! Like the rest of this crate, parsers are three-state ([`Parse`]) and borrow
//! their input; the only allocations are the rewritten heads and the bounded
//! upgrade-protocol copy. A non-UTF-8 header value in a rewritten head is
//! rejected (project-wide tightening versus cpp's raw-byte pass-through).

use std::str::from_utf8;

use httparse::{Status, EMPTY_HEADER};

use crate::Parse;

/// Maximum HTTP/1 head size, matching cpp `kHttp1MaximumHeadBytes`.
pub const MAX_HEAD_BYTES: usize = 8192;
/// Maximum number of header fields, matching cpp `kHttp1MaximumFields`.
pub const MAX_FIELDS: usize = 64;
/// Maximum chunk-size line length, matching cpp `kHttp1MaximumChunkLineBytes`.
pub const MAX_CHUNK_LINE_BYTES: usize = 1024;
/// Maximum trailer section size, matching cpp `kHttp1MaximumTrailerBytes`.
pub const MAX_TRAILER_BYTES: usize = 8192;
/// Maximum chunk framing excess, matching cpp `kHttp1MaximumChunkExcessBytes`.
pub const MAX_CHUNK_EXCESS_BYTES: usize = 16384;
/// Maximum request rewrite growth, matching cpp `kHttpProxyRewriteHeadroomBytes`.
pub const REWRITE_HEADROOM_BYTES: usize = 32;
/// Maximum response rewrite growth, matching cpp
/// `kHttpProxyResponseRewriteHeadroomBytes`.
pub const RESPONSE_REWRITE_HEADROOM_BYTES: usize = 128;
/// Maximum upgrade protocol token length, matching cpp
/// `kHttpProxyMaximumUpgradeProtocolBytes`.
pub const MAX_UPGRADE_PROTOCOL_BYTES: usize = 128;

/// How a body is delimited on the wire.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Http1BodyKind {
    #[default]
    None,
    ContentLength,
    Chunked,
    CloseDelimited,
}

/// Body delimiting information extracted from a head.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Http1BodyDescriptor {
    pub kind: Http1BodyKind,
    pub content_length: u64,
}

/// Method semantics needed for response body interpretation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Http1MethodSemantics {
    #[default]
    Other,
    Head,
    Connect,
}

/// Parsed request head facts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Http1RequestHead {
    pub head_bytes: usize,
    pub body: Http1BodyDescriptor,
    pub method: Http1MethodSemantics,
    pub minor_version: u8,
    /// Exact, case-insensitive `Proxy-Connection: keep-alive` on the first
    /// such field, matching the Go/cpp downstream persistence trigger.
    pub proxy_keep_alive: bool,
    /// Semantic connection closure after applying HTTP/1.0 defaults.
    pub connection_close: bool,
    /// `Connection` contains the `Upgrade` token.
    pub upgrade: bool,
}

/// Parsed response head facts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Http1ResponseHead {
    pub head_bytes: usize,
    pub body: Http1BodyDescriptor,
    pub status: u16,
    pub minor_version: u8,
    pub informational: bool,
    pub switching_protocols: bool,
    /// Semantic connection closure after version and framing rules.
    pub connection_close: bool,
    /// A 101 whose `Connection` names `Upgrade`.
    pub upgrade: bool,
}

fn lower(byte: u8) -> u8 {
    byte.to_ascii_lowercase()
}

fn equal_fold(left: &str, right: &str) -> bool {
    left.eq_ignore_ascii_case(right)
}

fn trim(value: &str) -> &str {
    value.trim_matches(|c| c == ' ' || c == '\t')
}

fn token_char(byte: u8) -> bool {
    byte.is_ascii_alphanumeric()
        || matches!(
            byte,
            b'!' | b'#'
                | b'$'
                | b'%'
                | b'&'
                | b'\''
                | b'*'
                | b'+'
                | b'-'
                | b'.'
                | b'^'
                | b'_'
                | b'`'
                | b'|'
                | b'~'
        )
}

#[derive(Default)]
struct HeaderFacts {
    content_length_seen: bool,
    transfer_encoding_seen: bool,
    connection_close: bool,
    connection_keep_alive: bool,
    connection_upgrade: bool,
    connection_names_content_length: bool,
    connection_names_transfer_encoding: bool,
    proxy_connection_seen: bool,
    proxy_keep_alive: bool,
    content_length: u64,
}

fn analyze_headers(headers: &[httparse::Header<'_>], minor_version: u8) -> Option<HeaderFacts> {
    let mut facts = HeaderFacts::default();
    for header in headers {
        let name = header.name;
        let value = from_utf8(header.value).ok()?;
        let value = trim(value);
        if equal_fold(name, "Content-Length") {
            if facts.content_length_seen || value.is_empty() {
                return None;
            }
            let parsed: u64 = value.parse().ok()?;
            if parsed > i64::MAX as u64 {
                return None;
            }
            facts.content_length_seen = true;
            facts.content_length = parsed;
        } else if equal_fold(name, "Transfer-Encoding") {
            if facts.transfer_encoding_seen || minor_version != 1 || !equal_fold(value, "chunked") {
                return None;
            }
            facts.transfer_encoding_seen = true;
        } else if equal_fold(name, "Connection") {
            for token in value.split(',').map(trim).filter(|token| !token.is_empty()) {
                facts.connection_close |= equal_fold(token, "close");
                facts.connection_keep_alive |= equal_fold(token, "keep-alive");
                facts.connection_upgrade |= equal_fold(token, "upgrade");
                facts.connection_names_content_length |= equal_fold(token, "Content-Length");
                facts.connection_names_transfer_encoding |= equal_fold(token, "Transfer-Encoding");
            }
        } else if equal_fold(name, "Proxy-Connection") && !facts.proxy_connection_seen {
            facts.proxy_connection_seen = true;
            facts.proxy_keep_alive = equal_fold(value, "keep-alive");
        }
    }
    if (facts.content_length_seen && facts.transfer_encoding_seen)
        || facts.connection_names_content_length
        || facts.connection_names_transfer_encoding
    {
        return None;
    }
    Some(facts)
}

fn request_body(facts: &HeaderFacts) -> Http1BodyDescriptor {
    if facts.transfer_encoding_seen {
        Http1BodyDescriptor {
            kind: Http1BodyKind::Chunked,
            content_length: 0,
        }
    } else if facts.content_length_seen {
        Http1BodyDescriptor {
            kind: Http1BodyKind::ContentLength,
            content_length: facts.content_length,
        }
    } else {
        Http1BodyDescriptor::default()
    }
}

fn response_body(
    facts: &HeaderFacts,
    status: u16,
    method: Http1MethodSemantics,
) -> Http1BodyDescriptor {
    let status_has_no_body = (100..200).contains(&status);
    let connect_tunnel = method == Http1MethodSemantics::Connect && (200..300).contains(&status);
    let content_length = if facts.content_length_seen {
        facts.content_length
    } else {
        0
    };
    if method == Http1MethodSemantics::Head
        || status_has_no_body
        || connect_tunnel
        || status == 204
        || status == 304
    {
        return Http1BodyDescriptor {
            kind: Http1BodyKind::None,
            content_length,
        };
    }
    if facts.transfer_encoding_seen {
        Http1BodyDescriptor {
            kind: Http1BodyKind::Chunked,
            content_length: 0,
        }
    } else if facts.content_length_seen {
        Http1BodyDescriptor {
            kind: Http1BodyKind::ContentLength,
            content_length,
        }
    } else {
        Http1BodyDescriptor {
            kind: Http1BodyKind::CloseDelimited,
            content_length: 0,
        }
    }
}

fn complete_head(input: &[u8]) -> Result<usize, Parse<()>> {
    let Some(end) = input.windows(4).position(|w| w == b"\r\n\r\n") else {
        return if input.len() >= MAX_HEAD_BYTES {
            Err(Parse::Error)
        } else {
            Err(Parse::NeedMore)
        };
    };
    let head_bytes = end + 4;
    if head_bytes > MAX_HEAD_BYTES {
        Err(Parse::Error)
    } else {
        Ok(head_bytes)
    }
}

/// Parse one bounded HTTP/1 request head (three-state).
///
/// The head must end in `\r\n\r\n`; `head_bytes` covers the terminator. Body
/// framing (`Content-Length`/`Transfer-Encoding: chunked`) is analyzed with
/// cpp's strictness: repeated or empty Content-Length, any non-chunked or
/// repeated Transfer-Encoding (HTTP/1.0 Transfer-Encoding too), a Connection
/// naming Content-Length/Transfer-Encoding, or Content-Length above `i64::MAX`
/// are errors. Obsolete line folding is unsupported.
pub fn parse_http1_request_head(input: &[u8]) -> Parse<Http1RequestHead> {
    let head_bytes = match complete_head(input) {
        Ok(bytes) => bytes,
        Err(Parse::NeedMore) => return Parse::NeedMore,
        Err(_) => return Parse::Error,
    };
    let mut headers = [EMPTY_HEADER; MAX_FIELDS];
    let mut request = httparse::Request::new(&mut headers);
    let status = match request.parse(&input[..head_bytes]) {
        Ok(status) => status,
        Err(_) => return Parse::Error,
    };
    let Status::Complete(consumed) = status else {
        return Parse::Error;
    };
    if consumed != head_bytes {
        return Parse::Error;
    }
    let (Some(minor_version @ (0 | 1)), Some(method), Some(target)) =
        (request.version, request.method, request.path)
    else {
        return Parse::Error;
    };
    if method.is_empty() || target.is_empty() {
        return Parse::Error;
    }
    let Some(facts) = analyze_headers(request.headers, minor_version) else {
        return Parse::Error;
    };
    Parse::Ready(Http1RequestHead {
        head_bytes,
        body: request_body(&facts),
        method: match method {
            "HEAD" => Http1MethodSemantics::Head,
            "CONNECT" => Http1MethodSemantics::Connect,
            _ => Http1MethodSemantics::Other,
        },
        minor_version,
        proxy_keep_alive: facts.proxy_keep_alive,
        connection_close: facts.connection_close
            || (minor_version == 0 && !facts.connection_keep_alive),
        upgrade: facts.connection_upgrade,
    })
}

/// Parse one bounded HTTP/1 response head (three-state).
///
/// `request_method` selects body interpretation (HEAD/CONNECT have no body).
/// Status is restricted to 100-999 and the version to 0/1, matching cpp.
pub fn parse_http1_response_head(
    input: &[u8],
    request_method: Http1MethodSemantics,
) -> Parse<Http1ResponseHead> {
    let head_bytes = match complete_head(input) {
        Ok(bytes) => bytes,
        Err(Parse::NeedMore) => return Parse::NeedMore,
        Err(_) => return Parse::Error,
    };
    let mut headers = [EMPTY_HEADER; MAX_FIELDS];
    let mut response = httparse::Response::new(&mut headers);
    let status = match response.parse(&input[..head_bytes]) {
        Ok(status) => status,
        Err(_) => return Parse::Error,
    };
    let Status::Complete(consumed) = status else {
        return Parse::Error;
    };
    if consumed != head_bytes {
        return Parse::Error;
    }
    let (Some(minor_version @ (0 | 1)), Some(status_code)) = (response.version, response.code)
    else {
        return Parse::Error;
    };
    let Some(facts) = analyze_headers(response.headers, minor_version) else {
        return Parse::Error;
    };
    let informational = (100..200).contains(&status_code);
    let switching_protocols = status_code == 101;
    let body = response_body(&facts, status_code, request_method);
    Parse::Ready(Http1ResponseHead {
        head_bytes,
        body,
        status: status_code,
        minor_version,
        informational,
        switching_protocols,
        connection_close: facts.connection_close
            || (minor_version == 0 && !facts.connection_keep_alive)
            || body.kind == Http1BodyKind::CloseDelimited,
        upgrade: switching_protocols && facts.connection_upgrade,
    })
}

/// Request flavor recognized by the proxy parser.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HttpProxyRequestKind {
    Connect,
    Forward,
}

/// One complete, bounded HTTP proxy opening request.
///
/// The forwarding header is owned only for non-CONNECT requests and never
/// includes body or pipelined bytes following `consumed_header_bytes`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpProxyRequest {
    pub kind: HttpProxyRequestKind,
    /// Authority host text (IPv6 without brackets).
    pub host: String,
    pub port: u16,
    pub consumed_header_bytes: usize,
    pub body: Http1BodyDescriptor,
    pub method: Http1MethodSemantics,
    pub minor_version: u8,
    pub proxy_keep_alive: bool,
    pub connection_close: bool,
    pub upgrade: bool,
    /// Bounded, validated upgrade protocol offer; empty for ordinary requests.
    pub upgrade_protocol: String,
    pub forwarding_header: String,
}

fn valid_host_text(host: &str) -> bool {
    if host.is_empty() {
        return false;
    }
    !host
        .bytes()
        .any(|byte| byte <= 32 || byte == 127 || matches!(byte, b'/' | b'@' | b'?' | b'#'))
}

fn parse_port(text: &str) -> Option<u16> {
    if text.is_empty() {
        return None;
    }
    let value: u32 = text.parse().ok()?;
    if value == 0 || value > 65535 {
        return None;
    }
    Some(value as u16)
}

/// Parse `authority` into `(host, port, wire_host)`, matching cpp's
/// `ParseAuthority`: bracketed IPv6 must parse, a lone colon separates the
/// port, port zero is invalid, and the wire host brackets IPv6 and omits the
/// default port 80.
fn parse_authority(authority: &str, port_required: bool) -> Option<(String, u16, String)> {
    if authority.is_empty() || authority.contains('@') {
        return None;
    }
    let (host, ipv6, has_port_separator, port_text) =
        if let Some(rest) = authority.strip_prefix('[') {
            let bracket = rest.find(']')?;
            if bracket == 0 {
                return None;
            }
            let host = &rest[..bracket];
            host.parse::<std::net::Ipv6Addr>().ok()?;
            let after = &rest[bracket + 1..];
            if after.is_empty() {
                (host, true, false, "")
            } else {
                (host, true, true, after.strip_prefix(':')?)
            }
        } else {
            match authority.rfind(':') {
                Some(colon) if authority.find(':') == Some(colon) => {
                    (&authority[..colon], false, true, &authority[colon + 1..])
                }
                _ => (authority, false, false, ""),
            }
        };
    if !valid_host_text(host)
        || (has_port_separator && port_text.is_empty())
        || (port_required && !has_port_separator)
    {
        return None;
    }
    let port = if port_text.is_empty() {
        80
    } else {
        parse_port(port_text)?
    };
    let mut wire_host = String::with_capacity(host.len() + 8);
    if ipv6 {
        wire_host.push('[');
        wire_host.push_str(host);
        wire_host.push(']');
    } else {
        wire_host.push_str(host);
    }
    if port != 80 {
        wire_host.push(':');
        wire_host.push_str(&port.to_string());
    }
    Some((host.to_string(), port, wire_host))
}

fn valid_upgrade_protocol(value: &str) -> bool {
    if value.is_empty() || value.len() > MAX_UPGRADE_PROTOCOL_BYTES {
        return false;
    }
    let slash = value.find('/');
    if slash == Some(0) || slash.is_some_and(|s| s + 1 == value.len()) {
        return false;
    }
    if let Some(s) = slash {
        if value[s + 1..].contains('/') {
            return false;
        }
    }
    value
        .bytes()
        .enumerate()
        .all(|(index, byte)| Some(index) == slash || token_char(byte))
}

/// Find the single validated `Upgrade` protocol offer; repeated fields or an
/// invalid protocol fail, matching cpp's `FindUpgradeProtocol`.
fn find_upgrade_protocol<'a>(headers: &[httparse::Header<'a>]) -> Option<&'a str> {
    let mut seen = false;
    let mut protocol = None;
    for header in headers {
        if !equal_fold(header.name, "Upgrade") {
            continue;
        }
        if seen {
            return None;
        }
        seen = true;
        protocol = Some(trim(from_utf8(header.value).ok()?));
    }
    match protocol {
        Some(protocol) if valid_upgrade_protocol(protocol) => Some(protocol),
        _ => None,
    }
}

fn is_proxy_header(name: &str) -> bool {
    equal_fold(name, "Proxy-Connection")
        || equal_fold(name, "Proxy-Authenticate")
        || equal_fold(name, "Proxy-Authorization")
}

fn named_by_connection(name: &str, headers: &[httparse::Header<'_>]) -> bool {
    headers.iter().any(|header| {
        equal_fold(header.name, "Connection")
            && from_utf8(header.value)
                .map(|value| {
                    value
                        .split(',')
                        .map(trim)
                        .any(|token| !token.is_empty() && equal_fold(token, name))
                })
                .unwrap_or(false)
    })
}

/// Parse one bounded HTTP proxy opening request (three-state).
///
/// CONNECT uses the authority form and requires a port. Ordinary requests must
/// use absolute-form `http://` URLs; their forwarding header uses origin-form,
/// removes proxy credentials and hop-by-hop fields, and bounds the exchange to
/// one upstream request with `Connection: close`. Rewriting grows a complete
/// input head by at most [`REWRITE_HEADROOM_BYTES`]. Body bytes are never
/// copied into the result.
pub fn parse_http_proxy_request(input: &[u8]) -> Parse<HttpProxyRequest> {
    let head_bytes = match complete_head(input) {
        Ok(bytes) => bytes,
        Err(Parse::NeedMore) => return Parse::NeedMore,
        Err(_) => return Parse::Error,
    };
    let head = match parse_http1_request_head(&input[..head_bytes]) {
        Parse::Ready(head) => head,
        _ => return Parse::Error,
    };
    let mut headers = [EMPTY_HEADER; MAX_FIELDS];
    let mut request = httparse::Request::new(&mut headers);
    match request.parse(&input[..head_bytes]) {
        Ok(Status::Complete(consumed)) if consumed == head_bytes => {}
        _ => return Parse::Error,
    }
    let (Some(method), Some(target)) = (request.method, request.path) else {
        return Parse::Error;
    };

    let mut result = HttpProxyRequest {
        kind: HttpProxyRequestKind::Connect,
        host: String::new(),
        port: 0,
        consumed_header_bytes: head_bytes,
        body: head.body,
        method: head.method,
        minor_version: head.minor_version,
        proxy_keep_alive: head.proxy_keep_alive,
        connection_close: head.connection_close,
        upgrade: head.upgrade,
        upgrade_protocol: String::new(),
        forwarding_header: String::new(),
    };

    if method == "CONNECT" {
        let (host, port, _) = match parse_authority(target, true) {
            Some(authority) => authority,
            None => return Parse::Error,
        };
        result.host = host;
        result.port = port;
        return Parse::Ready(result);
    }

    const SCHEME: &str = "http://";
    let Some(absolute) = target
        .get(..SCHEME.len())
        .filter(|prefix| prefix.eq_ignore_ascii_case(SCHEME))
        .map(|_| &target[SCHEME.len()..])
    else {
        return Parse::Error;
    };
    let authority_end = absolute.find(['/', '?', '#']).unwrap_or(absolute.len());
    let uri_authority = &absolute[..authority_end];
    let origin = &absolute[authority_end..];
    if uri_authority.is_empty() || origin.contains('#') {
        return Parse::Error;
    }
    let origin = if origin.is_empty() { "/" } else { origin };

    let mut host_header: Option<&str> = None;
    for header in request.headers.iter() {
        if !equal_fold(header.name, "Host") {
            continue;
        }
        if host_header.is_some() {
            return Parse::Error;
        }
        let Some(value) = from_utf8(header.value).ok() else {
            return Parse::Error;
        };
        let value = trim(value);
        if value.is_empty() {
            return Parse::Error;
        }
        host_header = Some(value);
    }

    let authority = host_header.unwrap_or(uri_authority);
    let (host, port, wire_host) = match parse_authority(authority, false) {
        Some(authority) => authority,
        None => return Parse::Error,
    };
    result.host = host;
    result.port = port;

    let upgrade_protocol = if head.upgrade {
        match find_upgrade_protocol(request.headers) {
            Some(protocol) => protocol,
            None => return Parse::Error,
        }
    } else {
        ""
    };

    let mut output = String::with_capacity(head_bytes + REWRITE_HEADROOM_BYTES);
    output.push_str(method);
    output.push(' ');
    if origin.starts_with('?') {
        output.push('/');
    }
    output.push_str(origin);
    if head.minor_version == 0 {
        output.push_str(" HTTP/1.0\r\nHost: ");
    } else {
        output.push_str(" HTTP/1.1\r\nHost: ");
    }
    output.push_str(&wire_host);
    output.push_str("\r\n");

    for header in request.headers.iter() {
        let name = header.name;
        if equal_fold(name, "Host")
            || is_proxy_header(name)
            || equal_fold(name, "Connection")
            || equal_fold(name, "Keep-Alive")
            || equal_fold(name, "TE")
            || equal_fold(name, "Trailer")
            || equal_fold(name, "Trailers")
            || equal_fold(name, "Upgrade")
            || named_by_connection(name, request.headers)
        {
            continue;
        }
        let Some(value) = from_utf8(header.value).ok() else {
            return Parse::Error;
        };
        output.push_str(name);
        output.push_str(": ");
        output.push_str(value);
        output.push_str("\r\n");
    }
    if head.upgrade {
        output.push_str("Connection: Upgrade\r\nUpgrade: ");
        output.push_str(upgrade_protocol);
        output.push_str("\r\n");
    } else {
        output.push_str("Connection: close\r\n");
    }
    output.push_str("\r\n");
    if output.len() > head_bytes + REWRITE_HEADROOM_BYTES {
        return Parse::Error;
    }

    result.kind = HttpProxyRequestKind::Forward;
    result.upgrade_protocol = upgrade_protocol.to_string();
    result.forwarding_header = output;
    Parse::Ready(result)
}

/// One parsed and rewritten response head.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpProxyResponse {
    pub head: Http1ResponseHead,
    pub consumed_header_bytes: usize,
    pub final_response: bool,
    pub client_keep_alive: bool,
    pub tunnel_after_header: bool,
    pub forwarding_header: String,
}

/// Parse and rewrite one response head (three-state).
///
/// Ordinary responses preserve their validated CL/chunked wire framing, remove
/// proxy and connection-scoped fields, and advertise downstream persistence
/// only for explicitly requested, self-delimited exchanges. A validated 101
/// preserves the Upgrade fields (and must match `expected_upgrade_protocol`)
/// for a subsequent raw handoff.
pub fn parse_http_proxy_response(
    input: &[u8],
    request_method: Http1MethodSemantics,
    request_keep_alive: bool,
    expected_upgrade_protocol: Option<&str>,
) -> Parse<HttpProxyResponse> {
    let head = match parse_http1_response_head(input, request_method) {
        Parse::Ready(head) => head,
        Parse::NeedMore => return Parse::NeedMore,
        Parse::Error => return Parse::Error,
    };
    let mut headers = [EMPTY_HEADER; MAX_FIELDS];
    let mut response = httparse::Response::new(&mut headers);
    match response.parse(&input[..head.head_bytes]) {
        Ok(Status::Complete(consumed)) if consumed == head.head_bytes => {}
        _ => return Parse::Error,
    };

    let mut upgrade_protocol = String::new();
    if head.switching_protocols {
        let Some(expected) = expected_upgrade_protocol else {
            return Parse::Error;
        };
        if expected.is_empty() || !head.upgrade {
            return Parse::Error;
        }
        let Some(protocol) = find_upgrade_protocol(response.headers) else {
            return Parse::Error;
        };
        if !equal_fold(protocol, expected) {
            return Parse::Error;
        }
        for header in response.headers.iter() {
            if equal_fold(header.name, "Content-Length")
                || equal_fold(header.name, "Transfer-Encoding")
            {
                return Parse::Error;
            }
        }
        upgrade_protocol = protocol.to_string();
    }

    let final_response = !head.informational || head.switching_protocols;
    let tunnel_after_header = head.upgrade;
    let self_delimited = head.body.kind != Http1BodyKind::CloseDelimited;
    let client_keep_alive =
        final_response && !head.switching_protocols && request_keep_alive && self_delimited;

    let status_line_end = input[..head.head_bytes]
        .windows(2)
        .position(|w| w == b"\r\n");
    let Some(status_line_end) = status_line_end else {
        return Parse::Error;
    };
    if status_line_end + 2 > head.head_bytes {
        return Parse::Error;
    }

    let mut output = String::with_capacity(head.head_bytes + RESPONSE_REWRITE_HEADROOM_BYTES);
    output.push_str(match from_utf8(&input[..status_line_end + 2]) {
        Ok(line) => line,
        Err(_) => return Parse::Error,
    });
    for header in response.headers.iter() {
        let name = header.name;
        if is_proxy_header(name)
            || equal_fold(name, "Connection")
            || equal_fold(name, "Keep-Alive")
            || equal_fold(name, "TE")
            || equal_fold(name, "Trailer")
            || equal_fold(name, "Trailers")
            || equal_fold(name, "Upgrade")
            || named_by_connection(name, response.headers)
        {
            continue;
        }
        let Some(value) = from_utf8(header.value).ok() else {
            return Parse::Error;
        };
        output.push_str(name);
        output.push_str(": ");
        output.push_str(value);
        output.push_str("\r\n");
    }
    if tunnel_after_header {
        output.push_str("Connection: Upgrade\r\nUpgrade: ");
        output.push_str(&upgrade_protocol);
        output.push_str("\r\n");
    } else if final_response {
        if client_keep_alive {
            output.push_str("Proxy-Connection: keep-alive\r\n");
            output.push_str("Connection: keep-alive\r\n");
            output.push_str("Keep-Alive: timeout=4\r\n");
        } else {
            output.push_str("Connection: close\r\n");
        }
    }
    output.push_str("\r\n");
    if output.len() > head.head_bytes + RESPONSE_REWRITE_HEADROOM_BYTES {
        return Parse::Error;
    }

    Parse::Ready(HttpProxyResponse {
        head,
        consumed_header_bytes: head.head_bytes,
        final_response,
        client_keep_alive,
        tunnel_after_header,
        forwarding_header: output,
    })
}

/// Incremental framing progress over one observed buffer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Http1BodyProgress {
    /// Prefix of the observed buffer validated as this body and forwardable
    /// verbatim.
    pub forwardable_bytes: usize,
    /// The message boundary has been observed.
    pub complete: bool,
    pub error: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ChunkState {
    Size,
    SizeExtension,
    SizeLf,
    Data,
    DataCr,
    DataLf,
    TrailerName,
    TrailerValue,
    TrailerLf,
    FinalTrailerLf,
    Complete,
    Error,
}

const TRAILER_CONTENT_LENGTH: u8 = 1 << 0;
const TRAILER_TRANSFER_ENCODING: u8 = 1 << 1;
const TRAILER_TRAILER: u8 = 1 << 2;
const ALL_FORBIDDEN_TRAILERS: u8 =
    TRAILER_CONTENT_LENGTH | TRAILER_TRANSFER_ENCODING | TRAILER_TRAILER;

/// Incremental framing over the original HTTP/1 wire representation.
///
/// It never owns body bytes, removes chunk framing, or allocates according to
/// a declared length. [`Self::observe`] receives the complete currently
/// buffered, unconsumed prefix; after forwarding any prefix no larger than
/// `forwardable_bytes`, [`Self::consume`] must be called before that prefix is
/// removed, compacted, or [`Self::observe`] is called again. A caller with an
/// unacknowledged write must not append or inspect more input.
#[derive(Debug, Clone)]
pub struct Http1BodyFramer {
    kind: Http1BodyKind,
    chunk_state: ChunkState,
    chunk_hex_digits: u8,
    trailer_fields: u8,
    trailer_forbidden_candidates: u8,
    eof: bool,
    content_remaining: u64,
    chunk_remaining: u64,
    scanned_bytes: usize,
    forwardable_bytes: usize,
    chunk_line_bytes: u16,
    trailer_bytes: u16,
    trailer_name_bytes: u16,
    chunk_excess_bytes: u16,
}

impl Http1BodyFramer {
    pub fn new(body: Http1BodyDescriptor) -> Self {
        Self {
            kind: body.kind,
            chunk_state: ChunkState::Size,
            chunk_hex_digits: 0,
            trailer_fields: 0,
            trailer_forbidden_candidates: ALL_FORBIDDEN_TRAILERS,
            eof: false,
            content_remaining: match body.kind {
                Http1BodyKind::ContentLength => body.content_length,
                _ => 0,
            },
            chunk_remaining: 0,
            scanned_bytes: 0,
            forwardable_bytes: 0,
            chunk_line_bytes: 0,
            trailer_bytes: 0,
            trailer_name_bytes: 0,
            chunk_excess_bytes: 0,
        }
    }

    fn snapshot(&self) -> Http1BodyProgress {
        let error = self.chunk_state == ChunkState::Error;
        let complete = if error {
            false
        } else {
            match self.kind {
                Http1BodyKind::None => true,
                Http1BodyKind::ContentLength => {
                    self.content_remaining == 0
                        || self.forwardable_bytes == self.content_remaining as usize
                }
                Http1BodyKind::Chunked => self.chunk_state == ChunkState::Complete,
                Http1BodyKind::CloseDelimited => self.eof,
            }
        };
        Http1BodyProgress {
            forwardable_bytes: if error { 0 } else { self.forwardable_bytes },
            complete,
            error,
        }
    }

    fn fail(&mut self) {
        self.chunk_state = ChunkState::Error;
        self.forwardable_bytes = 0;
    }

    /// Validate the complete currently buffered unconsumed prefix.
    pub fn observe(&mut self, buffered: &[u8]) -> Http1BodyProgress {
        if self.chunk_state == ChunkState::Error {
            return self.snapshot();
        }
        match self.kind {
            Http1BodyKind::None => self.forwardable_bytes = 0,
            Http1BodyKind::ContentLength => {
                let remaining = self.content_remaining as usize;
                self.forwardable_bytes = remaining.min(buffered.len());
            }
            Http1BodyKind::CloseDelimited => self.forwardable_bytes = buffered.len(),
            Http1BodyKind::Chunked => self.observe_chunked(buffered),
        }
        self.snapshot()
    }

    /// Report end of input; a truncated content-length or chunked body fails.
    pub fn end_of_input(&mut self) -> Http1BodyProgress {
        if self.chunk_state == ChunkState::Error {
            return self.snapshot();
        }
        self.eof = true;
        match self.kind {
            Http1BodyKind::ContentLength => {
                if self.forwardable_bytes != self.content_remaining as usize {
                    self.fail();
                }
            }
            Http1BodyKind::Chunked if self.chunk_state != ChunkState::Complete => self.fail(),
            _ => {}
        }
        self.snapshot()
    }

    /// Acknowledge a forwarded prefix; returns false when out of range.
    pub fn consume(&mut self, bytes: usize) -> bool {
        if self.chunk_state == ChunkState::Error || bytes > self.forwardable_bytes {
            return false;
        }
        self.forwardable_bytes -= bytes;
        match self.kind {
            Http1BodyKind::ContentLength => {
                if bytes as u64 > self.content_remaining {
                    return false;
                }
                self.content_remaining -= bytes as u64;
            }
            Http1BodyKind::Chunked => {
                if bytes > self.scanned_bytes {
                    return false;
                }
                self.scanned_bytes -= bytes;
            }
            _ => {}
        }
        true
    }

    fn match_forbidden_trailer_byte(&mut self, byte: u8, position: usize) {
        let byte = lower(byte);
        let candidates = &mut self.trailer_forbidden_candidates;
        let mismatch = |name: &[u8]| position >= name.len() || byte != name[position];
        if *candidates & TRAILER_CONTENT_LENGTH != 0 && mismatch(b"content-length") {
            *candidates &= !TRAILER_CONTENT_LENGTH;
        }
        if *candidates & TRAILER_TRANSFER_ENCODING != 0 && mismatch(b"transfer-encoding") {
            *candidates &= !TRAILER_TRANSFER_ENCODING;
        }
        if *candidates & TRAILER_TRAILER != 0 && mismatch(b"trailer") {
            *candidates &= !TRAILER_TRAILER;
        }
    }

    fn forbidden_trailer_name(&self, size: usize) -> bool {
        (self.trailer_forbidden_candidates & TRAILER_CONTENT_LENGTH != 0 && size == 14)
            || (self.trailer_forbidden_candidates & TRAILER_TRANSFER_ENCODING != 0 && size == 17)
            || (self.trailer_forbidden_candidates & TRAILER_TRAILER != 0 && size == 7)
    }

    fn observe_chunked(&mut self, buffered: &[u8]) {
        if buffered.len() < self.scanned_bytes {
            self.fail();
            return;
        }
        while self.scanned_bytes < buffered.len()
            && self.chunk_state != ChunkState::Complete
            && self.chunk_state != ChunkState::Error
        {
            let byte = buffered[self.scanned_bytes];
            match self.chunk_state {
                ChunkState::Size => {
                    self.chunk_line_bytes += 1;
                    if self.chunk_line_bytes as usize > MAX_CHUNK_LINE_BYTES {
                        self.fail();
                    } else if let Some(digit) = hex_digit(byte) {
                        if self.chunk_remaining > (u64::MAX - digit as u64) / 16 {
                            self.fail();
                        } else {
                            self.chunk_remaining = self.chunk_remaining * 16 + digit as u64;
                            self.chunk_hex_digits = self.chunk_hex_digits.saturating_add(1);
                            self.scanned_bytes += 1;
                        }
                    } else if byte == b';' && self.chunk_hex_digits != 0 {
                        self.scanned_bytes += 1;
                        self.chunk_state = ChunkState::SizeExtension;
                    } else if byte == b'\r' && self.chunk_hex_digits != 0 {
                        self.scanned_bytes += 1;
                        self.chunk_state = ChunkState::SizeLf;
                    } else {
                        self.fail();
                    }
                }
                ChunkState::SizeExtension => {
                    self.chunk_line_bytes += 1;
                    if self.chunk_line_bytes as usize > MAX_CHUNK_LINE_BYTES {
                        self.fail();
                    } else if byte == b'\r' {
                        self.scanned_bytes += 1;
                        self.chunk_state = ChunkState::SizeLf;
                    } else if byte == b'\t' || (32..=126).contains(&byte) {
                        self.scanned_bytes += 1;
                    } else {
                        self.fail();
                    }
                }
                ChunkState::SizeLf => {
                    self.chunk_line_bytes += 1;
                    if self.chunk_line_bytes as usize > MAX_CHUNK_LINE_BYTES || byte != b'\n' {
                        self.fail();
                    } else {
                        self.scanned_bytes += 1;
                        self.forwardable_bytes = self.scanned_bytes;
                        let overhead = self.chunk_line_bytes as u64 + 2;
                        let credit = if self.chunk_remaining > (u64::MAX - 16) / 2 {
                            u64::MAX
                        } else {
                            16 + self.chunk_remaining * 2
                        };
                        let excess = self.chunk_excess_bytes as u64 + overhead;
                        self.chunk_excess_bytes = if excess > credit {
                            (excess - credit).min(MAX_CHUNK_EXCESS_BYTES as u64 + 1) as u16
                        } else {
                            0
                        };
                        if self.chunk_excess_bytes as usize > MAX_CHUNK_EXCESS_BYTES {
                            self.fail();
                            continue;
                        }
                        self.chunk_line_bytes = 0;
                        self.chunk_state = if self.chunk_remaining == 0 {
                            ChunkState::TrailerName
                        } else {
                            ChunkState::Data
                        };
                    }
                }
                ChunkState::Data => {
                    let available = buffered.len() - self.scanned_bytes;
                    let count = (self.chunk_remaining as usize).min(available);
                    self.scanned_bytes += count;
                    self.chunk_remaining -= count as u64;
                    self.forwardable_bytes = self.scanned_bytes;
                    if self.chunk_remaining == 0 {
                        self.chunk_state = ChunkState::DataCr;
                    }
                }
                ChunkState::DataCr => {
                    if byte != b'\r' {
                        self.fail();
                    } else {
                        self.scanned_bytes += 1;
                        self.chunk_state = ChunkState::DataLf;
                    }
                }
                ChunkState::DataLf => {
                    if byte != b'\n' {
                        self.fail();
                    } else {
                        self.scanned_bytes += 1;
                        self.forwardable_bytes = self.scanned_bytes;
                        self.chunk_remaining = 0;
                        self.chunk_hex_digits = 0;
                        self.chunk_line_bytes = 0;
                        self.chunk_state = ChunkState::Size;
                    }
                }
                ChunkState::TrailerName => {
                    self.trailer_bytes += 1;
                    self.chunk_line_bytes += 1;
                    if self.trailer_bytes as usize > MAX_TRAILER_BYTES
                        || self.chunk_line_bytes as usize > MAX_TRAILER_BYTES
                    {
                        self.fail();
                    } else if self.chunk_line_bytes == 1 && byte == b'\r' {
                        self.scanned_bytes += 1;
                        self.chunk_state = ChunkState::FinalTrailerLf;
                    } else if byte == b':' && self.chunk_line_bytes > 1 {
                        if self.forbidden_trailer_name(self.trailer_name_bytes as usize)
                            || self.trailer_fields as usize == MAX_FIELDS
                        {
                            self.fail();
                        } else {
                            self.trailer_fields += 1;
                            self.scanned_bytes += 1;
                            self.chunk_state = ChunkState::TrailerValue;
                        }
                    } else if token_char(byte) {
                        self.match_forbidden_trailer_byte(byte, self.trailer_name_bytes as usize);
                        self.trailer_name_bytes += 1;
                        self.scanned_bytes += 1;
                    } else {
                        self.fail();
                    }
                }
                ChunkState::TrailerValue => {
                    self.trailer_bytes += 1;
                    self.chunk_line_bytes += 1;
                    if self.trailer_bytes as usize > MAX_TRAILER_BYTES
                        || self.chunk_line_bytes as usize > MAX_TRAILER_BYTES
                    {
                        self.fail();
                    } else if byte == b'\r' {
                        self.scanned_bytes += 1;
                        self.chunk_state = ChunkState::TrailerLf;
                    } else if byte == b'\t' || (32..=126).contains(&byte) {
                        self.scanned_bytes += 1;
                    } else {
                        self.fail();
                    }
                }
                ChunkState::TrailerLf => {
                    self.trailer_bytes += 1;
                    if self.trailer_bytes as usize > MAX_TRAILER_BYTES || byte != b'\n' {
                        self.fail();
                    } else {
                        self.scanned_bytes += 1;
                        self.forwardable_bytes = self.scanned_bytes;
                        self.chunk_line_bytes = 0;
                        self.trailer_name_bytes = 0;
                        self.trailer_forbidden_candidates = ALL_FORBIDDEN_TRAILERS;
                        self.chunk_state = ChunkState::TrailerName;
                    }
                }
                ChunkState::FinalTrailerLf => {
                    self.trailer_bytes += 1;
                    if self.trailer_bytes as usize > MAX_TRAILER_BYTES || byte != b'\n' {
                        self.fail();
                    } else {
                        self.scanned_bytes += 1;
                        self.forwardable_bytes = self.scanned_bytes;
                        self.chunk_line_bytes = 0;
                        self.chunk_state = ChunkState::Complete;
                    }
                }
                ChunkState::Complete | ChunkState::Error => {}
            }
        }
    }
}

fn hex_digit(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const BODY: Http1BodyDescriptor = Http1BodyDescriptor {
        kind: Http1BodyKind::None,
        content_length: 0,
    };

    fn request_head() -> Http1RequestHead {
        parse_http1_request_head(b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n")
            .ready()
            .unwrap()
    }

    fn response_head() -> Http1ResponseHead {
        parse_http1_response_head(
            b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n",
            Http1MethodSemantics::Other,
        )
        .ready()
        .unwrap()
    }

    trait ParseExt<T> {
        fn ready(self) -> Option<T>;
    }

    impl<T> ParseExt<T> for Parse<T> {
        fn ready(self) -> Option<T> {
            match self {
                Parse::Ready(value) => Some(value),
                _ => None,
            }
        }
    }

    #[test]
    fn request_head_parses_basic_get() {
        let head = request_head();
        assert_eq!(
            head.head_bytes,
            b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n".len()
        );
        assert_eq!(head.body, BODY);
        assert_eq!(head.method, Http1MethodSemantics::Other);
        assert_eq!(head.minor_version, 1);
        assert!(!head.connection_close);
        assert!(!head.proxy_keep_alive);
        assert!(!head.upgrade);
    }

    #[test]
    fn request_head_recognizes_method_semantics() {
        let head = parse_http1_request_head(b"HEAD / HTTP/1.1\r\nHost: h\r\n\r\n")
            .ready()
            .unwrap();
        assert_eq!(head.method, Http1MethodSemantics::Head);
        let connect = parse_http1_request_head(b"CONNECT h:443 HTTP/1.1\r\nHost: h\r\n\r\n")
            .ready()
            .unwrap();
        assert_eq!(connect.method, Http1MethodSemantics::Connect);
    }

    #[test]
    fn request_head_analyzes_content_length() {
        let head =
            parse_http1_request_head(b"POST / HTTP/1.1\r\nHost: h\r\nContent-Length: 42\r\n\r\n")
                .ready()
                .unwrap();
        assert_eq!(
            head.body,
            Http1BodyDescriptor {
                kind: Http1BodyKind::ContentLength,
                content_length: 42,
            }
        );
    }

    #[test]
    fn request_head_analyzes_chunked() {
        let head = parse_http1_request_head(
            b"POST / HTTP/1.1\r\nHost: h\r\nTransfer-Encoding: chunked\r\n\r\n",
        )
        .ready()
        .unwrap();
        assert_eq!(
            head.body,
            Http1BodyDescriptor {
                kind: Http1BodyKind::Chunked,
                content_length: 0,
            }
        );
    }

    #[test]
    fn request_head_http10_keep_alive_semantics() {
        let close = parse_http1_request_head(b"GET / HTTP/1.0\r\n\r\n")
            .ready()
            .unwrap();
        assert!(close.connection_close);
        let alive = parse_http1_request_head(b"GET / HTTP/1.0\r\nConnection: keep-alive\r\n\r\n")
            .ready()
            .unwrap();
        assert!(!alive.connection_close);
    }

    #[test]
    fn request_head_proxy_keep_alive_exact_and_first() {
        let head = parse_http1_request_head(
            b"GET / HTTP/1.1\r\nHost: h\r\nProxy-Connection: keep-alive\r\n\r\n",
        )
        .ready()
        .unwrap();
        assert!(head.proxy_keep_alive);
        let head = parse_http1_request_head(
            b"GET / HTTP/1.1\r\nHost: h\r\nProxy-Connection: Keep-Alive \r\n\
              Proxy-Connection: close\r\n\r\n",
        )
        .ready()
        .unwrap();
        assert!(head.proxy_keep_alive, "only the first field counts");
        let head = parse_http1_request_head(
            b"GET / HTTP/1.1\r\nHost: h\r\nProxy-Connection: close\r\n\r\n",
        )
        .ready()
        .unwrap();
        assert!(!head.proxy_keep_alive);
    }

    #[test]
    fn request_head_connection_upgrade_token() {
        let head = parse_http1_request_head(
            b"GET / HTTP/1.1\r\nHost: h\r\nConnection: keep-alive, Upgrade\r\n\r\n",
        )
        .ready()
        .unwrap();
        assert!(head.upgrade);
    }

    #[test]
    fn request_head_rejects_content_length_violations() {
        for input in [
            &b"POST / HTTP/1.1\r\nHost: h\r\nContent-Length: 1\r\nContent-Length: 2\r\n\r\n"[..],
            &b"POST / HTTP/1.1\r\nHost: h\r\nContent-Length: \r\n\r\n"[..],
            &b"POST / HTTP/1.1\r\nHost: h\r\nContent-Length: 4x\r\n\r\n"[..],
            &b"POST / HTTP/1.1\r\nHost: h\r\nContent-Length: 99999999999999999999\r\n\r\n"[..],
            &b"POST / HTTP/1.1\r\nHost: h\r\nContent-Length: 1\r\nTransfer-Encoding: chunked\r\n\r\n"[..],
            &b"POST / HTTP/1.1\r\nHost: h\r\nConnection: Content-Length\r\n\r\n"[..],
            &b"POST / HTTP/1.1\r\nHost: h\r\nConnection: Transfer-Encoding\r\n\r\n"[..],
        ] {
            assert_eq!(
                parse_http1_request_head(input),
                Parse::Error,
                "input {input:?}"
            );
        }
    }

    #[test]
    fn request_head_rejects_transfer_encoding_violations() {
        for input in [
            &b"POST / HTTP/1.1\r\nHost: h\r\nTransfer-Encoding: gzip\r\n\r\n"[..],
            &b"POST / HTTP/1.1\r\nHost: h\r\nTransfer-Encoding: chunked\r\nTransfer-Encoding: chunked\r\n\r\n"[..],
            &b"POST / HTTP/1.0\r\nHost: h\r\nTransfer-Encoding: chunked\r\n\r\n"[..],
            &b"POST / HTTP/1.1\r\nHost: h\r\nTransfer-Encoding: gzip, chunked\r\n\r\n"[..],
        ] {
            assert_eq!(
                parse_http1_request_head(input),
                Parse::Error,
                "input {input:?}"
            );
        }
    }

    #[test]
    fn request_head_rejects_bad_request_line() {
        assert_eq!(
            parse_http1_request_head(b"GET / HTTP/2.0\r\n\r\n"),
            Parse::Error
        );
        assert_eq!(parse_http1_request_head(b"\r\n\r\n"), Parse::Error);
        assert_eq!(
            parse_http1_request_head(b"GET  HTTP/1.1\r\n\r\n"),
            Parse::Error
        );
    }

    #[test]
    fn request_head_is_incremental_and_bounded() {
        let input = b"GET / HTTP/1.1\r\nHost: example.com\r\nX: 1\r\n\r\n";
        for split in 0..input.len() - 1 {
            assert_eq!(
                parse_http1_request_head(&input[..split]),
                Parse::NeedMore,
                "split at {split}"
            );
        }
        // 64 fields pass, 65 fail (matching cpp's field cap).
        let mut input = b"GET / HTTP/1.1\r\n".to_vec();
        for index in 0..MAX_FIELDS {
            input.extend_from_slice(format!("X-{index:02}: v\r\n").as_bytes());
        }
        input.extend_from_slice(b"\r\n");
        assert!(matches!(parse_http1_request_head(&input), Parse::Ready(_)));
        input.truncate(input.len() - 2);
        input.extend_from_slice(format!("X-{:02}: v\r\n\r\n", MAX_FIELDS).as_bytes());
        assert_eq!(parse_http1_request_head(&input), Parse::Error);
        // 8 KiB cap: unterminated at the cap errors, one byte less asks for more.
        let mut big = b"GET / HTTP/1.1\r\nX-Pad: ".to_vec();
        big.resize(MAX_HEAD_BYTES, b'a');
        assert_eq!(parse_http1_request_head(&big), Parse::Error);
        big.truncate(MAX_HEAD_BYTES - 1);
        assert_eq!(parse_http1_request_head(&big), Parse::NeedMore);
    }

    #[test]
    fn response_head_parses_basic() {
        let head = response_head();
        assert_eq!(head.status, 200);
        assert_eq!(head.minor_version, 1);
        assert!(!head.informational);
        assert!(!head.switching_protocols);
        assert!(!head.connection_close);
        assert_eq!(
            head.body,
            Http1BodyDescriptor {
                kind: Http1BodyKind::ContentLength,
                content_length: 0,
            }
        );
    }

    #[test]
    fn response_head_close_delimited_without_framing() {
        let head =
            parse_http1_response_head(b"HTTP/1.1 200 OK\r\n\r\n", Http1MethodSemantics::Other)
                .ready()
                .unwrap();
        assert_eq!(head.body.kind, Http1BodyKind::CloseDelimited);
        assert!(head.connection_close);
    }

    #[test]
    fn response_head_no_body_statuses() {
        for (input, method) in [
            (
                &b"HTTP/1.1 200 OK\r\nContent-Length: 9\r\n\r\n"[..],
                Http1MethodSemantics::Head,
            ),
            (
                &b"HTTP/1.1 204 No Content\r\n\r\n"[..],
                Http1MethodSemantics::Other,
            ),
            (
                &b"HTTP/1.1 304 Not Modified\r\n\r\n"[..],
                Http1MethodSemantics::Other,
            ),
            (
                &b"HTTP/1.1 101 Switching\r\n\r\n"[..],
                Http1MethodSemantics::Other,
            ),
            (
                &b"HTTP/1.1 200 OK\r\nContent-Length: 9\r\n\r\n"[..],
                Http1MethodSemantics::Connect,
            ),
        ] {
            let head = parse_http1_response_head(input, method).ready().unwrap();
            assert_eq!(head.body.kind, Http1BodyKind::None, "input {input:?}");
        }
        // A 1xx is informational.
        let head = parse_http1_response_head(
            b"HTTP/1.1 100 Continue\r\n\r\n",
            Http1MethodSemantics::Other,
        )
        .ready()
        .unwrap();
        assert!(head.informational);
        // 101 + Connection: Upgrade.
        let head = parse_http1_response_head(
            b"HTTP/1.1 101 Switching\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n",
            Http1MethodSemantics::Other,
        )
        .ready()
        .unwrap();
        assert!(head.switching_protocols);
        assert!(head.upgrade);
    }

    #[test]
    fn response_head_rejects_bad_status_line() {
        assert_eq!(
            parse_http1_response_head(b"HTTP/2 200 OK\r\n\r\n", Http1MethodSemantics::Other),
            Parse::Error
        );
        assert_eq!(
            parse_http1_response_head(b"HTTP/1.1 99 OK\r\n\r\n", Http1MethodSemantics::Other),
            Parse::Error
        );
    }

    #[test]
    fn connect_request_parses_authority() {
        let request = parse_http_proxy_request(
            b"CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n",
        )
        .ready()
        .unwrap();
        assert_eq!(request.kind, HttpProxyRequestKind::Connect);
        assert_eq!(request.host, "example.com");
        assert_eq!(request.port, 443);
        assert!(request.forwarding_header.is_empty());
        assert_eq!(request.consumed_header_bytes, 59);
    }

    #[test]
    fn connect_request_requires_port_and_rejects_userinfo() {
        assert_eq!(
            parse_http_proxy_request(b"CONNECT example.com HTTP/1.1\r\nHost: example.com\r\n\r\n"),
            Parse::Error
        );
        assert_eq!(
            parse_http_proxy_request(b"CONNECT user@example.com:443 HTTP/1.1\r\n\r\n"),
            Parse::Error
        );
        assert_eq!(
            parse_http_proxy_request(b"CONNECT example.com:0 HTTP/1.1\r\n\r\n"),
            Parse::Error
        );
    }

    #[test]
    fn forward_request_rewrites_to_origin_form() {
        let request = parse_http_proxy_request(
            b"GET http://example.com/path?q=1 HTTP/1.1\r\nHost: example.com\r\nUser-Agent: test\r\n\r\n",
        )
        .ready()
        .unwrap();
        assert_eq!(request.kind, HttpProxyRequestKind::Forward);
        assert_eq!(request.host, "example.com");
        assert_eq!(request.port, 80);
        assert_eq!(
            request.forwarding_header,
            "GET /path?q=1 HTTP/1.1\r\nHost: example.com\r\nUser-Agent: test\r\nConnection: close\r\n\r\n"
        );
    }

    #[test]
    fn forward_request_origin_defaults() {
        let bare = parse_http_proxy_request(
            b"GET http://example.com HTTP/1.1\r\nHost: example.com\r\n\r\n",
        )
        .ready()
        .unwrap();
        assert!(bare.forwarding_header.starts_with("GET / HTTP/1.1\r\n"));
        let query = parse_http_proxy_request(
            b"GET http://example.com?x=1 HTTP/1.1\r\nHost: example.com\r\n\r\n",
        )
        .ready()
        .unwrap();
        assert!(query
            .forwarding_header
            .starts_with("GET /?x=1 HTTP/1.1\r\n"));
    }

    #[test]
    fn forward_request_host_header_overrides_uri_authority() {
        let request = parse_http_proxy_request(
            b"GET http://ignored.example/ HTTP/1.1\r\nHost: real.example:8080\r\n\r\n",
        )
        .ready()
        .unwrap();
        assert_eq!(request.host, "real.example");
        assert_eq!(request.port, 8080);
        assert!(request
            .forwarding_header
            .starts_with("GET / HTTP/1.1\r\nHost: real.example:8080\r\n"));
    }

    #[test]
    fn forward_request_wire_host_forms() {
        // Default port 80 omitted; explicit port appended; IPv6 bracketed.
        let plain = parse_http_proxy_request(
            b"GET http://example.com:80/ HTTP/1.1\r\nHost: example.com\r\n\r\n",
        )
        .ready()
        .unwrap();
        assert!(plain.forwarding_header.contains("Host: example.com\r\n"));
        let ported = parse_http_proxy_request(
            b"GET http://example.com:8080/ HTTP/1.1\r\nHost: example.com:8080\r\n\r\n",
        )
        .ready()
        .unwrap();
        assert!(ported
            .forwarding_header
            .contains("Host: example.com:8080\r\n"));
        let v6 = parse_http_proxy_request(
            b"GET http://[2001:db8::1]:8080/ HTTP/1.1\r\nHost: [2001:db8::1]:8080\r\n\r\n",
        )
        .ready()
        .unwrap();
        assert_eq!(v6.host, "2001:db8::1");
        assert!(v6
            .forwarding_header
            .contains("Host: [2001:db8::1]:8080\r\n"));
    }

    #[test]
    fn forward_request_strips_proxy_and_hop_by_hop_fields() {
        let request = parse_http_proxy_request(
            b"GET http://example.com/ HTTP/1.1\r\nHost: example.com\r\n\
              Proxy-Connection: keep-alive\r\nProxy-Authorization: Basic x\r\n\
              Proxy-Authenticate: Basic\r\nConnection: close, X-Hop\r\nKeep-Alive: t=1\r\n\
              TE: trailers\r\nTrailer: X\r\nTrailers: Y\r\nX-Hop: 1\r\nX-Keep: 2\r\n\r\n",
        )
        .ready()
        .unwrap();
        let header = &request.forwarding_header;
        assert!(!header.contains("Proxy-Connection"));
        assert!(!header.contains("Proxy-Authorization"));
        assert!(!header.contains("Proxy-Authenticate"));
        assert!(!header.contains("Keep-Alive:"));
        assert!(!header.contains("TE:"));
        assert!(!header.contains("Trailer"));
        assert!(!header.contains("X-Hop"));
        assert!(header.contains("X-Keep: 2\r\n"));
        assert!(header.ends_with("Connection: close\r\n\r\n"));
    }

    #[test]
    fn forward_request_preserves_upgrade_fields() {
        let request = parse_http_proxy_request(
            b"GET http://example.com/ HTTP/1.1\r\nHost: example.com\r\n\
              Connection: Upgrade\r\nUpgrade: websocket\r\n\r\n",
        )
        .ready()
        .unwrap();
        assert!(request.upgrade);
        assert_eq!(request.upgrade_protocol, "websocket");
        assert!(request
            .forwarding_header
            .ends_with("Connection: Upgrade\r\nUpgrade: websocket\r\n\r\n"));
    }

    #[test]
    fn forward_request_rejects_invalid_upgrade() {
        for input in [
            &b"GET http://example.com/ HTTP/1.1\r\nHost: h\r\nConnection: Upgrade\r\nUpgrade: a\r\nUpgrade: b\r\n\r\n"[..],
            &b"GET http://example.com/ HTTP/1.1\r\nHost: h\r\nConnection: Upgrade\r\nUpgrade: no/slash/here\r\n\r\n"[..],
            &b"GET http://example.com/ HTTP/1.1\r\nHost: h\r\nConnection: Upgrade\r\nUpgrade: bad token\r\n\r\n"[..],
            &b"GET http://example.com/ HTTP/1.1\r\nHost: h\r\nConnection: Upgrade\r\n\r\n"[..],
        ] {
            assert_eq!(parse_http_proxy_request(input), Parse::Error, "input {input:?}");
        }
    }

    #[test]
    fn forward_request_rejects_non_absolute_targets() {
        for input in [
            &b"GET /origin-form HTTP/1.1\r\nHost: h\r\n\r\n"[..],
            &b"GET https://example.com/ HTTP/1.1\r\nHost: h\r\n\r\n"[..],
            &b"GET http:///missing-authority HTTP/1.1\r\nHost: h\r\n\r\n"[..],
            &b"GET http://example.com/x#frag HTTP/1.1\r\nHost: h\r\n\r\n"[..],
            // No Host header: the URI authority itself is validated.
            &b"GET http://user@example.com/ HTTP/1.1\r\n\r\n"[..],
            &b"GET http://example.com:0/ HTTP/1.1\r\n\r\n"[..],
            &b"GET http://[v6]/ HTTP/1.1\r\n\r\n"[..],
            &b"GET http://example.com/ HTTP/1.1\r\nHost: a\r\nHost: b\r\n\r\n"[..],
            &b"GET http://example.com/ HTTP/1.1\r\nHost: \r\n\r\n"[..],
        ] {
            assert_eq!(
                parse_http_proxy_request(input),
                Parse::Error,
                "input {input:?}"
            );
        }
        // A valid Host header overrides the URI authority (cpp behavior).
        let request = parse_http_proxy_request(
            b"GET http://user@example.com/ HTTP/1.1\r\nHost: good.example\r\n\r\n",
        )
        .ready()
        .unwrap();
        assert_eq!(request.host, "good.example");
    }

    #[test]
    fn forward_request_is_incremental_and_bounded() {
        let input = b"GET http://example.com/path HTTP/1.1\r\nHost: example.com\r\n\r\n";
        for split in 0..input.len() - 1 {
            assert_eq!(
                parse_http_proxy_request(&input[..split]),
                Parse::NeedMore,
                "split at {split}"
            );
        }
        let mut big = b"GET http://example.com/ HTTP/1.1\r\nX-Pad: ".to_vec();
        big.resize(MAX_HEAD_BYTES, b'a');
        assert_eq!(parse_http_proxy_request(&big), Parse::Error);
        big.truncate(MAX_HEAD_BYTES - 1);
        assert_eq!(parse_http_proxy_request(&big), Parse::NeedMore);
    }

    #[test]
    fn response_rewrites_keep_alive_exchange() {
        let response = parse_http_proxy_response(
            b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\nX-Extra: yes\r\n\r\n",
            Http1MethodSemantics::Other,
            true,
            None,
        )
        .ready()
        .unwrap();
        assert!(response.final_response);
        assert!(response.client_keep_alive);
        assert!(!response.tunnel_after_header);
        assert_eq!(
            response.forwarding_header,
            "HTTP/1.1 200 OK\r\nContent-Length: 3\r\nX-Extra: yes\r\n\
             Proxy-Connection: keep-alive\r\nConnection: keep-alive\r\nKeep-Alive: timeout=4\r\n\r\n"
        );
    }

    #[test]
    fn response_rewrites_close_exchange() {
        let response = parse_http_proxy_response(
            b"HTTP/1.0 200 OK\r\n\r\n",
            Http1MethodSemantics::Other,
            true,
            None,
        )
        .ready()
        .unwrap();
        assert!(response.final_response);
        assert!(!response.client_keep_alive);
        assert!(response.head.connection_close);
        assert!(response
            .forwarding_header
            .ends_with("Connection: close\r\n\r\n"));
    }

    #[test]
    fn response_informational_passes_through_without_persistence() {
        let response = parse_http_proxy_response(
            b"HTTP/1.1 100 Continue\r\n\r\n",
            Http1MethodSemantics::Other,
            true,
            None,
        )
        .ready()
        .unwrap();
        assert!(!response.final_response);
        assert!(!response.client_keep_alive);
        assert_eq!(response.forwarding_header, "HTTP/1.1 100 Continue\r\n\r\n");
    }

    #[test]
    fn response_101_preserves_matching_upgrade() {
        let response = parse_http_proxy_response(
            b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n",
            Http1MethodSemantics::Other,
            true,
            Some("websocket"),
        )
        .ready()
        .unwrap();
        assert!(response.final_response);
        assert!(response.tunnel_after_header);
        assert!(response
            .forwarding_header
            .ends_with("Connection: Upgrade\r\nUpgrade: websocket\r\n\r\n"));
    }

    #[test]
    fn response_101_rejects_mismatch_and_framing_fields() {
        assert_eq!(
            parse_http_proxy_response(
                b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: h2c\r\n\r\n",
                Http1MethodSemantics::Other,
                true,
                Some("websocket"),
            ),
            Parse::Error
        );
        assert_eq!(
            parse_http_proxy_response(
                b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nContent-Length: 5\r\n\r\n",
                Http1MethodSemantics::Other,
                true,
                Some("websocket"),
            ),
            Parse::Error
        );
        assert_eq!(
            parse_http_proxy_response(
                b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n",
                Http1MethodSemantics::Other,
                true,
                None,
            ),
            Parse::Error
        );
    }

    #[test]
    fn response_strips_proxy_and_connection_scoped_fields() {
        let response = parse_http_proxy_response(
            b"HTTP/1.1 200 OK\r\nProxy-Authenticate: Basic\r\nConnection: X-Hop\r\nX-Hop: 1\r\nX-Keep: 2\r\n\r\n",
            Http1MethodSemantics::Other,
            true,
            None,
        )
        .ready()
        .unwrap();
        assert!(!response.forwarding_header.contains("Proxy-Authenticate"));
        assert!(!response.forwarding_header.contains("X-Hop"));
        assert!(response.forwarding_header.contains("X-Keep: 2\r\n"));
    }

    #[test]
    fn response_is_incremental_and_bounded() {
        let input = b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n";
        for split in 0..input.len() - 1 {
            assert_eq!(
                parse_http_proxy_response(&input[..split], Http1MethodSemantics::Other, true, None),
                Parse::NeedMore,
                "split at {split}"
            );
        }
        let mut big = b"HTTP/1.1 200 OK\r\nX-Pad: ".to_vec();
        big.resize(MAX_HEAD_BYTES, b'a');
        assert_eq!(
            parse_http_proxy_response(&big, Http1MethodSemantics::Other, true, None),
            Parse::Error
        );
    }

    #[test]
    fn body_framer_none_is_immediately_complete() {
        let mut framer = Http1BodyFramer::new(Http1BodyDescriptor::default());
        let progress = framer.observe(b"pipeline bytes");
        assert_eq!(
            progress,
            Http1BodyProgress {
                forwardable_bytes: 0,
                complete: true,
                error: false,
            }
        );
    }

    #[test]
    fn body_framer_content_length_streams_and_completes() {
        let mut framer = Http1BodyFramer::new(Http1BodyDescriptor {
            kind: Http1BodyKind::ContentLength,
            content_length: 5,
        });
        let progress = framer.observe(b"hello");
        assert_eq!(progress.forwardable_bytes, 5);
        assert!(progress.complete);
        assert!(framer.consume(3));
        let progress = framer.observe(b"he world");
        assert_eq!(progress.forwardable_bytes, 2);
        assert!(progress.complete);
        // A truncated content-length fails at end of input.
        let mut truncated = Http1BodyFramer::new(Http1BodyDescriptor {
            kind: Http1BodyKind::ContentLength,
            content_length: 5,
        });
        truncated.observe(b"he");
        truncated.consume(2);
        let progress = truncated.end_of_input();
        assert!(progress.error);
    }

    #[test]
    fn body_framer_close_delimited_completes_on_eof() {
        let mut framer = Http1BodyFramer::new(Http1BodyDescriptor {
            kind: Http1BodyKind::CloseDelimited,
            content_length: 0,
        });
        let progress = framer.observe(b"anything at all");
        assert_eq!(progress.forwardable_bytes, 15);
        assert!(!progress.complete);
        let progress = framer.end_of_input();
        assert!(progress.complete);
        assert!(!progress.error);
    }

    #[test]
    fn body_framer_chunked_streams_incrementally() {
        let mut framer = Http1BodyFramer::new(Http1BodyDescriptor {
            kind: Http1BodyKind::Chunked,
            content_length: 0,
        });
        // Feed byte by byte; the chunk framing must never be forwarded.
        let wire = b"5\r\nhello\r\n0\r\n\r\n";
        for split in 0..wire.len() {
            let progress = framer.observe(&wire[..split]);
            assert!(!progress.error, "split at {split}");
            assert!(progress.forwardable_bytes <= split);
        }
        let progress = framer.observe(wire);
        assert!(progress.complete);
        assert!(!progress.error);
        // Consume everything; the framer stays complete.
        assert!(framer.consume(progress.forwardable_bytes));
    }

    #[test]
    fn body_framer_chunked_supports_extensions_and_trailers() {
        let mut framer = Http1BodyFramer::new(Http1BodyDescriptor {
            kind: Http1BodyKind::Chunked,
            content_length: 0,
        });
        let wire = b"5;ext=1\r\nhello\r\n0\r\nX-Trailer: v\r\n\r\n";
        let progress = framer.observe(wire);
        assert!(progress.complete);
        assert!(!progress.error);
    }

    #[test]
    fn body_framer_chunked_rejects_forbidden_trailers() {
        let mut framer = Http1BodyFramer::new(Http1BodyDescriptor {
            kind: Http1BodyKind::Chunked,
            content_length: 0,
        });
        let progress = framer.observe(b"1\r\na\r\n0\r\nContent-Length: 1\r\n\r\n");
        assert!(progress.error);
        let mut framer = Http1BodyFramer::new(Http1BodyDescriptor {
            kind: Http1BodyKind::Chunked,
            content_length: 0,
        });
        let progress = framer.observe(b"1\r\na\r\n0\r\nTrailer: x\r\n\r\n");
        assert!(progress.error);
    }

    #[test]
    fn body_framer_chunked_rejects_malformed_wire() {
        for wire in [
            &b"x\r\n"[..],
            &b"5x\r\nhello\r\n0\r\n\r\n"[..],
            &b"5\rhello\r\n0\r\n\r\n"[..],
            &b"5\r\nhello0\r\n\r\n"[..],
            &b"5\r\nhello\r\n0\r\n\x01\r\n"[..],
            &b"\r5\r\nhello\r\n0\r\n\r\n"[..],
        ] {
            let mut framer = Http1BodyFramer::new(Http1BodyDescriptor {
                kind: Http1BodyKind::Chunked,
                content_length: 0,
            });
            assert!(framer.observe(wire).error, "wire {wire:?}");
        }
    }

    #[test]
    fn body_framer_chunked_truncation_fails_at_eof() {
        let mut framer = Http1BodyFramer::new(Http1BodyDescriptor {
            kind: Http1BodyKind::Chunked,
            content_length: 0,
        });
        framer.observe(b"5\r\nhello\r\n");
        let progress = framer.end_of_input();
        assert!(progress.error);
    }

    #[test]
    fn body_framer_consume_rejects_out_of_range() {
        let mut framer = Http1BodyFramer::new(Http1BodyDescriptor {
            kind: Http1BodyKind::ContentLength,
            content_length: 5,
        });
        framer.observe(b"hello");
        assert!(!framer.consume(6));
        assert!(framer.consume(5));
        assert!(!framer.consume(1));
    }
}
