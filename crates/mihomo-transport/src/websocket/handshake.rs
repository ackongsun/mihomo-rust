use super::{frame::Framed, invalid_data, invalid_input};
use base64::{
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
    Engine,
};
use std::{fmt, io};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tungstenite::handshake::derive_accept_key;

const LIMIT: usize = 8192;
const FIELDS: usize = 64;

#[derive(Clone)]
pub struct WebSocketConfig {
    host: String,
    path: String,
    headers: Vec<(String, String)>,
    early_max: usize,
    early_header: String,
    early_capacity: usize,
}

impl fmt::Debug for WebSocketConfig {
    fn fmt(&self, output: &mut fmt::Formatter<'_>) -> fmt::Result {
        output
            .debug_struct("WebSocketConfig")
            .finish_non_exhaustive()
    }
}

fn token(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 128
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&byte))
}

fn value(value: &str) -> bool {
    value.len() <= LIMIT
        && value
            .bytes()
            .all(|byte| byte == b'\t' || (32..127).contains(&byte))
}

fn host_valid(host: &str) -> bool {
    if host.is_empty()
        || host.len() > 260
        || host
            .bytes()
            .any(|byte| byte <= 32 || byte >= 127 || b"/?#@\\%".contains(&byte))
    {
        return false;
    }
    if let Some(bracketed) = host.strip_prefix('[') {
        let Some((ip, port)) = bracketed.split_once(']') else {
            return false;
        };
        return ip.parse::<std::net::Ipv6Addr>().is_ok()
            && (port.is_empty() || port.strip_prefix(':').is_some_and(port_valid));
    }
    if host.contains(['[', ']']) {
        return false;
    }
    match host.split_once(':') {
        Some((name, port)) => !name.is_empty() && !name.contains(':') && port_valid(port),
        None => host.len() <= 253,
    }
}

fn port_valid(port: &str) -> bool {
    !port.is_empty()
        && port.bytes().all(|byte| byte.is_ascii_digit())
        && port.parse::<u16>().is_ok_and(|port| port != 0)
}

fn controlled(name: &str) -> bool {
    [
        "connection",
        "upgrade",
        "sec-websocket-key",
        "sec-websocket-version",
    ]
    .iter()
    .any(|reserved| name.eq_ignore_ascii_case(reserved))
}

impl WebSocketConfig {
    pub fn new(
        host: &str,
        port: u16,
        path: &str,
        headers: &[(String, String)],
        mut early_max: usize,
        early_header: &str,
    ) -> io::Result<Self> {
        if port == 0 {
            return Err(invalid_input("WebSocket endpoint port is invalid"));
        }
        let host = if host.parse::<std::net::Ipv6Addr>().is_ok() {
            format!("[{host}]")
        } else {
            host.to_owned()
        };
        if !host_valid(&host) {
            return Err(invalid_input("WebSocket endpoint host is invalid"));
        }
        let path = if path.is_empty() { "/" } else { path };
        if headers.len() > FIELDS
            || path.len() > LIMIT
            || path.starts_with("//")
            || (!path.starts_with('/')
                && path
                    .split('?')
                    .next()
                    .is_some_and(|path| path.contains("://")))
            || path
                .bytes()
                .any(|byte| byte <= 32 || byte >= 127 || matches!(byte, b'#' | b'\\'))
        {
            return Err(invalid_input("WebSocket request path is invalid"));
        }
        let mut path = if path.starts_with('/') {
            path.to_owned()
        } else {
            format!("/{path}")
        };
        let mut early_header = early_header.to_owned();
        if let Some((base, query)) = path.split_once('?') {
            let mut pairs: Vec<(String, String)> = form_urlencoded::parse(query.as_bytes())
                .into_owned()
                .collect();
            if let Some((_, value)) = pairs.iter().find(|(key, _)| key == "ed") {
                if value.is_empty() || !value.bytes().all(|byte| byte.is_ascii_digit()) {
                    return Err(invalid_input("WebSocket early data query is invalid"));
                }
                early_max = value
                    .parse()
                    .map_err(|_| invalid_input("WebSocket early data query is invalid"))?;
                early_header = "Sec-WebSocket-Protocol".into();
                pairs.retain(|(key, _)| key != "ed");
                pairs.sort_by(|a, b| a.0.cmp(&b.0));
                let query = form_urlencoded::Serializer::new(String::new())
                    .extend_pairs(pairs)
                    .finish();
                path = if query.is_empty() {
                    base.to_owned()
                } else {
                    format!("{base}?{query}")
                };
            }
        }
        if !early_header.is_empty()
            && (!token(&early_header)
                || controlled(&early_header)
                || [
                    "host",
                    "content-length",
                    "transfer-encoding",
                    "sec-websocket-extensions",
                ]
                .iter()
                .any(|name| early_header.eq_ignore_ascii_case(name)))
        {
            return Err(invalid_input("WebSocket early data settings are invalid"));
        }
        let mut effective_host = host;
        let mut retained: Vec<(String, String)> = Vec::new();
        let mut budget = base_size(effective_host.len(), path.len());
        if budget > LIMIT {
            return Err(invalid_input("WebSocket request exceeds its header budget"));
        }
        for (index, (name, data)) in headers.iter().enumerate() {
            if !token(name)
                || !value(data)
                || headers[..index]
                    .iter()
                    .any(|(old, _)| name.eq_ignore_ascii_case(old))
            {
                return Err(invalid_input("WebSocket custom headers are invalid"));
            }
            if name.eq_ignore_ascii_case("sec-websocket-protocol")
                && !data.split(',').all(|protocol| token(protocol.trim()))
            {
                return Err(invalid_input("WebSocket subprotocol list is invalid"));
            }
            if name.eq_ignore_ascii_case("content-length")
                || name.eq_ignore_ascii_case("transfer-encoding")
                || name.eq_ignore_ascii_case("sec-websocket-extensions")
            {
                return Err(invalid_input("WebSocket custom header is unsupported"));
            }
            if name.eq_ignore_ascii_case("host") {
                if !host_valid(data) {
                    return Err(invalid_input("WebSocket Host header is invalid"));
                }
                budget = budget - effective_host.len() + data.len();
                if budget > LIMIT {
                    return Err(invalid_input("WebSocket request exceeds its header budget"));
                }
                effective_host = data.clone();
            } else if !controlled(name) {
                budget += name.len() + data.len() + 4;
                if budget > LIMIT || retained.len() + 6 > FIELDS {
                    return Err(invalid_input("WebSocket request exceeds its header budget"));
                }
                retained.push((name.clone(), data.clone()));
            }
        }
        let mut config = Self {
            host: effective_host,
            path,
            headers: retained,
            early_max,
            early_header,
            early_capacity: 0,
        };
        // Declared max is only an upper bound: accept the prefix that fits the
        // fixed HTTP header budget, forwarding the remainder as binary data.
        let (base, fields) = config.request_size(true);
        if early_max != 0 && (base > LIMIT || fields > FIELDS) {
            return Err(invalid_input("WebSocket request exceeds its header budget"));
        }
        config.early_capacity = LIMIT.saturating_sub(base) * 3 / 4;
        Ok(config)
    }

    pub(super) fn early_max(&self) -> usize {
        self.early_max.min(self.early_capacity)
    }

    fn request_size(&self, early: bool) -> (usize, usize) {
        let mut length = base_size(self.host.len(), self.path.len());
        let mut fields = 5;
        for (name, value) in &self.headers {
            if early
                && !self.early_header.is_empty()
                && name.eq_ignore_ascii_case(&self.early_header)
            {
                continue;
            }
            length += name.len() + value.len() + 4;
            fields += 1;
        }
        if early && !self.early_header.is_empty() {
            length += self.early_header.len() + 4;
            fields += 1;
        }
        (length, fields)
    }

    fn request(&self, key: &[u8], early: &[u8]) -> io::Result<(Vec<u8>, Option<String>)> {
        let encoded = URL_SAFE_NO_PAD.encode(early);
        let use_early = !early.is_empty();
        let (base, fields) = self.request_size(use_early);
        if base + encoded.len() > LIMIT || fields > FIELDS {
            return Err(invalid_input("WebSocket request exceeds its header budget"));
        }
        let mut path = self.path.clone();
        if use_early && self.early_header.is_empty() {
            path = match path.split_once('?') {
                Some((base, query)) => format!("{base}{encoded}?{query}"),
                None => format!("{path}{encoded}"),
            };
        }
        let mut request = format!("GET {path} HTTP/1.1\r\nHost: {}\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: ", self.host).into_bytes();
        request.extend_from_slice(key);
        request.extend_from_slice(b"\r\n");
        let mut fields = 5;
        let mut protocol = None;
        for (name, value) in &self.headers {
            if use_early && name.eq_ignore_ascii_case(&self.early_header) {
                continue;
            }
            fields += 1;
            request.extend_from_slice(name.as_bytes());
            request.extend_from_slice(b": ");
            request.extend_from_slice(value.as_bytes());
            request.extend_from_slice(b"\r\n");
            if name.eq_ignore_ascii_case("sec-websocket-protocol") {
                protocol = Some(value.clone());
            }
        }
        if use_early && !self.early_header.is_empty() {
            fields += 1;
            request.extend_from_slice(self.early_header.as_bytes());
            request.extend_from_slice(b": ");
            request.extend_from_slice(encoded.as_bytes());
            request.extend_from_slice(b"\r\n");
            if self
                .early_header
                .eq_ignore_ascii_case("sec-websocket-protocol")
            {
                protocol = Some(encoded);
            }
        }
        request.extend_from_slice(b"\r\n");
        if request.len() > LIMIT || fields > FIELDS {
            return Err(invalid_input("WebSocket request exceeds its header budget"));
        }
        Ok((request, protocol))
    }
}

fn base_size(host: usize, path: usize) -> usize {
    4 + path + b" HTTP/1.1\r\nHost: ".len() + host
        + b"\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: ".len()
        + 24 + 4
}

pub(super) async fn connect<S: AsyncRead + AsyncWrite + Unpin>(
    mut stream: S,
    config: WebSocketConfig,
    early: Vec<u8>,
) -> io::Result<Framed<S>> {
    let mut nonce = [0; 16];
    getrandom::fill(&mut nonce)
        .map_err(|_| io::Error::other("WebSocket randomness is unavailable"))?;
    let key = STANDARD.encode(nonce);
    let accept = derive_accept_key(key.as_bytes());
    let (request, protocol) = config.request(key.as_bytes(), &early)?;
    stream.write_all(&request).await?;
    stream.flush().await?;
    let mut response = vec![0; LIMIT];
    let mut have = 0;
    let end = loop {
        let mut headers = [httparse::EMPTY_HEADER; FIELDS];
        let mut parsed = httparse::Response::new(&mut headers);
        match parsed
            .parse(&response[..have])
            .map_err(|_| invalid_data("WebSocket upgrade response is invalid"))?
        {
            httparse::Status::Complete(end) => {
                if parsed.code != Some(101) || parsed.version != Some(1) {
                    return Err(invalid_data("WebSocket upgrade was rejected"));
                }
                validate_response(parsed.headers, &accept, protocol.as_deref())?;
                break end;
            }
            httparse::Status::Partial => {}
        }
        if have == LIMIT {
            return Err(invalid_data("WebSocket response exceeds its header budget"));
        }
        let length = stream.read(&mut response[have..]).await?;
        if length == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "WebSocket upgrade response is truncated",
            ));
        }
        have += length;
    };
    response.copy_within(end..have, 0);
    response.truncate(have - end);
    Ok(Framed::new(stream, response))
}

fn validate_response(
    headers: &[httparse::Header<'_>],
    expected: &str,
    offered_protocol: Option<&str>,
) -> io::Result<()> {
    let mut upgrade = false;
    let mut connection = false;
    let mut accept = false;
    let mut protocol_seen = false;
    for header in headers {
        let data = std::str::from_utf8(header.value)
            .map_err(|_| invalid_data("WebSocket response header is invalid"))?
            .trim();
        if header.name.eq_ignore_ascii_case("upgrade") {
            upgrade |= data.eq_ignore_ascii_case("websocket");
        }
        if header.name.eq_ignore_ascii_case("connection") {
            connection |= data
                .split(',')
                .any(|part| part.trim().eq_ignore_ascii_case("upgrade"));
        }
        if header.name.eq_ignore_ascii_case("sec-websocket-accept") {
            if accept || data != expected {
                return Err(invalid_data("WebSocket accept authentication failed"));
            }
            accept = true;
        }
        if header.name.eq_ignore_ascii_case("sec-websocket-extensions") && !data.is_empty() {
            return Err(invalid_data("WebSocket extensions were not requested"));
        }
        if header.name.eq_ignore_ascii_case("transfer-encoding")
            || (header.name.eq_ignore_ascii_case("content-length") && data != "0")
        {
            return Err(invalid_data("WebSocket upgrade response contains a body"));
        }
        if header.name.eq_ignore_ascii_case("sec-websocket-protocol") {
            if protocol_seen
                || !token(data)
                || !offered_protocol
                    .is_some_and(|offered| offered.split(',').any(|part| part.trim() == data))
            {
                return Err(invalid_data("WebSocket subprotocol was not requested"));
            }
            protocol_seen = true;
        }
    }
    if !upgrade || !connection || !accept {
        return Err(invalid_data("WebSocket upgrade headers are invalid"));
    }
    Ok(())
}
