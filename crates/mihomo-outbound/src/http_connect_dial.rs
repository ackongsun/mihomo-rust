//! HTTP CONNECT client-side dial handshake.
//!
//! Functional port of mihomo-cpp `//src/outbound/http_outbound.cc`'s opening
//! phase: validate the configured headers like cpp's constructor, inject the
//! Basic `Proxy-Authorization` header, send the CONNECT request, and read the
//! response head within the 8 KiB cap. cpp's pump channel keeps bytes read
//! beyond the response head in an internal buffer; here they become the
//! [`TunnelStream`] replay prefix, so early tunnel payload is never lost and
//! never needs a pushback hack.
//!
//! Error semantics match cpp: invalid headers or destinations fail with
//! [`io::ErrorKind::InvalidData`] before anything is written, a non-200
//! response fails as EPROTO carrying the numeric status in the message, a peer
//! that closes mid-response surfaces as [`io::ErrorKind::ConnectionReset`]
//! (cpp's ECONNRESET), and a head exceeding 8 KiB fails like cpp's EMSGSIZE.
//! There is no built-in handshake deadline; callers may wrap with
//! `tokio::time::timeout`.

use std::io;

use mihomo_common::Destination;
use mihomo_protocol::{
    basic_authorization, encode_connect_request, parse_connect_response, ConnectResponse, Parse,
    MAX_HEADER_BYTES, MAX_HEADER_NAME_BYTES, MAX_HEADER_VALUE_BYTES,
};
use mihomo_transport::ProxyStream;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
#[cfg(test)]
use tokio::net::TcpStream;

use crate::tunnel_stream::TunnelStream;

/// Maximum custom headers, matching cpp's `kMaxHeaders`.
const MAX_HEADERS: usize = 32;
/// Response-head read chunk size, matching cpp's `kReadChunkBytes`.
const READ_CHUNK_BYTES: usize = 4096;

fn valid_header_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= MAX_HEADER_NAME_BYTES
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&byte))
}

fn valid_header_value(value: &str) -> bool {
    value.len() <= MAX_HEADER_VALUE_BYTES
        && value
            .bytes()
            .all(|byte| byte == b'\t' || (byte >= 32 && byte != 127))
}

/// Validate and materialize the header list like cpp's `HttpOutbound`
/// constructor: at most [`MAX_HEADERS`], token names, bounded values, no
/// case-insensitive duplicates; then inject the Basic `Proxy-Authorization`,
/// replacing any configured header of that name.
fn finalize_headers(
    headers: &[(&str, &str)],
    credentials: Option<(&str, &str)>,
) -> io::Result<Vec<(String, String)>> {
    if headers.len() > MAX_HEADERS {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "too many HTTP proxy request headers",
        ));
    }
    let mut owned: Vec<(String, String)> = Vec::with_capacity(headers.len() + 1);
    for &(name, value) in headers {
        if !valid_header_name(name) || !valid_header_value(value) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("invalid HTTP proxy request header '{name}'"),
            ));
        }
        if owned
            .iter()
            .any(|(existing, _)| existing.eq_ignore_ascii_case(name))
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("duplicate HTTP proxy request header '{name}'"),
            ));
        }
        owned.push((name.to_string(), value.to_string()));
    }
    if let Some((username, password)) = credentials {
        if !username.is_empty() && !password.is_empty() {
            let authorization = basic_authorization(username, password).ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    "HTTP proxy credentials are too large",
                )
            })?;
            match owned
                .iter_mut()
                .find(|(name, _)| name.eq_ignore_ascii_case("Proxy-Authorization"))
            {
                Some((_, value)) => *value = authorization,
                None => owned.push(("Proxy-Authorization".to_string(), authorization)),
            }
        }
    }
    Ok(owned)
}

fn find_terminator(input: &[u8]) -> Option<usize> {
    input.windows(4).position(|window| window == b"\r\n\r\n")
}

/// Run the HTTP CONNECT handshake on `stream` and return the established
/// tunnel, replaying any bytes read beyond the response head.
///
/// `headers` are custom request headers; `credentials` adds Basic
/// `Proxy-Authorization` when both fields are non-empty.
pub async fn http_connect(
    stream: impl Into<ProxyStream>,
    destination: &Destination,
    port: u16,
    headers: &[(&str, &str)],
    credentials: Option<(&str, &str)>,
) -> io::Result<TunnelStream> {
    let mut stream = stream.into();
    let headers = finalize_headers(headers, credentials)?;
    let borrowed: Vec<(&str, &str)> = headers
        .iter()
        .map(|(name, value)| (name.as_str(), value.as_str()))
        .collect();
    let Some(request) = encode_connect_request(destination, port, &borrowed) else {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid HTTP CONNECT destination or headers",
        ));
    };
    stream.write_all(request.as_bytes()).await?;

    // Read until the first head terminator, enforcing the 8 KiB cap like
    // cpp's `ConsumeResponseBytes`; bytes past the head become the prefix.
    let mut response: Vec<u8> = Vec::with_capacity(MAX_HEADER_BYTES + READ_CHUNK_BYTES);
    let mut chunk = vec![0u8; READ_CHUNK_BYTES];
    let header_end = loop {
        let count = stream.read(&mut chunk).await?;
        if count == 0 {
            return Err(io::Error::new(
                io::ErrorKind::ConnectionReset,
                "HTTP proxy closed during the CONNECT response",
            ));
        }
        response.extend_from_slice(&chunk[..count]);
        if let Some(end) = find_terminator(&response) {
            if end + 4 > MAX_HEADER_BYTES {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "HTTP CONNECT response head exceeds 8192 bytes",
                ));
            }
            break end + 4;
        }
        if response.len() >= MAX_HEADER_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "HTTP CONNECT response head exceeds 8192 bytes",
            ));
        }
    };
    let prefix = response[header_end..].to_vec();
    match parse_connect_response(&response[..header_end]) {
        Parse::Ready((ConnectResponse::Success, _)) => {}
        Parse::Ready((ConnectResponse::Rejected { status }, _)) => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("HTTP CONNECT proxy rejected the request with status {status}"),
            ));
        }
        Parse::NeedMore | Parse::Error => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "malformed HTTP CONNECT response",
            ));
        }
    }
    Ok(TunnelStream::new(stream, prefix))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{IpAddr, Ipv6Addr};
    use tokio::net::TcpListener;

    fn domain(name: &str) -> Destination {
        Destination::Domain(name.to_string())
    }

    /// Read the CONNECT request head from `socket` and return it.
    async fn read_request(socket: &mut TcpStream) -> Vec<u8> {
        let mut request = Vec::new();
        loop {
            let mut chunk = [0u8; 256];
            let count = socket.read(&mut chunk).await.unwrap();
            assert!(count > 0, "client closed before completing the request");
            request.extend_from_slice(&chunk[..count]);
            if let Some(end) = find_terminator(&request) {
                request.truncate(end + 4);
                return request;
            }
        }
    }

    /// Dial through a one-shot server that asserts the request and replies
    /// `response`, then closes. Echoing is covered by dedicated tests.
    async fn dial_echo(
        destination: &Destination,
        port: u16,
        headers: &[(&str, &str)],
        credentials: Option<(&str, &str)>,
        response: &'static [u8],
        assert_request: impl Fn(&[u8]) + Send + 'static,
    ) -> (TunnelStream, tokio::task::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let server_addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let request = read_request(&mut socket).await;
            assert_request(&request);
            socket.write_all(response).await.unwrap();
        });
        let stream = TcpStream::connect(server_addr).await.unwrap();
        let tunnel = http_connect(stream, destination, port, headers, credentials)
            .await
            .unwrap();
        (tunnel, server)
    }

    #[tokio::test]
    async fn connect_establishes_an_echoing_tunnel() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let server_addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let request = read_request(&mut socket).await;
            let head = std::str::from_utf8(&request).unwrap();
            assert!(head.starts_with("CONNECT example.com:443 HTTP/1.1\r\n"));
            assert!(head.contains("Host: example.com:443\r\n"));
            assert!(head.contains("Proxy-Connection: Keep-Alive\r\n"));
            assert!(head.contains("User-Agent: Go-http-client/1.1\r\n"));
            assert!(head.ends_with("\r\n\r\n"));
            socket
                .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                .await
                .unwrap();
            let mut data = [0u8; 4];
            socket.read_exact(&mut data).await.unwrap();
            socket.write_all(&data).await.unwrap();
        });
        let stream = TcpStream::connect(server_addr).await.unwrap();
        let mut tunnel = http_connect(stream, &domain("example.com"), 443, &[], None)
            .await
            .unwrap();
        assert_eq!(tunnel.prefix_remaining(), 0);
        tunnel.write_all(b"ping").await.unwrap();
        let mut echo = [0u8; 4];
        tunnel.read_exact(&mut echo).await.unwrap();
        assert_eq!(&echo, b"ping");
        server.await.unwrap();
    }

    #[tokio::test]
    async fn credentials_inject_a_basic_proxy_authorization_header() {
        let (tunnel, server) = dial_echo(
            &domain("example.com"),
            443,
            &[],
            Some(("alice", "secret")),
            b"HTTP/1.1 200 Connection Established\r\n\r\n",
            |request| {
                let head = std::str::from_utf8(request).unwrap();
                assert!(head.contains("Proxy-Authorization: Basic YWxpY2U6c2VjcmV0\r\n"));
            },
        )
        .await;
        assert_eq!(tunnel.prefix_remaining(), 0);
        server.await.unwrap();
    }

    #[tokio::test]
    async fn configured_authorization_header_is_replaced_by_credentials() {
        let (tunnel, server) = dial_echo(
            &domain("example.com"),
            443,
            &[("Proxy-Authorization", "Basic old")],
            Some(("alice", "secret")),
            b"HTTP/1.1 200 Connection Established\r\n\r\n",
            |request| {
                let head = std::str::from_utf8(request).unwrap();
                assert!(head.contains("Proxy-Authorization: Basic YWxpY2U6c2VjcmV0\r\n"));
                assert!(!head.contains("old"));
            },
        )
        .await;
        assert_eq!(tunnel.prefix_remaining(), 0);
        server.await.unwrap();
    }

    #[tokio::test]
    async fn ipv6_destination_uses_a_bracketed_authority() {
        let destination =
            Destination::Ip(IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1)));
        let (tunnel, server) = dial_echo(
            &destination,
            443,
            &[],
            None,
            b"HTTP/1.1 200 Connection Established\r\n\r\n",
            |request| {
                let head = std::str::from_utf8(request).unwrap();
                assert!(head.starts_with("CONNECT [2001:db8::1]:443 HTTP/1.1\r\n"));
                assert!(head.contains("Host: [2001:db8::1]:443\r\n"));
            },
        )
        .await;
        assert_eq!(tunnel.prefix_remaining(), 0);
        server.await.unwrap();
    }

    #[tokio::test]
    async fn custom_headers_are_forwarded_and_defaults_remain() {
        let (tunnel, server) = dial_echo(
            &domain("example.com"),
            443,
            &[("X-Custom", "yes"), ("hOsT", "override.example:8443")],
            None,
            b"HTTP/1.1 200 Connection Established\r\n\r\n",
            |request| {
                let head = std::str::from_utf8(request).unwrap();
                assert!(head.contains("X-Custom: yes\r\n"));
                assert!(head.contains("hOsT: override.example:8443\r\n"));
                assert!(!head.contains("Host: example.com:443\r\n"));
                assert!(head.contains("User-Agent: Go-http-client/1.1\r\n"));
            },
        )
        .await;
        assert_eq!(tunnel.prefix_remaining(), 0);
        server.await.unwrap();
    }

    #[tokio::test]
    async fn rejected_statuses_carry_their_code() {
        for status in ["407", "403", "502"] {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let server_addr = listener.local_addr().unwrap();
            let reply = format!("HTTP/1.1 {status} Denied\r\n\r\n");
            let server = tokio::spawn(async move {
                let (mut socket, _) = listener.accept().await.unwrap();
                let _request = read_request(&mut socket).await;
                socket.write_all(reply.as_bytes()).await.unwrap();
            });
            let stream = TcpStream::connect(server_addr).await.unwrap();
            let error = http_connect(stream, &domain("example.com"), 443, &[], None)
                .await
                .unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::InvalidData, "status {status}");
            assert!(
                error.to_string().contains(status),
                "message must carry the status: {error}"
            );
            server.await.unwrap();
        }
    }

    #[tokio::test]
    async fn early_payload_beyond_the_head_is_replayed_first() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let server_addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let _request = read_request(&mut socket).await;
            // Head and early payload in a single write, as a real proxy may do.
            socket
                .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\nearly")
                .await
                .unwrap();
        });
        let stream = TcpStream::connect(server_addr).await.unwrap();
        let mut tunnel = http_connect(stream, &domain("example.com"), 443, &[], None)
            .await
            .unwrap();
        assert_eq!(tunnel.prefix(), b"early");
        let mut data = [0u8; 5];
        tunnel.read_exact(&mut data).await.unwrap();
        assert_eq!(&data, b"early");
        assert!(tunnel.prefix().is_empty());
        server.await.unwrap();
    }

    #[tokio::test]
    async fn fragmented_response_head_is_reassembled() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let server_addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let _request = read_request(&mut socket).await;
            socket.write_all(b"HTTP/1.1 ").await.unwrap();
            socket
                .write_all(b"200 Connection Established\r\n")
                .await
                .unwrap();
            socket
                .write_all(b"Proxy-Agent: test\r\n\r\n")
                .await
                .unwrap();
        });
        let stream = TcpStream::connect(server_addr).await.unwrap();
        let tunnel = http_connect(stream, &domain("example.com"), 443, &[], None)
            .await
            .unwrap();
        assert_eq!(tunnel.prefix_remaining(), 0);
        server.await.unwrap();
    }

    #[tokio::test]
    async fn malformed_responses_are_rejected() {
        for reply in [
            &b"HTTP/1.1 200 OK\r\nBad Line\r\n\r\n"[..],
            &b"HTTP/2 200 OK\r\n\r\n"[..],
            &b"HTTP/1.1 20X OK\r\n\r\n"[..],
        ] {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let server_addr = listener.local_addr().unwrap();
            let reply = reply.to_vec();
            let server = tokio::spawn(async move {
                let (mut socket, _) = listener.accept().await.unwrap();
                let _request = read_request(&mut socket).await;
                socket.write_all(&reply).await.unwrap();
            });
            let stream = TcpStream::connect(server_addr).await.unwrap();
            let error = http_connect(stream, &domain("example.com"), 443, &[], None)
                .await
                .unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::InvalidData);
            server.await.unwrap();
        }
    }

    #[tokio::test]
    async fn oversized_head_is_rejected() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let server_addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let _request = read_request(&mut socket).await;
            // Over 8 KiB of header bytes without a terminator.
            let padding = vec![b'x'; MAX_HEADER_BYTES + 64];
            socket
                .write_all(b"HTTP/1.1 200 OK\r\nX-Pad: ")
                .await
                .unwrap();
            socket.write_all(&padding).await.unwrap();
        });
        let stream = TcpStream::connect(server_addr).await.unwrap();
        let error = http_connect(stream, &domain("example.com"), 443, &[], None)
            .await
            .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
        server.await.unwrap();
    }

    #[tokio::test]
    async fn peer_close_during_response_maps_to_connection_reset() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let server_addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let _request = read_request(&mut socket).await;
            socket.write_all(b"HTTP/1.1 200 O").await.unwrap();
            drop(socket);
        });
        let stream = TcpStream::connect(server_addr).await.unwrap();
        let error = http_connect(stream, &domain("example.com"), 443, &[], None)
            .await
            .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::ConnectionReset);
        server.await.unwrap();
    }

    /// Bind a listener that never accepts; the connection parks in the
    /// backlog while validation fails before any write.
    async fn rejected_locally(headers: &[(&str, &str)], credentials: Option<(&str, &str)>) {
        let _listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let server_addr = _listener.local_addr().unwrap();
        let stream = TcpStream::connect(server_addr).await.unwrap();
        let error = http_connect(stream, &domain("example.com"), 443, headers, credentials)
            .await
            .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
    }

    #[tokio::test]
    async fn invalid_headers_are_rejected_before_any_write() {
        rejected_locally(&[("", "value")], None).await;
        rejected_locally(&[("Bad Name", "value")], None).await;
        rejected_locally(&[("X", "bad\nvalue")], None).await;
        rejected_locally(&[("X", "a"), ("x", "b")], None).await;
        let long_name = "n".repeat(MAX_HEADER_NAME_BYTES + 1);
        rejected_locally(&[(&long_name, "v")], None).await;
        let long_value = "v".repeat(MAX_HEADER_VALUE_BYTES + 1);
        rejected_locally(&[("X", &long_value)], None).await;
    }

    #[tokio::test]
    async fn more_than_32_headers_are_rejected() {
        let headers: Vec<(String, String)> = (0..33)
            .map(|index| (format!("X-Header-{index:02}"), "v".to_string()))
            .collect();
        let borrowed: Vec<(&str, &str)> = headers
            .iter()
            .map(|(name, value)| (name.as_str(), value.as_str()))
            .collect();
        rejected_locally(&borrowed, None).await;
    }

    #[tokio::test]
    async fn invalid_destination_is_rejected_before_any_write() {
        let _listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let server_addr = _listener.local_addr().unwrap();

        let stream = TcpStream::connect(server_addr).await.unwrap();
        let error = http_connect(stream, &domain("bad host"), 80, &[], None)
            .await
            .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);

        let stream = TcpStream::connect(server_addr).await.unwrap();
        let error = http_connect(stream, &domain("example.com"), 0, &[], None)
            .await
            .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
    }

    #[tokio::test]
    async fn oversized_credentials_are_rejected_before_any_write() {
        let huge = "x".repeat(5000);
        rejected_locally(&[], Some((&huge, "p"))).await;
    }
}
