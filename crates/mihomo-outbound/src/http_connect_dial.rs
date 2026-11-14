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
//! Invalid headers or destinations fail with [`io::ErrorKind::InvalidData`]
//! before anything is written. Final responses outside 2xx fail with their
//! numeric status, and a peer
//! that closes mid-response surfaces as [`io::ErrorKind::ConnectionReset`]
//! (cpp's ECONNRESET), and a head exceeding 8 KiB fails like cpp's EMSGSIZE.
//! Valid informational heads other than 101 are skipped, up to eight, with
//! all response heads sharing the 8 KiB cap. There is no built-in handshake
//! deadline; callers may wrap with `tokio::time::timeout`.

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
const MAX_INFORMATIONAL_RESPONSES: usize = 8;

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

    // Read one bounded sequence of informational heads and a final response.
    // Only the final head ends the handshake; later bytes belong to the tunnel.
    let mut response: Vec<u8> = Vec::with_capacity(MAX_HEADER_BYTES + READ_CHUNK_BYTES);
    let mut chunk = vec![0u8; READ_CHUNK_BYTES];
    let mut header_bytes = 0;
    let mut informational = 0;
    loop {
        if let Some(end) = find_terminator(&response) {
            let header_end = end + 4;
            if header_bytes + header_end > MAX_HEADER_BYTES {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "HTTP CONNECT response heads exceed 8192 bytes",
                ));
            }
            match parse_connect_response(&response[..header_end]) {
                Parse::Ready((ConnectResponse::Success, _)) => {
                    let prefix = response[header_end..].to_vec();
                    return Ok(TunnelStream::new(stream, prefix));
                }
                Parse::Ready((ConnectResponse::Rejected { status }, _))
                    if (100..200).contains(&status) && status != 101 =>
                {
                    if informational == MAX_INFORMATIONAL_RESPONSES {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "too many HTTP CONNECT informational responses",
                        ));
                    }
                    informational += 1;
                    header_bytes += header_end;
                    response.drain(..header_end);
                    continue;
                }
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
        }
        if header_bytes + response.len() >= MAX_HEADER_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "HTTP CONNECT response heads exceed 8192 bytes",
            ));
        }
        let count = stream.read(&mut chunk).await?;
        if count == 0 {
            return Err(io::Error::new(
                io::ErrorKind::ConnectionReset,
                "HTTP proxy closed during the CONNECT response",
            ));
        }
        response.extend_from_slice(&chunk[..count]);
    }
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
    async fn read_request(socket: &mut (impl tokio::io::AsyncRead + Unpin)) -> Vec<u8> {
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

    /// Force transport read boundaries without relying on TCP packet merging.
    struct ReplyIo {
        bytes: Vec<u8>,
        offset: usize,
        chunk: usize,
    }

    impl tokio::io::AsyncRead for ReplyIo {
        fn poll_read(
            self: std::pin::Pin<&mut Self>,
            _: &mut std::task::Context<'_>,
            output: &mut tokio::io::ReadBuf<'_>,
        ) -> std::task::Poll<io::Result<()>> {
            let this = self.get_mut();
            let count = (this.bytes.len() - this.offset)
                .min(this.chunk)
                .min(output.remaining());
            output.put_slice(&this.bytes[this.offset..this.offset + count]);
            this.offset += count;
            std::task::Poll::Ready(Ok(()))
        }
    }

    impl tokio::io::AsyncWrite for ReplyIo {
        fn poll_write(
            self: std::pin::Pin<&mut Self>,
            _: &mut std::task::Context<'_>,
            bytes: &[u8],
        ) -> std::task::Poll<io::Result<usize>> {
            std::task::Poll::Ready(Ok(bytes.len()))
        }

        fn poll_flush(
            self: std::pin::Pin<&mut Self>,
            _: &mut std::task::Context<'_>,
        ) -> std::task::Poll<io::Result<()>> {
            std::task::Poll::Ready(Ok(()))
        }

        fn poll_shutdown(
            self: std::pin::Pin<&mut Self>,
            _: &mut std::task::Context<'_>,
        ) -> std::task::Poll<io::Result<()>> {
            std::task::Poll::Ready(Ok(()))
        }
    }

    async fn connect_reply(bytes: Vec<u8>, chunk: usize) -> io::Result<TunnelStream> {
        assert!(chunk > 0);
        let endpoint = "127.0.0.1:1".parse().unwrap();
        let stream = ProxyStream::with_codec(
            ReplyIo {
                bytes,
                offset: 0,
                chunk,
            },
            endpoint,
            endpoint,
        );
        http_connect(stream, &domain("example.com"), 443, &[], None).await
    }

    #[tokio::test]
    async fn connect_response_successful_statuses_ignore_body_framing_fields() {
        let payload = b"0\r\n\r\ntunnel\0\xff";
        for status in [200, 201, 204, 299] {
            let mut reply = format!(
                "HTTP/1.1 {status} Tunnel\r\nContent-Length: 999999\r\nContent-Length: invalid\r\nTransfer-Encoding: chunked\r\n\r\n"
            ).into_bytes();
            reply.extend_from_slice(payload);
            let mut tunnel = connect_reply(reply, usize::MAX).await.unwrap();
            let mut actual = Vec::new();
            tunnel.read_to_end(&mut actual).await.unwrap();
            assert_eq!(actual, payload, "successful CONNECT status {status}");
        }
    }

    #[tokio::test]
    async fn connect_response_information_is_skipped_across_coalesced_and_fragmented_reads() {
        for final_status in [200, 204] {
            for chunk in [1, 7, usize::MAX] {
                let mut reply = b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 102 Processing\r\nX-Step: 2\r\n\r\nHTTP/1.1 103 Early Hints\r\nLink: </asset>\r\n\r\n".to_vec();
                reply.extend_from_slice(
                    format!("HTTP/1.1 {final_status} Tunnel\r\n\r\n").as_bytes(),
                );
                reply.extend_from_slice(b"early\0\xff");
                let mut tunnel = connect_reply(reply, chunk).await.unwrap();
                let mut actual = Vec::new();
                tunnel.read_to_end(&mut actual).await.unwrap();
                assert_eq!(
                    actual, b"early\0\xff",
                    "status {final_status}, chunk {chunk}"
                );
            }
        }
    }

    #[tokio::test]
    async fn connect_response_information_preserves_early_data_and_bidirectional_half_close() {
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            let (local, mut remote) = tokio::io::duplex(16384);
            let endpoint = "127.0.0.1:1".parse().unwrap();
            let server = async {
                let request = read_request(&mut remote).await;
                assert!(request.starts_with(b"CONNECT example.com:443 HTTP/1.1\r\n"));
                remote.write_all(b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 103 Early Hints\r\n\r\nHTTP/1.1 204 Tunnel\r\nContent-Length: 123\r\n\r\nearly").await.unwrap();
                let mut upload = Vec::new();
                remote.read_to_end(&mut upload).await.unwrap();
                assert_eq!(upload, b"upload\0\xff");
                remote.write_all(b"tail-after-upload-eof").await.unwrap();
                remote.shutdown().await.unwrap();
            };
            let client = async {
                let mut tunnel = http_connect(
                    ProxyStream::with_codec(local, endpoint, endpoint),
                    &domain("example.com"),
                    443,
                    &[],
                    None,
                ).await.unwrap();
                assert_eq!(tunnel.prefix(), b"early");
                let mut early = [0; 5];
                tunnel.read_exact(&mut early).await.unwrap();
                assert_eq!(&early, b"early");
                assert!(tunnel.prefix().is_empty());
                tunnel.write_all(b"upload\0\xff").await.unwrap();
                tunnel.shutdown().await.unwrap();
                let mut tail = Vec::new();
                tunnel.read_to_end(&mut tail).await.unwrap();
                assert_eq!(tail, b"tail-after-upload-eof");
            };
            tokio::join!(server, client);
        }).await.expect("informational CONNECT must preserve both half-close directions");
    }

    #[tokio::test]
    async fn connect_response_switching_protocols_is_rejected_before_exposing_a_tunnel() {
        for interim in [b"".as_slice(), b"HTTP/1.1 100 Continue\r\n\r\n".as_slice()] {
            let mut reply = interim.to_vec();
            reply.extend_from_slice(b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\nnot-a-connect-tunnel");
            let error = connect_reply(reply, usize::MAX).await.unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::InvalidData);
            assert!(error.to_string().contains("status 101"));
        }
    }

    #[tokio::test]
    async fn connect_response_eight_informational_heads_are_allowed_but_nine_are_rejected() {
        for count in [8, 9] {
            let mut reply = b"HTTP/1.1 103 Early Hints\r\n\r\n".repeat(count);
            reply.extend_from_slice(b"HTTP/1.1 200 Tunnel\r\n\r\nearly");
            let result = connect_reply(reply, 7).await;
            if count == 8 {
                let mut tunnel = result.unwrap();
                let mut actual = Vec::new();
                tunnel.read_to_end(&mut actual).await.unwrap();
                assert_eq!(actual, b"early");
            } else {
                assert_eq!(result.unwrap_err().kind(), io::ErrorKind::InvalidData);
            }
        }
    }

    #[tokio::test]
    async fn connect_response_cumulative_header_limit_excludes_tunnel_payload() {
        let payload = vec![0x91; MAX_HEADER_BYTES + 37];
        for interim in [
            Vec::new(),
            b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 103 Early Hints\r\n\r\n".to_vec(),
        ] {
            for total in [MAX_HEADER_BYTES, MAX_HEADER_BYTES + 1] {
                let start = b"HTTP/1.1 200 Tunnel\r\nX-Pad: ";
                let finish = b"\r\n\r\n";
                let mut reply = interim.clone();
                reply.extend_from_slice(start);
                reply.resize(total - finish.len(), b'x');
                reply.extend_from_slice(finish);
                assert_eq!(reply.len(), total);
                reply.extend_from_slice(&payload);
                let result = connect_reply(reply, 137).await;
                if total == MAX_HEADER_BYTES {
                    let mut tunnel = result.unwrap();
                    let mut actual = Vec::new();
                    tunnel.read_to_end(&mut actual).await.unwrap();
                    assert_eq!(actual, payload);
                } else {
                    assert_eq!(result.unwrap_err().kind(), io::ErrorKind::InvalidData);
                }
            }
        }
    }

    #[tokio::test]
    async fn connect_response_malformed_informational_heads_are_not_skipped() {
        for malformed in [
            b"HTTP/1.1 100 Continue\r\nBad Line\r\n\r\n".as_slice(),
            b"HTTP/1.1 102 Processing\r\n: nameless\r\n\r\n".as_slice(),
            b"HTTP/1.1 103 Early Hints\r\nX: bare\nline\r\n\r\n".as_slice(),
        ] {
            let mut reply = malformed.to_vec();
            reply.extend_from_slice(b"HTTP/1.1 200 Tunnel\r\n\r\nearly");
            let error = connect_reply(reply, 7).await.unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::InvalidData);
        }
    }

    #[tokio::test]
    async fn connect_response_eof_after_information_or_partial_final_head_is_connection_reset() {
        for reply in [
            b"HTTP/1.1 100 Continue\r\n\r\n".as_slice(),
            b"HTTP/1.1 103 Early Hints\r\n\r\nHTTP/1.1 204 T".as_slice(),
            b"HTTP/1.1 102 Processing\r\nX: incomplete".as_slice(),
        ] {
            let error = connect_reply(reply.to_vec(), 7).await.unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::ConnectionReset);
        }
    }

    #[tokio::test]
    async fn connect_response_cancellation_after_information_closes_owned_transport() {
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            let (local, mut remote) = tokio::io::duplex(1024);
            let (sent, received) = tokio::sync::oneshot::channel();
            let endpoint = "127.0.0.1:1".parse().unwrap();
            let server = async {
                read_request(&mut remote).await;
                remote.write_all(b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 204 T").await.unwrap();
                sent.send(()).unwrap();
                assert_eq!(remote.read(&mut [0; 1]).await.unwrap(), 0);
            };
            let client = async {
                let destination = domain("example.com");
                let mut handshake = Box::pin(http_connect(
                    ProxyStream::with_codec(local, endpoint, endpoint),
                    &destination,
                    443,
                    &[],
                    None,
                ));
                tokio::select! {
                    result = &mut handshake => panic!("incomplete final response completed: {result:?}"),
                    result = received => result.unwrap(),
                }
                std::future::poll_fn(|context| {
                    match std::future::Future::poll(handshake.as_mut(), context) {
                        std::task::Poll::Pending => std::task::Poll::Ready(()),
                        std::task::Poll::Ready(result) => panic!("partial final head did not wait: {result:?}"),
                    }
                }).await;
                drop(handshake);
            };
            tokio::join!(server, client);
        }).await.expect("cancelled informational CONNECT must release its stream owner");
    }
}
