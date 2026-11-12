//! One query owns its HTTPS socket, HTTP driver and bounded DNS response body.
//! No connection pool, background driver, redirect or protocol retry is used.
use std::future::{poll_fn, Future};
use std::io;
use std::net::SocketAddr;
use std::task::Poll;

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use http_body_util::{BodyExt, Empty};
use hyper::body::Bytes;
use hyper::http::header::{ACCEPT, CONTENT_LENGTH, HOST};
use hyper::http::{HeaderMap, Request, StatusCode};
use hyper_util::rt::TokioIo;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpStream;

use crate::dns_endpoint::DohEndpoint;
use crate::dns_exchange::{DnsDialTarget, DnsDialer, DnsStream, MAX_DNS_MESSAGE_BYTES};
use crate::TlsClient;

const HEADER_LIMIT: usize = 8 * 1024;
const FIELD_LIMIT: usize = 32;
// Base64 of the largest DNS message plus the bounded URL path/authority.
// The temporary URI and parsed request URI are each bounded by this limit.
const REQUEST_URI_LIMIT: usize = 128 * 1024;

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}
fn transport_error(error: io::Error) -> io::Error {
    io::Error::new(error.kind(), "DNS HTTPS transport failed")
}

fn request_capacity(endpoint: &DohEndpoint, wire: &[u8]) -> io::Result<usize> {
    if wire.is_empty() || wire.len() > MAX_DNS_MESSAGE_BYTES {
        return Err(invalid("DNS HTTPS request exceeds its bounds"));
    }
    endpoint
        .authority
        .len()
        .checked_add(endpoint.path.len())
        .and_then(|length| length.checked_add(13 + wire.len().div_ceil(3) * 4))
        .filter(|&length| length <= REQUEST_URI_LIMIT)
        .ok_or_else(|| invalid("DNS HTTPS request URI exceeds its bound"))
}

pub(crate) async fn exchange(
    endpoint: &DohEndpoint,
    wire: &[u8],
    address: SocketAddr,
    tls: &TlsClient,
    dialer: Option<&dyn DnsDialer>,
) -> io::Result<Vec<u8>> {
    request_capacity(endpoint, wire)?;
    let stream: Box<dyn DnsStream> = match dialer {
        Some(dialer) => dialer
            .connect_tcp_target(DnsDialTarget {
                address,
                host: endpoint.ip.is_none().then_some(endpoint.host.as_str()),
            })
            .await
            .map_err(transport_error)?,
        None => Box::new(TcpStream::connect(address).await.map_err(transport_error)?),
    };
    exchange_on_stream(endpoint, wire, stream, tls).await
}

/// The caller owns hostname routing and lazy bootstrap before supplying IO.
/// This operation owns TLS and the complete HTTP driver until completion/drop.
pub(crate) async fn exchange_on_stream(
    endpoint: &DohEndpoint,
    wire: &[u8],
    stream: Box<dyn DnsStream>,
    tls: &TlsClient,
) -> io::Result<Vec<u8>> {
    let mut uri = String::with_capacity(request_capacity(endpoint, wire)?);
    uri.push_str("https://");
    uri.push_str(&endpoint.authority);
    uri.push_str(&endpoint.path);
    uri.push_str("?dns=");
    URL_SAFE_NO_PAD.encode_string(wire, &mut uri);
    let uri: hyper::http::Uri = uri
        .try_into()
        .map_err(|_| invalid("invalid DNS HTTPS request URI"))?;
    let stream = tls
        .connect_http_stream(stream, &endpoint.host)
        .await
        .map_err(transport_error)?;
    match stream.get_ref().1.alpn_protocol() {
        Some(b"h2") => exchange_h2(stream, uri).await,
        None | Some(b"http/1.1") => exchange_h1(stream, uri, &endpoint.authority).await,
        _ => Err(invalid("DNS HTTPS negotiated an unsupported protocol")),
    }
}

fn check_headers(headers: &HeaderMap, fields: &mut usize, bytes: &mut usize) -> io::Result<()> {
    for (name, value) in headers {
        *fields = fields
            .checked_add(1)
            .ok_or_else(|| invalid("DNS HTTPS headers exceed their bounds"))?;
        *bytes = bytes
            .checked_add(name.as_str().len() + value.len() + 4)
            .ok_or_else(|| invalid("DNS HTTPS headers exceed their bounds"))?;
        if *fields > FIELD_LIMIT || *bytes > HEADER_LIMIT {
            return Err(invalid("DNS HTTPS headers exceed their bounds"));
        }
    }
    Ok(())
}

fn content_length(headers: &HeaderMap) -> io::Result<Option<usize>> {
    let mut lengths = headers.get_all(CONTENT_LENGTH).iter();
    let Some(value) = lengths.next() else {
        return Ok(None);
    };
    if lengths.next().is_some() {
        return Err(invalid("invalid DNS HTTPS content length"));
    }
    let length = value
        .to_str()
        .ok()
        .filter(|value| !value.is_empty() && value.bytes().all(|byte| byte.is_ascii_digit()))
        .and_then(|value| value.parse::<usize>().ok())
        .filter(|&length| length <= MAX_DNS_MESSAGE_BYTES)
        .ok_or_else(|| invalid("DNS HTTPS content length exceeds its bound"))?;
    Ok(Some(length))
}

fn append(bytes: &mut Vec<u8>, data: &[u8]) -> io::Result<()> {
    let next = bytes
        .len()
        .checked_add(data.len())
        .filter(|&length| length <= MAX_DNS_MESSAGE_BYTES)
        .ok_or_else(|| invalid("DNS HTTPS response exceeds its byte limit"))?;
    if next > bytes.capacity() {
        let capacity = bytes
            .capacity()
            .saturating_mul(2)
            .max(4096)
            .max(next)
            .min(MAX_DNS_MESSAGE_BYTES);
        bytes
            .try_reserve_exact(capacity - bytes.len())
            .map_err(|_| invalid("cannot allocate DNS HTTPS response"))?;
    }
    bytes.extend_from_slice(data);
    Ok(())
}

fn finish(bytes: Vec<u8>, expected: Option<usize>) -> io::Result<Vec<u8>> {
    if expected.is_some_and(|length| length != bytes.len()) {
        return Err(invalid("DNS HTTPS body length differs from its header"));
    }
    Ok(bytes)
}

async fn exchange_h1<S>(stream: S, uri: hyper::http::Uri, authority: &str) -> io::Result<Vec<u8>>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let mut builder = hyper::client::conn::http1::Builder::new();
    builder
        .max_buf_size(HEADER_LIMIT)
        .max_header_size(HEADER_LIMIT)
        .max_headers(FIELD_LIMIT);
    let (mut sender, connection) = builder
        .handshake(TokioIo::new(stream))
        .await
        .map_err(|_| invalid("invalid DNS HTTPS HTTP/1 connection"))?;
    let request = Request::builder()
        .method("GET")
        .uri(
            uri.path_and_query()
                .ok_or_else(|| invalid("invalid DNS HTTPS path"))?
                .as_str(),
        )
        .header(HOST, authority)
        .header(ACCEPT, "application/dns-message")
        .body(Empty::<Bytes>::new())
        .map_err(|_| invalid("invalid DNS HTTPS request"))?;
    tokio::pin!(connection);
    let operation = async {
        let response = sender
            .send_request(request)
            .await
            .map_err(|_| invalid("invalid DNS HTTPS response"))?;
        let (parts, mut body) = response.into_parts();
        if parts.status != StatusCode::OK {
            return Err(invalid("DNS HTTPS response status was not successful"));
        }
        let (mut fields, mut head_bytes) = (0, 0);
        check_headers(&parts.headers, &mut fields, &mut head_bytes)?;
        let expected = content_length(&parts.headers)?;
        let mut bytes = Vec::new();
        while let Some(frame) = body.frame().await {
            let frame = frame.map_err(|_| invalid("incomplete DNS HTTPS body"))?;
            if let Some(data) = frame.data_ref() {
                append(&mut bytes, data)?;
            }
            if let Some(trailers) = frame.trailers_ref() {
                check_headers(trailers, &mut fields, &mut head_bytes)?;
            }
        }
        finish(bytes, expected)
    };
    tokio::pin!(operation);
    // Poll the application first after the driver completes: EOF and the final
    // body frame may become ready together on a server that closes promptly.
    let mut driver_done = false;
    poll_fn(|cx| {
        if let Poll::Ready(result) = operation.as_mut().poll(cx) {
            return Poll::Ready(result);
        }
        if !driver_done && connection.as_mut().poll(cx).is_ready() {
            driver_done = true;
        }
        if let Poll::Ready(result) = operation.as_mut().poll(cx) {
            return Poll::Ready(result);
        }
        if driver_done {
            return Poll::Ready(Err(invalid(
                "DNS HTTPS connection ended before its response",
            )));
        }
        Poll::Pending
    })
    .await
}

async fn exchange_h2<S>(stream: S, uri: hyper::http::Uri) -> io::Result<Vec<u8>>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let mut builder = h2::client::Builder::new();
    builder
        .enable_push(false)
        .max_header_list_size(HEADER_LIMIT as u32)
        .header_table_size(4096)
        .max_frame_size(16 * 1024)
        .initial_window_size(MAX_DNS_MESSAGE_BYTES as u32)
        .initial_connection_window_size(MAX_DNS_MESSAGE_BYTES as u32)
        .max_send_buffer_size(16 * 1024)
        .max_concurrent_streams(1)
        .max_concurrent_reset_streams(1)
        .max_pending_accept_reset_streams(1)
        .max_local_error_reset_streams(Some(1));
    let (sender, connection) = builder
        .handshake::<_, Bytes>(stream)
        .await
        .map_err(|_| invalid("invalid DNS HTTPS HTTP/2 connection"))?;
    let request = Request::builder()
        .method("GET")
        .uri(uri)
        .version(hyper::http::Version::HTTP_2)
        .header(ACCEPT, "application/dns-message")
        .body(())
        .map_err(|_| invalid("invalid DNS HTTPS request"))?;
    tokio::pin!(connection);
    let operation = async {
        let mut sender = sender
            .ready()
            .await
            .map_err(|_| invalid("DNS HTTPS HTTP/2 connection is not ready"))?;
        let (response, _sent) = sender
            .send_request(request, true)
            .map_err(|_| invalid("cannot send DNS HTTPS request"))?;
        let response = response
            .await
            .map_err(|_| invalid("invalid DNS HTTPS response"))?;
        let (parts, mut body) = response.into_parts();
        if parts.status != StatusCode::OK {
            return Err(invalid("DNS HTTPS response status was not successful"));
        }
        let (mut fields, mut head_bytes) = (0, 0);
        check_headers(&parts.headers, &mut fields, &mut head_bytes)?;
        let expected = content_length(&parts.headers)?;
        let mut bytes = Vec::new();
        while let Some(data) = body.data().await {
            let data = data.map_err(|_| invalid("incomplete DNS HTTPS body"))?;
            append(&mut bytes, &data)?;
            body.flow_control()
                .release_capacity(data.len())
                .map_err(|_| invalid("invalid DNS HTTPS flow control"))?;
        }
        if let Some(trailers) = body
            .trailers()
            .await
            .map_err(|_| invalid("invalid DNS HTTPS trailers"))?
        {
            check_headers(&trailers, &mut fields, &mut head_bytes)?;
        }
        finish(bytes, expected)
    };
    tokio::pin!(operation);
    let mut driver_done = false;
    poll_fn(|cx| {
        if let Poll::Ready(result) = operation.as_mut().poll(cx) {
            return Poll::Ready(result);
        }
        if !driver_done && connection.as_mut().poll(cx).is_ready() {
            driver_done = true;
        }
        if let Poll::Ready(result) = operation.as_mut().poll(cx) {
            return Poll::Ready(result);
        }
        if driver_done {
            return Poll::Ready(Err(invalid(
                "DNS HTTPS connection ended before its response",
            )));
        }
        Poll::Pending
    })
    .await
}

#[cfg(test)]
#[path = "doh_tests.rs"]
mod tests;
