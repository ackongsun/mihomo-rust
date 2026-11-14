//! A session owns its verified HTTPS stream and HTTP driver without child tasks.
use std::error::Error;
use std::fmt;
use std::future::{poll_fn, Future};
use std::io;
#[cfg(test)]
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use http_body_util::{BodyExt, Empty};
use hyper::body::Bytes;
use hyper::http::header::{ACCEPT, CONTENT_LENGTH, HOST};
use hyper::http::{HeaderMap, Request, StatusCode};
use hyper_util::rt::TokioIo;
#[cfg(test)]
use tokio::net::TcpStream;

use crate::dns_endpoint::DohEndpoint;
#[cfg(test)]
use crate::dns_exchange::{DnsDialTarget, DnsDialer};
use crate::dns_exchange::{DnsStream, MAX_DNS_MESSAGE_BYTES};
use crate::TlsClient;

#[path = "doh_io.rs"]
mod io_budget;
use io_budget::{Budget, Io};

const HEADER_LIMIT: usize = 8 * 1024;
const FIELD_LIMIT: usize = 32;
const REQUEST_URI_LIMIT: usize = 128 * 1024;

type Driver = Pin<Box<dyn Future<Output = io::Result<()>> + Send>>;
type HttpBody = Empty<Bytes>;

enum Sender {
    H1(hyper::client::conn::http1::SendRequest<HttpBody>),
    H2(h2::client::SendRequest<Bytes>),
}

/// No remote text/source is retained in retry metadata or diagnostics.
#[derive(Clone, Copy, Debug)]
struct Failure {
    message: &'static str,
    stale: bool,
}
impl fmt::Display for Failure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.message)
    }
}
impl Error for Failure {}
fn invalid(message: &'static str) -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        Failure {
            message,
            stale: false,
        },
    )
}
fn stale() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        Failure {
            message: "DNS HTTPS transport ended",
            stale: true,
        },
    )
}
pub(crate) fn stale_transport(error: &io::Error) -> bool {
    error
        .get_ref()
        .and_then(|source| source.downcast_ref::<Failure>())
        .is_some_and(|failure| failure.stale)
}
fn transport_error(error: io::Error) -> io::Error {
    io::Error::new(
        error.kind(),
        Failure {
            message: "DNS HTTPS transport failed",
            stale: false,
        },
    )
}
fn retryable_kind(kind: io::ErrorKind) -> bool {
    matches!(
        kind,
        io::ErrorKind::UnexpectedEof
            | io::ErrorKind::ConnectionReset
            | io::ErrorKind::BrokenPipe
            | io::ErrorKind::ConnectionAborted
            | io::ErrorKind::NotConnected
    )
}
fn io_cause(mut source: &(dyn Error + 'static)) -> Option<io::ErrorKind> {
    loop {
        if let Some(error) = source.downcast_ref::<io::Error>() {
            return retryable_kind(error.kind()).then_some(error.kind());
        }
        if let Some(error) = source.downcast_ref::<h2::Error>() {
            // Remote RST/GOAWAY are protocol events, not stale socket recovery.
            if error.is_reset() || error.is_go_away() {
                return None;
            }
            if let Some(error) = error.get_io() {
                return retryable_kind(error.kind()).then_some(error.kind());
            }
        }
        source = source.source()?;
    }
}
fn h1_error(error: hyper::Error) -> io::Error {
    if !error.is_parse()
        && !error.is_user()
        && !error.is_canceled()
        && (io_cause(&error).is_some() || error.is_incomplete_message() || error.is_closed())
    {
        return stale();
    }
    invalid("invalid DNS HTTPS HTTP/1 response")
}
fn h2_error(error: h2::Error) -> io::Error {
    if io_cause(&error).is_some() {
        stale()
    } else {
        invalid("invalid DNS HTTPS HTTP/2 response")
    }
}
fn copy_error(error: &io::Error) -> io::Error {
    match error
        .get_ref()
        .and_then(|source| source.downcast_ref::<Failure>())
    {
        Some(failure) => io::Error::new(error.kind(), *failure),
        None => invalid("DNS HTTPS connection ended"),
    }
}

pub(crate) struct Session {
    sender: Sender,
    driver: Option<Driver>,
    ended: Option<io::Error>,
    budget: Arc<Budget>,
    reusable: bool,
    used: bool,
}
impl Session {
    pub(crate) async fn connect(
        stream: Box<dyn DnsStream>,
        tls: &TlsClient,
        host: &str,
    ) -> io::Result<Self> {
        let budget = Arc::new(Budget::default());
        // The raw layer bounds TLS ticket/control traffic as well as HTTP data.
        // Limits remain disabled until an explicit HTTP driver poll.
        let stream = tls
            .connect_http_stream(Io::raw(stream, budget.clone()), host)
            .await
            .map_err(transport_error)?;
        let h2 = match stream.get_ref().1.alpn_protocol() {
            Some(b"h2") => true,
            None | Some(b"http/1.1") => false,
            _ => return Err(invalid("DNS HTTPS negotiated an unsupported protocol")),
        };
        let stream = Io::plaintext(stream, budget.clone());
        let (sender, driver): (Sender, Driver) = if h2 {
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
                .map_err(h2_error)?;
            (
                Sender::H2(sender),
                Box::pin(async move { connection.await.map_err(h2_error) }),
            )
        } else {
            let mut builder = hyper::client::conn::http1::Builder::new();
            builder
                .max_buf_size(HEADER_LIMIT)
                .max_header_size(HEADER_LIMIT)
                .max_headers(FIELD_LIMIT);
            let (sender, connection) = builder
                .handshake(TokioIo::new(stream))
                .await
                .map_err(h1_error)?;
            (
                Sender::H1(sender),
                Box::pin(async move { connection.await.map_err(h1_error) }),
            )
        };
        Ok(Self {
            sender,
            driver: Some(driver),
            ended: None,
            budget,
            reusable: false,
            used: false,
        })
    }
    pub(crate) fn read_bytes(&self) -> u64 {
        self.budget.read_bytes()
    }
    pub(crate) fn reusable(&self) -> bool {
        self.reusable && self.driver.is_some()
    }

    pub(crate) fn poll_idle(&mut self, cx: &mut Context<'_>) -> Poll<()> {
        if !self.reusable() {
            return Poll::Ready(());
        }
        // Both driver polls share one budget while the pool holds its short lock.
        self.budget.begin_poll();
        drive(&mut self.driver, &mut self.ended, cx);
        let closed = sender_closed(&mut self.sender, cx);
        drive(&mut self.driver, &mut self.ended, cx);
        if closed || self.driver.is_none() || sender_closed(&mut self.sender, cx) {
            self.reusable = false;
            Poll::Ready(())
        } else {
            Poll::Pending
        }
    }

    pub(crate) async fn exchange(
        &mut self,
        endpoint: &DohEndpoint,
        wire: &[u8],
    ) -> io::Result<Vec<u8>> {
        if self.used && !self.reusable() {
            return Err(invalid("DNS HTTPS session is not reusable"));
        }
        self.used = true;
        // Cancellation cannot return this session to the pool.
        self.reusable = false;
        let uri = request_uri(endpoint, wire)?;
        let before = self.read_bytes();
        let result = {
            let operation: Pin<Box<dyn Future<Output = io::Result<Vec<u8>>> + Send + '_>> =
                match &mut self.sender {
                    Sender::H1(sender) => Box::pin(request_h1(sender, uri, &endpoint.authority)),
                    Sender::H2(sender) => Box::pin(request_h2(sender, uri)),
                };
            tokio::pin!(operation);
            poll_fn(|cx| {
                self.budget.begin_poll();
                // Body completion can coincide with driver EOF. Never discard a
                // complete response merely because the peer also closed.
                if let Poll::Ready(result) = operation.as_mut().poll(cx) {
                    drive(&mut self.driver, &mut self.ended, cx);
                    return Poll::Ready(result);
                }
                drive(&mut self.driver, &mut self.ended, cx);
                if let Poll::Ready(result) = operation.as_mut().poll(cx) {
                    return Poll::Ready(result);
                }
                if self.driver.is_none() {
                    return Poll::Ready(Err(self.ended.as_ref().map_or_else(
                        || invalid("DNS HTTPS connection ended before its response"),
                        copy_error,
                    )));
                }
                Poll::Pending
            })
            .await
        };
        match result {
            Ok(body) => {
                self.reusable = self.driver.is_some();
                poll_fn(|cx| {
                    let _ = self.poll_idle(cx);
                    Poll::Ready(())
                })
                .await;
                Ok(body)
            }
            Err(error) if stale_transport(&error) && self.read_bytes() != before => {
                Err(invalid("DNS HTTPS response was incomplete"))
            }
            Err(error) => Err(error),
        }
    }
}
fn drive(driver: &mut Option<Driver>, ended: &mut Option<io::Error>, cx: &mut Context<'_>) {
    let Some(connection) = driver.as_mut() else {
        return;
    };
    if let Poll::Ready(result) = connection.as_mut().poll(cx) {
        *ended = Some(
            result
                .err()
                .unwrap_or_else(|| invalid("DNS HTTPS connection ended")),
        );
        // Completed futures must never be polled a second time.
        driver.take();
    }
}
fn sender_closed(sender: &mut Sender, cx: &mut Context<'_>) -> bool {
    match sender {
        Sender::H1(sender) => sender.is_closed(),
        Sender::H2(sender) => matches!(sender.poll_ready(cx), Poll::Ready(Err(_))),
    }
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

#[cfg(test)]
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

/// One-shot callers use the same owned driver without retaining an idle session.
pub(crate) async fn exchange_on_stream(
    endpoint: &DohEndpoint,
    wire: &[u8],
    stream: Box<dyn DnsStream>,
    tls: &TlsClient,
) -> io::Result<Vec<u8>> {
    request_capacity(endpoint, wire)?;
    Session::connect(stream, tls, &endpoint.host)
        .await?
        .exchange(endpoint, wire)
        .await
}
fn request_uri(endpoint: &DohEndpoint, wire: &[u8]) -> io::Result<hyper::http::Uri> {
    let mut uri = String::with_capacity(request_capacity(endpoint, wire)?);
    uri.push_str("https://");
    uri.push_str(&endpoint.authority);
    uri.push_str(&endpoint.path);
    uri.push_str("?dns=");
    URL_SAFE_NO_PAD.encode_string(wire, &mut uri);
    uri.try_into()
        .map_err(|_| invalid("invalid DNS HTTPS request URI"))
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

async fn request_h1(
    sender: &mut hyper::client::conn::http1::SendRequest<HttpBody>,
    uri: hyper::http::Uri,
    authority: &str,
) -> io::Result<Vec<u8>> {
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
    sender.ready().await.map_err(h1_error)?;
    let response = sender.send_request(request).await.map_err(h1_error)?;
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
}
async fn request_h2(
    sender: &mut h2::client::SendRequest<Bytes>,
    uri: hyper::http::Uri,
) -> io::Result<Vec<u8>> {
    let request = Request::builder()
        .method("GET")
        .uri(uri)
        .version(hyper::http::Version::HTTP_2)
        .header(ACCEPT, "application/dns-message")
        .body(())
        .map_err(|_| invalid("invalid DNS HTTPS request"))?;
    let mut sender = sender.clone().ready().await.map_err(h2_error)?;
    let (response, _sent) = sender.send_request(request, true).map_err(h2_error)?;
    let response = response.await.map_err(h2_error)?;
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
}

#[cfg(test)]
#[path = "doh_tests.rs"]
mod tests;
