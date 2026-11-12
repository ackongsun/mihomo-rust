//! HTTP/1 forwarding with Hyper-owned framing and bounded streaming bodies.
//!
//! One connection owner supervises all upstream drivers. Requests never buffer
//! entire bodies, and ordinary exchanges use a fresh upstream connection so
//! no unbounded pool or background executor is introduced.

use std::convert::Infallible;
use std::future::Future;
use std::io;
use std::net::IpAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use http_body_util::{combinators::UnsyncBoxBody, BodyExt, Empty};
use hyper::body::{Bytes, Incoming};
use hyper::header::{HeaderMap, HeaderName, HeaderValue, CONNECTION, HOST, UPGRADE};
use hyper::service::service_fn;
use hyper::upgrade::OnUpgrade;
use hyper::{Method, Request, Response, StatusCode, Uri, Version};
use hyper_util::rt::{TokioIo, TokioTimer};
use mihomo_auth::Authenticator;
use mihomo_common::{Destination, FlowMetadata, Network};
use mihomo_core::RuntimeSnapshot;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpStream;
use tokio::sync::{mpsc, oneshot, Semaphore};
use tokio::task::{AbortHandle, JoinSet};

use crate::http_compat_io::{HttpCompatIo, INTERNAL_FIELDS, INTERNAL_HEAD_BYTES};

const HEADER_LIMIT: usize = 8192;
const HEADER_COUNT: usize = 64;
const SETUP_TIMEOUT: Duration = Duration::from_secs(10);
const HEADER_TIMEOUT: Duration = Duration::from_secs(15);
type BoxError = Box<dyn std::error::Error + Send + Sync>;
type Body = UnsyncBoxBody<Bytes, BoxError>;
type Driver = Pin<Box<dyn Future<Output = ()> + Send>>;

enum Command {
    Drive(Driver, oneshot::Sender<AbortHandle>),
    Upgrade(Upgrade),
}

enum Upgrade {
    Forward {
        downstream: OnUpgrade,
        upstream: OnUpgrade,
    },
    Connect {
        downstream: OnUpgrade,
        flow: FlowMetadata,
    },
}

#[derive(Clone)]
struct ForwardState {
    source: std::net::SocketAddr,
    inbound_port: u16,
    snapshot: Arc<RuntimeSnapshot>,
    auth: Arc<Authenticator>,
    trusted: Arc<AtomicBool>,
    commands: mpsc::Sender<Command>,
    budget: Arc<Semaphore>,
}

struct PrefixedStream {
    socket: TcpStream,
    prefix: Vec<u8>,
    offset: usize,
}

impl AsyncRead for PrefixedStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        out: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.offset < this.prefix.len() && out.remaining() != 0 {
            let count = out.remaining().min(this.prefix.len() - this.offset);
            out.put_slice(&this.prefix[this.offset..this.offset + count]);
            this.offset += count;
            if this.offset == this.prefix.len() {
                this.prefix = Vec::new();
                this.offset = 0;
            }
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut this.socket).poll_read(cx, out)
    }
}

impl AsyncWrite for PrefixedStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().socket).poll_write(cx, bytes)
    }
    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().socket).poll_flush(cx)
    }
    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().socket).poll_shutdown(cx)
    }
}

/// Take ownership of an HTTP connection and any bytes already read by mixed
/// classification. Initial CONNECT requests keep their existing runtime path;
/// a CONNECT following a persistent forward exchange is also supported here.
pub(crate) async fn serve(
    socket: TcpStream,
    prefix: Vec<u8>,
    snapshot: Arc<RuntimeSnapshot>,
    auth: Arc<Authenticator>,
) -> io::Result<()> {
    let source = socket.peer_addr()?;
    let inbound_port = socket.local_addr()?.port();
    let trusted = Arc::new(AtomicBool::new(auth.allow_anonymous()));
    let (commands, mut received) = mpsc::channel(1);
    let state = ForwardState {
        source,
        inbound_port,
        snapshot: snapshot.clone(),
        auth,
        trusted,
        commands,
        budget: Arc::new(Semaphore::new(1)),
    };
    let service = service_fn(move |request| {
        let state = state.clone();
        async move { Ok::<_, Infallible>(forward(request, state).await) }
    });
    let io = TokioIo::new(HttpCompatIo::new(PrefixedStream {
        socket,
        prefix,
        offset: 0,
    }));
    let mut builder = hyper::server::conn::http1::Builder::new();
    builder
        .max_buf_size(INTERNAL_HEAD_BYTES)
        .max_header_size(INTERNAL_HEAD_BYTES)
        .max_headers(INTERNAL_FIELDS)
        // Ordinary HTTP EOF means the requesting client disconnected; do not
        // retain an upstream response wait forever. CONNECT/101 take over raw
        // streams before their independent Tokio half-close relay begins.
        .half_close(false)
        .auto_date_header(false)
        .timer(TokioTimer::new())
        .header_read_timeout(HEADER_TIMEOUT);
    let connection = builder.serve_connection(io, service).with_upgrades();
    tokio::pin!(connection);
    let mut drivers = JoinSet::new();
    let mut upgrade = None;
    let result = loop {
        tokio::select! {
            result = &mut connection => break result.map_err(io::Error::other),
            command = received.recv() => {
                if let Some(command) = command { supervise(command, &mut drivers, &mut upgrade); }
            }
            _ = drivers.join_next(), if !drivers.is_empty() => {}
        }
    };
    // A service may queue its upgrade and finish the server connection in the
    // same poll. Drain that final command before taking over the raw streams.
    while let Ok(command) = received.try_recv() {
        supervise(command, &mut drivers, &mut upgrade);
    }
    let result = match (result, upgrade) {
        (Ok(()), Some(upgrade)) => relay_upgrade(upgrade, &snapshot).await,
        (result, _) => result,
    };
    drivers.shutdown().await;
    result
}

fn supervise(command: Command, drivers: &mut JoinSet<()>, upgrade: &mut Option<Upgrade>) {
    match command {
        Command::Drive(driver, ready) => {
            while drivers.try_join_next().is_some() {}
            let handle = drivers.spawn(driver);
            let _ = ready.send(handle);
        }
        Command::Upgrade(plan) => *upgrade = Some(plan),
    }
}

async fn relay_upgrade(upgrade: Upgrade, snapshot: &RuntimeSnapshot) -> io::Result<()> {
    match upgrade {
        Upgrade::Forward {
            downstream,
            upstream,
        } => {
            let (downstream, upstream) = tokio::time::timeout(SETUP_TIMEOUT, async {
                Ok::<_, io::Error>((
                    downstream.await.map_err(io::Error::other)?,
                    upstream.await.map_err(io::Error::other)?,
                ))
            })
            .await??;
            mihomo_transport::relay_bidirectional(TokioIo::new(downstream), TokioIo::new(upstream))
                .await?;
        }
        Upgrade::Connect { downstream, flow } => {
            let downstream = tokio::time::timeout(SETUP_TIMEOUT, downstream)
                .await?
                .map_err(io::Error::other)?;
            // As in the initial CONNECT path, 200 precedes route establishment.
            let upstream = match snapshot
                .connect_tcp_with_deadline(&flow, tokio::time::Instant::now() + SETUP_TIMEOUT)
                .await
            {
                Ok(upstream) => upstream,
                Err(error) if mihomo_core::is_reject_drop(&error) => {
                    // Retain only the socket during Go's delayed reject-drop;
                    // parser pre-read buffers must not occupy the entire wait.
                    let parts = downstream
                        .downcast::<TokioIo<HttpCompatIo<PrefixedStream>>>()
                        .map_err(|_| io::Error::other("unexpected HTTP upgrade transport"))?;
                    let PrefixedStream { socket, prefix, .. } = parts.io.into_inner().into_inner();
                    drop(prefix);
                    drop(parts.read_buf);
                    tokio::time::sleep(Duration::from_secs(60)).await;
                    drop(socket);
                    return Ok(());
                }
                Err(error) => return Err(error),
            };
            mihomo_transport::relay_bidirectional(TokioIo::new(downstream), upstream).await?;
        }
    }
    Ok(())
}

fn empty_body() -> Body {
    Empty::<Bytes>::new()
        .map_err(|never| -> BoxError { match never {} })
        .boxed_unsync()
}

fn error_response(status: StatusCode, version: Version) -> Response<Body> {
    let mut response = Response::new(empty_body());
    *response.status_mut() = status;
    *response.version_mut() = version;
    response
        .headers_mut()
        .insert(CONNECTION, HeaderValue::from_static("close"));
    if status == StatusCode::PROXY_AUTHENTICATION_REQUIRED {
        response
            .headers_mut()
            .insert("proxy-authenticate", HeaderValue::from_static("Basic"));
    }
    response
}

fn authenticate(
    request: &Request<Incoming>,
    auth: &Authenticator,
    trusted: &AtomicBool,
) -> Result<(), StatusCode> {
    if trusted.load(Ordering::Relaxed) {
        return Ok(());
    }
    let value = request
        .headers()
        .get("proxy-authorization")
        .and_then(|value| value.to_str().ok())
        .unwrap_or("");
    if value.len() <= 6
        || !value
            .get(..6)
            .is_some_and(|prefix| prefix.eq_ignore_ascii_case("Basic "))
    {
        return Err(StatusCode::PROXY_AUTHENTICATION_REQUIRED);
    }
    if !auth.authenticate_http_basic(value) {
        return Err(StatusCode::FORBIDDEN);
    }
    trusted.store(true, Ordering::Relaxed);
    Ok(())
}

fn authority(text: &str, require_port: bool) -> Option<(Destination, u16, String)> {
    if text.contains('@') || text.len() > 512 {
        return None;
    }
    let parsed = text.parse::<hyper::http::uri::Authority>().ok()?;
    let host = parsed.host().trim_start_matches('[').trim_end_matches(']');
    if !mihomo_protocol::valid_endpoint_host(host) {
        return None;
    }
    let port_text = if text.starts_with('[') {
        let rest = &text[text.find(']')? + 1..];
        if rest.is_empty() {
            None
        } else {
            Some(rest.strip_prefix(':')?)
        }
    } else {
        if text.bytes().filter(|byte| *byte == b':').count() > 1 {
            return None;
        }
        text.rsplit_once(':').map(|(_, port)| port)
    };
    let port = match port_text {
        Some(text) => match text.parse::<u16>().ok()? {
            0 => return None,
            port => port,
        },
        None if require_port => return None,
        None => 80,
    };
    let destination = host
        .parse::<IpAddr>()
        .map(Destination::Ip)
        .unwrap_or_else(|_| Destination::Domain(host.to_string()));
    let wire_host = if host.contains(':') {
        format!("[{host}]")
    } else {
        host.to_string()
    };
    let wire_host = if port == 80 {
        wire_host
    } else {
        format!("{wire_host}:{port}")
    };
    Some((destination, port, wire_host))
}

fn forbidden_trailer(name: &str) -> bool {
    matches!(
        name,
        "content-length"
            | "transfer-encoding"
            | "host"
            | "trailer"
            | "connection"
            | "keep-alive"
            | "upgrade"
            | "te"
            | "proxy-authorization"
            | "proxy-authenticate"
            | "proxy-connection"
    )
}

fn strip_headers(headers: &mut HeaderMap) -> Vec<HeaderName> {
    let named: Vec<HeaderName> = headers
        .get_all(CONNECTION)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(','))
        .filter_map(|value| value.trim().parse().ok())
        .collect();
    let trailers: Vec<String> = headers
        .get_all("trailer")
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(','))
        .filter_map(|name| name.trim().parse::<HeaderName>().ok())
        .filter(|name| !forbidden_trailer(name.as_str()) && !named.contains(name))
        .map(|name| name.to_string())
        .collect();
    for name in &named {
        headers.remove(name);
    }
    for name in [
        "proxy-connection",
        "proxy-authenticate",
        "proxy-authorization",
        "connection",
        "keep-alive",
        "te",
        "trailer",
        "trailers",
        "transfer-encoding",
        "upgrade",
    ] {
        headers.remove(name);
    }
    if !trailers.is_empty() {
        if let Ok(value) = HeaderValue::from_str(&trailers.join(", ")) {
            headers.insert("trailer", value);
        }
    }
    named
}

fn streaming_body(body: Incoming, named: Vec<HeaderName>) -> Body {
    body.map_frame(move |mut frame| {
        if let Some(trailers) = frame.trailers_mut() {
            let remove: Vec<_> = trailers
                .keys()
                .filter(|name| forbidden_trailer(name.as_str()) || named.contains(name))
                .cloned()
                .collect();
            for name in remove {
                trailers.remove(name);
            }
        }
        frame
    })
    .map_err(|error| -> BoxError { Box::new(error) })
    .boxed_unsync()
}

fn upgrade_protocol(headers: &HeaderMap) -> Option<String> {
    let upgrade = headers
        .get_all(CONNECTION)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .any(|value| {
            value
                .split(',')
                .any(|token| token.trim().eq_ignore_ascii_case("upgrade"))
        });
    if !upgrade {
        return None;
    }
    let protocol = headers.get(UPGRADE)?.to_str().ok()?.trim();
    if protocol.is_empty()
        || protocol.len() > 128
        || !protocol
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~/".contains(&byte))
    {
        return None;
    }
    Some(protocol.to_string())
}

async fn forward(mut request: Request<Incoming>, state: ForwardState) -> Response<Body> {
    let ForwardState {
        source,
        inbound_port,
        snapshot,
        auth,
        trusted,
        commands,
        budget,
    } = state;
    let version = request.version();
    if let Err(status) = authenticate(&request, &auth, &trusted) {
        return error_response(status, version);
    }
    if request.method() == Method::CONNECT {
        let Some((destination, port, _)) = request
            .uri()
            .authority()
            .and_then(|value| authority(value.as_str(), true))
        else {
            return error_response(StatusCode::BAD_REQUEST, version);
        };
        let flow = FlowMetadata::new(Network::Tcp, destination, port)
            .with_source_addr(source)
            .with_inbound_port(inbound_port);
        let downstream = hyper::upgrade::on(&mut request);
        if commands
            .send(Command::Upgrade(Upgrade::Connect { downstream, flow }))
            .await
            .is_err()
        {
            return error_response(StatusCode::BAD_GATEWAY, version);
        }
        let mut response = Response::new(empty_body());
        *response.version_mut() = request.version();
        response
            .extensions_mut()
            .insert(hyper::ext::ReasonPhrase::from_static(
                b"Connection established",
            ));
        return response;
    }
    let Some(uri_authority) = request.uri().authority() else {
        return error_response(StatusCode::BAD_REQUEST, version);
    };
    if !request
        .uri()
        .scheme_str()
        .is_some_and(|scheme| scheme.eq_ignore_ascii_case("http"))
        || uri_authority.as_str().contains('@')
    {
        return error_response(StatusCode::BAD_REQUEST, version);
    }
    let host = match request.headers().get(HOST) {
        None => uri_authority.as_str(),
        Some(host) => match host.to_str() {
            Ok(host) => host,
            Err(_) => return error_response(StatusCode::BAD_REQUEST, version),
        },
    };
    let Some((destination, port, host)) = authority(host, false) else {
        return error_response(StatusCode::BAD_REQUEST, version);
    };
    let flow = FlowMetadata::new(Network::Tcp, destination, port)
        .with_source_addr(source)
        .with_inbound_port(inbound_port);
    let keep_alive = request
        .headers()
        .get("proxy-connection")
        .and_then(|value| value.to_str().ok())
        .is_some_and(|value| value.trim().eq_ignore_ascii_case("keep-alive"));
    let upgrade = upgrade_protocol(request.headers());
    let downstream_upgrade = upgrade.as_ref().map(|_| hyper::upgrade::on(&mut request));
    let origin = request
        .uri()
        .path_and_query()
        .map_or("/", |value| value.as_str());
    let Ok(origin) = origin.parse::<Uri>() else {
        return error_response(StatusCode::BAD_REQUEST, version);
    };
    *request.uri_mut() = origin;
    let named = strip_headers(request.headers_mut());
    let Ok(host) = HeaderValue::from_str(&host) else {
        return error_response(StatusCode::BAD_REQUEST, version);
    };
    request.headers_mut().insert(HOST, host);
    if let Some(protocol) = &upgrade {
        request
            .headers_mut()
            .insert(CONNECTION, HeaderValue::from_static("Upgrade"));
        request.headers_mut().insert(
            UPGRADE,
            HeaderValue::from_str(protocol).expect("validated upgrade token"),
        );
    } else {
        request
            .headers_mut()
            .insert(CONNECTION, HeaderValue::from_static("close"));
    }
    let request = request.map(|body| streaming_body(body, named));
    let deadline = tokio::time::Instant::now() + SETUP_TIMEOUT;
    let permit = match tokio::time::timeout_at(deadline, budget.acquire_owned()).await {
        Ok(Ok(permit)) => permit,
        _ => return error_response(StatusCode::BAD_GATEWAY, version),
    };
    // Let the core own its deadline so a cancelled outer timeout cannot hide
    // the actual outbound failure from automatic-group health feedback.
    let upstream = match snapshot.connect_tcp_with_deadline(&flow, deadline).await {
        Ok(upstream) => upstream,
        Err(error) if mihomo_core::is_reject_drop(&error) => {
            tokio::time::sleep(Duration::from_secs(60)).await;
            return error_response(StatusCode::BAD_GATEWAY, version);
        }
        Err(_) => return error_response(StatusCode::BAD_GATEWAY, version),
    };
    let setup = async {
        let mut builder = hyper::client::conn::http1::Builder::new();
        builder.max_buf_size(HEADER_LIMIT).max_headers(HEADER_COUNT);
        let (sender, connection) = builder
            .handshake::<_, Body>(TokioIo::new(upstream))
            .await
            .map_err(io::Error::other)?;
        let driver = Box::pin(async move {
            let _permit = permit;
            let _ = connection.with_upgrades().await;
        });
        let (ready, started) = oneshot::channel();
        commands
            .send(Command::Drive(driver, ready))
            .await
            .map_err(|_| io::Error::other("HTTP owner closed"))?;
        let handle = started.await.map_err(io::Error::other)?;
        Ok::<_, io::Error>((sender, handle))
    };
    let (mut sender, handle) = match tokio::time::timeout_at(deadline, setup).await {
        Ok(Ok(opened)) => opened,
        _ => return error_response(StatusCode::BAD_GATEWAY, version),
    };
    // A response head may arrive only after an arbitrarily long streaming
    // upload. The setup deadline must not become a total body lifetime limit;
    // the owning connection's cancellation and budget bound this exchange.
    let mut response = match sender.send_request(request).await {
        Ok(response) => response,
        Err(_) => {
            handle.abort();
            return error_response(StatusCode::BAD_GATEWAY, version);
        }
    };
    drop(sender);
    if response.status() == StatusCode::SWITCHING_PROTOCOLS {
        let matched = upgrade
            .as_deref()
            .zip(upgrade_protocol(response.headers()).as_deref())
            .is_some_and(|(expected, actual)| expected.eq_ignore_ascii_case(actual));
        if !matched {
            handle.abort();
            return error_response(StatusCode::BAD_GATEWAY, version);
        }
        let upstream = hyper::upgrade::on(&mut response);
        let downstream = downstream_upgrade.expect("validated upgrade request");
        if commands
            .send(Command::Upgrade(Upgrade::Forward {
                downstream,
                upstream,
            }))
            .await
            .is_err()
        {
            handle.abort();
            return error_response(StatusCode::BAD_GATEWAY, version);
        }
        for name in [
            "proxy-authorization",
            "proxy-authenticate",
            "proxy-connection",
        ] {
            response.headers_mut().remove(name);
        }
        return response.map(|_| empty_body());
    }
    let named = strip_headers(response.headers_mut());
    // Go's upgrade handler relinquishes the HTTP loop even for a non-101
    // response; the read adapter has already entered raw takeover mode.
    if keep_alive && upgrade.is_none() {
        response
            .headers_mut()
            .insert("proxy-connection", HeaderValue::from_static("keep-alive"));
        response
            .headers_mut()
            .insert(CONNECTION, HeaderValue::from_static("keep-alive"));
        response
            .headers_mut()
            .insert("keep-alive", HeaderValue::from_static("timeout=4"));
    } else {
        response
            .headers_mut()
            .insert(CONNECTION, HeaderValue::from_static("close"));
    }
    response.map(|body| streaming_body(body, named))
}

#[cfg(test)]
#[path = "http_forward_tests.rs"]
mod tests;
