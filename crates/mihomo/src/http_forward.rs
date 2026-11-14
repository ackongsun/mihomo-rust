//! HTTP/1 forwarding with Hyper-owned framing and bounded streaming bodies.
//!
//! One connection owner supervises all upstream drivers. Requests never buffer
//! entire bodies, and ordinary exchanges use a fresh upstream connection so
//! no unbounded pool or background executor is introduced.

use std::convert::Infallible;
use std::future::Future;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::task::{Context, Poll};
use std::time::Duration;

use base64::Engine;
use http_body_util::{combinators::UnsyncBoxBody, BodyExt, Empty};
use hyper::body::{Bytes, Frame, Incoming, SizeHint};
use hyper::header::{HeaderMap, HeaderName, HeaderValue, CONNECTION, HOST, UPGRADE};
use hyper::service::service_fn;
use hyper::upgrade::OnUpgrade;
use hyper::{Method, Request, Response, StatusCode, Uri, Version};
use hyper_util::rt::{TokioIo, TokioTimer};
use mihomo_auth::Authenticator;
use mihomo_common::{Destination, FlowMetadata, Network};
use mihomo_core::{ConnectionContext, ConnectionGuard, RuntimeSnapshot, TrackedTcp};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpStream;
use tokio::sync::{mpsc, oneshot, Semaphore};
use tokio::task::{AbortHandle, JoinSet};

use crate::generation_source::SnapshotSource;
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
    Watch(ConnectionGuard, oneshot::Receiver<()>),
}

enum Upgrade {
    Forward {
        downstream: OnUpgrade,
        upstream: OnUpgrade,
        exchange: Arc<Exchange>,
    },
    Connect {
        downstream: OnUpgrade,
        flow: Box<FlowMetadata>,
        context: ConnectionContext,
        snapshot: Arc<RuntimeSnapshot>,
    },
}

#[derive(Clone)]
struct ForwardState {
    source: std::net::SocketAddr,
    inbound_addr: SocketAddr,
    inbound_name: &'static str,
    user: Arc<OnceLock<String>>,
    snapshots: SnapshotSource,
    auth: Arc<Mutex<Option<Arc<Authenticator>>>>,
    trusted: Arc<AtomicBool>,
    commands: mpsc::Sender<Command>,
    budget: Arc<Semaphore>,
}

// The last driver/body/upgrade lease ends this exchange. Its owner watches
// cancellation independently of body polling, including under backpressure.
struct Exchange {
    guard: ConnectionGuard,
    _snapshot: Arc<RuntimeSnapshot>,
    _finished: oneshot::Sender<()>,
}

async fn track_exchange(
    guard: ConnectionGuard,
    snapshot: Arc<RuntimeSnapshot>,
    commands: &mpsc::Sender<Command>,
) -> io::Result<Arc<Exchange>> {
    let (finished, completed) = oneshot::channel();
    commands
        .send(Command::Watch(guard.clone(), completed))
        .await
        .map_err(|_| io::Error::other("HTTP owner closed"))?;
    Ok(Arc::new(Exchange {
        guard,
        _snapshot: snapshot,
        _finished: finished,
    }))
}

struct TrackedBody {
    body: Body,
    _exchange: Arc<Exchange>,
}

impl hyper::body::Body for TrackedBody {
    type Data = Bytes;
    type Error = BoxError;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, BoxError>>> {
        Pin::new(&mut self.get_mut().body).poll_frame(cx)
    }

    fn is_end_stream(&self) -> bool {
        self.body.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        self.body.size_hint()
    }
}

struct PrefixedStream<S = TcpStream> {
    socket: S,
    prefix: Bytes,
    offset: usize,
}

impl<S: AsyncRead + Unpin> AsyncRead for PrefixedStream<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        out: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if out.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        if this.offset < this.prefix.len() {
            let count = out.remaining().min(this.prefix.len() - this.offset);
            out.put_slice(&this.prefix[this.offset..this.offset + count]);
            this.offset += count;
            if this.offset == this.prefix.len() {
                this.prefix = Bytes::new();
                this.offset = 0;
            }
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut this.socket).poll_read(cx, out)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for PrefixedStream<S> {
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
/// classification. The owner also supervises CONNECT and HTTP upgrade tunnels.
pub(crate) async fn serve(
    socket: TcpStream,
    prefix: Vec<u8>,
    snapshots: impl Into<SnapshotSource>,
    auth: Arc<Authenticator>,
    inbound_name: &'static str,
) -> io::Result<()> {
    let source = socket.peer_addr()?;
    let inbound_addr = socket.local_addr()?;
    let anonymous = auth.allow_anonymous();
    let trusted = Arc::new(AtomicBool::new(anonymous));
    // Only the initial authentication attempt needs the credentials map.
    // Anonymous and already trusted sessions retain no retired authenticator.
    let auth = Arc::new(Mutex::new(if anonymous {
        drop(auth);
        None
    } else {
        Some(auth)
    }));
    let (commands, mut received) = mpsc::channel(1);
    let state = ForwardState {
        source,
        inbound_addr,
        inbound_name,
        user: Arc::new(OnceLock::new()),
        snapshots: snapshots.into(),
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
        prefix: prefix.into(),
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
    let (result, cancelled) = loop {
        tokio::select! {
            result = &mut connection => break (result.map_err(io::Error::other), false),
            command = received.recv() => {
                if let Some(command) = command { supervise(command, &mut drivers, &mut upgrade); }
            }
            result = drivers.join_next(), if !drivers.is_empty() => {
                if matches!(result, Some(Ok(true))) { break (Ok(()), true); }
            }
        }
    };
    // A service may queue its upgrade and finish the server connection in the
    // same poll. Drain that final command before taking over the raw streams.
    while let Ok(command) = received.try_recv() {
        supervise(command, &mut drivers, &mut upgrade);
    }
    let result = if cancelled {
        Ok(())
    } else {
        match (result, upgrade) {
            (Ok(()), Some(upgrade)) => relay_upgrade(upgrade).await,
            (result, _) => result,
        }
    };
    drivers.shutdown().await;
    result
}

fn supervise(command: Command, drivers: &mut JoinSet<bool>, upgrade: &mut Option<Upgrade>) {
    match command {
        Command::Drive(driver, ready) => {
            let handle = drivers.spawn(async {
                driver.await;
                false
            });
            let _ = ready.send(handle);
        }
        Command::Upgrade(plan) => *upgrade = Some(plan),
        Command::Watch(guard, completed) => {
            drivers.spawn(async move {
                tokio::select! {
                    _ = guard.cancelled() => true,
                    _ = completed => false,
                }
            });
        }
    }
}

async fn relay_upgrade(upgrade: Upgrade) -> io::Result<()> {
    match upgrade {
        Upgrade::Forward {
            downstream,
            upstream,
            exchange,
        } => {
            let relay = async {
                let (downstream, upstream) = tokio::time::timeout(SETUP_TIMEOUT, async {
                    Ok::<_, io::Error>((
                        downstream.await.map_err(io::Error::other)?,
                        upstream.await.map_err(io::Error::other)?,
                    ))
                })
                .await??;
                mihomo_transport::relay_bidirectional(
                    TokioIo::new(downstream),
                    TokioIo::new(upstream),
                )
                .await?;
                Ok::<_, io::Error>(())
            };
            tokio::select! {
                _ = exchange.guard.cancelled() => {}
                result = relay => { result?; }
            }
        }
        Upgrade::Connect {
            downstream,
            flow,
            context,
            snapshot,
        } => {
            let mut flow = *flow;
            let downstream = tokio::time::timeout(SETUP_TIMEOUT, downstream)
                .await?
                .map_err(io::Error::other)?;
            let parts = downstream
                .downcast::<TokioIo<HttpCompatIo<PrefixedStream>>>()
                .map_err(|_| io::Error::other("unexpected HTTP upgrade transport"))?;
            // Preserve Hyper's pre-read before the compatibility adapter's
            // remaining input, while exposing the owned socket for errors.
            let mut socket = parts.io.into_inner();
            socket.resume_tunnel_reads();
            let mut downstream = PrefixedStream {
                socket,
                prefix: parts.read_buf,
                offset: 0,
            };
            let captured =
                crate::tcp_sniff::inspect(&mut downstream, &[], &snapshot, &mut flow).await?;
            // As in Go, CONNECT's 200 precedes route establishment.
            let upstream = tokio::select! {
                biased;
                _ = mihomo_transport::wait_for_tcp_error(&downstream.socket.get_ref().socket) => return Ok(()),
                result = snapshot.connect_tcp_tracked(
                    &flow, tokio::time::Instant::now() + SETUP_TIMEOUT, context,
                ) => result,
            };
            let (mut upstream, guard) = match upstream {
                Ok(TrackedTcp::Stream(upstream, guard)) => (upstream, guard),
                Ok(TrackedTcp::Drop(guard)) => {
                    drop(captured);
                    // Free parser pre-read allocations for the delayed DROP.
                    let PrefixedStream { socket, prefix, .. } = downstream;
                    drop(prefix);
                    let PrefixedStream { socket, prefix, .. } = socket.into_inner();
                    drop(prefix);
                    crate::reject_drop::wait(socket, guard.cancelled()).await;
                    return Ok(());
                }
                Err(error) => return Err(error),
            };
            if let Some(bytes) = captured {
                tokio::select! {
                    _ = guard.cancelled() => return Ok(()),
                    result = tokio::time::timeout(SETUP_TIMEOUT, async {
                        tokio::io::AsyncWriteExt::write_all(&mut upstream, &bytes).await?;
                        tokio::io::AsyncWriteExt::flush(&mut upstream).await
                    }) => { result??; }
                }
            }
            tokio::select! {
                _ = guard.cancelled() => {}
                result = mihomo_transport::relay_bidirectional(downstream, upstream) => { result?; }
            }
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
    auth: &Mutex<Option<Arc<Authenticator>>>,
    trusted: &AtomicBool,
    user: &OnceLock<String>,
) -> Result<(), StatusCode> {
    if trusted.load(Ordering::Acquire) {
        return Ok(());
    }
    let mut retained = auth
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    // Service clones share this slot. A preceding successful request may
    // have released the map after our first trusted check.
    if trusted.load(Ordering::Acquire) {
        return Ok(());
    }
    let auth = retained.as_ref().ok_or(StatusCode::FORBIDDEN)?;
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
    // Authentication succeeded; preserve only the authenticated username.
    if let Ok(decoded) = base64::engine::general_purpose::STANDARD.decode(value[6..].trim()) {
        if let Some(colon) = decoded.iter().position(|byte| *byte == b':') {
            if let Ok(name) = std::str::from_utf8(&decoded[..colon]) {
                let _ = user.set(name.to_string());
            }
        }
    }
    trusted.store(true, Ordering::Release);
    drop(retained.take());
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
    let destination_host = host.trim_end_matches('.');
    if destination_host.is_empty() {
        return None;
    }
    let destination = destination_host
        .parse::<IpAddr>()
        .map(Destination::Ip)
        .unwrap_or_else(|_| Destination::Domain(destination_host.to_string()));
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
        inbound_addr,
        inbound_name,
        user,
        snapshots,
        auth,
        trusted,
        commands,
        budget,
    } = state;
    let version = request.version();
    if let Err(status) = authenticate(&request, &auth, &trusted, &user) {
        return error_response(status, version);
    }
    let mut context = ConnectionContext::new(
        if request.method() == Method::CONNECT {
            "HTTPS"
        } else {
            "HTTP"
        },
        Some(inbound_addr),
    );
    context.inbound_name = inbound_name.to_string();
    context.inbound_user = user.get().cloned().unwrap_or_default();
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
            .with_inbound_port(inbound_addr.port());
        let snapshot = match snapshots.pin() {
            Ok(snapshot) => snapshot,
            Err(_) => return error_response(StatusCode::BAD_GATEWAY, version),
        };
        let downstream = hyper::upgrade::on(&mut request);
        if commands
            .send(Command::Upgrade(Upgrade::Connect {
                downstream,
                flow: Box::new(flow),
                context,
                snapshot,
            }))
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
        .with_inbound_port(inbound_addr.port());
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
    let snapshot = match snapshots.pin() {
        Ok(snapshot) => snapshot,
        Err(_) => return error_response(StatusCode::BAD_GATEWAY, version),
    };
    let deadline = tokio::time::Instant::now() + SETUP_TIMEOUT;
    let permit = match tokio::time::timeout_at(deadline, budget.acquire_owned()).await {
        Ok(Ok(permit)) => permit,
        _ => return error_response(StatusCode::BAD_GATEWAY, version),
    };
    // Let the core own its deadline so a cancelled outer timeout cannot hide
    // the actual outbound failure from automatic-group health feedback.
    let (upstream, guard) = match snapshot.connect_tcp_tracked(&flow, deadline, context).await {
        Ok(TrackedTcp::Stream(upstream, guard)) => (upstream, guard),
        Ok(TrackedTcp::Drop(guard)) => {
            let Ok(_exchange) = track_exchange(guard, snapshot, &commands).await else {
                return error_response(StatusCode::BAD_GATEWAY, version);
            };
            tokio::time::sleep(Duration::from_secs(60)).await;
            return error_response(StatusCode::BAD_GATEWAY, version);
        }
        Err(_) => return error_response(StatusCode::BAD_GATEWAY, version),
    };
    let exchange = match track_exchange(guard, snapshot, &commands).await {
        Ok(exchange) => exchange,
        Err(_) => return error_response(StatusCode::BAD_GATEWAY, version),
    };
    let driver_exchange = exchange.clone();
    let setup = async {
        let mut builder = hyper::client::conn::http1::Builder::new();
        builder.max_buf_size(HEADER_LIMIT).max_headers(HEADER_COUNT);
        let (sender, connection) = builder
            .handshake::<_, Body>(TokioIo::new(upstream))
            .await
            .map_err(io::Error::other)?;
        let driver = Box::pin(async move {
            let _permit = permit;
            let _exchange = driver_exchange;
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
                exchange,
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
    response.map(|body| {
        TrackedBody {
            body: streaming_body(body, named),
            _exchange: exchange,
        }
        .boxed_unsync()
    })
}

#[cfg(test)]
#[path = "http_forward_tests.rs"]
mod tests;

#[cfg(test)]
#[path = "http_early_fin_tests.rs"]
mod early_fin_tests;
