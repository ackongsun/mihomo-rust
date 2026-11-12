//! Controller streams stay in the accepted connection owner; no upgrade task
//! or per-subscriber sampler is detached from its admission/output budgets.
use std::io;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::body::{Body, Bytes};
use axum::extract::{Request, State};
use axum::http::{header, StatusCode, Uri};
use axum::response::Response;
use futures_util::{SinkExt, StreamExt};
use hyper::upgrade::OnUpgrade;
use hyper_util::rt::TokioIo;
use tokio::sync::OwnedSemaphorePermit;
use tokio::time::{Instant, MissedTickBehavior};
use tokio_tungstenite::tungstenite::handshake::server::create_response_with_body;
use tokio_tungstenite::tungstenite::protocol::{Role, WebSocketConfig};
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::WebSocketStream;

use crate::{connections, router, ApiState, RESPONSE_LIMIT};

pub(crate) const SMALL_RESERVATION: usize = 16 * 1024;
// Snapshot copy (512 KiB), JSON (1 MiB), and tungstenite's retained Vec
// capacity (up to roughly 2 MiB after growth), plus frame/read overhead.
pub(crate) const CONNECTIONS_RESERVATION: usize = 4 * RESPONSE_LIMIT;
const WRITE_TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Clone, Copy)]
pub(crate) enum Kind {
    Connections,
    Traffic,
    Memory,
}

#[derive(Clone)]
pub(crate) struct StreamPermit {
    pub(crate) _permit: Arc<OwnedSemaphorePermit>,
}

#[derive(Clone, Copy)]
pub(crate) struct StreamingResponse;

#[derive(Clone, Default)]
pub(crate) struct StreamConnection {
    active: Arc<AtomicBool>,
    upgrade: Arc<Mutex<Option<UpgradeJob>>>,
}
impl StreamConnection {
    pub(crate) fn active(&self) -> bool {
        self.active.load(Ordering::Acquire)
    }

    pub(crate) fn take_upgrade(&self) -> Option<UpgradeJob> {
        self.upgrade.lock().ok()?.take()
    }
}

pub(crate) struct UpgradeJob {
    upgrade: OnUpgrade,
    stream: OutputStream,
}
impl UpgradeJob {
    pub(crate) async fn run(self) {
        let Ok(Ok(socket)) = tokio::time::timeout(WRITE_TIMEOUT, self.upgrade).await else {
            return;
        };
        let config = websocket_config(self.stream.kind);
        let mut socket =
            WebSocketStream::from_raw_socket(TokioIo::new(socket), Role::Server, Some(config))
                .await;
        let mut stream = self.stream;
        loop {
            tokio::select! {
                _ = stream.ticks.tick() => {
                    let Ok(bytes) = stream.frame() else { break; };
                    let Ok(text) = String::from_utf8(bytes) else { break; };
                    if !matches!(tokio::time::timeout(WRITE_TIMEOUT, socket.send(Message::Text(text.into()))).await, Ok(Ok(()))) {
                        break;
                    }
                }
                message = socket.next() => {
                    match message {
                        Some(Ok(Message::Ping(_))) => {
                            // Tungstenite queued the matching Pong; flushing
                            // here keeps read-only clients from starving it.
                            if !matches!(tokio::time::timeout(WRITE_TIMEOUT, socket.flush()).await, Ok(Ok(()))) { break; }
                        }
                        Some(Ok(Message::Close(_))) => {
                            let _ = tokio::time::timeout(WRITE_TIMEOUT, socket.flush()).await;
                            break;
                        }
                        Some(Ok(_)) => {}
                        Some(Err(_)) | None => break,
                    }
                }
            }
        }
    }
}

pub(crate) fn is_websocket(request: &Request) -> bool {
    request
        .headers()
        .get(header::UPGRADE)
        .is_some_and(|value| value == "websocket")
}

pub(crate) fn reservation(request: &Request) -> Option<usize> {
    if request.method() != axum::http::Method::GET {
        return None;
    }
    let path = request
        .extensions()
        .get::<axum::extract::MatchedPath>()?
        .as_str();
    match path {
        "/traffic" | "/memory" => Some(SMALL_RESERVATION),
        "/connections" | "/connections/" if is_websocket(request) => Some(CONNECTIONS_RESERVATION),
        _ => None,
    }
}

pub(crate) async fn traffic(State(state): State<ApiState>, request: Request) -> Response {
    open(state, request, Kind::Traffic)
}

pub(crate) async fn memory(State(state): State<ApiState>, request: Request) -> Response {
    open(state, request, Kind::Memory)
}

pub(crate) fn open(state: ApiState, mut request: Request, kind: Kind) -> Response {
    let Some(permit) = request.extensions().get::<StreamPermit>().cloned() else {
        return router::error(
            StatusCode::SERVICE_UNAVAILABLE,
            "Controller output capacity exceeded",
        );
    };
    if is_websocket(&request) {
        let period = match kind {
            Kind::Connections => match parse_interval(request.uri()) {
                Ok(period) => period,
                Err(()) => return router::error(StatusCode::BAD_REQUEST, "Invalid interval"),
            },
            _ => Duration::from_secs(1),
        };
        let Ok(mut response) = websocket_response(&request) else {
            return router::error(StatusCode::BAD_REQUEST, "Invalid WebSocket handshake");
        };
        let Some(connection) = request.extensions().get::<StreamConnection>().cloned() else {
            return router::error(StatusCode::BAD_REQUEST, "WebSocket upgrade unavailable");
        };
        if request.extensions().get::<OnUpgrade>().is_none() {
            return router::error(StatusCode::BAD_REQUEST, "WebSocket upgrade unavailable");
        }
        let Ok(mut slot) = connection.upgrade.lock() else {
            return router::error(
                StatusCode::SERVICE_UNAVAILABLE,
                "Controller capacity exceeded",
            );
        };
        if slot.is_some() {
            return router::error(
                StatusCode::SERVICE_UNAVAILABLE,
                "Controller capacity exceeded",
            );
        }
        *slot = Some(UpgradeJob {
            upgrade: hyper::upgrade::on(&mut request),
            stream: OutputStream::new(state, kind, period, permit),
        });
        connection.active.store(true, Ordering::Release);
        response.extensions_mut().insert(StreamingResponse);
        response
    } else {
        let stream = OutputStream::new(state, kind, Duration::from_secs(1), permit);
        if let Some(connection) = request.extensions().get::<StreamConnection>() {
            connection.active.store(true, Ordering::Release);
        }
        let body = futures_util::stream::unfold(stream, |mut stream| async move {
            stream.ticks.tick().await;
            let bytes = match stream.frame() {
                Ok(bytes) => Bytes::from_owner(FrameBytes {
                    bytes,
                    _permit: stream.permit.clone(),
                }),
                Err(error) => return Some((Err(error), stream)),
            };
            Some((Ok::<_, io::Error>(bytes), stream))
        });
        let mut response = Response::new(Body::from_stream(body));
        response
            .headers_mut()
            .insert(header::CONTENT_TYPE, "application/json".parse().unwrap());
        response.extensions_mut().insert(StreamingResponse);
        response
    }
}

fn parse_interval(uri: &Uri) -> Result<Duration, ()> {
    let value = uri.query().and_then(|query| {
        form_urlencoded::parse(query.as_bytes())
            .find(|(name, _)| name == "interval")
            .map(|(_, value)| value.into_owned())
    });
    let millis = match value.as_deref() {
        None | Some("") => 1000,
        Some(value) => value.parse::<u64>().map_err(|_| ())?,
    };
    if millis == 0 || millis > i64::MAX as u64 / 1_000_000 {
        return Err(());
    }
    let period = Duration::from_millis(millis);
    Instant::now().checked_add(period).ok_or(())?;
    Ok(period)
}

fn websocket_response(request: &Request) -> Result<Response, ()> {
    create_response_with_body(request, Body::empty).map_err(|_| ())
}

fn websocket_config(kind: Kind) -> WebSocketConfig {
    WebSocketConfig::default()
        .read_buffer_size(4096)
        .write_buffer_size(0)
        .max_write_buffer_size(match kind {
            Kind::Connections => RESPONSE_LIMIT + 16 * 1024,
            _ => 4096,
        })
        .max_message_size(Some(4096))
        .max_frame_size(Some(4096))
}

struct OutputStream {
    state: ApiState,
    kind: Kind,
    ticks: tokio::time::Interval,
    first: bool,
    permit: StreamPermit,
}
impl OutputStream {
    fn new(state: ApiState, kind: Kind, period: Duration, permit: StreamPermit) -> Self {
        let first_tick = if matches!(kind, Kind::Connections) {
            Instant::now()
        } else {
            Instant::now() + period
        };
        let mut ticks = tokio::time::interval_at(first_tick, period);
        ticks.set_missed_tick_behavior(MissedTickBehavior::Skip);
        Self {
            state,
            kind,
            ticks,
            first: true,
            permit,
        }
    }

    fn frame(&mut self) -> io::Result<Vec<u8>> {
        let mut bytes = match self.kind {
            Kind::Connections => connections::snapshot_bytes(&self.state, RESPONSE_LIMIT - 1)?,
            Kind::Traffic => router::serialized_json(&self.state.statistics.current(), 1023)?,
            Kind::Memory => {
                #[derive(serde::Serialize)]
                struct Memory {
                    inuse: u64,
                    oslimit: u64,
                }
                let inuse = if self.first {
                    0
                } else {
                    self.state.snapshot.connections().memory_usage()
                };
                router::serialized_json(&Memory { inuse, oslimit: 0 }, 1023)?
            }
        };
        self.first = false;
        bytes.push(b'\n');
        Ok(bytes)
    }
}

struct FrameBytes {
    bytes: Vec<u8>,
    _permit: StreamPermit,
}
impl AsRef<[u8]> for FrameBytes {
    fn as_ref(&self) -> &[u8] {
        &self.bytes
    }
}

#[cfg(test)]
#[path = "streaming_protocol_tests.rs"]
mod tests;
