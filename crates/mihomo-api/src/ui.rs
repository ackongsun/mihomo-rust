use std::fmt;
use std::future::Future;
use std::io;
use std::path::{Component, Path, PathBuf};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Duration;

use axum::body::{to_bytes, Body, Bytes, HttpBody};
use axum::extract::{Request, State};
use axum::http::{header, HeaderValue, Method, StatusCode};
use axum::response::Response;
use axum::routing::any;
use axum::Router;
use futures_util::future::{BoxFuture, Shared};
use futures_util::FutureExt;
use http_body_util::BodyExt;
use hyper::body::{Frame, SizeHint};
use mihomo_config::UiOptions;
use tokio::sync::{mpsc, oneshot, watch, OwnedSemaphorePermit, Semaphore};
use tokio::task::JoinSet;
use tower_http::services::ServeDir;

use crate::{router::error, BODY_LIMIT};

const OWNER_LIMIT: usize = 8;
const CHUNK_SIZE: usize = 16 * 1024;
const REQUEST_TIMEOUT: Duration = Duration::from_secs(5);

/// Installed UI assets and their shared, bounded filesystem-operation owners.
#[derive(Clone)]
pub struct PreparedUi {
    root: Option<PathBuf>,
    shared: Arc<UiShared>,
}

struct UiShared {
    slots: Arc<Semaphore>,
    owners: Mutex<JoinSet<()>>,
    failed: AtomicBool,
    shutdown: Mutex<Option<Shared<BoxFuture<'static, bool>>>>,
    stopping: AtomicBool,
    stop: watch::Sender<bool>,
}

impl fmt::Debug for PreparedUi {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("PreparedUi")
            .field("enabled", &self.root.is_some())
            .finish_non_exhaustive()
    }
}

impl PreparedUi {
    pub async fn prepare(options: &UiOptions, directory: &Path) -> io::Result<Self> {
        options.validate().map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid controller UI configuration",
            )
        })?;
        let mut ui = Self::disabled();
        if options.is_inert() {
            return Ok(ui);
        }
        let directory = if directory.is_absolute() {
            normalized(directory)
        } else {
            normalized(&std::env::current_dir()?.join(directory))
        };
        let root = if options.path.is_empty() {
            directory.join("ui")
        } else {
            normalized(&directory.join(&options.path))
        };
        if !root.starts_with(&directory) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "controller UI path is outside the runtime directory",
            ));
        }
        let updater = normalized(&root.join(&options.name));
        tokio::time::timeout(REQUEST_TIMEOUT, async {
            let installed = match tokio::fs::read_dir(&updater).await {
                Ok(mut entries) => matches!(entries.next_entry().await, Ok(Some(_))),
                Err(_) => false,
            };
            if !installed {
                return Err(io::Error::new(
                    io::ErrorKind::Unsupported,
                    "controller UI download is not implemented",
                ));
            }
            if !options.path.is_empty() {
                let mut entries = tokio::fs::read_dir(&root).await.map_err(|error| {
                    io::Error::new(error.kind(), "controller UI directory is not readable")
                })?;
                entries.next_entry().await.map(|_| ()).map_err(|error| {
                    io::Error::new(error.kind(), "controller UI directory is not readable")
                })?;
            }
            Ok(())
        })
        .await
        .map_err(|_| {
            io::Error::new(
                io::ErrorKind::TimedOut,
                "controller UI preparation timed out",
            )
        })??;
        if !options.path.is_empty() {
            ui.root = Some(root);
        }
        Ok(ui)
    }

    pub(crate) fn disabled() -> Self {
        let (stop, _) = watch::channel(false);
        Self {
            root: None,
            shared: Arc::new(UiShared {
                slots: Arc::new(Semaphore::new(OWNER_LIMIT)),
                owners: Mutex::new(JoinSet::new()),
                failed: AtomicBool::new(false),
                shutdown: Mutex::new(None),
                stopping: AtomicBool::new(false),
                stop,
            }),
        }
    }

    pub(crate) fn enabled(&self) -> bool {
        self.root.is_some()
    }

    pub(crate) fn stop(&self) {
        // Admission and registry changes share this lock, so shutdown cannot
        // miss an owner that passed the initial fast stopping check.
        let _owners = self.shared.owners.lock().expect("UI owner registry");
        self.shared.stopping.store(true, Ordering::Release);
        self.shared.slots.close();
        self.shared.stop.send_replace(true);
    }

    pub(crate) async fn shutdown(&self) -> io::Result<()> {
        self.stop();
        let shutdown = {
            let mut shutdown = self.shared.shutdown.lock().expect("UI shutdown state");
            shutdown
                .get_or_insert_with(|| {
                    let mut owners = {
                        let mut registry = self.shared.owners.lock().expect("UI owner registry");
                        std::mem::take(&mut *registry)
                    };
                    let mut failed = self.shared.failed.load(Ordering::Acquire);
                    // Store the drain itself, not just a caller's handle. Dropping
                    // any waiter must not abort a started filesystem operation.
                    // This future deliberately owns no Arc back to UiShared.
                    async move {
                        while let Some(owner) = owners.join_next().await {
                            failed |= owner.is_err();
                        }
                        failed
                    }
                    .boxed()
                    .shared()
                })
                .clone()
        };
        if shutdown.await {
            Err(io::Error::other("controller UI owner failed"))
        } else {
            Ok(())
        }
    }

    async fn respond<F>(&self, open: F) -> Response
    where
        F: Future<Output = io::Result<Response>> + Send + 'static,
    {
        if self.shared.stopping.load(Ordering::Acquire) {
            return unavailable();
        }
        let Ok(permit) = self.shared.slots.clone().try_acquire_owned() else {
            return unavailable();
        };
        let lease = Arc::new(UiLease {
            _permit: permit,
            _shared: self.shared.clone(),
        });
        let (cancel, canceled) = watch::channel(false);
        let guard = CancelOnDrop(cancel);
        let (headers, received) = oneshot::channel();
        let (frames, receiver) = mpsc::channel(1);
        {
            let mut owners = self.shared.owners.lock().expect("UI owner registry");
            while let Some(owner) = owners.try_join_next() {
                if owner.is_err() {
                    self.shared.failed.store(true, Ordering::Release);
                }
            }
            if self.shared.stopping.load(Ordering::Acquire) {
                return unavailable();
            }
            owners.spawn(own_response(
                open,
                lease,
                headers,
                frames,
                canceled,
                self.shared.stop.subscribe(),
            ));
        }
        match received.await {
            Ok((parts, hint)) => Response::from_parts(
                parts,
                Body::new(UiBody {
                    frames: receiver,
                    _cancel: guard,
                    hint,
                }),
            ),
            Err(_) => unavailable(),
        }
    }
}

fn normalized(path: &Path) -> PathBuf {
    let mut result = PathBuf::new();
    for component in path.components() {
        match component {
            Component::CurDir => {}
            Component::ParentDir => {
                result.pop();
            }
            component => result.push(component.as_os_str()),
        }
    }
    result
}

struct UiLease {
    _permit: OwnedSemaphorePermit,
    // Keep the registry alive even if every HTTP/router handle is dropped
    // while a started filesystem operation is still completing.
    _shared: Arc<UiShared>,
}

struct UiChunkOwner {
    bytes: Bytes,
    _lease: Arc<UiLease>,
}
impl AsRef<[u8]> for UiChunkOwner {
    fn as_ref(&self) -> &[u8] {
        &self.bytes
    }
}

struct CancelOnDrop(watch::Sender<bool>);
impl Drop for CancelOnDrop {
    fn drop(&mut self) {
        self.0.send_replace(true);
    }
}

type UiFrame = Result<Frame<Bytes>, axum::Error>;

struct UiBody {
    frames: mpsc::Receiver<UiFrame>,
    _cancel: CancelOnDrop,
    hint: SizeHint,
}
impl HttpBody for UiBody {
    type Data = Bytes;
    type Error = axum::Error;

    fn poll_frame(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<UiFrame>> {
        let frame = std::task::ready!(self.frames.poll_recv(cx));
        if let Some(Ok(frame)) = &frame {
            if let Some(bytes) = frame.data_ref() {
                let length = bytes.len() as u64;
                let mut hint = SizeHint::new();
                hint.set_lower(self.hint.lower().saturating_sub(length));
                if let Some(upper) = self.hint.upper() {
                    hint.set_upper(upper.saturating_sub(length));
                }
                self.hint = hint;
            }
        } else if frame.is_none() {
            self.hint.set_exact(0);
        }
        Poll::Ready(frame)
    }

    fn is_end_stream(&self) -> bool {
        self.frames.is_closed() && self.frames.is_empty()
    }

    fn size_hint(&self) -> SizeHint {
        self.hint
    }
}
impl Drop for UiBody {
    fn drop(&mut self) {
        self._cancel.0.send_replace(true);
        self.frames.close();
        while self.frames.try_recv().is_ok() {}
    }
}

async fn own_response<F>(
    open: F,
    lease: Arc<UiLease>,
    headers: oneshot::Sender<(axum::http::response::Parts, SizeHint)>,
    frames: mpsc::Sender<UiFrame>,
    mut canceled: watch::Receiver<bool>,
    mut stop: watch::Receiver<bool>,
) where
    F: Future<Output = io::Result<Response>> + Send + 'static,
{
    if *canceled.borrow() || *stop.borrow() {
        return;
    }
    // Cancellation cannot drop a started ServeDir/open future: its Tokio
    // blocking operation may still own the file and must retain this lease.
    let response = open.await;
    if *canceled.borrow() || *stop.borrow() {
        return;
    }
    let response = response
        .unwrap_or_else(|_| error(StatusCode::INTERNAL_SERVER_ERROR, "UI resource unavailable"));
    let (parts, mut body) = response.into_parts();
    let hint = body.size_hint();
    if headers.send((parts, hint)).is_err() {
        return;
    }
    loop {
        let reserved = tokio::select! {
            biased;
            _ = canceled.changed() => return,
            _ = stop.changed() => return,
            reserved = frames.reserve() => match reserved {
                Ok(reserved) => reserved,
                Err(_) => return,
            },
        };
        if *canceled.borrow() || *stop.borrow() {
            return;
        }
        // Reserve before reading. Once started, finish exactly this frame even
        // after cancellation, then discard it without starting another read.
        let frame = body.frame().await;
        if *canceled.borrow() || *stop.borrow() {
            return;
        }
        let Some(frame) = frame else {
            return;
        };
        let failed = frame.is_err();
        reserved.send(frame.map(|frame| {
            frame.map_data(|bytes| {
                Bytes::from_owner(UiChunkOwner {
                    bytes,
                    _lease: lease.clone(),
                })
            })
        }));
        if failed {
            return;
        }
    }
}

pub(crate) fn router(ui: PreparedUi) -> Router {
    if !ui.enabled() {
        return Router::new();
    }
    Router::new()
        .route("/ui", any(serve))
        .route("/ui/", any(serve))
        .route("/ui/{*path}", any(serve))
        .with_state(ui)
}

async fn serve(State(ui): State<PreparedUi>, request: Request) -> Response {
    if !valid_percent_path(request.uri().path()) {
        return close(error(StatusCode::BAD_REQUEST, "Invalid UI resource"));
    }
    if request.method() != Method::GET {
        return close(error(StatusCode::METHOD_NOT_ALLOWED, "Method not allowed"));
    }
    let deadline = tokio::time::Instant::now() + REQUEST_TIMEOUT;
    let (mut parts, body) = request.into_parts();
    match tokio::time::timeout_at(deadline, to_bytes(body, BODY_LIMIT)).await {
        Ok(Ok(_)) => {}
        Ok(Err(failure)) => {
            let limited = std::error::Error::source(&failure)
                .is_some_and(|source| source.is::<http_body_util::LengthLimitError>());
            return close(if limited {
                error(StatusCode::PAYLOAD_TOO_LARGE, "Body too large")
            } else {
                error(StatusCode::BAD_REQUEST, "Body invalid")
            });
        }
        Err(_) => return close(error(StatusCode::REQUEST_TIMEOUT, "Timeout")),
    }
    let path = parts.uri.path();
    if path == "/ui" {
        return redirect(
            StatusCode::TEMPORARY_REDIRECT,
            HeaderValue::from_static("/ui/"),
        );
    }
    if path.ends_with("/index.html") {
        let location = match parts.uri.query() {
            Some(query) => HeaderValue::from_str(&format!("./?{query}")),
            None => Ok(HeaderValue::from_static("./")),
        };
        return match location {
            Ok(location) => redirect(StatusCode::MOVED_PERMANENTLY, location),
            Err(_) => error(StatusCode::BAD_REQUEST, "Invalid UI resource"),
        };
    }
    // This Rust subset returns full content whenever If-Range is present.
    // Go may return a range for a matching validator; that is outside this batch.
    if parts.headers.contains_key(header::IF_RANGE) {
        parts.headers.remove(header::RANGE);
    }
    let stripped = parts
        .uri
        .path_and_query()
        .expect("UI request path")
        .as_str()[3..]
        .to_owned();
    parts.uri = match stripped.parse() {
        Ok(uri) => uri,
        Err(_) => return error(StatusCode::NOT_FOUND, "Resource not found"),
    };
    let root = ui.root.clone().expect("enabled UI router");
    let response = ui.respond(file_response(root, parts));
    match tokio::time::timeout_at(deadline, response).await {
        Ok(response) => response,
        Err(_) => close(error(StatusCode::REQUEST_TIMEOUT, "Timeout")),
    }
}

fn valid_percent_path(path: &str) -> bool {
    let mut bytes = path.bytes();
    while let Some(byte) = bytes.next() {
        if byte == b'%'
            && !(bytes.next().is_some_and(|byte| byte.is_ascii_hexdigit())
                && bytes.next().is_some_and(|byte| byte.is_ascii_hexdigit()))
        {
            return false;
        }
    }
    true
}

async fn file_response(root: PathBuf, parts: axum::http::request::Parts) -> io::Result<Response> {
    let mut service = ServeDir::new(root).with_buf_chunk_size(CHUNK_SIZE);
    let path = parts.uri.path();
    if path.ends_with('/') && !path.trim_matches('/').is_empty() {
        let trimmed = path.trim_end_matches('/');
        let target = match parts.uri.query() {
            Some(query) => format!("{trimmed}?{query}"),
            None => trimmed.to_owned(),
        };
        let mut classify = parts.clone();
        classify.uri = target
            .parse()
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid UI resource"))?;
        // Let ServeDir distinguish a file from a directory before conditions
        // or ranges can replace its ordinary file response. This remains one
        // owned response future; no independent metadata/open path is added.
        for name in [
            header::RANGE,
            header::IF_RANGE,
            header::IF_MATCH,
            header::IF_NONE_MATCH,
            header::IF_MODIFIED_SINCE,
            header::IF_UNMODIFIED_SINCE,
        ] {
            classify.headers.remove(name);
        }
        let classified = service
            .try_call(Request::from_parts(classify, Body::empty()))
            .await?;
        if classified.status() == StatusCode::OK {
            let basename = trimmed.rsplit('/').next().expect("non-root UI path");
            let location = match parts.uri.query() {
                Some(query) => format!("../{basename}?{query}"),
                None => format!("../{basename}"),
            };
            let location = HeaderValue::from_str(&location)
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid UI resource"))?;
            return Ok(redirect(StatusCode::MOVED_PERMANENTLY, location));
        }
        if classified.status() != StatusCode::TEMPORARY_REDIRECT {
            return Ok(adapt_response(classified.map(Body::new)));
        }
        // A directory's canonical redirect classified it without reading an
        // index. Serve its original slash request with the original conditions.
    }
    let empty_nonoverlap = parts
        .headers
        .get(header::RANGE)
        .and_then(|range| range.to_str().ok())
        .and_then(|range| range.strip_prefix("bytes="))
        .filter(|range| !range.contains(','))
        .and_then(|range| range.split_once('-'))
        .is_some_and(|(start, _)| start.trim().parse::<i64>().is_ok_and(|start| start >= 0));
    let mut response = service
        .try_call(Request::from_parts(parts, Body::empty()))
        .await?
        .map(Body::new);
    if empty_nonoverlap
        && matches!(
            response.status(),
            StatusCode::PARTIAL_CONTENT | StatusCode::RANGE_NOT_SATISFIABLE
        )
        && response
            .headers()
            .get(header::CONTENT_RANGE)
            .and_then(|range| range.to_str().ok())
            .is_some_and(|range| range.ends_with("/0"))
    {
        // Go ignores a nonoverlapping range on an empty file. The library's
        // response already established its size; preserve conditional errors
        // and other range forms rather than probing the file again.
        *response.status_mut() = StatusCode::OK;
        response.headers_mut().remove(header::CONTENT_RANGE);
        response
            .headers_mut()
            .insert(header::CONTENT_LENGTH, HeaderValue::from_static("0"));
        *response.body_mut() = Body::empty();
    }
    Ok(adapt_response(response))
}

fn adapt_response(mut response: Response) -> Response {
    if response.status() == StatusCode::TEMPORARY_REDIRECT {
        if let Some(location) = response
            .headers()
            .get(header::LOCATION)
            .and_then(|v| v.to_str().ok())
        {
            let (path, query) = location
                .split_once('?')
                .map_or((location, None), |(p, q)| (p, Some(q)));
            let component = path.trim_end_matches('/').rsplit('/').next().unwrap_or("");
            let location = match query {
                Some(query) => format!("{component}/?{query}"),
                None => format!("{component}/"),
            };
            if let Ok(location) = HeaderValue::from_str(&location) {
                response.headers_mut().insert(header::LOCATION, location);
                *response.status_mut() = StatusCode::MOVED_PERMANENTLY;
            }
        }
    }
    if let Some(content_type) = response
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
    {
        if matches!(
            content_type,
            "text/plain" | "text/html" | "text/css" | "text/javascript" | "application/javascript"
        ) {
            if let Ok(value) = HeaderValue::from_str(&format!("{content_type}; charset=utf-8")) {
                response.headers_mut().insert(header::CONTENT_TYPE, value);
            }
        }
    }
    response
}

fn redirect(status: StatusCode, location: HeaderValue) -> Response {
    let mut response = Response::new(Body::empty());
    *response.status_mut() = status;
    response.headers_mut().insert(header::LOCATION, location);
    response
}

fn close(mut response: Response) -> Response {
    response
        .headers_mut()
        .insert(header::CONNECTION, HeaderValue::from_static("close"));
    response
}

fn unavailable() -> Response {
    close(error(
        StatusCode::SERVICE_UNAVAILABLE,
        "UI resource capacity exceeded",
    ))
}

#[cfg(test)]
#[path = "ui_tests.rs"]
mod tests;
