//! Bounded, request-owned HEAD probes over the specified outbound path.
use std::{
    collections::{BTreeMap, HashMap, VecDeque},
    io,
    sync::{Arc, Mutex, Weak},
    time::Duration,
};

use axum::{
    extract::{Path, Request, State},
    http::StatusCode,
    response::Response,
};
use futures_util::{stream::FuturesUnordered, StreamExt};
use mihomo_budget::{Budget, Permit};
use mihomo_common::{Destination, FlowMetadata, Network};
use mihomo_core::RuntimeSnapshot;
use mihomo_transport::TlsClient;
use serde::Serialize;
use serde_json::{json, Value};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    sync::Semaphore,
    time::{timeout_at, Instant},
};

use crate::{
    router::{error, json as reply_json},
    ApiState,
};

#[cfg(test)]
#[path = "shared_tls_owner_tests.rs"]
mod shared_tls_owner_tests;

const MAX_PROBES: usize = 8;
const MAX_PENDING_PROBES: usize = 16;
const MAX_ADMISSION_WAIT: Duration = Duration::from_secs(10);
const MAX_EXTRA_URLS: usize = 256;
const MAX_URL_BYTES: usize = 2048;
const MAX_TIMEOUT_MS: u64 = 30_000;
// Single-proxy replies contain only a delay or a fixed diagnostic. Group
// replies retain the separate, larger limit for their variable member names.
pub(crate) const PROXY_DELAY_RESPONSE_LIMIT: usize = 4096;

/// A validated HTTP(S) health endpoint. Its contents are deliberately not
/// exposed through Debug or error messages because query strings may be secret.
pub struct HealthProbeUrl(HealthUrl);

impl HealthProbeUrl {
    pub fn parse(value: &str) -> io::Result<Self> {
        HealthUrl::parse(value)
            .map(Self)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid health check URL"))
    }

    pub fn is_https(&self) -> bool {
        self.0.https
    }
}

/// Shared HEAD probe implementation for controller requests and automatic
/// proxy groups. All generations share one probe budget; callers own scheduling
/// and health state.
pub struct HealthProbe {
    snapshot: Arc<RuntimeSnapshot>,
    tls: TlsClient,
}

impl HealthProbe {
    /// HTTP-only schedules need no system trust resources. Callers preparing
    /// HTTPS endpoints must request verified trust before starting service.
    pub fn new(snapshot: Arc<RuntimeSnapshot>, require_https: bool) -> io::Result<Self> {
        let tls = if require_https {
            snapshot.verified_tls().get()?
        } else {
            TlsClient::from_system(false)?
        };
        Ok(Self { snapshot, tls })
    }

    /// Probe the named outbound directly, bypassing ordinary routing rules.
    /// The response body is never downloaded and redirects are not followed.
    pub async fn check(
        &self,
        name: &str,
        url: &HealthProbeUrl,
        deadline: Instant,
    ) -> io::Result<Duration> {
        if Instant::now() >= deadline {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "health check timed out",
            ));
        }
        let _permit = timeout_at(
            deadline,
            self.snapshot.health_probe_budget().acquire_owned(),
        )
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "health check timed out"))?
        .map_err(|_| io::Error::other("health probe budget closed"))?;
        self.check_with_permit(name, url, deadline, _permit).await
    }

    /// Run an admitted probe. Schedulers reserve shared capacity before starting
    /// the network deadline, so local contention cannot mark a node dead.
    pub async fn check_with_permit(
        &self,
        name: &str,
        url: &HealthProbeUrl,
        deadline: Instant,
        _permit: Permit,
    ) -> io::Result<Duration> {
        if Instant::now() >= deadline {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "health check timed out",
            ));
        }
        let start = Instant::now();
        timeout_at(
            deadline,
            probe_head(&self.snapshot, &self.tls, name, &url.0),
        )
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "health check timed out"))??;
        Ok(start.elapsed())
    }
}

pub(crate) struct HealthState {
    snapshot: Arc<RuntimeSnapshot>,
    tls: TlsClient,
    budget: Arc<Budget>,
    pending: Arc<Semaphore>,
    groups: Arc<Semaphore>,
    histories: Arc<Mutex<HistoryStore>>,
}

/// Cached history contains no strong runtime pin. A request restores a health
/// state around its own coherent snapshot without loading native trust again.
pub(crate) struct CachedHealth {
    snapshot: Weak<RuntimeSnapshot>,
    tls: TlsClient,
    budget: Arc<Budget>,
    pending: Arc<Semaphore>,
    groups: Arc<Semaphore>,
    histories: Arc<Mutex<HistoryStore>>,
}

impl CachedHealth {
    pub(crate) fn is_live(&self) -> bool {
        self.snapshot.strong_count() != 0
    }
    pub(crate) fn matches(&self, snapshot: &Arc<RuntimeSnapshot>) -> bool {
        self.snapshot.ptr_eq(&Arc::downgrade(snapshot))
    }
    pub(crate) fn restore(&self, snapshot: Arc<RuntimeSnapshot>) -> HealthState {
        HealthState {
            snapshot,
            tls: self.tls.clone(),
            budget: self.budget.clone(),
            pending: self.pending.clone(),
            groups: self.groups.clone(),
            histories: self.histories.clone(),
        }
    }
}

#[derive(Default)]
struct HistoryStore {
    nodes: HashMap<String, NodeHealth>,
    extra_lru: VecDeque<(String, String)>,
}

#[derive(Clone, Serialize)]
struct HistoryEntry {
    time: String,
    delay: u16,
}

struct NodeHealth {
    alive: bool,
    history: VecDeque<HistoryEntry>,
    extra: VecDeque<(String, UrlHealth)>,
}

#[derive(Default, Serialize)]
struct UrlHealth {
    alive: bool,
    history: VecDeque<HistoryEntry>,
}

impl Default for NodeHealth {
    fn default() -> Self {
        Self {
            alive: true,
            history: VecDeque::new(),
            extra: VecDeque::new(),
        }
    }
}

impl HealthState {
    pub(crate) fn new(snapshot: Arc<RuntimeSnapshot>) -> io::Result<Self> {
        let tls = snapshot.verified_tls().get()?;
        Ok(Self::with_tls(snapshot, tls))
    }

    fn with_tls(snapshot: Arc<RuntimeSnapshot>, tls: TlsClient) -> Self {
        Self::for_generation(snapshot, tls, Arc::new(Semaphore::new(MAX_PENDING_PROBES)))
    }

    pub(crate) fn for_generation(
        snapshot: Arc<RuntimeSnapshot>,
        tls: TlsClient,
        pending: Arc<Semaphore>,
    ) -> Self {
        Self {
            budget: snapshot.health_probe_budget(),
            pending,
            snapshot,
            tls,
            groups: Arc::new(Semaphore::new(2)),
            histories: Arc::new(Mutex::new(HistoryStore::default())),
        }
    }

    pub(crate) fn pending_budget(&self) -> Arc<Semaphore> {
        self.pending.clone()
    }

    pub(crate) fn tls_client(&self) -> TlsClient {
        self.tls.clone()
    }

    pub(crate) fn cached(&self) -> CachedHealth {
        CachedHealth {
            snapshot: Arc::downgrade(&self.snapshot),
            tls: self.tls.clone(),
            budget: self.budget.clone(),
            pending: self.pending.clone(),
            groups: self.groups.clone(),
            histories: self.histories.clone(),
        }
    }

    pub(crate) fn overlay_proxy(&self, name: &str, view: &mut Value) {
        let store = self.histories.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(node) = store.nodes.get(name) {
            view["alive"] = json!(node.alive);
            view["history"] = json!(node.history);
            view["extra"] = json!(node
                .extra
                .iter()
                .map(|(url, state)| (url, state))
                .collect::<BTreeMap<_, _>>());
        } else {
            view["alive"] = json!(true);
            view["history"] = json!([]);
            view["extra"] = json!({});
        }
    }

    fn record(&self, name: &str, url: &str, delay: Option<u16>, satisfied: bool) {
        let time = time::OffsetDateTime::now_utc()
            .format(&time::format_description::well_known::Rfc3339)
            .unwrap_or_else(|_| "1970-01-01T00:00:00Z".into());
        let mut store = self.histories.lock().unwrap_or_else(|e| e.into_inner());
        store
            .extra_lru
            .retain(|(node, key)| node != name || key != url);
        let node = store.nodes.entry(name.to_owned()).or_default();
        node.alive = delay.is_some();
        let entry = HistoryEntry {
            time,
            delay: delay.unwrap_or(0),
        };
        node.history.push_back(entry.clone());
        if node.history.len() > 10 {
            node.history.pop_front();
        }
        let mut state = node
            .extra
            .iter()
            .position(|(key, _)| key == url)
            .and_then(|index| node.extra.remove(index))
            .map(|(_, state)| state)
            .unwrap_or_default();
        state.alive = delay.is_some() && satisfied;
        state.history.push_back(HistoryEntry {
            delay: if satisfied { entry.delay } else { 0 },
            ..entry
        });
        if state.history.len() > 10 {
            state.history.pop_front();
        }
        node.extra.push_back((url.to_owned(), state));
        let evicted = if node.extra.len() > 4 {
            node.extra.pop_front().map(|(key, _)| key)
        } else {
            None
        };
        if let Some(key) = evicted {
            store
                .extra_lru
                .retain(|(node, url)| node != name || url != &key);
        }
        store.extra_lru.push_back((name.to_owned(), url.to_owned()));
        if store.extra_lru.len() > MAX_EXTRA_URLS {
            if let Some((name, url)) = store.extra_lru.pop_front() {
                if let Some(node) = store.nodes.get_mut(&name) {
                    node.extra.retain(|(key, _)| key != &url);
                }
            }
        }
    }

    async fn probe(
        &self,
        name: &str,
        url: &HealthUrl,
        expected: &Expected,
        deadline: Instant,
    ) -> ProbeResult {
        if Instant::now() >= deadline {
            return ProbeResult::Unavailable;
        }
        let start = Instant::now();
        let result = timeout_at(deadline, probe_head(&self.snapshot, &self.tls, name, url)).await;
        match result {
            Ok(Ok(status)) => {
                let delay = start.elapsed().as_millis().min(u128::from(u16::MAX)) as u16;
                self.record(name, &url.key, Some(delay), expected.matches(status));
                ProbeResult::Success(delay)
            }
            Ok(Err(_)) => {
                self.record(name, &url.key, None, false);
                ProbeResult::Failure
            }
            Err(_) => {
                self.record(name, &url.key, None, false);
                ProbeResult::Timeout
            }
        }
    }

    async fn admit(&self, deadline: Instant) -> Result<Permit, ()> {
        // A zero queue allowance still permits immediately available work.
        // Tokio's shared FIFO budget prevents this fast path overtaking waiters.
        if let Ok(permit) = self.budget.clone().try_acquire_owned() {
            return Ok(permit);
        }
        if self.budget.is_closed() || Instant::now() >= deadline {
            return Err(());
        }
        let _pending = self.pending.clone().try_acquire_owned().map_err(|_| ())?;
        match timeout_at(deadline, self.budget.clone().acquire_owned()).await {
            Ok(Ok(permit)) if Instant::now() < deadline => Ok(permit),
            _ => Err(()),
        }
    }

    async fn queued_probe<'a>(
        &'a self,
        name: &'a str,
        url: &'a HealthUrl,
        expected: &'a Expected,
        deadline: Instant,
    ) -> (&'a str, ProbeResult) {
        let result = if Instant::now() >= deadline {
            ProbeResult::Unavailable
        } else {
            match self.admit(deadline).await {
                Ok(_permit) => self.probe(name, url, expected, deadline).await,
                Err(()) => ProbeResult::Unavailable,
            }
        };
        (name, result)
    }
}

async fn probe_head(
    snapshot: &RuntimeSnapshot,
    tls: &TlsClient,
    name: &str,
    url: &HealthUrl,
) -> io::Result<u16> {
    let stream = snapshot.connect_tcp_via(name, &url.flow).await?;
    if url.https {
        let mut stream = tls.connect_http1_stream(stream, &url.identity).await?;
        exchange_head(&mut stream, url).await
    } else {
        let mut stream = stream;
        exchange_head(&mut stream, url).await
    }
}

#[derive(Debug, PartialEq, Eq)]
enum ProbeResult {
    Success(u16),
    Failure,
    Timeout,
    Unavailable,
}

struct HealthUrl {
    key: String,
    identity: String,
    authority: String,
    path: String,
    https: bool,
    flow: FlowMetadata,
}

impl HealthUrl {
    fn parse(value: &str) -> Result<Self, ()> {
        if value.len() > MAX_URL_BYTES || value.bytes().any(|b| b <= b' ' || b == 127) {
            return Err(());
        }
        let url = url::Url::parse(value).map_err(|_| ())?;
        if !matches!(url.scheme(), "http" | "https")
            || !url.username().is_empty()
            || url.password().is_some()
            || url.fragment().is_some()
        {
            return Err(());
        }
        let (destination, identity, authority) = match url.host().ok_or(())? {
            url::Host::Domain(host) => (
                Destination::Domain(host.to_owned()),
                host.to_owned(),
                host.to_owned(),
            ),
            url::Host::Ipv4(ip) => (Destination::Ip(ip.into()), ip.to_string(), ip.to_string()),
            url::Host::Ipv6(ip) => (
                Destination::Ip(ip.into()),
                ip.to_string(),
                format!("[{ip}]"),
            ),
        };
        let port = url
            .port_or_known_default()
            .filter(|port| *port != 0)
            .ok_or(())?;
        let authority = if let Some(port) = url.port() {
            format!("{authority}:{port}")
        } else {
            authority
        };
        let path = match url.query() {
            Some(query) => format!("{}?{query}", url.path()),
            None => url.path().to_owned(),
        };
        Ok(Self {
            key: value.to_owned(),
            identity,
            authority,
            path,
            https: url.scheme() == "https",
            flow: FlowMetadata::new(Network::Tcp, destination, port),
        })
    }
}

struct Expected(Vec<(u16, u16)>);
impl Expected {
    fn parse(value: &str) -> Result<Self, ()> {
        let value = value.trim();
        if value.is_empty() || value == "*" {
            return Ok(Self(Vec::new()));
        }
        let parts = value.split(['/', ',']).collect::<Vec<_>>();
        if parts.len() > 28 {
            return Err(());
        }
        let mut ranges = Vec::new();
        for part in parts {
            if part.is_empty() {
                continue;
            }
            let part = part.trim();
            if part.is_empty() {
                ranges.push((0, 0));
                continue;
            }
            let numbers = part.split('-').collect::<Vec<_>>();
            if numbers.len() > 2 {
                return Err(());
            }
            let parse = |number: &str| {
                number
                    .trim_matches(['[', ']', ' '])
                    .parse::<u16>()
                    .map_err(|_| ())
            };
            let start = parse(numbers[0])?;
            let end = if numbers.len() == 2 {
                parse(numbers[1])?
            } else {
                start
            };
            ranges.push((start.min(end), start.max(end)));
        }
        Ok(Self(ranges))
    }
    fn matches(&self, status: u16) -> bool {
        self.0.is_empty()
            || self
                .0
                .iter()
                .any(|(start, end)| (*start..=*end).contains(&status))
    }
}

async fn exchange_head<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    url: &HealthUrl,
) -> io::Result<u16> {
    stream.write_all(format!("HEAD {} HTTP/1.1\r\nHost: {}\r\nUser-Agent: mihomo-rust\r\nConnection: close\r\n\r\n", url.path, url.authority).as_bytes()).await?;
    stream.flush().await?;
    let mut bytes = vec![0; 8192];
    let (mut used, mut offset, mut interim) = (0, 0, 0);
    loop {
        let mut headers = [httparse::EMPTY_HEADER; 64];
        let mut response = httparse::Response::new(&mut headers);
        match response.parse(&bytes[offset..used]) {
            Ok(httparse::Status::Complete(length)) => {
                let code = response
                    .code
                    .filter(|code| *code >= 100)
                    .ok_or_else(|| io::Error::other("invalid health response"))?;
                if code < 200 && code != 101 {
                    interim += 1;
                    if interim > 8 {
                        return Err(io::Error::other("too many informational health responses"));
                    }
                    offset += length;
                    continue;
                }
                return Ok(code);
            }
            Ok(httparse::Status::Partial) => {}
            Err(_) => return Err(io::Error::other("invalid health response")),
        }
        if used == bytes.len() {
            return Err(io::Error::other(
                "health response headers exceed their limit",
            ));
        }
        let count = stream.read(&mut bytes[used..]).await?;
        if count == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "incomplete health response",
            ));
        }
        used += count;
    }
}

struct Query {
    url: HealthUrl,
    timeout: i64,
    expected: Expected,
}
impl Query {
    fn parse(request: &Request, group: bool) -> Result<Self, ()> {
        let mut values = HashMap::new();
        for (key, value) in form_urlencoded::parse(request.uri().query().unwrap_or("").as_bytes()) {
            values
                .entry(key.into_owned())
                .or_insert_with(|| value.into_owned());
        }
        let timeout = values
            .get("timeout")
            .ok_or(())?
            .parse::<i64>()
            .map_err(|_| ())?;
        if (group && i32::try_from(timeout).is_err()) || (!group && i16::try_from(timeout).is_err())
        {
            return Err(());
        }
        Ok(Self {
            url: HealthUrl::parse(values.get("url").ok_or(())?)?,
            timeout,
            expected: Expected::parse(values.get("expected").map(String::as_str).unwrap_or(""))?,
        })
    }
    fn deadline(&self) -> Instant {
        Instant::now() + self.network_timeout()
    }
    fn network_timeout(&self) -> Duration {
        Duration::from_millis((self.timeout.max(0) as u64).min(MAX_TIMEOUT_MS))
    }
    fn admission_deadline(&self) -> Instant {
        // Reserve the full network timeout within the controller's existing
        // 31-second operation limit, with one second for response delivery.
        Instant::now()
            + Duration::from_millis(MAX_TIMEOUT_MS)
                .saturating_sub(self.network_timeout())
                .min(MAX_ADMISSION_WAIT)
    }
}

pub(crate) async fn proxy_delay(
    State(state): State<crate::ApiState>,
    Path(name): Path<String>,
    request: Request,
) -> Response {
    if state.snapshot.proxy_info(&name).is_none() {
        return error(StatusCode::NOT_FOUND, "Resource not found");
    }
    let Ok(query) = Query::parse(&request, false) else {
        return error(StatusCode::BAD_REQUEST, "Body invalid");
    };
    if query.timeout <= 0 {
        state.health.record(&name, &query.url.key, None, false);
        return error(StatusCode::GATEWAY_TIMEOUT, "Timeout");
    }
    let Ok(_permit) = state.health.admit(query.admission_deadline()).await else {
        return error(
            StatusCode::SERVICE_UNAVAILABLE,
            "Health check capacity exhausted",
        );
    };
    match state
        .health
        .probe(&name, &query.url, &query.expected, query.deadline())
        .await
    {
        ProbeResult::Success(delay) if delay != 0 => {
            crate::router::json_serialized(&json!({"delay": delay}), PROXY_DELAY_RESPONSE_LIMIT)
        }
        ProbeResult::Timeout => error(StatusCode::GATEWAY_TIMEOUT, "Timeout"),
        ProbeResult::Unavailable => error(
            StatusCode::SERVICE_UNAVAILABLE,
            "Health check capacity exhausted",
        ),
        _ => error(
            StatusCode::SERVICE_UNAVAILABLE,
            "An error occurred in the delay test",
        ),
    }
}

pub(crate) async fn group_delay(
    State(state): State<ApiState>,
    Path(name): Path<String>,
    request: Request,
) -> Response {
    let Some(info) = state.snapshot.proxy_info(&name).filter(|info| {
        matches!(
            info.kind,
            "Selector" | "URLTest" | "Fallback" | "LoadBalance"
        )
    }) else {
        return error(StatusCode::NOT_FOUND, "Resource not found");
    };
    let members = info
        .all
        .iter()
        .copied()
        .collect::<std::collections::BTreeSet<_>>();
    // Go group delay releases URLTest/Fallback overrides before validating
    // query arguments. Single-proxy delay and other group kinds keep pins.
    if matches!(info.kind, "URLTest" | "Fallback") && state.snapshot.try_unfix_group(&name).is_err()
    {
        return error(StatusCode::CONFLICT, "Selection unavailable");
    }
    let Ok(mut query) = Query::parse(&request, true) else {
        return error(StatusCode::BAD_REQUEST, "Body invalid");
    };
    if info.kind == "URLTest" {
        let Some(plan) = state
            .snapshot
            .automatic_group_plans()
            .iter()
            .find(|plan| plan.name == name)
        else {
            return error(
                StatusCode::SERVICE_UNAVAILABLE,
                "Group health check configuration unavailable",
            );
        };
        let Ok(url) = HealthUrl::parse(&plan.url) else {
            return error(
                StatusCode::SERVICE_UNAVAILABLE,
                "Group health check configuration unavailable",
            );
        };
        query.url = url;
    }
    if query.timeout <= 0 {
        return error(
            StatusCode::GATEWAY_TIMEOUT,
            "get delay: all proxies timeout",
        );
    }
    let Ok(_group) = state.health.groups.try_acquire() else {
        return error(
            StatusCode::SERVICE_UNAVAILABLE,
            "Health check capacity exhausted",
        );
    };
    let deadline = query.deadline();
    let mut members = members.into_iter();
    let mut probes = FuturesUnordered::new();
    for member in members.by_ref().take(MAX_PROBES) {
        probes.push(
            state
                .health
                .queued_probe(member, &query.url, &query.expected, deadline),
        );
    }
    let mut results = BTreeMap::new();
    let mut attempted = false;
    while let Some((name, result)) = probes.next().await {
        attempted |= result != ProbeResult::Unavailable;
        if let ProbeResult::Success(delay) = result {
            results.insert(name, delay);
        }
        if let Some(member) = members.next() {
            probes.push(
                state
                    .health
                    .queued_probe(member, &query.url, &query.expected, deadline),
            );
        }
    }
    if results.is_empty() {
        if attempted {
            error(
                StatusCode::GATEWAY_TIMEOUT,
                "get delay: all proxies timeout",
            )
        } else {
            error(
                StatusCode::SERVICE_UNAVAILABLE,
                "Health check capacity exhausted",
            )
        }
    } else {
        reply_json(json!(results))
    }
}

#[cfg(test)]
#[path = "health_tests.rs"]
mod tests;

#[cfg(test)]
#[path = "health_lifecycle_tests.rs"]
mod lifecycle_tests;
