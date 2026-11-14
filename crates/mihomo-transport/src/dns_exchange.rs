//! Full-message DNS exchange over UDP, TCP, verified TLS and HTTPS endpoints.
//!
//! DNS wire parsing/encoding belongs to Hickory. Tokio owns sockets, absolute
//! deadlines and admission: at most 16 parent jobs per client and 16 actual
//! network attempts across all roles sharing a DnsBudget. Up to eight upstream
//! attempts per group are polled inside the parent job, without spawned child tasks.

use std::collections::HashMap;
use std::fmt;
use std::future::{poll_fn, Future};
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::task::Poll;
use std::time::Duration;

use futures_util::future::maybe_done;
use hickory_resolver::proto::op::{Header, Message, MessageType, OpCode, Query, ResponseCode};
use hickory_resolver::proto::rr::{DNSClass, Name, RecordType};
use hickory_resolver::proto::serialize::binary::{BinDecodable, BinDecoder};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};
use tokio::sync::{oneshot, watch, Mutex, OwnedSemaphorePermit, Semaphore, TryAcquireError};
use tokio::task::JoinSet;
use tokio::time::Instant;

pub const MAX_DNS_MESSAGE_BYTES: usize = u16::MAX as usize;
const MAX_RECORDS: usize = 1024;
const MAX_ENDPOINTS: usize = 8;
const MAX_WORK: usize = 16;
const MAX_IDLE_STREAMS: usize = 8;
const MAX_ROUTED_WORK: usize = 8;
const MAX_BOOTSTRAP_WORK: usize = 4;
const MAX_DISCARDS: usize = 16;
const MAX_FALLBACK_DOMAIN_KEY_BYTES: usize = 1024;
const DEADLINE: Duration = Duration::from_secs(5);

#[path = "dns_stream_pool.rs"]
mod stream_pool;
use stream_pool::{StreamKey, StreamPool};

use crate::dns_cache::{CacheKey, DnsCache, RefreshGuard};
pub use crate::dns_cache::{DnsCacheBudget, DnsCacheOptions};
pub use crate::dns_endpoint::{DnsEndpoint, DnsProtocol, DohEndpoint, DotEndpoint};

/// A pre-resolved endpoint retains its hostname only for rule matching and TLS.
/// Dialers must connect the supplied address rather than resolve the host again.
#[derive(Clone, Copy)]
pub struct DnsDialTarget<'a> {
    pub address: SocketAddr,
    pub host: Option<&'a str>,
}

/// One admitted endpoint's independent DNS root. Its resolving slot is
/// released as soon as resolution finishes, before a proxy can need this root.
/// Routing and connection share this attempt's success or failure; a later
/// endpoint attempt may retry independently.
pub struct DnsBootstrap<'a> {
    host: &'a str,
    resolver: &'a crate::AddressResolver,
    slot: std::sync::Mutex<Option<OwnedSemaphorePermit>>,
    result: tokio::sync::OnceCell<Result<IpAddr, io::ErrorKind>>,
}
impl DnsBootstrap<'_> {
    pub async fn lookup(&self, host: &str) -> io::Result<IpAddr> {
        if host != self.host {
            return Err(invalid_input(
                "DNS bootstrap hostname does not match endpoint",
            ));
        }
        let result = self
            .result
            .get_or_init(|| async {
                let result = self
                    .resolver
                    .lookup_ip(host)
                    .await
                    .map_err(|error| error.kind())
                    .and_then(|addresses| {
                        addresses
                            .into_iter()
                            .next()
                            .ok_or(io::ErrorKind::InvalidData)
                    });
                self.release();
                result
            })
            .await;
        (*result).map_err(|kind| io::Error::new(kind, "DNS bootstrap lookup failed"))
    }
    pub fn release(&self) {
        self.slot
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take();
    }
}

/// Selection runs for service and internal address queries alike. A selected
/// nonempty group replaces main/fallback; an error must never fail open.
pub struct DnsPolicySelection {
    pub endpoints: Option<Arc<[DnsEndpoint]>>,
    pub generation: u64,
}

pub trait DnsPolicy: Send + Sync {
    fn select(&self, domain: &str) -> io::Result<Option<Arc<[DnsEndpoint]>>>;
    fn select_for_cache(&self, domain: &str) -> io::Result<DnsPolicySelection> {
        let generation = self.generation();
        let endpoints = self.select(domain)?;
        if generation != self.generation() {
            return Err(io::Error::new(
                io::ErrorKind::WouldBlock,
                "DNS policy changed during selection",
            ));
        }
        Ok(DnsPolicySelection {
            endpoints,
            generation,
        })
    }
    /// Changes to dynamically selected upstreams must advance this identity.
    fn generation(&self) -> u64 {
        0
    }
}

#[derive(Clone, Default)]
pub struct DnsClientOptions {
    pub bootstrap: Option<Arc<crate::AddressResolver>>,
    pub tls: Option<Arc<crate::TlsClient>>,
    pub policy: Option<Arc<dyn DnsPolicy>>,
    pub cache: Option<DnsCacheOptions>,
}

/// Caller-owned, cancellable DNS transport operations. No additional runtime
/// or per-socket task is needed by a routed dialer.
pub type DnsFuture<'a, T> = Pin<Box<dyn Future<Output = io::Result<T>> + Send + 'a>>;

pub trait DnsStream: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> DnsStream for T {}

/// A connected logical datagram channel. `recv` returns the unwrapped source
/// endpoint, which the DNS client still validates before accepting a response.
pub trait DnsDatagram: Send {
    fn send<'a>(&'a mut self, wire: &'a [u8]) -> DnsFuture<'a, usize>;
    fn recv<'a>(&'a mut self, buffer: &'a mut [u8]) -> DnsFuture<'a, (usize, SocketAddr)>;
}

/// One completed routing decision and a lazy, one-use connector for that exact
/// path. `route` is scoped to this client's immutable dialer: equal values must
/// identify interchangeable final upstream paths, not a group or cache epoch.
/// `address` is the logical DNS destination after independent bootstrap.
/// The connector must not select a route or resolve that destination again.
/// Successful reuse drops the connector without polling it; stale recovery may
/// consume it once. Idle streams never own the connector.
pub struct PreparedDnsTcp {
    pub address: SocketAddr,
    pub route: u64,
    pub connect: DnsFuture<'static, Box<dyn DnsStream>>,
}

/// Optional rule-aware network boundary. Errors propagate without retrying a
/// direct socket. Truncated UDP answers obtain a fresh TCP routing decision.
pub trait DnsDialer: Send + Sync {
    fn connect_tcp(&self, address: SocketAddr) -> DnsFuture<'_, Box<dyn DnsStream>>;
    fn connect_udp(&self, address: SocketAddr) -> DnsFuture<'_, Box<dyn DnsDatagram>>;
    /// Opt in only when the current route can be identified before dialing.
    /// An error is terminal; only None uses the legacy, unpooled connector.
    fn prepare_tcp_target<'a>(
        &'a self,
        _target: DnsDialTarget<'a>,
    ) -> DnsFuture<'a, Option<PreparedDnsTcp>> {
        Box::pin(async { Ok(None) })
    }
    /// Preserve domain-rule-before-bootstrap ordering. A successful plan owns
    /// its resolved address; it cannot retain this borrowed bootstrap owner.
    fn prepare_tcp_hostname<'a>(
        &'a self,
        _host: &'a str,
        _port: u16,
        _bootstrap: &'a DnsBootstrap<'_>,
    ) -> DnsFuture<'a, Option<PreparedDnsTcp>> {
        Box::pin(async { Ok(None) })
    }
    fn connect_tcp_target<'a>(
        &'a self,
        target: DnsDialTarget<'a>,
    ) -> DnsFuture<'a, Box<dyn DnsStream>> {
        self.connect_tcp(target.address)
    }
    fn connect_tcp_hostname<'a>(
        &'a self,
        host: &'a str,
        port: u16,
        bootstrap: &'a DnsBootstrap<'_>,
    ) -> DnsFuture<'a, Box<dyn DnsStream>> {
        Box::pin(async move {
            let ip = bootstrap.lookup(host).await?;
            self.connect_tcp_target(DnsDialTarget {
                address: SocketAddr::new(ip, port),
                host: Some(host),
            })
            .await
        })
    }
}

/// A fixed network-work cap shared by service, proxy and bootstrap roles.
/// A role's shutdown never closes this budget for other independent roles.
pub struct DnsBudget {
    network: Arc<Semaphore>,
    // Idle descriptors do not occupy query work or bootstrap capacity.
    idle_streams: Arc<Semaphore>,
    // Routed queries may bootstrap a domain-named proxy with this same global
    // budget. Limit them to eight, leaving capacity for bootstrap exchanges.
    routed: Arc<Semaphore>,
    // Middle attempts may need the literal root while routed owners retain
    // eight outer slots. Four resolving endpoints leave four root slots.
    bootstrap: Arc<Semaphore>,
}
impl Default for DnsBudget {
    fn default() -> Self {
        Self::new()
    }
}
impl DnsBudget {
    pub fn new() -> Self {
        Self {
            network: Arc::new(Semaphore::new(MAX_WORK)),
            idle_streams: Arc::new(Semaphore::new(MAX_IDLE_STREAMS)),
            routed: Arc::new(Semaphore::new(MAX_ROUTED_WORK)),
            bootstrap: Arc::new(Semaphore::new(MAX_BOOTSTRAP_WORK)),
        }
    }
    pub fn available_work(&self) -> usize {
        self.network.available_permits()
    }
}
impl fmt::Debug for DnsBudget {
    fn fmt(&self, output: &mut fmt::Formatter<'_>) -> fmt::Result {
        output
            .debug_struct("DnsBudget")
            .field("available_work", &self.available_work())
            .finish()
    }
}

/// Pure domain selection and fallible main-answer IP qualification.
/// Configuration and geodata matching remain outside the transport layer.
pub trait DnsFallbackFilter: Send + Sync {
    fn matches_domain(&self, name: &str) -> bool;
    fn rejects_main_ip(&self, ip: IpAddr) -> io::Result<bool>;
}

#[derive(Clone)]
pub struct DnsFallback {
    pub endpoints: Vec<DnsEndpoint>,
    pub lazy: bool,
    pub filter: Arc<dyn DnsFallbackFilter>,
}

struct State {
    endpoints: Vec<DnsEndpoint>,
    fallback: Option<DnsFallback>,
    budget: Arc<DnsBudget>,
    dialer: Option<Arc<dyn DnsDialer>>,
    options: DnsClientOptions,
    cache: Option<Arc<DnsCache>>,
    inflight: std::sync::Mutex<HashMap<CacheKey, Arc<Pending>>>,
    streams: StreamPool,
    stop: watch::Sender<bool>,
}

struct QueryPlan {
    selected: Option<Arc<[DnsEndpoint]>>,
    key: Option<CacheKey>,
}

type SharedReply = Result<Box<[u8]>, io::ErrorKind>;
struct Pending {
    reply: watch::Sender<Option<Arc<SharedReply>>>,
}
struct PendingGuard {
    state: Arc<State>,
    key: CacheKey,
    pending: Arc<Pending>,
}
impl Drop for PendingGuard {
    fn drop(&mut self) {
        let mut inflight = self
            .state
            .inflight
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if inflight
            .get(&self.key)
            .is_some_and(|pending| Arc::ptr_eq(pending, &self.pending))
        {
            inflight.remove(&self.key);
        }
    }
}
enum PendingAdmission {
    Leader(PendingGuard),
    Follower(watch::Receiver<Option<Arc<SharedReply>>>),
}

pub struct DnsClient {
    state: Arc<State>,
    admission: Arc<Semaphore>,
    jobs: Mutex<JoinSet<()>>,
}
impl fmt::Debug for DnsClient {
    fn fmt(&self, output: &mut fmt::Formatter<'_>) -> fmt::Result {
        output
            .debug_struct("DnsClient")
            .field("closed", &*self.state.stop.borrow())
            .finish_non_exhaustive()
    }
}
impl DnsClient {
    pub(crate) fn policy_generation(&self) -> u64 {
        self.state
            .options
            .policy
            .as_ref()
            .map_or(0, |policy| policy.generation())
    }
    pub fn new(endpoints: Vec<DnsEndpoint>, budget: Arc<DnsBudget>) -> io::Result<Self> {
        Self::configured(endpoints, None, budget, None)
    }

    pub fn with_fallback(
        main: Vec<DnsEndpoint>,
        fallback: DnsFallback,
        budget: Arc<DnsBudget>,
    ) -> io::Result<Self> {
        Self::configured(main, Some(fallback), budget, None)
    }

    /// Apply the dialer to both main and fallback attempts. Bootstrap clients
    /// must use `new`/`with_fallback` so proxy endpoint DNS stays independent.
    pub fn with_dialer(
        endpoints: Vec<DnsEndpoint>,
        fallback: Option<DnsFallback>,
        budget: Arc<DnsBudget>,
        dialer: Arc<dyn DnsDialer>,
    ) -> io::Result<Self> {
        Self::configured(endpoints, fallback, budget, Some(dialer))
    }

    fn configured(
        endpoints: Vec<DnsEndpoint>,
        fallback: Option<DnsFallback>,
        budget: Arc<DnsBudget>,
        dialer: Option<Arc<dyn DnsDialer>>,
    ) -> io::Result<Self> {
        Self::with_options(
            endpoints,
            fallback,
            budget,
            dialer,
            DnsClientOptions::default(),
        )
    }

    pub fn with_options(
        endpoints: Vec<DnsEndpoint>,
        fallback: Option<DnsFallback>,
        budget: Arc<DnsBudget>,
        dialer: Option<Arc<dyn DnsDialer>>,
        options: DnsClientOptions,
    ) -> io::Result<Self> {
        for group in
            std::iter::once(&endpoints).chain(fallback.iter().map(|value| &value.endpoints))
        {
            if group.is_empty()
                || group.len() > MAX_ENDPOINTS
                || group.iter().any(|endpoint| match endpoint {
                    DnsEndpoint::Plain { address, .. } => address.port() == 0,
                    DnsEndpoint::Https(endpoint) => {
                        endpoint.port == 0
                            || options.tls.is_none()
                            || endpoint.ip.is_none() && options.bootstrap.is_none()
                    }
                    DnsEndpoint::Tls(endpoint) => {
                        endpoint.port == 0
                            || !crate::valid_tls_server_name(&endpoint.host)
                            || options.tls.is_none()
                            || endpoint.ip.is_none() && options.bootstrap.is_none()
                    }
                })
            {
                return Err(invalid_input(
                    "DNS endpoint configuration exceeds its bounds",
                ));
            }
        }
        let cache = options
            .cache
            .as_ref()
            .map(|cache| DnsCache::new(cache.capacity, cache.budget.clone()))
            .transpose()?;
        let (stop, _) = watch::channel(false);
        let streams = StreamPool::new(budget.idle_streams.clone());
        Ok(Self {
            state: Arc::new(State {
                endpoints,
                fallback,
                budget,
                dialer,
                options,
                cache,
                inflight: std::sync::Mutex::new(HashMap::new()),
                streams,
                stop,
            }),
            admission: Arc::new(Semaphore::new(MAX_WORK)),
            jobs: Mutex::new(JoinSet::new()),
        })
    }

    /// Misses and refreshes share bounded owned jobs. Cache hits complete
    /// synchronously; refresh saturation cannot prevent an available answer.
    /// Cancelling a caller does not release its owned job/attempt permits.
    pub async fn exchange(&self, request: Message) -> io::Result<Message> {
        if self.admission.is_closed() {
            return Err(closed());
        }
        validate_request(&request)?;
        let deadline = Instant::now() + DEADLINE;
        let plan = self.plan(&request)?;
        if let Some(hit) = self
            .state
            .cache
            .as_ref()
            .zip(plan.key.as_ref())
            .and_then(|(cache, key)| cache.lookup(key, &request))
        {
            if let Some(refresh) = hit.refresh {
                self.refresh_if_admitted(request, plan, refresh, deadline)
                    .await?;
            }
            return Ok(hit.message);
        }
        let permit = self
            .admission
            .clone()
            .try_acquire_owned()
            .map_err(admission_error)?;
        let (sender, receiver) = oneshot::channel();
        {
            let mut jobs = self.jobs.lock().await;
            while jobs.try_join_next().is_some() {}
            if self.admission.is_closed() {
                return Err(closed());
            }
            let state = self.state.clone();
            jobs.spawn(async move {
                let _permit = permit;
                let result = exchange_shared(state, request, plan, deadline).await;
                let _ = sender.send(result);
            });
        }
        receiver.await.map_err(|_| closed())?
    }

    /// Bridge for AddressResolver's already-owned, separately bounded CPU job.
    /// No extra job is spawned, and only actual socket attempts take the shared
    /// network permit. Cancelling that address job drops sockets immediately.
    pub(crate) async fn exchange_in_current_task(&self, request: Message) -> io::Result<Message> {
        if self.admission.is_closed() {
            return Err(closed());
        }
        validate_request(&request)?;
        let deadline = Instant::now() + DEADLINE;
        let plan = self.plan(&request)?;
        if let Some(hit) = self
            .state
            .cache
            .as_ref()
            .zip(plan.key.as_ref())
            .and_then(|(cache, key)| cache.lookup(key, &request))
        {
            if let Some(refresh) = hit.refresh {
                self.refresh_if_admitted(request, plan, refresh, deadline)
                    .await?;
            }
            return Ok(hit.message);
        }
        exchange_shared(self.state.clone(), request, plan, deadline).await
    }

    fn plan(&self, request: &Message) -> io::Result<QueryPlan> {
        let selection = match &self.state.options.policy {
            Some(policy) => {
                policy.select_for_cache(&dns_matcher_domain(request.queries[0].name())?)?
            }
            None => DnsPolicySelection {
                endpoints: None,
                generation: 0,
            },
        };
        if selection
            .endpoints
            .as_ref()
            .is_some_and(|group| group.len() > MAX_ENDPOINTS)
        {
            return Err(invalid_input("DNS policy endpoint count exceeds its bound"));
        }
        Ok(QueryPlan {
            selected: selection.endpoints.filter(|group| !group.is_empty()),
            key: if self.state.cache.is_some() {
                CacheKey::new(request, selection.generation)?
            } else {
                None
            },
        })
    }

    async fn refresh(
        &self,
        request: Message,
        plan: QueryPlan,
        permit: OwnedSemaphorePermit,
        refresh: RefreshGuard,
        deadline: Instant,
    ) -> io::Result<()> {
        let mut jobs = self.jobs.lock().await;
        while jobs.try_join_next().is_some() {}
        if self.admission.is_closed() {
            return Err(closed());
        }
        let state = self.state.clone();
        jobs.spawn(async move {
            let (_permit, _refresh) = (permit, refresh);
            // Refresh failures retain stale data; there is no unowned retry.
            let _ = exchange_shared(state, request, plan, deadline).await;
        });
        Ok(())
    }

    async fn refresh_if_admitted(
        &self,
        request: Message,
        plan: QueryPlan,
        refresh: RefreshGuard,
        deadline: Instant,
    ) -> io::Result<()> {
        match self.admission.clone().try_acquire_owned() {
            Ok(permit) => self.refresh(request, plan, permit, refresh, deadline).await,
            Err(TryAcquireError::Closed) => Err(closed()),
            Err(TryAcquireError::NoPermits) => Ok(()),
        }
    }

    pub async fn shutdown(&self) {
        self.admission.close();
        self.state.stop.send_replace(true);
        self.state.streams.close();
        *self
            .state
            .inflight
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = HashMap::new();
        if let Some(cache) = &self.state.cache {
            cache.clear();
        }
        self.jobs.lock().await.shutdown().await;
        self.state.streams.shutdown().await;
    }
}
impl Drop for DnsClient {
    fn drop(&mut self) {
        self.admission.close();
        self.state.stop.send_replace(true);
        self.state.streams.close();
        *self
            .state
            .inflight
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = HashMap::new();
        if let Some(cache) = &self.state.cache {
            cache.clear();
        }
        // JoinSet drops/aborts jobs; none of them retains an Arc<DnsClient>.
    }
}

async fn exchange_shared(
    state: Arc<State>,
    request: Message,
    plan: QueryPlan,
    deadline: Instant,
) -> io::Result<Message> {
    let Some(key) = plan.key.clone() else {
        return exchange_owned(state, request, plan, deadline).await;
    };
    let admission = {
        let mut inflight = state
            .inflight
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if *state.stop.borrow() {
            return Err(closed());
        }
        if let Some(pending) = inflight.get(&key) {
            PendingAdmission::Follower(pending.reply.subscribe())
        } else {
            // A caller can queue behind jobs.lock after observing a miss while
            // a raw address job finishes and removes its leader in between.
            if let Some(hit) = state
                .cache
                .as_ref()
                .and_then(|cache| cache.lookup(&key, &request))
            {
                if !hit.stale {
                    return Ok(hit.message);
                }
            }
            // Service jobs and raw address jobs each admit at most sixteen.
            if inflight.len() >= MAX_WORK * 2 {
                return Err(admission_error(TryAcquireError::NoPermits));
            }
            let (reply, _) = watch::channel(None);
            let pending = Arc::new(Pending { reply });
            inflight.insert(key.clone(), pending.clone());
            PendingAdmission::Leader(PendingGuard {
                state: state.clone(),
                key,
                pending,
            })
        }
    };
    match admission {
        PendingAdmission::Leader(guard) => {
            let result = exchange_owned(state, request, plan, deadline).await;
            let reply = match &result {
                Ok(message) => message
                    .to_vec()
                    .ok()
                    .filter(|wire| wire.len() <= MAX_DNS_MESSAGE_BYTES)
                    .map(Vec::into_boxed_slice)
                    .ok_or(io::ErrorKind::InvalidData),
                Err(error) => Err(error.kind()),
            };
            guard.pending.reply.send_replace(Some(Arc::new(reply)));
            result
        }
        PendingAdmission::Follower(mut receiver) => {
            let mut stop = state.stop.subscribe();
            if *stop.borrow() {
                return Err(closed());
            }
            let wait = async {
                loop {
                    if let Some(reply) = receiver.borrow_and_update().clone() {
                        return match &*reply {
                            Ok(wire) => decode_message(wire).map(|mut message| {
                                message.metadata.id = request.id;
                                message.queries = request.queries.clone();
                                message
                            }),
                            Err(kind) => Err(io::Error::new(*kind, "shared DNS query failed")),
                        };
                    }
                    receiver.changed().await.map_err(|_| closed())?;
                }
            };
            tokio::select! {
                biased;
                _ = stop.changed() => Err(closed()),
                result = tokio::time::timeout_at(deadline, wait) => result.unwrap_or_else(|_| Err(io::Error::new(io::ErrorKind::TimedOut, "DNS query deadline exceeded"))),
            }
        }
    }
}

async fn exchange_owned(
    state: Arc<State>,
    request: Message,
    plan: QueryPlan,
    deadline: Instant,
) -> io::Result<Message> {
    let mut stop = state.stop.subscribe();
    if *stop.borrow() {
        return Err(closed());
    }
    let exchanges = async {
        if let Some(endpoints) = &plan.selected {
            return exchange_group(
                admit(endpoints, &state.budget, state.dialer.is_some()),
                &request,
                state.dialer.as_deref(),
                &state.options,
                &state.streams,
            )
            .await;
        }
        let fallback = state.fallback.as_ref().filter(|_| is_ip_request(&request));
        let Some(fallback) = fallback else {
            return exchange_group(
                admit(&state.endpoints, &state.budget, state.dialer.is_some()),
                &request,
                state.dialer.as_deref(),
                &state.options,
                &state.streams,
            )
            .await;
        };
        let domain = dns_matcher_domain(request.queries[0].name())?;
        if !domain.is_empty() && fallback.filter.matches_domain(&domain) {
            return exchange_group(
                admit(&fallback.endpoints, &state.budget, state.dialer.is_some()),
                &request,
                state.dialer.as_deref(),
                &state.options,
                &state.streams,
            )
            .await;
        }
        if fallback.lazy {
            if let Ok(message) = exchange_group(
                admit(&state.endpoints, &state.budget, state.dialer.is_some()),
                &request,
                state.dialer.as_deref(),
                &state.options,
                &state.streams,
            )
            .await
            {
                if qualified_main(&message, fallback.filter.as_ref())? {
                    return Ok(message);
                }
            }
            return exchange_group(
                admit(&fallback.endpoints, &state.budget, state.dialer.is_some()),
                &request,
                state.dialer.as_deref(),
                &state.options,
                &state.streams,
            )
            .await;
        }
        // Alternate admission so another role leaving only part of the budget
        // cannot let one group consume every available attempt before the other.
        let mut main = Vec::with_capacity(state.endpoints.len());
        let mut backup = Vec::with_capacity(fallback.endpoints.len());
        for index in 0..state.endpoints.len().max(fallback.endpoints.len()) {
            for (endpoints, admitted) in [
                (&state.endpoints, &mut main),
                (&fallback.endpoints, &mut backup),
            ] {
                if let Some(endpoint) = endpoints.get(index) {
                    if let Some(attempt) =
                        admit_one(endpoint.clone(), &state.budget, state.dialer.is_some())
                    {
                        admitted.push(attempt);
                    }
                }
            }
        }
        let main = maybe_done(exchange_group(
            main,
            &request,
            state.dialer.as_deref(),
            &state.options,
            &state.streams,
        ));
        let backup = maybe_done(exchange_group(
            backup,
            &request,
            state.dialer.as_deref(),
            &state.options,
            &state.streams,
        ));
        tokio::pin!(main, backup);
        let mut main_checked = false;
        poll_fn(|cx| {
            if !main_checked {
                let _ = main.as_mut().poll(cx);
            }
            // Poll both admitted groups before inspecting a ready main result.
            // A ready backup is retained, but never answers ahead of main.
            let _ = backup.as_mut().poll(cx);
            if !main_checked {
                if let Some(result) = main.as_mut().take_output() {
                    main_checked = true;
                    if let Ok(message) = result {
                        match qualified_main(&message, fallback.filter.as_ref()) {
                            Ok(true) => return Poll::Ready(Ok(message)),
                            Ok(false) => {}
                            Err(error) => return Poll::Ready(Err(error)),
                        }
                    }
                }
            }
            if main_checked {
                if let Some(result) = backup.as_mut().take_output() {
                    return Poll::Ready(result);
                }
            }
            Poll::Pending
        })
        .await
    };
    let result = tokio::select! {
        biased;
        _ = stop.changed() => Err(closed()),
        result = tokio::time::timeout_at(deadline, exchanges) => result.unwrap_or_else(|_| Err(io::Error::new(io::ErrorKind::TimedOut, "DNS query deadline exceeded"))),
    };
    if let (Ok(message), Some(cache), Some(key)) = (&result, &state.cache, plan.key) {
        cache.insert(key, message);
    }
    result
}

struct AdmittedAttempt {
    endpoint: DnsEndpoint,
    permit: OwnedSemaphorePermit,
    routed_permit: Option<OwnedSemaphorePermit>,
    bootstrap_permit: Option<OwnedSemaphorePermit>,
}

fn admit_one(endpoint: DnsEndpoint, budget: &DnsBudget, routed: bool) -> Option<AdmittedAttempt> {
    let routed_permit = if routed {
        Some(budget.routed.clone().try_acquire_owned().ok()?)
    } else {
        None
    };
    let bootstrap_permit = if endpoint.needs_bootstrap() {
        Some(budget.bootstrap.clone().try_acquire_owned().ok()?)
    } else {
        None
    };
    let permit = budget.network.clone().try_acquire_owned().ok()?;
    Some(AdmittedAttempt {
        endpoint,
        permit,
        routed_permit,
        bootstrap_permit,
    })
}

fn admit(endpoints: &[DnsEndpoint], budget: &DnsBudget, routed: bool) -> Vec<AdmittedAttempt> {
    let mut admitted = Vec::with_capacity(endpoints.len());
    for endpoint in endpoints {
        let Some(attempt) = admit_one(endpoint.clone(), budget, routed) else {
            break;
        };
        admitted.push(attempt);
    }
    admitted
}

async fn exchange_group(
    admitted: Vec<AdmittedAttempt>,
    request: &Message,
    dialer: Option<&dyn DnsDialer>,
    options: &DnsClientOptions,
    streams: &StreamPool,
) -> io::Result<Message> {
    if admitted.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::WouldBlock,
            "DNS network work budget exhausted",
        ));
    }
    let mut attempts: Vec<_> = admitted
        .into_iter()
        .map(|attempt| {
            let request = request.clone();
            Some(Box::pin(async move {
                let _permit = attempt.permit;
                let _routed_permit = attempt.routed_permit;
                exchange_one(
                    attempt.endpoint,
                    request,
                    dialer,
                    options,
                    attempt.bootstrap_permit,
                    streams,
                )
                .await
            }))
        })
        .collect();
    let mut last_error = None;
    poll_fn(|cx| {
        let mut winner = None;
        for attempt in &mut attempts {
            let Some(future) = attempt else {
                continue;
            };
            let Poll::Ready(response) = future.as_mut().poll(cx) else {
                continue;
            };
            *attempt = None;
            match response {
                // Go batchExchange skips these failures; NXDOMAIN and NODATA
                // remain ordinary winning packets within either group.
                Ok(message)
                    if !matches!(
                        message.response_code,
                        ResponseCode::ServFail | ResponseCode::Refused
                    ) =>
                {
                    if winner.is_none() {
                        winner = Some(message);
                    }
                }
                Ok(_) => {
                    last_error = Some(io::Error::other("DNS upstream returned a failure response"));
                }
                Err(error) => last_error = Some(error),
            }
        }
        // Every admitted attempt has been polled before a winner can return.
        if let Some(message) = winner {
            return Poll::Ready(Ok(message));
        }
        if attempts.iter().all(Option::is_none) {
            return Poll::Ready(Err(last_error
                .take()
                .unwrap_or_else(|| io::Error::other("DNS upstream query failed"))));
        }
        Poll::Pending
    })
    .await
}

fn is_ip_request(request: &Message) -> bool {
    let question = &request.queries[0];
    question.query_class() == DNSClass::IN
        && matches!(
            question.query_type(),
            RecordType::A | RecordType::AAAA | RecordType::CNAME
        )
}

/// Render Go-compatible ASCII DNS presentation for domain matchers. This key
/// preserves wire letter case, uses decimal escapes and never changes the
/// original message or assumes the question is a valid hostname.
pub fn dns_matcher_domain(name: &Name) -> io::Result<String> {
    let mut key = String::new();
    for label in name.iter() {
        for &byte in label {
            match byte {
                b'.' | b' ' | b'\'' | b'@' | b';' | b'(' | b')' | b'"' | b'\\' => {
                    key.push('\\');
                    key.push(char::from(byte));
                }
                0x20..=0x7e => key.push(char::from(byte)),
                _ => {
                    key.push('\\');
                    key.push(char::from(b'0' + byte / 100));
                    key.push(char::from(b'0' + byte / 10 % 10));
                    key.push(char::from(b'0' + byte % 10));
                }
            }
            if key.len() > MAX_FALLBACK_DOMAIN_KEY_BYTES {
                return Err(invalid_input("DNS fallback domain key exceeds its bounds"));
            }
        }
        key.push('.');
    }
    // Deliberately reproduce Go's miekg presentation and msgToDomain TrimRight,
    // including a literal last-label dot leaving a trailing escape backslash.
    // This is only a matcher key; the original wire Message is unchanged.
    key.truncate(key.trim_end_matches('.').len());
    Ok(key)
}

#[cfg(test)]
#[test]
fn public_dns_matcher_key_preserves_case_and_uses_go_decimal_escapes() {
    let name = Name::from_labels([
        &[255u8, 0, b'\n', b'.', b'\\', b'A'][..],
        b"test".as_slice(),
    ])
    .unwrap();
    assert_eq!(
        dns_matcher_domain(&name).unwrap(),
        r"\255\000\010\.\\A.test"
    );
    assert_eq!(dns_matcher_domain(&Name::root()).unwrap(), "");
    assert_eq!(
        dns_matcher_domain(&Name::from_ascii("MiXeD.Test.").unwrap()).unwrap(),
        "MiXeD.Test"
    );
}

fn qualified_main(message: &Message, filter: &dyn DnsFallbackFilter) -> io::Result<bool> {
    let mut has_ip = false;
    for answer in &message.answers {
        if let Some(ip) = answer.data.ip_addr() {
            has_ip = true;
            if filter
                .rejects_main_ip(ip.to_canonical())
                .map_err(|error| io::Error::new(error.kind(), "DNS fallback filter failed"))?
            {
                return Ok(false);
            }
        }
    }
    Ok(has_ip)
}

async fn exchange_one(
    endpoint: DnsEndpoint,
    mut request: Message,
    dialer: Option<&dyn DnsDialer>,
    options: &DnsClientOptions,
    bootstrap_permit: Option<OwnedSemaphorePermit>,
    streams: &StreamPool,
) -> io::Result<Message> {
    let original_id = request.id;
    request.metadata.id = if matches!(&endpoint, DnsEndpoint::Https(_)) {
        0
    } else {
        let mut id = [0; 2];
        getrandom::fill(&mut id)
            .map_err(|_| io::Error::other("cannot generate DNS query identity"))?;
        u16::from_be_bytes(id)
    };
    let wire = encode_request(&request)?;
    let mut discarded = 0;
    let mut response = match endpoint {
        DnsEndpoint::Plain {
            address,
            protocol: DnsProtocol::Tcp,
        } => exchange_tcp(address, &request, &wire, &mut discarded, dialer, streams).await?,
        DnsEndpoint::Plain {
            address,
            protocol: DnsProtocol::Udp,
        } => match exchange_udp(address, &request, &wire, &mut discarded, dialer).await? {
            UdpResponse::Complete(message) => message,
            UdpResponse::Truncated => {
                exchange_tcp(address, &request, &wire, &mut discarded, dialer, streams).await?
            }
        },
        DnsEndpoint::Tls(endpoint) => {
            let tls = options
                .tls
                .as_deref()
                .ok_or_else(|| invalid_input("DNS TLS resources are missing"))?;
            let Some(dialer) = dialer else {
                let address = direct_encrypted_address(
                    &endpoint.host,
                    endpoint.port,
                    endpoint.ip,
                    options,
                    bootstrap_permit,
                )
                .await?;
                let mut response = exchange_direct_stream(
                    streams,
                    StreamKey {
                        address,
                        tls: Some(endpoint),
                        route: None,
                        https: None,
                    },
                    &request,
                    &wire,
                    &mut discarded,
                    Some(tls),
                )
                .await?;
                response.metadata.id = original_id;
                return Ok(response);
            };
            let plan = routed_encrypted_plan(
                &endpoint.host,
                endpoint.port,
                endpoint.ip,
                dialer,
                options,
                bootstrap_permit,
            )
            .await?;
            exchange_routed_stream(
                streams,
                plan,
                Some(endpoint.clone()),
                &request,
                &wire,
                &mut discarded,
                Some(tls),
            )
            .await?
        }
        DnsEndpoint::Https(endpoint) => {
            exchange_https(
                streams,
                endpoint,
                &request,
                &wire,
                dialer,
                options,
                bootstrap_permit,
            )
            .await?
        }
    };
    response.metadata.id = original_id;
    Ok(response)
}

fn validate_https_reply(body: &[u8], request: &Message) -> io::Result<Message> {
    response_header(body, request)?;
    let message = decode_message(body)?;
    if message.queries != request.queries || message.truncation {
        return Err(invalid_data(
            "DNS HTTPS response does not match its request",
        ));
    }
    Ok(message)
}

async fn exchange_https(
    pool: &StreamPool,
    endpoint: Arc<DohEndpoint>,
    request: &Message,
    wire: &[u8],
    dialer: Option<&dyn DnsDialer>,
    options: &DnsClientOptions,
    bootstrap_permit: Option<OwnedSemaphorePermit>,
) -> io::Result<Message> {
    let tls = options
        .tls
        .as_deref()
        .ok_or_else(|| invalid_input("DNS TLS resources are missing"))?;
    let (key, connect): (Option<StreamKey>, DnsFuture<'_, Box<dyn DnsStream>>) = match dialer {
        Some(dialer) => {
            let plan = routed_encrypted_plan(
                &endpoint.host,
                endpoint.port,
                endpoint.ip,
                dialer,
                options,
                bootstrap_permit,
            )
            .await?;
            let key = plan.identity.map(|(address, route)| StreamKey {
                address,
                tls: None,
                route: Some(route),
                https: Some(endpoint.clone()),
            });
            (key, plan.connect)
        }
        None => {
            // Even a warm named endpoint performs independent bootstrap before
            // lookup; its last successful address cannot mask a new DNS error.
            let address = direct_encrypted_address(
                &endpoint.host,
                endpoint.port,
                endpoint.ip,
                options,
                bootstrap_permit,
            )
            .await?;
            let key = StreamKey {
                address,
                tls: None,
                route: None,
                https: Some(endpoint.clone()),
            };
            let connect = Box::pin(async move {
                Ok(
                    Box::new(TcpStream::connect(address).await.map_err(network_error)?)
                        as Box<dyn DnsStream>,
                )
            });
            (Some(key), connect)
        }
    };
    let Some(key) = key else {
        let body = crate::doh::exchange_on_stream(
            &endpoint,
            wire,
            connect.await.map_err(network_error)?,
            tls,
        )
        .await?;
        return validate_https_reply(&body, request);
    };
    let (mut session, reconnect) = match pool.take_http(&key) {
        Some(session) => (session, Some(connect)),
        None => (
            crate::doh::Session::connect(
                connect.await.map_err(network_error)?,
                tls,
                &endpoint.host,
            )
            .await?,
            None,
        ),
    };
    let read_before = session.read_bytes();
    let body = match (session.exchange(&endpoint, wire).await, reconnect) {
        (Err(error), Some(connect))
            if session.read_bytes() == read_before && crate::doh::stale_transport(&error) =>
        {
            drop(session);
            session = crate::doh::Session::connect(
                connect.await.map_err(network_error)?,
                tls,
                &endpoint.host,
            )
            .await?;
            session.exchange(&endpoint, wire).await?
        }
        (result, unused_connect) => {
            // Never retain a lazy prepared connector or its Snapshot in idle.
            drop(unused_connect);
            result?
        }
    };
    let message = validate_https_reply(&body, request)?;
    pool.put_http(key, session).await;
    Ok(message)
}

async fn direct_encrypted_address(
    host: &str,
    port: u16,
    ip: Option<IpAddr>,
    options: &DnsClientOptions,
    bootstrap_permit: Option<OwnedSemaphorePermit>,
) -> io::Result<SocketAddr> {
    if let Some(ip) = ip {
        return Ok(SocketAddr::new(ip, port));
    }
    let bootstrap = DnsBootstrap {
        host,
        resolver: options
            .bootstrap
            .as_deref()
            .ok_or_else(|| invalid_input("DNS bootstrap resolver is missing"))?,
        slot: std::sync::Mutex::new(bootstrap_permit),
        result: tokio::sync::OnceCell::new(),
    };
    Ok(SocketAddr::new(bootstrap.lookup(host).await?, port))
}

enum UdpResponse {
    Complete(Message),
    Truncated,
}
async fn exchange_udp(
    address: SocketAddr,
    request: &Message,
    wire: &[u8],
    discarded: &mut usize,
    dialer: Option<&dyn DnsDialer>,
) -> io::Result<UdpResponse> {
    let bind = if address.is_ipv4() {
        IpAddr::V4(Ipv4Addr::UNSPECIFIED)
    } else {
        IpAddr::V6(Ipv6Addr::UNSPECIFIED)
    };
    let mut routed = match dialer {
        Some(dialer) => Some(dialer.connect_udp(address).await.map_err(network_error)?),
        None => None,
    };
    let native = if routed.is_none() {
        Some(
            UdpSocket::bind(SocketAddr::new(bind, 0))
                .await
                .map_err(network_error)?,
        )
    } else {
        None
    };
    let sent = match routed.as_mut() {
        Some(socket) => socket.send(wire).await,
        None => {
            native
                .as_ref()
                .expect("native DNS socket")
                .send_to(wire, address)
                .await
        }
    }
    .map_err(network_error)?;
    if sent != wire.len() {
        return Err(io::Error::new(
            io::ErrorKind::WriteZero,
            "DNS datagram was not sent completely",
        ));
    }
    let mut bytes = vec![0; MAX_DNS_MESSAGE_BYTES + 1];
    while *discarded < MAX_DISCARDS {
        let (size, source) = match routed.as_mut() {
            Some(socket) => socket.recv(&mut bytes).await,
            None => {
                native
                    .as_ref()
                    .expect("native DNS socket")
                    .recv_from(&mut bytes)
                    .await
            }
        }
        .map_err(network_error)?;
        if size > bytes.len() {
            *discarded += 1;
            continue;
        }
        if source.ip().to_canonical() != address.ip().to_canonical()
            || source.port() != address.port()
        {
            *discarded += 1;
            continue;
        }
        let Ok(header) = response_header(&bytes[..size], request) else {
            *discarded += 1;
            continue;
        };
        if header.truncation {
            // A TC response may end inside an RR. Validate the complete echoed
            // question without requiring the truncated RR section to decode.
            let mut decoder = BinDecoder::new(&bytes[..size]);
            if Header::read(&mut decoder).is_ok()
                && Query::read(&mut decoder).is_ok_and(|query| query == request.queries[0])
            {
                return Ok(UdpResponse::Truncated);
            }
            *discarded += 1;
            continue;
        }
        if let Ok(message) = decode_message(&bytes[..size]) {
            if message.queries == request.queries {
                return Ok(UdpResponse::Complete(message));
            }
        }
        *discarded += 1;
    }
    Err(invalid_data("DNS invalid response budget exhausted"))
}

async fn connect_direct_stream(
    key: &StreamKey,
    tls: Option<&crate::TlsClient>,
) -> io::Result<Box<dyn DnsStream>> {
    let stream = TcpStream::connect(key.address)
        .await
        .map_err(network_error)?;
    match &key.tls {
        Some(endpoint) => Ok(Box::new(
            tls.ok_or_else(|| invalid_input("DNS TLS resources are missing"))?
                .connect_stream(stream, &endpoint.host)
                .await
                .map_err(network_error)?,
        )),
        None => Ok(Box::new(stream)),
    }
}

async fn exchange_direct_stream(
    pool: &StreamPool,
    key: StreamKey,
    request: &Message,
    wire: &[u8],
    discarded: &mut usize,
    tls: Option<&crate::TlsClient>,
) -> io::Result<Message> {
    let connect_key = key.clone();
    let connect = Box::pin(async move { connect_direct_stream(&connect_key, tls).await });
    exchange_pooled_stream(pool, key, request, wire, discarded, connect).await
}

async fn exchange_pooled_stream(
    pool: &StreamPool,
    key: StreamKey,
    request: &Message,
    wire: &[u8],
    discarded: &mut usize,
    connect: DnsFuture<'_, Box<dyn DnsStream>>,
) -> io::Result<Message> {
    let (mut stream, reconnect) = match pool.take(&key) {
        Some(stream) => (stream, Some(connect)),
        None => (connect.await?, None),
    };
    let mut received = false;
    let response = match (
        exchange_tcp_stream(&mut stream, request, wire, discarded, &mut received).await,
        reconnect,
    ) {
        (Err(error), Some(connect))
            if !received && *discarded == 0 && stream_pool::stale_transport(&error) =>
        {
            // Rebuild only once using this attempt's prepared path. A query
            // may have reached the old server without returning response bytes.
            drop(stream);
            stream = connect.await?;
            exchange_tcp_stream(&mut stream, request, wire, discarded, &mut received).await?
        }
        (result, unused_connect) => {
            // In particular, release an unpolled connector's Snapshot/route
            // pins before awaiting pool maintenance. Idle entries own no plan.
            drop(unused_connect);
            result?
        }
    };
    if *discarded == 0 && !response.truncation {
        pool.put(key, stream).await;
    }
    Ok(response)
}

struct RoutedTcpPlan<'a> {
    identity: Option<(SocketAddr, u64)>,
    connect: DnsFuture<'a, Box<dyn DnsStream>>,
}
impl RoutedTcpPlan<'_> {
    fn prepared(plan: PreparedDnsTcp, address: Option<SocketAddr>, port: u16) -> io::Result<Self> {
        if plan.address.port() != port || address.is_some_and(|address| address != plan.address) {
            return Err(invalid_input(
                "DNS prepared destination does not match endpoint",
            ));
        }
        Ok(Self {
            identity: Some((plan.address, plan.route)),
            connect: plan.connect,
        })
    }
}

async fn exchange_routed_stream(
    pool: &StreamPool,
    plan: RoutedTcpPlan<'_>,
    endpoint: Option<Arc<DotEndpoint>>,
    request: &Message,
    wire: &[u8],
    discarded: &mut usize,
    tls: Option<&crate::TlsClient>,
) -> io::Result<Message> {
    let tls_endpoint = endpoint.clone();
    let connect: DnsFuture<'_, Box<dyn DnsStream>> = Box::pin(async move {
        let stream = plan.connect.await.map_err(network_error)?;
        match tls_endpoint {
            Some(endpoint) => Ok(Box::new(
                tls.ok_or_else(|| invalid_input("DNS TLS resources are missing"))?
                    .connect_stream(stream, &endpoint.host)
                    .await
                    .map_err(network_error)?,
            ) as Box<dyn DnsStream>),
            None => Ok(stream),
        }
    });
    match plan.identity {
        Some((address, route)) => {
            exchange_pooled_stream(
                pool,
                StreamKey {
                    address,
                    tls: endpoint,
                    route: Some(route),
                    https: None,
                },
                request,
                wire,
                discarded,
                connect,
            )
            .await
        }
        None => exchange_tcp_stream(connect.await?, request, wire, discarded, &mut false).await,
    }
}

async fn routed_encrypted_plan<'a>(
    host: &'a str,
    port: u16,
    ip: Option<IpAddr>,
    dialer: &'a dyn DnsDialer,
    options: &'a DnsClientOptions,
    bootstrap_permit: Option<OwnedSemaphorePermit>,
) -> io::Result<RoutedTcpPlan<'a>> {
    if let Some(ip) = ip {
        let address = SocketAddr::new(ip, port);
        let target = DnsDialTarget {
            address,
            host: None,
        };
        return match dialer
            .prepare_tcp_target(target)
            .await
            .map_err(network_error)?
        {
            Some(plan) => RoutedTcpPlan::prepared(plan, Some(address), port),
            None => Ok(RoutedTcpPlan {
                identity: None,
                connect: dialer.connect_tcp_target(target),
            }),
        };
    }
    let bootstrap = DnsBootstrap {
        host,
        resolver: options
            .bootstrap
            .as_deref()
            .ok_or_else(|| invalid_input("DNS bootstrap resolver is missing"))?,
        slot: std::sync::Mutex::new(bootstrap_permit),
        result: tokio::sync::OnceCell::new(),
    };
    match dialer
        .prepare_tcp_hostname(host, port, &bootstrap)
        .await
        .map_err(network_error)?
    {
        Some(plan) => RoutedTcpPlan::prepared(plan, None, port),
        None => Ok(RoutedTcpPlan {
            identity: None,
            connect: Box::pin(
                async move { dialer.connect_tcp_hostname(host, port, &bootstrap).await },
            ),
        }),
    }
}

async fn exchange_tcp(
    address: SocketAddr,
    request: &Message,
    wire: &[u8],
    discarded: &mut usize,
    dialer: Option<&dyn DnsDialer>,
    streams: &StreamPool,
) -> io::Result<Message> {
    let Some(dialer) = dialer else {
        return exchange_direct_stream(
            streams,
            StreamKey {
                address,
                tls: None,
                route: None,
                https: None,
            },
            request,
            wire,
            discarded,
            None,
        )
        .await;
    };
    if let Some(plan) = dialer
        .prepare_tcp_target(DnsDialTarget {
            address,
            host: None,
        })
        .await
        .map_err(network_error)?
    {
        return exchange_routed_stream(
            streams,
            RoutedTcpPlan::prepared(plan, Some(address), address.port())?,
            None,
            request,
            wire,
            discarded,
            None,
        )
        .await;
    }
    let socket = dialer.connect_tcp(address).await.map_err(network_error)?;
    exchange_tcp_stream(socket, request, wire, discarded, &mut false).await
}

async fn exchange_tcp_stream<S: AsyncRead + AsyncWrite + Unpin>(
    mut socket: S,
    request: &Message,
    wire: &[u8],
    discarded: &mut usize,
    received: &mut bool,
) -> io::Result<Message> {
    socket
        .write_all(&(wire.len() as u16).to_be_bytes())
        .await
        .map_err(network_error)?;
    socket.write_all(wire).await.map_err(network_error)?;
    socket.flush().await.map_err(network_error)?;
    let mut bytes = vec![0; MAX_DNS_MESSAGE_BYTES];
    while *discarded < MAX_DISCARDS {
        // A failed read_u16 can already consume one prefix byte. Record that
        // first byte separately so a partial response can never be replayed.
        let high = socket.read_u8().await.map_err(network_error)?;
        *received = true;
        let low = socket.read_u8().await.map_err(network_error)?;
        let size = usize::from(u16::from_be_bytes([high, low]));
        // The buffer is fixed independently of this untrusted length prefix.
        socket
            .read_exact(&mut bytes[..size])
            .await
            .map_err(network_error)?;
        if response_header(&bytes[..size], request).is_err() {
            *discarded += 1;
            continue;
        }
        if let Ok(message) = decode_message(&bytes[..size]) {
            if message.queries == request.queries {
                return Ok(message);
            }
        }
        *discarded += 1;
    }
    Err(invalid_data("DNS invalid response budget exhausted"))
}

fn validate_request(request: &Message) -> io::Result<()> {
    if request.message_type != MessageType::Query
        || request.op_code != OpCode::Query
        || request.queries.len() != 1
        || request
            .answers
            .len()
            .saturating_add(request.authorities.len())
            .saturating_add(request.additionals.len())
            .saturating_add(usize::from(request.edns.is_some()))
            .saturating_add(usize::from(request.signature.is_some()))
            > MAX_RECORDS
    {
        return Err(invalid_input(
            "DNS requires one standard question within its record budget",
        ));
    }
    Ok(())
}
fn encode_request(request: &Message) -> io::Result<Vec<u8>> {
    let bytes = request
        .to_vec()
        .map_err(|_| invalid_input("DNS query exceeds its wire budget"))?;
    if bytes.len() > MAX_DNS_MESSAGE_BYTES {
        return Err(invalid_input("DNS query exceeds its wire budget"));
    }
    Ok(bytes)
}
fn checked_header(bytes: &[u8]) -> io::Result<Header> {
    if bytes.len() < 12 || bytes.len() > MAX_DNS_MESSAGE_BYTES {
        return Err(invalid_data("DNS packet exceeds its bounds"));
    }
    let header = Header::read(&mut BinDecoder::new(bytes))
        .map_err(|_| invalid_data("invalid DNS header"))?;
    let records = usize::from(header.counts.answers)
        + usize::from(header.counts.authorities)
        + usize::from(header.counts.additionals);
    if header.counts.queries != 1 || records > MAX_RECORDS {
        return Err(invalid_data("DNS header exceeds its record budget"));
    }
    Ok(header)
}
fn response_header(bytes: &[u8], request: &Message) -> io::Result<Header> {
    let header = checked_header(bytes)?;
    if header.id != request.id
        || header.message_type != MessageType::Response
        || header.op_code != request.op_code
    {
        return Err(invalid_data("DNS response does not match its request"));
    }
    Ok(header)
}
/// Preflight header counts before Hickory allocates/deserializes sections.
/// Shared by service ingress and this upstream client; all wire parsing stays
/// in Hickory, including compressed names and EDNS options.
pub fn decode_message(bytes: &[u8]) -> io::Result<Message> {
    checked_header(bytes)?;
    Message::from_vec(bytes).map_err(|_| invalid_data("invalid DNS message"))
}
fn admission_error(error: TryAcquireError) -> io::Error {
    match error {
        TryAcquireError::Closed => closed(),
        TryAcquireError::NoPermits => {
            io::Error::new(io::ErrorKind::WouldBlock, "DNS query work budget exhausted")
        }
    }
}
fn network_error(error: io::Error) -> io::Error {
    io::Error::new(error.kind(), "DNS upstream transport failed")
}
fn closed() -> io::Error {
    io::Error::new(io::ErrorKind::NotConnected, "DNS client is shut down")
}
fn invalid_input(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message)
}
fn invalid_data(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

#[cfg(test)]
#[path = "dns_exchange_tests.rs"]
mod tests;

#[cfg(test)]
#[path = "dns_fallback_tests.rs"]
mod fallback_tests;

#[cfg(test)]
#[path = "dns_dialer_tests.rs"]
mod dialer_tests;

#[cfg(test)]
#[path = "dns_policy_exchange_tests.rs"]
mod policy_tests;

#[cfg(test)]
#[path = "dns_cache_exchange_tests.rs"]
mod cache_tests;

#[cfg(test)]
#[path = "dot_tests.rs"]
mod dot_tests;

#[cfg(test)]
#[path = "dns_stream_pool_tests.rs"]
mod stream_pool_tests;

#[cfg(test)]
#[path = "dns_prepared_pool_tests.rs"]
mod prepared_pool_tests;

#[cfg(test)]
#[path = "doh_pool_tests.rs"]
mod doh_pool_tests;
