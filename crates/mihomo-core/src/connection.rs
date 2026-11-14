//! Bounded client-connection observations. Socket/task ownership stays in inbounds.
use std::collections::BTreeMap;
use std::io;
use std::mem::size_of;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, Weak};
use std::task::{Context, Poll};
use std::time::SystemTime;

use mihomo_common::{FlowMetadata, Network};
use mihomo_outbound::TunnelStream;
use serde::{Serialize, Serializer};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::watch;
use uuid::Uuid;

use crate::RuntimeSnapshot;

const MAX_CONNECTIONS: usize = 8192;
const MAX_RETAINED_BYTES: usize = 8 * 1024 * 1024;
const BASE_BYTES: usize = 4096;
// Per-entry allowance covers BTreeMap nodes/slack, watch allocation, Arc
// headers, allocator padding and the shared owner lease.
const ENTRY_OVERHEAD: usize = 1024;
const SOURCE_INDEX_BYTES: usize = 512;

#[derive(Clone, Debug)]
pub struct ConnectionContext {
    pub inbound_type: &'static str,
    pub inbound_addr: Option<SocketAddr>,
    pub inbound_name: String,
    pub inbound_user: String,
}
impl ConnectionContext {
    pub fn new(inbound_type: &'static str, inbound_addr: Option<SocketAddr>) -> Self {
        Self {
            inbound_type,
            inbound_addr,
            inbound_name: String::new(),
            inbound_user: String::new(),
        }
    }
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ConnectionMetadata {
    pub network: &'static str,
    #[serde(rename = "type")]
    pub inbound_type: &'static str,
    #[serde(rename = "sourceIP", serialize_with = "serialize_ip")]
    pub source_ip: Option<IpAddr>,
    #[serde(rename = "destinationIP", serialize_with = "serialize_ip")]
    pub destination_ip: Option<IpAddr>,
    #[serde(rename = "sourceGeoIP")]
    pub source_geo_ip: Option<Vec<String>>,
    #[serde(rename = "destinationGeoIP")]
    pub destination_geo_ip: Option<Vec<String>>,
    #[serde(rename = "sourceIPASN")]
    pub source_ip_asn: String,
    #[serde(rename = "destinationIPASN")]
    pub destination_ip_asn: String,
    pub source_port: String,
    pub destination_port: String,
    #[serde(rename = "inboundIP", serialize_with = "serialize_ip")]
    pub inbound_ip: Option<IpAddr>,
    pub inbound_port: String,
    pub inbound_name: String,
    pub inbound_user: String,
    pub rematch_name: String,
    pub host: String,
    pub dns_mode: String,
    pub uid: u32,
    pub process: String,
    pub process_path: String,
    pub special_proxy: String,
    pub special_rules: String,
    pub remote_destination: String,
    pub dscp: u8,
    pub sniff_host: String,
}

fn serialize_ip<S: Serializer>(ip: &Option<IpAddr>, serializer: S) -> Result<S::Ok, S::Error> {
    match ip {
        Some(ip) => serializer.collect_str(ip),
        None => serializer.serialize_str(""),
    }
}

impl ConnectionMetadata {
    pub(super) fn from_flow(
        flow: &FlowMetadata,
        context: ConnectionContext,
        resolved: Option<IpAddr>,
        dns_mode: &str,
    ) -> Self {
        Self {
            network: flow.network.as_str(),
            inbound_type: context.inbound_type,
            source_ip: flow.source_ip,
            destination_ip: flow.destination.as_ip().or(resolved),
            source_geo_ip: None,
            destination_geo_ip: None,
            source_ip_asn: String::new(),
            destination_ip_asn: String::new(),
            source_port: flow.source_port.unwrap_or(0).to_string(),
            destination_port: flow.destination_port.to_string(),
            inbound_ip: context
                .inbound_addr
                .map(|address| address.ip().to_canonical()),
            inbound_port: context
                .inbound_addr
                .map(|address| address.port())
                .or(flow.inbound_port)
                .unwrap_or(0)
                .to_string(),
            inbound_name: context.inbound_name,
            inbound_user: context.inbound_user,
            rematch_name: String::new(),
            host: flow
                .destination
                .as_domain()
                .or(flow.dns_host.as_deref())
                .unwrap_or("")
                .to_owned(),
            dns_mode: dns_mode.to_owned(),
            uid: 0,
            process: flow.process_name.clone().unwrap_or_default(),
            process_path: String::new(),
            special_proxy: String::new(),
            special_rules: String::new(),
            remote_destination: String::new(),
            dscp: 0,
            sniff_host: flow.sniff_host.clone().unwrap_or_default(),
        }
    }

    fn heap_bytes(&self) -> usize {
        let strings = [
            &self.source_ip_asn,
            &self.destination_ip_asn,
            &self.source_port,
            &self.destination_port,
            &self.inbound_port,
            &self.inbound_name,
            &self.inbound_user,
            &self.rematch_name,
            &self.host,
            &self.dns_mode,
            &self.process,
            &self.process_path,
            &self.special_proxy,
            &self.special_rules,
            &self.remote_destination,
            &self.sniff_host,
        ]
        .into_iter()
        .map(String::capacity)
        .sum::<usize>();
        strings
            + self.source_geo_ip.as_ref().map_or(0, vector_bytes)
            + self.destination_geo_ip.as_ref().map_or(0, vector_bytes)
    }
}

#[derive(Default)]
pub(super) struct ConnectionObservation {
    pub flow: Option<FlowMetadata>,
    pub chain: Vec<mihomo_outbound::RouteId>,
    pub rule_index: Option<usize>,
}

#[derive(Clone, Debug)]
pub struct ConnectionInfo {
    pub id: String,
    pub metadata: ConnectionMetadata,
    pub upload: u64,
    pub download: u64,
    pub start: SystemTime,
    pub chains: Vec<String>,
    pub provider_chains: Vec<String>,
    pub rule: String,
    pub rule_payload: String,
}

#[derive(Clone, Debug)]
pub struct ConnectionSnapshot {
    pub download_total: u64,
    pub upload_total: u64,
    pub connections: Vec<ConnectionInfo>,
    pub memory: u64,
}

fn vector_bytes(values: &Vec<String>) -> usize {
    values.capacity() * size_of::<String>() + values.iter().map(String::capacity).sum::<usize>()
}

struct Budget {
    used: AtomicUsize,
}
struct Storage {
    budget: Arc<Budget>,
    bytes: usize,
}
impl Drop for Storage {
    fn drop(&mut self) {
        self.budget.used.fetch_sub(self.bytes, Ordering::AcqRel);
    }
}
impl Budget {
    fn reserve(self: &Arc<Self>, bytes: usize) -> io::Result<Storage> {
        let mut used = self.used.load(Ordering::Acquire);
        loop {
            let total = used
                .checked_add(bytes)
                .filter(|&total| total <= MAX_RETAINED_BYTES)
                .ok_or_else(capacity_error)?;
            match self
                .used
                .compare_exchange_weak(used, total, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => break,
                Err(current) => used = current,
            }
        }
        Ok(Storage {
            budget: self.clone(),
            bytes,
        })
    }
}

#[derive(Default)]
struct Totals {
    upload: AtomicU64,
    download: AtomicU64,
}
struct Counters {
    totals: Totals,
    _storage: Storage,
}
struct Entry {
    info: ConnectionInfo,
    counters: Arc<Counters>,
    stop: watch::Sender<bool>,
}

pub struct ConnectionRegistry {
    state: Mutex<RegistryState>,
    budget: Arc<Budget>,
    totals: Arc<Totals>,
    memory: AtomicU64,
}
#[derive(Default)]
struct RegistryState {
    entries: BTreeMap<Uuid, Arc<Entry>>,
    sources: BTreeMap<SocketAddr, (Uuid, Weak<Lease>)>,
}
impl Default for ConnectionRegistry {
    fn default() -> Self {
        Self::new()
    }
}
impl ConnectionRegistry {
    pub fn new() -> Self {
        Self {
            state: Mutex::new(RegistryState::default()),
            budget: Arc::new(Budget {
                used: AtomicUsize::new(BASE_BYTES),
            }),
            totals: Arc::new(Totals::default()),
            memory: AtomicU64::new(0),
        }
    }

    /// Read cumulative application bytes without copying or locking entries.
    /// Reads do not consume the counters, including after owners disappear.
    pub fn traffic_totals(&self) -> (u64, u64) {
        (
            self.totals.upload.load(Ordering::Relaxed),
            self.totals.download.load(Ordering::Relaxed),
        )
    }

    /// Cache the most recent successful process RSS sample, in bytes.
    pub fn set_memory_usage(&self, bytes: u64) {
        self.memory.store(bytes, Ordering::Relaxed);
    }

    pub fn memory_usage(&self) -> u64 {
        self.memory.load(Ordering::Relaxed)
    }

    fn register(self: &Arc<Self>, info: ConnectionInfo) -> io::Result<ConnectionGuard> {
        self.register_with_random(info, |bytes| {
            getrandom::fill(bytes)
                .map_err(|_| io::Error::other("cannot generate connection identity"))
        })
    }

    fn register_with_random(
        self: &Arc<Self>,
        info: ConnectionInfo,
        random: impl FnOnce(&mut [u8]) -> io::Result<()>,
    ) -> io::Result<ConnectionGuard> {
        self.register_inner(info, None, random)
    }

    pub(super) fn register_udp(
        self: &Arc<Self>,
        info: ConnectionInfo,
        source: SocketAddr,
    ) -> io::Result<ConnectionGuard> {
        self.register_inner(info, Some(canonical_source(source)), |bytes| {
            getrandom::fill(bytes)
                .map_err(|_| io::Error::other("cannot generate connection identity"))
        })
    }

    fn register_inner(
        self: &Arc<Self>,
        mut info: ConnectionInfo,
        source: Option<SocketAddr>,
        random: impl FnOnce(&mut [u8]) -> io::Result<()>,
    ) -> io::Result<ConnectionGuard> {
        let mut bytes = [0; 16];
        random(&mut bytes)?;
        let id = uuid::Builder::from_random_bytes(bytes).into_uuid();
        info.id = id.to_string();
        info.start = SystemTime::now();
        let retained = size_of::<Entry>()
            + size_of::<Counters>()
            + ENTRY_OVERHEAD
            + info.id.capacity()
            + info.metadata.heap_bytes()
            + vector_bytes(&info.chains)
            + vector_bytes(&info.provider_chains)
            + info.rule.capacity()
            + info.rule_payload.capacity()
            + if source.is_some() {
                SOURCE_INDEX_BYTES
            } else {
                0
            };
        // This upgraded Arc lives OUTSIDE the closure which owns the lock.
        // Its last drop may run Lease::drop and lock this registry again.
        let mut previous = None;
        let result = (|| {
            let mut state = self
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Some(source) = source {
                previous = state
                    .sources
                    .get(&source)
                    .and_then(|(_, lease)| lease.upgrade());
                if let Some(lease) = previous
                    .as_ref()
                    .filter(|lease| !*lease.entry.stop.borrow())
                {
                    return Ok(ConnectionGuard {
                        lease: lease.clone(),
                    });
                }
                state.sources.remove(&source);
            }
            if state.entries.len() >= MAX_CONNECTIONS || state.entries.contains_key(&id) {
                return Err(capacity_error());
            }
            let storage = self.budget.reserve(retained)?;
            let (stop, _) = watch::channel(false);
            let entry = Arc::new(Entry {
                info,
                counters: Arc::new(Counters {
                    totals: Totals::default(),
                    _storage: storage,
                }),
                stop,
            });
            let lease = Arc::new(Lease {
                registry: self.clone(),
                id,
                entry: entry.clone(),
                source,
            });
            state.entries.insert(id, entry);
            if let Some(source) = source {
                state.sources.insert(source, (id, Arc::downgrade(&lease)));
            }
            Ok(ConnectionGuard { lease })
        })();
        // The registry mutex is released on every success/error path above.
        drop(previous);
        result
    }

    pub(super) fn udp_connection(self: &Arc<Self>, source: SocketAddr) -> Option<ConnectionGuard> {
        let source = canonical_source(source);
        let previous;
        let result = {
            let mut state = self
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            previous = state
                .sources
                .get(&source)
                .and_then(|(_, lease)| lease.upgrade());
            if let Some(lease) = previous
                .as_ref()
                .filter(|lease| !*lease.entry.stop.borrow())
            {
                Some(ConnectionGuard {
                    lease: lease.clone(),
                })
            } else {
                state.sources.remove(&source);
                None
            }
        };
        drop(previous);
        result
    }

    pub fn snapshot(&self) -> ConnectionSnapshot {
        self.snapshot_limited(MAX_RETAINED_BYTES)
            .expect("registry retained storage is bounded")
    }

    pub fn snapshot_limited(&self, max_retained_bytes: usize) -> io::Result<ConnectionSnapshot> {
        let state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let copied =
            state
                .entries
                .values()
                .try_fold(size_of::<Vec<ConnectionInfo>>(), |bytes, entry| {
                    let info = &entry.info;
                    bytes
                        .checked_add(
                            size_of::<ConnectionInfo>()
                                + info.id.capacity()
                                + info.metadata.heap_bytes()
                                + vector_bytes(&info.chains)
                                + vector_bytes(&info.provider_chains)
                                + info.rule.capacity()
                                + info.rule_payload.capacity(),
                        )
                        .ok_or_else(capacity_error)
                })?;
        // Preflight the complete copy while holding the registry lock; index,
        // watch and retired-meter storage are not part of this API snapshot.
        if copied > max_retained_bytes {
            return Err(capacity_error());
        }
        let connections = state
            .entries
            .values()
            .map(|entry| {
                let mut info = entry.info.clone();
                info.upload = entry.counters.totals.upload.load(Ordering::Relaxed);
                info.download = entry.counters.totals.download.load(Ordering::Relaxed);
                info
            })
            .collect();
        Ok(ConnectionSnapshot {
            connections,
            upload_total: self.totals.upload.load(Ordering::Relaxed),
            download_total: self.totals.download.load(Ordering::Relaxed),
            memory: self.memory_usage(),
        })
    }

    pub fn close(&self, id: &str) -> bool {
        let requested = id;
        let Ok(id) = Uuid::parse_str(requested) else {
            return false;
        };
        let state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(entry) = state
            .entries
            .get(&id)
            .filter(|entry| entry.info.id == requested)
        {
            entry.stop.send_replace(true);
            true
        } else {
            false
        }
    }

    pub fn close_all(&self) {
        let state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        for entry in state.entries.values() {
            entry.stop.send_replace(true);
        }
    }
}

fn capacity_error() -> io::Error {
    io::Error::new(
        io::ErrorKind::WouldBlock,
        "connection observation capacity exhausted",
    )
}

struct Lease {
    registry: Arc<ConnectionRegistry>,
    id: Uuid,
    entry: Arc<Entry>,
    source: Option<SocketAddr>,
}
impl Drop for Lease {
    fn drop(&mut self) {
        let mut state = self
            .registry
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        state.entries.remove(&self.id);
        if let Some(source) = self.source {
            if state
                .sources
                .get(&source)
                .is_some_and(|(id, _)| *id == self.id)
            {
                state.sources.remove(&source);
            }
        }
    }
}

#[derive(Clone)]
pub struct ConnectionGuard {
    lease: Arc<Lease>,
}
impl std::fmt::Debug for ConnectionGuard {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("ConnectionGuard")
            .field("id", &self.lease.entry.info.id)
            .finish_non_exhaustive()
    }
}
impl ConnectionGuard {
    pub fn is_cancelled(&self) -> bool {
        *self.lease.entry.stop.borrow()
    }
    pub fn cancellation(&self) -> ConnectionCancellation {
        ConnectionCancellation {
            stop: self.lease.entry.stop.clone(),
            _counters: self.lease.entry.counters.clone(),
        }
    }
    pub fn record_upload(&self, bytes: usize) {
        add(&self.lease.entry.counters.totals.upload, bytes);
        add(&self.lease.registry.totals.upload, bytes);
    }
    pub fn record_download(&self, bytes: usize) {
        add(&self.lease.entry.counters.totals.download, bytes);
        add(&self.lease.registry.totals.download, bytes);
    }
    pub async fn cancelled(&self) {
        wait_for_cancel(&self.lease.entry.stop).await;
    }
    fn meter(&self, inner: TunnelStream) -> MeteredTunnel {
        MeteredTunnel {
            inner,
            counters: self.lease.entry.counters.clone(),
            totals: self.lease.registry.totals.clone(),
        }
    }
}

/// A close observer which keeps charged watch/counter storage alive, but
/// never keeps the connection lease, socket or owning task alive.
#[derive(Clone)]
pub struct ConnectionCancellation {
    stop: watch::Sender<bool>,
    _counters: Arc<Counters>,
}
impl ConnectionCancellation {
    pub fn is_cancelled(&self) -> bool {
        *self.stop.borrow()
    }
    pub async fn cancelled(&self) {
        wait_for_cancel(&self.stop).await;
    }
}

async fn wait_for_cancel(stop: &watch::Sender<bool>) {
    let mut receiver = stop.subscribe();
    loop {
        if *receiver.borrow_and_update() {
            return;
        }
        if receiver.changed().await.is_err() {
            return;
        }
    }
}

pub(super) fn canonical_source(source: SocketAddr) -> SocketAddr {
    SocketAddr::new(source.ip().to_canonical(), source.port())
}

pub(super) fn validate_input(flow: &FlowMetadata, context: &ConnectionContext) -> io::Result<()> {
    let bytes = flow
        .destination
        .as_domain()
        .map_or(0, str::len)
        .saturating_add(flow.dns_host.as_ref().map_or(0, String::len))
        .saturating_add(flow.sniff_host.as_ref().map_or(0, String::len))
        .saturating_add(flow.process_name.as_ref().map_or(0, String::len))
        .saturating_add(context.inbound_name.len())
        .saturating_add(context.inbound_user.len());
    if bytes > MAX_RETAINED_BYTES {
        Err(capacity_error())
    } else {
        Ok(())
    }
}

pub(super) fn dns_mode(
    original: &FlowMetadata,
    prepared: &FlowMetadata,
    hosts: &mihomo_config::Hosts,
) -> &'static str {
    if prepared.sniff_host.is_some() {
        "normal"
    } else if prepared
        .destination
        .as_domain()
        .or(prepared.dns_host.as_deref())
        .and_then(|host| hosts.lookup(host))
        .is_some_and(|found| matches!(found, mihomo_config::HostMatch::Addresses(_)))
    {
        "hosts"
    } else if prepared.dns_host.is_some() {
        "redir-host"
    } else if original.destination != prepared.destination {
        "fake-ip"
    } else {
        "normal"
    }
}

pub enum TrackedTcp {
    Stream(MeteredTunnel, ConnectionGuard),
    Drop(ConnectionGuard),
}

pub struct MeteredTunnel {
    inner: TunnelStream,
    counters: Arc<Counters>,
    totals: Arc<Totals>,
}
impl std::fmt::Debug for MeteredTunnel {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("MeteredTunnel")
            .field("inner", &self.inner)
            .finish_non_exhaustive()
    }
}
impl MeteredTunnel {
    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.inner.local_addr()
    }
    pub fn peer_addr(&self) -> io::Result<SocketAddr> {
        self.inner.peer_addr()
    }
    fn uploaded(&self, bytes: usize) {
        add(&self.counters.totals.upload, bytes);
        add(&self.totals.upload, bytes);
    }
    fn downloaded(&self, bytes: usize) {
        add(&self.counters.totals.download, bytes);
        add(&self.totals.download, bytes);
    }
}
fn add(counter: &AtomicU64, bytes: usize) {
    let mut value = counter.load(Ordering::Relaxed);
    loop {
        match counter.compare_exchange_weak(
            value,
            value.saturating_add(bytes as u64),
            Ordering::Relaxed,
            Ordering::Relaxed,
        ) {
            Ok(_) => return,
            Err(current) => value = current,
        }
    }
}
impl AsyncRead for MeteredTunnel {
    fn poll_read(
        self: Pin<&mut Self>,
        context: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let before = output.filled().len();
        let result = Pin::new(&mut this.inner).poll_read(context, output);
        if matches!(result, Poll::Ready(Ok(()))) {
            this.downloaded(output.filled().len() - before);
        }
        result
    }
}
impl AsyncWrite for MeteredTunnel {
    fn poll_write(
        self: Pin<&mut Self>,
        context: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        let result = Pin::new(&mut this.inner).poll_write(context, bytes);
        if let Poll::Ready(Ok(count)) = result {
            this.uploaded(count);
        }
        result
    }
    fn poll_write_vectored(
        self: Pin<&mut Self>,
        context: &mut Context<'_>,
        bytes: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        let result = Pin::new(&mut this.inner).poll_write_vectored(context, bytes);
        if let Poll::Ready(Ok(count)) = result {
            this.uploaded(count);
        }
        result
    }
    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }
    fn poll_flush(self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_flush(context)
    }
    fn poll_shutdown(self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(context)
    }
}

impl RuntimeSnapshot {
    pub fn connections(&self) -> &Arc<ConnectionRegistry> {
        &self.connections
    }

    /// Track only client-owned established streams and virtual REJECT-DROP.
    /// Internal resource/probe connectors retain their untracked interfaces.
    pub async fn connect_tcp_tracked(
        &self,
        flow: &FlowMetadata,
        deadline: tokio::time::Instant,
        context: ConnectionContext,
    ) -> io::Result<TrackedTcp> {
        // Bound copies before enriching a caller-supplied flow. Registration
        // separately charges all final metadata and the actual selected chain.
        validate_input(flow, &context)?;
        let mut selected = None;
        let operation = async {
            let restored = self.restore_fake_destination(flow)?;
            let prepared = restored.as_ref();
            if prepared.network != Network::Tcp || prepared.destination_port == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "invalid tracked TCP destination",
                ));
            }
            // Go applies builtin hosts during final dialing, after enhanced
            // mode restoration, so a known builtin domain takes precedence.
            let dns_mode = dns_mode(flow, prepared, &self.hosts);
            let catalog = self.pin_rule_providers()?;
            let mut observation = ConnectionObservation::default();
            let (route, resolved) = self
                .tcp_decision_catalog_observed(
                    prepared,
                    &catalog,
                    crate::providers::RuleResolveContext::Ordinary,
                    Some(&mut observation),
                )
                .await?;
            selected = Some(route);
            let observed_flow = observation.flow.as_ref().unwrap_or(prepared);
            let stream = match self
                .connect_tcp_leaf_observed(observed_flow, route, resolved)
                .await
            {
                Ok(stream) => Some(stream),
                Err(error) if crate::is_reject_drop(&error) => None,
                Err(error) => return Err(error),
            };
            let mut metadata =
                ConnectionMetadata::from_flow(observed_flow, context, resolved, dns_mode);
            if let Some(stream) = &stream {
                if let Ok(peer) = stream.peer_addr() {
                    metadata.remote_destination = peer.ip().to_string();
                    let direct = route == mihomo_outbound::DIRECT_ROUTE
                        || route
                            .checked_sub(mihomo_outbound::FIRST_ADAPTER_ROUTE)
                            .and_then(|index| self.adapters.get(usize::from(index)))
                            .is_some_and(|adapter| matches!(adapter, crate::TcpAdapter::Direct));
                    // An explicit direct resolver can replace the IP which
                    // routing learned through the main resolver. Report the
                    // connected destination, not the earlier matching input.
                    if direct {
                        metadata.destination_ip = Some(peer.ip().to_canonical());
                    }
                }
            }
            let (rule, rule_payload) = observation.rule_index.map_or_else(
                || (String::new(), String::new()),
                |index| rule_identity(&self.rules.rules()[index]),
            );
            let info = ConnectionInfo {
                id: String::new(),
                metadata,
                upload: 0,
                download: 0,
                start: SystemTime::now(),
                chains: observation
                    .chain
                    .iter()
                    .map(|route| self.routes.names()[*route as usize].clone())
                    .collect(),
                // Static adapters/groups have no provider owner. Go retains
                // one empty provider identity per actual chain element.
                provider_chains: vec![String::new(); observation.chain.len()],
                rule,
                rule_payload,
            };
            let guard = self.connections.register(info)?;
            Ok(match stream {
                Some(stream) => TrackedTcp::Stream(guard.meter(stream), guard),
                None => TrackedTcp::Drop(guard),
            })
        };
        match tokio::time::timeout_at(deadline, operation).await {
            Ok(result) => result,
            Err(_) => {
                if let Some(route) = selected {
                    self.report_outbound_failure(route, io::ErrorKind::TimedOut);
                }
                Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "TCP connection deadline exceeded",
                ))
            }
        }
    }
}

pub(super) fn rule_identity(rule: &mihomo_rules::Rule) -> (String, String) {
    use mihomo_rules::{PortKind, Rule};
    let (kind, payload) = match rule {
        Rule::Match { .. } => ("Match", String::new()),
        Rule::Domain { host, .. } => ("Domain", host.clone()),
        Rule::DomainSuffix { suffix, .. } => ("DomainSuffix", suffix.clone()),
        Rule::DomainKeyword { keyword, .. } => ("DomainKeyword", keyword.clone()),
        Rule::RuleSet { provider, .. } => ("RuleSet", provider.clone()),
        Rule::Network { network, .. } => ("Network", network.as_str().to_owned()),
        Rule::Port { kind, payload, .. } => (
            match kind {
                PortKind::Source => "SrcPort",
                PortKind::Destination => "DstPort",
                PortKind::Inbound => "InPort",
            },
            payload.clone(),
        ),
        Rule::ProcessName { name, .. } => ("ProcessName", name.clone()),
        Rule::IpCidr { net, .. } => ("IPCIDR", net.to_string()),
        Rule::SrcIpCidr { net, .. } => ("SrcIPCIDR", net.to_string()),
        Rule::IpSuffix {
            source, payload, ..
        } => (
            if *source { "SrcIPSuffix" } else { "IPSuffix" },
            payload.clone(),
        ),
        Rule::GeoIp { country, .. } => ("GeoIP", country.to_ascii_uppercase()),
        Rule::GeoSite { category, .. } => ("GeoSite", category.clone()),
    };
    (kind.to_owned(), payload)
}

#[cfg(test)]
#[path = "connection_tests.rs"]
mod tests;
