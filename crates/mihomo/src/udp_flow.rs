//! Bounded UDP flows shared by transparent socket and TUN inbounds.
use std::collections::HashMap;
use std::future::{pending, Future};
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use mihomo_budget::Budget;
use mihomo_common::{Destination, FlowMetadata, Network};
use mihomo_core::{
    ConnectionCancellation, ConnectionContext, ConnectionGuard, RuntimeSnapshot, UdpRoute,
};
use tokio::sync::{mpsc, OwnedSemaphorePermit, Semaphore};
use tokio::task::JoinSet;
use tokio::time::Instant;

use crate::generation_source::SnapshotSource;
use crate::udp_channel::{UdpChannel, DATAGRAM_CAPACITY};

const MAX_FLOWS: usize = 64;
const MAX_PACKET_BUFFERS: usize = 64;
const IDLE_TIMEOUT: Duration = Duration::from_secs(60);
const SETUP_TIMEOUT: Duration = Duration::from_secs(10);

/// Emit an authorized upstream reply with the client-visible original tuple.
/// The flow owns this future; shutdown cancels a blocked sink send.
pub(crate) trait ReplySink {
    fn send(
        &mut self,
        source: SocketAddr,
        destination: SocketAddr,
        payload: &[u8],
    ) -> impl Future<Output = io::Result<()>> + Send;
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub(crate) struct FlowKey {
    source: SocketAddr,
    destination: SocketAddr,
}

struct FlowEntry {
    sender: mpsc::Sender<Packet>,
    generation: u64,
    cancellation: CancellationSlot,
}

type CancellationSlot = Arc<Mutex<Option<ConnectionCancellation>>>;

struct FlowTracking {
    context: ConnectionContext,
    guard: Option<ConnectionGuard>,
    cancellation: CancellationSlot,
}

impl FlowTracking {
    fn new(snapshot: &RuntimeSnapshot, source: SocketAddr, context: ConnectionContext) -> Self {
        let guard = snapshot.udp_connection(source);
        let cancellation = Arc::new(Mutex::new(
            guard.as_ref().map(ConnectionGuard::cancellation),
        ));
        Self {
            context,
            guard,
            cancellation,
        }
    }

    fn adopt(&mut self, guard: ConnectionGuard) {
        *self
            .cancellation
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(guard.cancellation());
        self.guard = Some(guard);
    }
}

struct Packet {
    buffer: Vec<u8>,
    length: usize,
    _permit: OwnedSemaphorePermit,
}

// Each flow has one active packet and one inbox slot, but all packets share a
// fixed 64-buffer budget per listener. Raising the global flow budget does not
// grow retained packet buffers. Read buffers are allocated only by live flows.
// Steady-state packets reuse buffers; cancellation returns allocation permits.
pub(crate) struct FlowTable<B> {
    snapshot: SnapshotSource,
    budget: Arc<Budget>,
    inbound_port: Option<u16>,
    context: ConnectionContext,
    bind_reply: B,
    flows: HashMap<FlowKey, FlowEntry>,
    pub(crate) jobs: JoinSet<(FlowKey, u64)>,
    generation: u64,
    packet_budget: Arc<Semaphore>,
    recycled: mpsc::Receiver<Packet>,
    recycle: mpsc::Sender<Packet>,
}

impl<B, S> FlowTable<B>
where
    B: Fn(SocketAddr) -> io::Result<S> + Clone + Send + Sync + 'static,
    S: ReplySink + Send + 'static,
{
    pub(crate) fn new(
        snapshot: impl Into<SnapshotSource>,
        budget: Arc<Budget>,
        inbound_port: Option<u16>,
        bind_reply: B,
    ) -> Self {
        let (recycle, recycled) = mpsc::channel(MAX_PACKET_BUFFERS);
        let mut context = ConnectionContext::new("Tun", None);
        context.inbound_name = "DEFAULT-TUN".into();
        Self {
            snapshot: snapshot.into(),
            budget,
            inbound_port,
            context,
            bind_reply,
            flows: HashMap::with_capacity(MAX_FLOWS),
            jobs: JoinSet::new(),
            generation: 0,
            packet_budget: Arc::new(Semaphore::new(MAX_PACKET_BUFFERS)),
            recycled,
            recycle,
        }
    }

    pub(crate) fn with_context(
        snapshot: impl Into<SnapshotSource>,
        budget: Arc<Budget>,
        context: ConnectionContext,
        bind_reply: B,
    ) -> Self {
        let inbound_port = context.inbound_addr.map(|address| address.port());
        let mut table = Self::new(snapshot, budget, inbound_port, bind_reply);
        table.context = context;
        table
    }

    fn packet(&mut self, payload: &[u8]) -> Option<Packet> {
        let mut packet = match self.recycled.try_recv() {
            Ok(packet) => packet,
            Err(_) => {
                let permit = self.packet_budget.clone().try_acquire_owned().ok()?;
                Packet {
                    buffer: vec![0; DATAGRAM_CAPACITY],
                    length: 0,
                    _permit: permit,
                }
            }
        };
        packet.buffer[..payload.len()].copy_from_slice(payload);
        packet.length = payload.len();
        Some(packet)
    }

    pub(crate) fn dispatch(
        &mut self,
        source: SocketAddr,
        destination: SocketAddr,
        payload: &[u8],
    ) -> bool {
        if payload.len() >= DATAGRAM_CAPACITY
            || !valid_endpoint(source)
            || !valid_endpoint(destination)
        {
            return false;
        }
        let key = FlowKey {
            source: canonical(source),
            destination: canonical(destination),
        };
        if self.flows.get(&key).is_some_and(|entry| {
            entry.sender.is_closed()
                || entry
                    .cancellation
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .as_ref()
                    .is_some_and(ConnectionCancellation::is_cancelled)
        }) {
            self.flows.remove(&key);
        }
        let Some(packet) = self.packet(payload) else {
            return false;
        };
        if !self.flows.contains_key(&key) {
            if self.flows.len() >= MAX_FLOWS {
                let _ = self.recycle.try_send(packet);
                return false;
            }
            let Ok(permit) = self.budget.clone().try_acquire_owned() else {
                let _ = self.recycle.try_send(packet);
                return false;
            };
            let (sender, receiver) = mpsc::channel(1);
            self.generation = self.generation.wrapping_add(1);
            let generation = self.generation;
            let snapshot = match self.snapshot.pin() {
                Ok(snapshot) => snapshot,
                Err(_) => {
                    let _ = self.recycle.try_send(packet);
                    return false;
                }
            };
            let recycle = self.recycle.clone();
            let bind_reply = self.bind_reply.clone();
            let inbound_port = self.inbound_port;
            // Capture a live source generation synchronously: DELETE may run
            // before the newly spawned owner receives its first poll.
            let tracking = FlowTracking::new(&snapshot, key.source, self.context.clone());
            let cancellation = tracking.cancellation.clone();
            self.jobs.spawn(async move {
                let _permit = permit;
                run_flow(
                    key,
                    snapshot,
                    receiver,
                    recycle,
                    inbound_port,
                    bind_reply,
                    tracking,
                )
                .await;
                (key, generation)
            });
            self.flows.insert(
                key,
                FlowEntry {
                    sender,
                    generation,
                    cancellation,
                },
            );
        }
        match self.flows[&key].sender.try_send(packet) {
            Ok(()) => true,
            Err(error) => {
                let _ = self.recycle.try_send(error.into_inner());
                false
            }
        }
    }

    pub(crate) fn completed(
        &mut self,
        result: Option<Result<(FlowKey, u64), tokio::task::JoinError>>,
    ) -> io::Result<()> {
        if let Some(result) = result {
            let (key, generation) =
                result.map_err(|_| io::Error::other("transparent UDP flow task failed"))?;
            if self
                .flows
                .get(&key)
                .is_some_and(|entry| entry.generation == generation)
            {
                self.flows.remove(&key);
            }
        }
        Ok(())
    }

    pub(crate) fn reap(&mut self) -> io::Result<()> {
        while let Some(result) = self.jobs.try_join_next() {
            self.completed(Some(result))?;
        }
        Ok(())
    }

    pub(crate) async fn stop(&mut self) {
        self.flows.clear();
        self.jobs.shutdown().await;
        while self.recycled.try_recv().is_ok() {}
    }
}

fn valid_endpoint(address: SocketAddr) -> bool {
    let ip = address.ip().to_canonical();
    address.port() != 0
        && !ip.is_unspecified()
        && !ip.is_multicast()
        && !matches!(ip, IpAddr::V4(ip) if ip.is_broadcast())
}

fn canonical(address: SocketAddr) -> SocketAddr {
    if let SocketAddr::V6(ip) = address {
        if let Some(ip) = ip.ip().to_ipv4_mapped() {
            return SocketAddr::new(ip.into(), address.port());
        }
    }
    address
}

fn target(route: UdpRoute) -> Option<SocketAddr> {
    match route {
        UdpRoute::Drop => None,
        UdpRoute::Direct(target)
        | UdpRoute::Socks5 { target, .. }
        | UdpRoute::Shadowsocks { target, .. }
        | UdpRoute::Vmess { target, .. }
        | UdpRoute::Trojan { target, .. }
        | UdpRoute::Vless { target, .. } => Some(canonical(target)),
    }
}

fn report_failure(snapshot: &RuntimeSnapshot, route: UdpRoute, kind: io::ErrorKind) {
    // Malformed/unsupported packets and local policy failures are not evidence
    // that a proxy is unhealthy. Actual socket errors request bounded rechecks.
    if matches!(
        kind,
        io::ErrorKind::InvalidData
            | io::ErrorKind::InvalidInput
            | io::ErrorKind::PermissionDenied
            | io::ErrorKind::Unsupported
    ) {
        return;
    }
    if let Some(route) = route.proxy_route_id() {
        snapshot.report_outbound_failure(route, kind);
    }
}

async fn receive_channel(
    channel: &mut Option<(UdpRoute, UdpChannel)>,
    buffer: &mut [u8],
) -> io::Result<usize> {
    match channel {
        Some((_, channel)) => channel.recv(buffer).await,
        None => pending().await,
    }
}

async fn run_flow<B, S>(
    key: FlowKey,
    snapshot: Arc<RuntimeSnapshot>,
    mut receiver: mpsc::Receiver<Packet>,
    recycle: mpsc::Sender<Packet>,
    inbound_port: Option<u16>,
    bind_reply: B,
    mut tracking: FlowTracking,
) where
    B: Fn(SocketAddr) -> io::Result<S>,
    S: ReplySink,
{
    let mut metadata = FlowMetadata::new(
        Network::Udp,
        Destination::Ip(key.destination.ip()),
        key.destination.port(),
    )
    .with_source_addr(key.source);
    metadata.inbound_port = inbound_port;
    let mut channel: Option<(UdpRoute, UdpChannel)> = None;
    let mut last_response = Instant::now();
    let mut reply: Option<S> = None;
    let mut buffer = vec![0; DATAGRAM_CAPACITY];
    let mut deadline = Instant::now() + IDLE_TIMEOUT;
    loop {
        // Another target/entry point may have established this source while
        // our owner was queued. Join it before any rule/DNS/setup await.
        if tracking.guard.is_none() {
            if let Some(guard) = snapshot.udp_connection(key.source) {
                tracking.adopt(guard);
            }
        }
        let cancellation = tracking.guard.as_ref().map(ConnectionGuard::cancellation);
        enum Event {
            Packet(Option<Packet>),
            Reply(io::Result<usize>),
        }
        let step = async {
            let event = tokio::select! {
                packet = receiver.recv() => Event::Packet(packet),
                received = receive_channel(&mut channel, &mut buffer) => Event::Reply(received),
            };
            match event {
                Event::Packet(Some(mut packet)) => {
                    let sent = async {
                        let plan = if tracking.guard.is_none() {
                            Some(snapshot.udp_route_tracked(&metadata, tracking.context.clone()).await?)
                        } else {
                            None
                        };
                        let route = match &plan {
                            Some(plan) => plan.route,
                            None => snapshot.udp_route(&metadata).await?,
                        };
                        let destination = target(route).ok_or_else(|| {
                            io::Error::new(
                                io::ErrorKind::PermissionDenied,
                                "transparent UDP route rejected",
                            )
                        })?;
                        if channel
                            .as_ref()
                            .is_none_or(|(previous, _)| *previous != route)
                            || last_response.elapsed() >= IDLE_TIMEOUT
                        {
                            // Release old framing/socket state before setup; a
                            // group or real-address change cannot reuse it.
                            channel = None;
                            let opened = match tokio::time::timeout(
                                SETUP_TIMEOUT,
                                UdpChannel::open(&snapshot, route),
                            )
                            .await
                            {
                                Ok(Ok(opened)) => opened,
                                Ok(Err(error)) => {
                                    report_failure(&snapshot, route, error.kind());
                                    return Err(error);
                                }
                                Err(_) => {
                                    report_failure(&snapshot, route, io::ErrorKind::TimedOut);
                                    return Err(io::ErrorKind::TimedOut.into());
                                }
                            };
                            channel = Some((route, opened));
                            last_response = Instant::now();
                        }
                        if let Some(plan) = plan {
                            tracking.adopt(plan.register()?);
                        }
                        let guard = tracking.guard.as_ref().expect("initialized UDP channel is tracked");
                        // The first registration happens inside this step, so
                        // its outer cancellation snapshot may still be None.
                        let encoded = tokio::select! {
                            biased;
                            _ = guard.cancelled() => return Err(io::ErrorKind::Interrupted.into()),
                            result = channel.as_mut().expect("initialized UDP channel").1
                                .send(destination, &mut packet.buffer, 0..packet.length) => {
                                result.inspect_err(|error| report_failure(&snapshot, route, error.kind()))?
                            }
                        };
                        if !encoded {
                            return Err(io::Error::new(
                                io::ErrorKind::InvalidData,
                                "transparent UDP packet cannot be encoded",
                            ));
                        }
                        guard.record_upload(packet.length);
                        if reply.is_none() {
                            reply = Some(bind_reply(key.destination)?);
                        }
                        Ok::<_, io::Error>(())
                    }
                    .await;
                    let _ = recycle.try_send(packet);
                    sent.map(|()| true)
                }
                Event::Packet(None) => Err(io::ErrorKind::UnexpectedEof.into()),
                Event::Reply(Err(error)) => {
                    if let Some((route, _)) = &channel {
                        report_failure(&snapshot, *route, error.kind());
                    }
                    Err(error)
                }
                Event::Reply(Ok(length)) => {
                    if length >= DATAGRAM_CAPACITY {
                        return Ok(false);
                    }
                    let Some((route, channel)) = &mut channel else {
                        return Ok(false);
                    };
                    let Some((source, payload)) = channel.decode(&mut buffer[..length]) else {
                        return Ok(false);
                    };
                    if Some(canonical(source)) != target(*route) {
                        return Ok(false);
                    }
                    let Some(reply) = &mut reply else {
                        return Ok(false);
                    };
                    let payload = &buffer[payload];
                    reply.send(key.destination, key.source, payload).await?;
                    if let Some(guard) = &tracking.guard {
                        guard.record_download(payload.len());
                    }
                    last_response = Instant::now();
                    Ok(true)
                }
            }
        };
        let result = tokio::select! {
            biased;
            _ = cancelled_connection(cancellation) => break,
            result = tokio::time::timeout_at(deadline, step) => result,
        };
        match result {
            Ok(Ok(true)) => deadline = Instant::now() + IDLE_TIMEOUT,
            Ok(Ok(false)) => {}
            Ok(Err(_)) | Err(_) => break,
        }
    }
}

async fn cancelled_connection(cancellation: Option<ConnectionCancellation>) {
    match cancellation {
        Some(cancellation) => cancellation.cancelled().await,
        None => pending().await,
    }
}

#[cfg(test)]
#[path = "udp_flow_tests.rs"]
mod tests;

#[cfg(test)]
#[path = "udp_generation_tests.rs"]
mod generation_tests;
