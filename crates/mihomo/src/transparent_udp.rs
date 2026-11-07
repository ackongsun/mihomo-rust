//! Bounded Linux transparent UDP flows. The listener trusts only validated
//! kernel original-destination metadata; replies never substitute a local source.
use std::collections::HashMap;
use std::future::{pending, Future};
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use mihomo_common::{Destination, FlowMetadata, Network};
use mihomo_core::{RuntimeSnapshot, UdpRoute};
use mihomo_transport::transparent::{
    bind_tproxy_udp_reply, local_ip_addresses, TransparentDatagram, TransparentUdpSocket,
};
use tokio::net::UdpSocket;
use tokio::sync::{mpsc, OwnedSemaphorePermit, Semaphore};
use tokio::task::JoinSet;
use tokio::time::Instant;

use crate::udp_channel::{UdpChannel, DATAGRAM_CAPACITY};

const MAX_FLOWS: usize = 32;
const MAX_PACKET_BUFFERS: usize = MAX_FLOWS * 2;
const IDLE_TIMEOUT: Duration = Duration::from_secs(60);
const SETUP_TIMEOUT: Duration = Duration::from_secs(10);

pub(crate) struct TransparentUdpServer {
    socket: TransparentUdpSocket,
    address: SocketAddr,
    local_ips: Vec<IpAddr>,
}

impl TransparentUdpServer {
    pub(crate) fn bind(address: SocketAddr) -> io::Result<Self> {
        let socket = TransparentUdpSocket::bind(address)?;
        let address = socket.local_addr()?;
        let local_ips = local_ip_addresses()?;
        Ok(Self {
            socket,
            address,
            local_ips,
        })
    }

    pub(crate) fn local_addr(&self) -> io::Result<SocketAddr> {
        self.socket.local_addr()
    }

    pub(crate) async fn serve(
        self,
        snapshot: Arc<RuntimeSnapshot>,
        budget: Arc<Semaphore>,
        shutdown: impl Future<Output = ()>,
    ) -> io::Result<()> {
        let mut table = FlowTable::new(snapshot, budget, bind_tproxy_udp_reply);
        let mut buffer = vec![0; DATAGRAM_CAPACITY];
        tokio::pin!(shutdown);
        let result = loop {
            if let Err(error) = table.reap() {
                break Err(error);
            }
            tokio::select! {
                _ = &mut shutdown => break Ok(()),
                completed = table.jobs.join_next(), if !table.jobs.is_empty() => {
                    if let Err(error) = table.completed(completed) { break Err(error); }
                }
                received = self.socket.recv(&mut buffer) => match received {
                    Ok(metadata) => {
                        if !self_target(self.address, metadata.destination, &self.local_ips) {
                            table.dispatch(metadata, &buffer[..metadata.length]);
                        }
                    }
                    Err(error) if error.kind() == io::ErrorKind::InvalidData => {}
                    Err(error) => break Err(error),
                }
            }
        };
        table.stop().await;
        result
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
struct FlowKey {
    source: SocketAddr,
    destination: SocketAddr,
}

struct FlowEntry {
    sender: mpsc::Sender<Packet>,
    generation: u64,
}

struct Packet {
    buffer: Vec<u8>,
    length: usize,
    _permit: OwnedSemaphorePermit,
}

// At most two packet buffers per admitted flow can be in flight (one active,
// one inbox). Each listener has a finite 64-buffer recycle queue. When its
// buffers are held, new packets drop immediately instead of awaiting their
// owners. One listener adds at most 32 flow read buffers and one ingress buffer:
// 97 * 65536 bytes. With IPv4+IPv6 listeners sharing 32 live-flow permits,
// both recycle queues can retain 128 buffers; 32 flow reads + 2 ingress make
// 162 * 65536 bytes (10.125 MiB), excluding bounded protocol internals.
// Steady-state packets reuse buffers; cancellation returns allocation permits.
struct FlowTable<B> {
    snapshot: Arc<RuntimeSnapshot>,
    budget: Arc<Semaphore>,
    bind_reply: B,
    flows: HashMap<FlowKey, FlowEntry>,
    jobs: JoinSet<(FlowKey, u64)>,
    generation: u64,
    packet_budget: Arc<Semaphore>,
    recycled: mpsc::Receiver<Packet>,
    recycle: mpsc::Sender<Packet>,
}

impl<B> FlowTable<B>
where
    B: Fn(SocketAddr) -> io::Result<UdpSocket> + Clone + Send + Sync + 'static,
{
    fn new(snapshot: Arc<RuntimeSnapshot>, budget: Arc<Semaphore>, bind_reply: B) -> Self {
        let (recycle, recycled) = mpsc::channel(MAX_PACKET_BUFFERS);
        Self {
            snapshot,
            budget,
            bind_reply,
            flows: HashMap::with_capacity(MAX_FLOWS),
            jobs: JoinSet::new(),
            generation: 0,
            packet_budget: Arc::new(Semaphore::new(MAX_PACKET_BUFFERS)),
            recycled,
            recycle,
        }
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

    fn dispatch(&mut self, metadata: TransparentDatagram, payload: &[u8]) -> bool {
        if metadata.length != payload.len()
            || payload.len() >= DATAGRAM_CAPACITY
            || !valid_endpoint(metadata.source)
            || !valid_endpoint(metadata.destination)
        {
            return false;
        }
        let key = FlowKey {
            source: canonical(metadata.source),
            destination: canonical(metadata.destination),
        };
        if self
            .flows
            .get(&key)
            .is_some_and(|entry| entry.sender.is_closed())
        {
            self.flows.remove(&key);
        }
        if !self.flows.contains_key(&key) {
            if self.flows.len() >= MAX_FLOWS {
                return false;
            }
            let Ok(permit) = self.budget.clone().try_acquire_owned() else {
                return false;
            };
            let (sender, receiver) = mpsc::channel(1);
            self.generation = self.generation.wrapping_add(1);
            let generation = self.generation;
            let snapshot = self.snapshot.clone();
            let recycle = self.recycle.clone();
            let bind_reply = self.bind_reply.clone();
            self.jobs.spawn(async move {
                let _permit = permit;
                run_flow(key, snapshot, receiver, recycle, bind_reply).await;
                (key, generation)
            });
            self.flows.insert(key, FlowEntry { sender, generation });
        }
        let Some(packet) = self.packet(payload) else {
            return false;
        };
        match self.flows[&key].sender.try_send(packet) {
            Ok(()) => true,
            Err(error) => {
                let _ = self.recycle.try_send(error.into_inner());
                false
            }
        }
    }

    fn completed(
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

    fn reap(&mut self) -> io::Result<()> {
        while let Some(result) = self.jobs.try_join_next() {
            self.completed(Some(result))?;
        }
        Ok(())
    }

    async fn stop(&mut self) {
        self.flows.clear();
        self.jobs.shutdown().await;
        while self.recycled.try_recv().is_ok() {}
    }
}

fn self_target(listener: SocketAddr, destination: SocketAddr, local_ips: &[IpAddr]) -> bool {
    if listener.port() != destination.port() {
        return false;
    }
    if listener.ip().is_unspecified() {
        destination.ip().is_loopback() || local_ips.contains(&destination.ip().to_canonical())
    } else {
        canonical(listener) == canonical(destination)
    }
}

fn valid_endpoint(address: SocketAddr) -> bool {
    address.port() != 0
        && !address.ip().is_unspecified()
        && !address.ip().is_multicast()
        && !matches!(address.ip().to_canonical(), IpAddr::V4(ip) if ip.is_broadcast())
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
        | UdpRoute::Vless { target, .. } => Some(canonical(target)),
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

async fn run_flow<B>(
    key: FlowKey,
    snapshot: Arc<RuntimeSnapshot>,
    mut receiver: mpsc::Receiver<Packet>,
    recycle: mpsc::Sender<Packet>,
    bind_reply: B,
) where
    B: Fn(SocketAddr) -> io::Result<UdpSocket>,
{
    let metadata = FlowMetadata::new(
        Network::Udp,
        Destination::Ip(key.destination.ip()),
        key.destination.port(),
    )
    .with_source_addr(key.source);
    let mut channel: Option<(UdpRoute, UdpChannel)> = None;
    let mut reply: Option<UdpSocket> = None;
    let mut buffer = vec![0; DATAGRAM_CAPACITY];
    let mut deadline = Instant::now() + IDLE_TIMEOUT;
    loop {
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
                        let route = snapshot.udp_route(&metadata).await?;
                        let destination = target(route).ok_or_else(|| {
                            io::Error::new(
                                io::ErrorKind::PermissionDenied,
                                "transparent UDP route rejected",
                            )
                        })?;
                        if channel
                            .as_ref()
                            .is_none_or(|(previous, _)| *previous != route)
                        {
                            // Release old framing/socket state before setup; a
                            // group or real-address change cannot reuse it.
                            channel = None;
                            let opened = tokio::time::timeout(
                                SETUP_TIMEOUT,
                                UdpChannel::open(&snapshot, route),
                            )
                            .await??;
                            channel = Some((route, opened));
                        }
                        if !channel
                            .as_mut()
                            .expect("initialized UDP channel")
                            .1
                            .send(destination, &mut packet.buffer, 0..packet.length)
                            .await?
                        {
                            return Err(io::Error::new(
                                io::ErrorKind::InvalidData,
                                "transparent UDP packet cannot be encoded",
                            ));
                        }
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
                Event::Reply(Err(error)) => Err(error),
                Event::Reply(Ok(length)) => {
                    if length >= DATAGRAM_CAPACITY {
                        return Ok(false);
                    }
                    let Some((route, channel)) = &channel else {
                        return Ok(false);
                    };
                    let Some((source, payload)) = channel.decode(&mut buffer[..length]) else {
                        return Ok(false);
                    };
                    if Some(canonical(source)) != target(*route) {
                        return Ok(false);
                    }
                    let Some(reply) = &reply else {
                        return Ok(false);
                    };
                    let payload = &buffer[payload];
                    // Failure to use the bound original target is a drop. No
                    // listener socket or DIRECT fallback may impersonate it.
                    Ok(reply.send_to(payload, key.source).await? == payload.len())
                }
            }
        };
        match tokio::time::timeout_at(deadline, step).await {
            Ok(Ok(true)) => deadline = Instant::now() + IDLE_TIMEOUT,
            Ok(Ok(false)) => {}
            Ok(Err(_)) | Err(_) => break,
        }
    }
}

#[cfg(test)]
#[path = "transparent_udp_tests.rs"]
mod tests;
