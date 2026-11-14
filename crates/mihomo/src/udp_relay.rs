//! A TCP-owned, bounded SOCKS5 UDP association. Packet failures are silent;
//! cancellation drops all sockets, buffers and the global association permit.

use std::future::pending;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use crate::udp_channel::{discard_control, UdpChannel, DATAGRAM_CAPACITY};
use mihomo_budget::Budget;
use mihomo_common::{Destination, FlowMetadata, Network};
use mihomo_core::{
    ConnectionCancellation, ConnectionContext, ConnectionGuard, RuntimeSnapshot, UdpRoute,
    UdpTrackingPlan,
};
use mihomo_protocol::{
    encode_socks5_reply, encode_socks5_udp_header, parse_socks5_udp_datagram,
    socks_address_to_destination,
};
use tokio::io::AsyncWriteExt;
use tokio::net::{TcpStream, UdpSocket};
use tokio::time::Instant;

const IDLE_TIMEOUT: Duration = Duration::from_secs(60);
const MAXIMUM_PEERS: usize = 64;
const SETUP_TIMEOUT: Duration = Duration::from_secs(5);
const PROXY_SETUP_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_PROXY_SESSIONS: usize = 4;

pub(crate) async fn associate(
    mut control: TcpStream,
    snapshot: Arc<RuntimeSnapshot>,
    budget: Arc<Budget>,
    context: ConnectionContext,
) -> io::Result<()> {
    let Ok(_permit) = budget.try_acquire_owned() else {
        reply(&mut control, 1, SocketAddr::from(([0, 0, 0, 0], 0))).await?;
        return Ok(());
    };
    let source_ip = canonical_ip(control.peer_addr()?.ip());
    let mut bound = control.local_addr()?;
    let inbound_port = bound.port();
    bound.set_port(0);
    let endpoint = match UdpSocket::bind(bound).await {
        Ok(socket) => socket,
        Err(error) => {
            reply(&mut control, 1, bound).await?;
            return Err(error);
        }
    };
    if let Err(error) = mihomo_transport::configure_udp_buffers(&endpoint) {
        reply(&mut control, 1, bound).await?;
        return Err(error);
    }
    reply(&mut control, 0, endpoint.local_addr()?).await?;
    let mut relay = Relay {
        endpoint,
        buffer: vec![0; DATAGRAM_CAPACITY],
        source_ip,
        inbound_port,
        client: None,
        snapshot,
        context,
        guard: None,
        ipv4: None,
        ipv6: None,
        peers: PeerHistory::new(),
        proxies: std::array::from_fn(|_| None),
    };
    tokio::select! {
        result = relay.run() => result,
        result = discard_control(&mut control) => result,
    }
}

async fn reply(control: &mut TcpStream, status: u8, bound: SocketAddr) -> io::Result<()> {
    let bytes = encode_socks5_reply(status, &Destination::Ip(bound.ip()), bound.port())
        .ok_or_else(|| io::Error::other("invalid UDP bound address"))?;
    tokio::time::timeout(SETUP_TIMEOUT, control.write_all(bytes.as_bytes())).await?
}

fn canonical_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(ip) => ip.to_ipv4_mapped().map(IpAddr::V4).unwrap_or(ip.into()),
        ip => ip,
    }
}

fn canonical_address(address: SocketAddr) -> SocketAddr {
    match address {
        SocketAddr::V6(address) if address.ip().to_ipv4_mapped().is_some() => {
            SocketAddr::new(canonical_ip((*address.ip()).into()), address.port())
        }
        address => address,
    }
}

struct PeerHistory {
    entries: Vec<(SocketAddr, SocketAddr, Instant)>,
}

impl PeerHistory {
    fn new() -> Self {
        Self {
            entries: Vec::with_capacity(MAXIMUM_PEERS),
        }
    }

    #[cfg(test)]
    fn record(&mut self, peer: SocketAddr) {
        self.record_alias(peer, peer);
    }

    fn record_alias(&mut self, peer: SocketAddr, response: SocketAddr) {
        let peer = canonical_address(peer);
        let now = Instant::now();
        self.entries.retain(|(address, _, sent)| {
            *address != peer && now.duration_since(*sent) < IDLE_TIMEOUT
        });
        if self.entries.len() == MAXIMUM_PEERS {
            self.entries.remove(0);
        }
        self.entries.push((peer, canonical_address(response), now));
    }

    fn response_source(&self, peer: SocketAddr) -> Option<SocketAddr> {
        let peer = canonical_address(peer);
        self.entries
            .iter()
            .find(|(address, _, sent)| {
                *address == peer && Instant::now().duration_since(*sent) < IDLE_TIMEOUT
            })
            .map(|(_, response, _)| *response)
    }

    #[cfg(test)]
    fn contains(&self, peer: SocketAddr) -> bool {
        self.response_source(peer).is_some()
    }
}

struct Upstream {
    socket: UdpSocket,
    buffer: Vec<u8>,
    last_response: Instant,
}

impl Upstream {
    async fn bind(ip: IpAddr) -> io::Result<Self> {
        let socket = UdpSocket::bind(SocketAddr::new(ip, 0)).await?;
        mihomo_transport::configure_udp_buffers(&socket)?;
        Ok(Self {
            socket,
            buffer: vec![0; DATAGRAM_CAPACITY],
            last_response: Instant::now(),
        })
    }
}

async fn receive(upstream: &mut Option<Upstream>) -> io::Result<(usize, SocketAddr)> {
    match upstream {
        Some(upstream) => upstream.socket.recv_from(&mut upstream.buffer).await,
        None => pending().await,
    }
}

struct ProxyChannel {
    route: u16,
    target: Option<SocketAddr>,
    response_alias: Option<SocketAddr>,
    proxy: UdpChannel,
    buffer: Vec<u8>,
    peers: PeerHistory,
    last_activity: Instant,
    last_response: Instant,
    health_route: Option<u16>,
}

#[derive(Clone, Copy)]
enum ProxyKind {
    Direct,
    Socks5,
    Shadowsocks,
    Vmess,
    Vless,
    Trojan,
}

enum ProxyRead {
    Datagram(usize),
    Closed(io::ErrorKind),
}

async fn receive_proxy(channel: &mut Option<ProxyChannel>) -> ProxyRead {
    let Some(channel) = channel else {
        return pending().await;
    };
    let received = channel.proxy.recv(&mut channel.buffer).await;
    match received {
        Ok(length) => ProxyRead::Datagram(length),
        Err(error) => ProxyRead::Closed(error.kind()),
    }
}

async fn expire_proxy(deadline: Option<Instant>) {
    match deadline {
        Some(deadline) => tokio::time::sleep_until(deadline).await,
        None => pending().await,
    }
}

struct Relay {
    endpoint: UdpSocket,
    buffer: Vec<u8>,
    source_ip: IpAddr,
    inbound_port: u16,
    client: Option<SocketAddr>,
    snapshot: Arc<RuntimeSnapshot>,
    context: ConnectionContext,
    guard: Option<ConnectionGuard>,
    ipv4: Option<Upstream>,
    ipv6: Option<Upstream>,
    peers: PeerHistory,
    proxies: [Option<ProxyChannel>; MAX_PROXY_SESSIONS],
}

async fn cancelled(cancellation: Option<&ConnectionCancellation>) {
    match cancellation {
        Some(cancellation) => cancellation.cancelled().await,
        None => pending().await,
    }
}

impl Relay {
    async fn run(&mut self) -> io::Result<()> {
        let mut deadline = Instant::now() + IDLE_TIMEOUT;
        loop {
            // Bound both receive and any DNS/send work by the same idle
            // deadline. A late lookup must not revive an expired association.
            let cancellation = self.guard.as_ref().map(ConnectionGuard::cancellation);
            let result = tokio::select! {
                biased;
                _ = cancelled(cancellation.as_ref()) => None,
                result = tokio::time::timeout_at(deadline, self.step()) => Some(result),
            };
            match result {
                None => self.reset_data(),
                Some(Ok(active)) => {
                    // A source guard borrowed for DNS/setup cancellation only
                    // becomes our lifetime lease once an upstream is open.
                    if self.ipv4.is_none()
                        && self.ipv6.is_none()
                        && self.proxies.iter().all(Option::is_none)
                    {
                        self.guard = None;
                    }
                    if active {
                        deadline = Instant::now() + IDLE_TIMEOUT;
                    }
                }
                Some(Err(_)) => return Ok(()),
            }
        }
    }

    // A control close ends the current source generation, not the SOCKS
    // association. Keep its endpoint, authenticated source lock and idle clock.
    fn reset_data(&mut self) {
        self.ipv4 = None;
        self.ipv6 = None;
        self.proxies = std::array::from_fn(|_| None);
        self.peers.entries.clear();
        self.guard = None;
    }

    fn activate(&mut self, plan: Option<UdpTrackingPlan>) -> bool {
        if let Some(plan) = plan {
            match plan.register() {
                Ok(guard) => self.guard = Some(guard),
                Err(_) => {
                    self.reset_data();
                    return false;
                }
            }
        }
        self.guard
            .as_ref()
            .is_some_and(|guard| !guard.is_cancelled())
    }

    async fn step(&mut self) -> bool {
        enum Packet {
            Client(io::Result<(usize, SocketAddr)>),
            Upstream(io::Result<(usize, SocketAddr)>, bool),
            Proxy(usize, ProxyRead),
            Expire,
        }
        let proxy_deadline = self
            .proxies
            .iter()
            .flatten()
            .map(|channel| channel.last_activity.min(channel.last_response) + IDLE_TIMEOUT)
            .min();
        // Four fixed slots keep all control/UDP sockets polled without
        // per-channel watcher tasks or an unbounded collection of futures.
        let [first, second, third, fourth] = &mut self.proxies;
        let packet = tokio::select! {
            packet = self.endpoint.recv_from(&mut self.buffer) => Packet::Client(packet),
            packet = receive(&mut self.ipv4) => Packet::Upstream(packet, false),
            packet = receive(&mut self.ipv6) => Packet::Upstream(packet, true),
            packet = receive_proxy(first) => Packet::Proxy(0, packet),
            packet = receive_proxy(second) => Packet::Proxy(1, packet),
            packet = receive_proxy(third) => Packet::Proxy(2, packet),
            packet = receive_proxy(fourth) => Packet::Proxy(3, packet),
            _ = expire_proxy(proxy_deadline) => Packet::Expire,
        };
        match packet {
            Packet::Client(Ok((length, source))) => self.send_upstream(length, source).await,
            Packet::Proxy(index, ProxyRead::Closed(kind)) => {
                if let Some(channel) = self.proxies[index].take() {
                    self.report_proxy_failure(channel.health_route, kind);
                }
                false
            }
            Packet::Proxy(index, ProxyRead::Datagram(length)) => {
                self.forward_proxy(index, length).await
            }
            Packet::Expire => {
                let now = Instant::now();
                for channel in &mut self.proxies {
                    if channel.as_ref().is_some_and(|channel| {
                        now.duration_since(channel.last_activity.min(channel.last_response))
                            >= IDLE_TIMEOUT
                    }) {
                        *channel = None;
                    }
                }
                false
            }
            Packet::Upstream(Ok((length, source)), ipv6) => {
                let upstream = if ipv6 { &mut self.ipv6 } else { &mut self.ipv4 };
                let Some(client) = self.client else {
                    return false;
                };
                let Some(upstream) = upstream else {
                    return false;
                };
                if length == DATAGRAM_CAPACITY {
                    return false;
                }
                let source = canonical_address(source);
                let Some(response_source) = self.peers.response_source(source) else {
                    return false;
                };
                let Some(header) = encode_socks5_udp_header(
                    &Destination::Ip(response_source.ip()),
                    response_source.port(),
                ) else {
                    return false;
                };
                let header = header.as_bytes();
                let total = header.len() + length;
                if total > u16::MAX as usize {
                    return false;
                }
                upstream.buffer.copy_within(..length, header.len());
                upstream.buffer[..header.len()].copy_from_slice(header);
                let forwarded = self
                    .endpoint
                    .send_to(&upstream.buffer[..total], client)
                    .await
                    .ok()
                    == Some(total);
                if forwarded {
                    if let Some(guard) = &self.guard {
                        guard.record_download(length);
                    }
                    upstream.last_response = Instant::now();
                    self.peers.record_alias(source, response_source);
                }
                forwarded
            }
            // Invalid packets and ordinary UDP failures do not end an
            // association or refresh its idle deadline.
            _ => false,
        }
    }

    fn report_proxy_failure(&self, route: Option<u16>, kind: io::ErrorKind) {
        if self
            .guard
            .as_ref()
            .is_some_and(ConnectionGuard::is_cancelled)
        {
            return;
        }
        if matches!(
            kind,
            io::ErrorKind::InvalidData
                | io::ErrorKind::InvalidInput
                | io::ErrorKind::PermissionDenied
                | io::ErrorKind::Unsupported
        ) {
            return;
        }
        if let Some(route) = route {
            self.snapshot.report_outbound_failure(route, kind);
        }
    }

    async fn send_upstream(&mut self, length: usize, source: SocketAddr) -> bool {
        if length == DATAGRAM_CAPACITY || canonical_ip(source.ip()) != self.source_ip {
            return false;
        }
        if self
            .client
            .is_some_and(|client| canonical_address(client) != canonical_address(source))
        {
            return false;
        }
        let Some(packet) = parse_socks5_udp_datagram(&self.buffer[..length]) else {
            return false;
        };
        if packet.address.port == 0 {
            return false;
        }
        let Some(mut destination) = socks_address_to_destination(&packet.address) else {
            return false;
        };
        if let mihomo_common::Destination::Domain(host) = &mut destination {
            host.truncate(host.trim_end_matches('.').len());
            if host.is_empty() {
                return false;
            }
        }
        self.client = Some(source);
        let flow = FlowMetadata::new(Network::Udp, destination, packet.address.port)
            .with_source_addr(source)
            .with_inbound_port(self.inbound_port);
        let payload_start = length - packet.payload.len();
        if self.guard.is_none() {
            self.guard = self.snapshot.udp_connection(canonical_address(source));
        }
        let cancellation = self.guard.as_ref().map(ConnectionGuard::cancellation);
        let sent = tokio::select! {
            biased;
            _ = cancelled(cancellation.as_ref()) => false,
            sent = self.send_routed(&flow, payload_start, length) => sent,
        };
        // Also covers a first packet whose guard was registered inside this
        // step, after the outer loop took its cancellation snapshot.
        if self
            .guard
            .as_ref()
            .is_some_and(ConnectionGuard::is_cancelled)
        {
            self.reset_data();
            return false;
        }
        sent
    }

    async fn send_routed(
        &mut self,
        flow: &FlowMetadata,
        payload_start: usize,
        length: usize,
    ) -> bool {
        let Ok(response_source) = self.snapshot.fake_reply_target(flow) else {
            return false;
        };
        let (route, plan) = if self.guard.is_some() {
            let Ok(route) = self.snapshot.udp_route(flow).await else {
                return false;
            };
            (route, None)
        } else {
            let Ok(plan) = self
                .snapshot
                .udp_route_tracked(flow, self.context.clone())
                .await
            else {
                return false;
            };
            (plan.route, Some(plan))
        };
        let target = match route {
            UdpRoute::Drop => return false,
            UdpRoute::Direct(target) if response_source.is_some() => {
                return self
                    .send_proxy(
                        ProxyKind::Direct,
                        0,
                        target,
                        response_source,
                        payload_start..length,
                        plan,
                    )
                    .await;
            }
            UdpRoute::Direct(target) => target,
            UdpRoute::Socks5 { route, target } => {
                return self
                    .send_proxy(
                        ProxyKind::Socks5,
                        route,
                        target,
                        response_source,
                        payload_start..length,
                        plan,
                    )
                    .await;
            }
            UdpRoute::Shadowsocks { route, target } => {
                return self
                    .send_proxy(
                        ProxyKind::Shadowsocks,
                        route,
                        target,
                        response_source,
                        payload_start..length,
                        plan,
                    )
                    .await;
            }
            UdpRoute::Vmess { route, target } => {
                return self
                    .send_proxy(
                        ProxyKind::Vmess,
                        route,
                        target,
                        response_source,
                        payload_start..length,
                        plan,
                    )
                    .await;
            }
            UdpRoute::Vless { route, target } => {
                return self
                    .send_proxy(
                        ProxyKind::Vless,
                        route,
                        target,
                        response_source,
                        payload_start..length,
                        plan,
                    )
                    .await;
            }
            UdpRoute::Trojan { route, target } => {
                return self
                    .send_proxy(
                        ProxyKind::Trojan,
                        route,
                        target,
                        response_source,
                        payload_start..length,
                        plan,
                    )
                    .await;
            }
        };
        let target = canonical_address(target);
        let (upstream, bind_ip) = if target.is_ipv4() {
            (&mut self.ipv4, IpAddr::V4(Ipv4Addr::UNSPECIFIED))
        } else {
            (&mut self.ipv6, IpAddr::V6(Ipv6Addr::UNSPECIFIED))
        };
        if upstream
            .as_ref()
            .is_some_and(|upstream| upstream.last_response.elapsed() >= IDLE_TIMEOUT)
        {
            *upstream = None;
        }
        if upstream.is_none() {
            let Ok(socket) = Upstream::bind(bind_ip).await else {
                return false;
            };
            *upstream = Some(socket);
        }
        if !self.activate(plan) {
            return false;
        }
        let guard = self.guard.as_ref().expect("tracker was activated").clone();
        let upstream = if target.is_ipv4() {
            &self.ipv4
        } else {
            &self.ipv6
        };
        let socket = &upstream.as_ref().expect("upstream was initialized").socket;
        let payload = &self.buffer[payload_start..length];
        let sent = tokio::select! {
            biased;
            _ = guard.cancelled() => false,
            sent = socket.send_to(payload, target) => sent.ok() == Some(payload.len()),
        };
        if !sent {
            return false;
        }
        guard.record_upload(payload.len());
        self.peers
            .record_alias(target, response_source.unwrap_or(target));
        true
    }

    async fn send_proxy(
        &mut self,
        kind: ProxyKind,
        route: u16,
        target: SocketAddr,
        response_source: Option<SocketAddr>,
        payload: std::ops::Range<usize>,
        plan: Option<UdpTrackingPlan>,
    ) -> bool {
        let payload_start = payload.start;
        let length = payload.end;
        let target = canonical_address(target);
        // CommandUDP VMess tunnels authenticate one destination in their
        // header. A different target must never reuse that byte stream.
        let cache_target = matches!(kind, ProxyKind::Vmess | ProxyKind::Direct).then_some(target);
        for channel in &mut self.proxies {
            if channel
                .as_ref()
                .is_some_and(|channel| channel.last_response.elapsed() >= IDLE_TIMEOUT)
            {
                *channel = None;
            }
        }
        let health_route = (!matches!(kind, ProxyKind::Direct)).then_some(route);
        let cached = self.proxies.iter().position(|channel| {
            channel.as_ref().is_some_and(|channel| {
                channel.route == route
                    && channel.target == cache_target
                    && channel.response_alias == response_source
            })
        });
        let index = match cached {
            Some(index) => index,
            None => {
                let index = self
                    .proxies
                    .iter()
                    .position(Option::is_none)
                    .unwrap_or_else(|| {
                        self.proxies
                            .iter()
                            .enumerate()
                            .min_by_key(|(_, channel)| {
                                channel.as_ref().map(|channel| channel.last_activity)
                            })
                            .map(|(index, _)| index)
                            .expect("proxy cache has four slots")
                    });
                // Release the evicted channel before opening a new one, so
                // setup cannot exceed the per-association socket budget.
                self.proxies[index] = None;
                let selected = match kind {
                    ProxyKind::Direct => UdpRoute::Direct(target),
                    ProxyKind::Socks5 => UdpRoute::Socks5 { route, target },
                    ProxyKind::Shadowsocks => UdpRoute::Shadowsocks { route, target },
                    ProxyKind::Vmess => UdpRoute::Vmess { route, target },
                    ProxyKind::Vless => UdpRoute::Vless { route, target },
                    ProxyKind::Trojan => UdpRoute::Trojan { route, target },
                };
                let proxy = match tokio::time::timeout(
                    PROXY_SETUP_TIMEOUT,
                    UdpChannel::open(&self.snapshot, selected),
                )
                .await
                {
                    Ok(Ok(proxy)) => proxy,
                    Ok(Err(error)) => {
                        self.report_proxy_failure(health_route, error.kind());
                        return false;
                    }
                    Err(_) => {
                        self.report_proxy_failure(health_route, io::ErrorKind::TimedOut);
                        return false;
                    }
                };
                self.proxies[index] = Some(ProxyChannel {
                    route,
                    target: cache_target,
                    response_alias: response_source,
                    proxy,
                    buffer: vec![0; DATAGRAM_CAPACITY],
                    peers: PeerHistory::new(),
                    last_activity: Instant::now(),
                    last_response: Instant::now(),
                    health_route,
                });
                index
            }
        };
        if !self.activate(plan) {
            return false;
        }
        let guard = self.guard.as_ref().expect("tracker was activated").clone();
        let channel = self.proxies[index]
            .as_mut()
            .expect("proxy channel was initialized");
        let result = tokio::select! {
            biased;
            _ = guard.cancelled() => return false,
            result = channel.proxy.send(target, &mut self.buffer, payload_start..length) => result,
        };
        match result {
            Ok(true) => {}
            Ok(false) => return false,
            Err(error) => {
                self.report_proxy_failure(health_route, error.kind());
                // Failed framed writes poison the whole channel. Encoding
                // rejection above leaves a healthy channel available.
                self.proxies[index] = None;
                return false;
            }
        }
        guard.record_upload(length - payload_start);
        channel
            .peers
            .record_alias(target, response_source.unwrap_or(target));
        channel.last_activity = Instant::now();
        true
    }

    async fn forward_proxy(&mut self, index: usize, length: usize) -> bool {
        let Some(client) = self.client else {
            return false;
        };
        let Some(channel) = &mut self.proxies[index] else {
            return false;
        };
        if length == DATAGRAM_CAPACITY {
            return false;
        }
        let Some((source, payload)) = channel.proxy.decode(&mut channel.buffer[..length]) else {
            return false;
        };
        let source = canonical_address(source);
        let Some(response_source) = channel.peers.response_source(source) else {
            return false;
        };
        let Some(header) = encode_socks5_udp_header(
            &Destination::Ip(response_source.ip()),
            response_source.port(),
        ) else {
            return false;
        };
        let payload_length = payload.len();
        let header = header.as_bytes();
        let total = header.len() + payload_length;
        if total > u16::MAX as usize {
            return false;
        }
        channel.buffer.copy_within(payload, header.len());
        channel.buffer[..header.len()].copy_from_slice(header);
        if self
            .endpoint
            .send_to(&channel.buffer[..total], client)
            .await
            .ok()
            != Some(total)
        {
            return false;
        }
        if let Some(guard) = &self.guard {
            guard.record_download(payload_length);
        }
        channel.last_activity = Instant::now();
        channel.last_response = Instant::now();
        channel.peers.record_alias(source, response_source);
        true
    }
}

#[cfg(test)]
#[path = "udp_relay_tests.rs"]
mod tests;
