//! A TCP-owned, bounded SOCKS5 UDP association. Packet failures are silent;
//! cancellation drops all sockets, buffers and the global association permit.

use std::future::pending;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::ops::Range;
use std::sync::Arc;
use std::time::Duration;

use mihomo_common::{Destination, FlowMetadata, Network};
use mihomo_core::{RuntimeSnapshot, SsUdpProxy, UdpProxy, UdpRoute, VlessUdpProxy, VmessUdpProxy};
use mihomo_protocol::{
    encode_socks5_reply, encode_socks5_udp_header, parse_socks5_udp_datagram,
    socks_address_to_destination,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};
use tokio::sync::Semaphore;
use tokio::time::Instant;

const IDLE_TIMEOUT: Duration = Duration::from_secs(60);
const MAXIMUM_PEERS: usize = 64;
const DATAGRAM_CAPACITY: usize = 65536;
const SETUP_TIMEOUT: Duration = Duration::from_secs(5);
const PROXY_SETUP_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_PROXY_SESSIONS: usize = 4;

pub(crate) async fn associate(
    mut control: TcpStream,
    snapshot: Arc<RuntimeSnapshot>,
    budget: Arc<Semaphore>,
) -> io::Result<()> {
    let Ok(_permit) = budget.try_acquire_owned() else {
        reply(&mut control, 1, SocketAddr::from(([0, 0, 0, 0], 0))).await?;
        return Ok(());
    };
    let source_ip = canonical_ip(control.peer_addr()?.ip());
    let mut bound = control.local_addr()?;
    bound.set_port(0);
    let endpoint = match UdpSocket::bind(bound).await {
        Ok(socket) => socket,
        Err(error) => {
            reply(&mut control, 1, bound).await?;
            return Err(error);
        }
    };
    reply(&mut control, 0, endpoint.local_addr()?).await?;
    let mut relay = Relay {
        endpoint,
        buffer: vec![0; DATAGRAM_CAPACITY],
        source_ip,
        client: None,
        snapshot,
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

async fn discard_control(control: &mut (impl tokio::io::AsyncRead + Unpin)) -> io::Result<()> {
    let mut bytes = [0; 1024];
    while control.read(&mut bytes).await? != 0 {}
    Ok(())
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
}

impl Upstream {
    async fn bind(ip: IpAddr) -> io::Result<Self> {
        let socket = UdpSocket::bind(SocketAddr::new(ip, 0)).await?;
        Ok(Self {
            socket,
            buffer: vec![0; DATAGRAM_CAPACITY],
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
    proxy: PacketProxy,
    buffer: Vec<u8>,
    peers: PeerHistory,
    last_activity: Instant,
}

#[derive(Clone, Copy)]
enum ProxyKind {
    Direct,
    Socks5,
    Shadowsocks,
    Vmess,
    Vless,
}

enum PacketProxy {
    Direct {
        socket: UdpSocket,
        target: SocketAddr,
    },
    Socks5(UdpProxy),
    Shadowsocks(SsUdpProxy),
    Vmess(Box<VmessUdpProxy>),
    Vless {
        proxy: VlessUdpProxy,
        source: Option<SocketAddr>,
    },
}

impl PacketProxy {
    async fn send(&mut self, target: SocketAddr, payload: &[u8]) -> io::Result<()> {
        match self {
            Self::Direct { socket, .. } => send_packet(socket, payload).await,
            Self::Vmess(proxy) => proxy.transport.send_packet(payload).await,
            Self::Vless { proxy, .. } => proxy.send(target, payload).await,
            Self::Socks5(proxy) => send_packet(&proxy.socket, payload).await,
            Self::Shadowsocks(proxy) => send_packet(&proxy.socket, payload).await,
        }
    }

    fn encode(
        &self,
        target: SocketAddr,
        buffer: &mut [u8],
        payload: Range<usize>,
    ) -> Option<usize> {
        match self {
            Self::Direct { .. } | Self::Vmess(_) | Self::Vless { .. } => {
                buffer.copy_within(payload.clone(), 0);
                Some(payload.len())
            }
            Self::Shadowsocks(proxy) => proxy
                .context
                .encode_udp(&proxy.config, target, buffer, payload.start, payload.end)
                .ok(),
            Self::Socks5(_) => {
                let header =
                    encode_socks5_udp_header(&Destination::Ip(target.ip()), target.port())?;
                let header = header.as_bytes();
                let total = header.len() + payload.len();
                if total > u16::MAX as usize {
                    return None;
                }
                buffer.copy_within(payload, header.len());
                buffer[..header.len()].copy_from_slice(header);
                Some(total)
            }
        }
    }

    fn decode(&self, buffer: &mut [u8]) -> Option<(SocketAddr, Range<usize>)> {
        match self {
            Self::Direct { target, .. } => Some((*target, 0..buffer.len())),
            Self::Vmess(proxy) => Some((proxy.target, 0..buffer.len())),
            Self::Vless { source, .. } => source.map(|source| (source, 0..buffer.len())),
            Self::Shadowsocks(proxy) => proxy.context.decode_udp(&proxy.config, buffer).ok(),
            Self::Socks5(_) => {
                let packet = parse_socks5_udp_datagram(buffer)?;
                let Destination::Ip(ip) = socks_address_to_destination(&packet.address)? else {
                    return None;
                };
                Some((
                    SocketAddr::new(ip, packet.address.port),
                    buffer.len() - packet.payload.len()..buffer.len(),
                ))
            }
        }
    }
}

async fn send_packet(socket: &UdpSocket, payload: &[u8]) -> io::Result<()> {
    if socket.send(payload).await? != payload.len() {
        return Err(io::Error::new(io::ErrorKind::WriteZero, "partial UDP send"));
    }
    Ok(())
}

enum ProxyRead {
    Datagram(usize),
    Closed,
}

async fn receive_proxy(channel: &mut Option<ProxyChannel>) -> ProxyRead {
    let Some(channel) = channel else {
        return pending().await;
    };
    let received = match &mut channel.proxy {
        PacketProxy::Direct { socket, .. } => socket.recv(&mut channel.buffer).await,
        PacketProxy::Socks5(proxy) => tokio::select! {
            received = proxy.socket.recv(&mut channel.buffer) => received,
            _ = discard_control(&mut proxy.control) => return ProxyRead::Closed,
        },
        PacketProxy::Shadowsocks(proxy) => proxy.socket.recv(&mut channel.buffer).await,
        PacketProxy::Vmess(proxy) => {
            return match proxy.transport.recv_packet(&mut channel.buffer).await {
                Ok(Some(length)) => ProxyRead::Datagram(length),
                Ok(None) | Err(_) => ProxyRead::Closed,
            };
        }
        PacketProxy::Vless { proxy, source } => {
            return match proxy.recv(&mut channel.buffer).await {
                Ok(Some((length, address))) => {
                    *source = Some(address);
                    ProxyRead::Datagram(length)
                }
                Ok(None) | Err(_) => ProxyRead::Closed,
            };
        }
    };
    match received {
        Ok(length) => ProxyRead::Datagram(length),
        Err(_) => ProxyRead::Closed,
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
    client: Option<SocketAddr>,
    snapshot: Arc<RuntimeSnapshot>,
    ipv4: Option<Upstream>,
    ipv6: Option<Upstream>,
    peers: PeerHistory,
    proxies: [Option<ProxyChannel>; MAX_PROXY_SESSIONS],
}

impl Relay {
    async fn run(&mut self) -> io::Result<()> {
        let mut deadline = Instant::now() + IDLE_TIMEOUT;
        loop {
            // Bound both receive and any DNS/send work by the same idle
            // deadline. A late lookup must not revive an expired association.
            match tokio::time::timeout_at(deadline, self.step()).await {
                Ok(true) => deadline = Instant::now() + IDLE_TIMEOUT,
                Ok(false) => {}
                Err(_) => return Ok(()),
            }
        }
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
            .map(|channel| channel.last_activity + IDLE_TIMEOUT)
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
            Packet::Proxy(index, ProxyRead::Closed) => {
                self.proxies[index] = None;
                false
            }
            Packet::Proxy(index, ProxyRead::Datagram(length)) => {
                self.forward_proxy(index, length).await
            }
            Packet::Expire => {
                let now = Instant::now();
                for channel in &mut self.proxies {
                    if channel.as_ref().is_some_and(|channel| {
                        now.duration_since(channel.last_activity) >= IDLE_TIMEOUT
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
                    self.peers.record_alias(source, response_source);
                }
                forwarded
            }
            // Invalid packets and ordinary UDP failures do not end an
            // association or refresh its idle deadline.
            _ => false,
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
        let Some(destination) = socks_address_to_destination(&packet.address) else {
            return false;
        };
        self.client = Some(source);
        let flow = FlowMetadata::new(Network::Udp, destination, packet.address.port)
            .with_source_ip(self.source_ip);
        let payload_start = length - packet.payload.len();
        let Ok(response_source) = self.snapshot.fake_reply_target(&flow) else {
            return false;
        };
        let Ok(route) = self.snapshot.udp_route(&flow).await else {
            return false;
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
                        payload_start,
                        length,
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
                        payload_start,
                        length,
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
                        payload_start,
                        length,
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
                        payload_start,
                        length,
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
                        payload_start,
                        length,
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
        if upstream.is_none() {
            let Ok(socket) = Upstream::bind(bind_ip).await else {
                return false;
            };
            *upstream = Some(socket);
        }
        let socket = &upstream.as_ref().expect("upstream was initialized").socket;
        let payload = &self.buffer[payload_start..length];
        if socket.send_to(payload, target).await.ok() != Some(payload.len()) {
            return false;
        }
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
        payload_start: usize,
        length: usize,
    ) -> bool {
        let target = canonical_address(target);
        // CommandUDP VMess tunnels authenticate one destination in their
        // header. A different target must never reuse that byte stream.
        let cache_target = matches!(kind, ProxyKind::Vmess | ProxyKind::Direct).then_some(target);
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
                let Ok(Ok(proxy)) = tokio::time::timeout(PROXY_SETUP_TIMEOUT, async {
                    match kind {
                        ProxyKind::Direct => {
                            let bind_ip = if target.is_ipv4() {
                                IpAddr::V4(Ipv4Addr::UNSPECIFIED)
                            } else {
                                IpAddr::V6(Ipv6Addr::UNSPECIFIED)
                            };
                            let socket = UdpSocket::bind(SocketAddr::new(bind_ip, 0)).await?;
                            socket.connect(target).await?;
                            Ok(PacketProxy::Direct { socket, target })
                        }
                        ProxyKind::Socks5 => self
                            .snapshot
                            .connect_udp_proxy(route)
                            .await
                            .map(PacketProxy::Socks5),
                        ProxyKind::Shadowsocks => self
                            .snapshot
                            .connect_ss_udp_proxy(route)
                            .await
                            .map(PacketProxy::Shadowsocks),
                        ProxyKind::Vmess => self
                            .snapshot
                            .connect_vmess_udp_proxy(route, target)
                            .await
                            .map(|proxy| PacketProxy::Vmess(Box::new(proxy))),
                        ProxyKind::Vless => {
                            self.snapshot
                                .connect_vless_udp_proxy(route)
                                .await
                                .map(|proxy| PacketProxy::Vless {
                                    proxy,
                                    source: None,
                                })
                        }
                    }
                })
                .await
                else {
                    return false;
                };
                self.proxies[index] = Some(ProxyChannel {
                    route,
                    target: cache_target,
                    response_alias: response_source,
                    proxy,
                    buffer: vec![0; DATAGRAM_CAPACITY],
                    peers: PeerHistory::new(),
                    last_activity: Instant::now(),
                });
                index
            }
        };
        let channel = self.proxies[index]
            .as_mut()
            .expect("proxy channel was initialized");
        let Some(total) = channel
            .proxy
            .encode(target, &mut self.buffer, payload_start..length)
        else {
            return false;
        };
        if channel
            .proxy
            .send(target, &self.buffer[..total])
            .await
            .is_err()
        {
            // Stream authentication/framing failures poison the whole
            // channel; retain no partially written frame for later packets.
            self.proxies[index] = None;
            return false;
        }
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
        let header = header.as_bytes();
        let total = header.len() + payload.len();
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
        channel.last_activity = Instant::now();
        channel.peers.record_alias(source, response_source);
        true
    }
}

#[cfg(test)]
#[path = "udp_relay_tests.rs"]
mod tests;
