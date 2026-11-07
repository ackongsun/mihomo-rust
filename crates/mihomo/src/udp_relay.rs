//! A TCP-owned, bounded SOCKS5 UDP association. Packet failures are silent;
//! cancellation drops all sockets, buffers and the global association permit.

use std::future::pending;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use mihomo_common::{Destination, FlowMetadata, Network};
use mihomo_core::RuntimeSnapshot;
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

async fn discard_control(control: &mut TcpStream) -> io::Result<()> {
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
    entries: Vec<(SocketAddr, Instant)>,
}

impl PeerHistory {
    fn new() -> Self {
        Self {
            entries: Vec::with_capacity(MAXIMUM_PEERS),
        }
    }

    fn record(&mut self, peer: SocketAddr) {
        let peer = canonical_address(peer);
        let now = Instant::now();
        self.entries
            .retain(|(address, sent)| *address != peer && now.duration_since(*sent) < IDLE_TIMEOUT);
        if self.entries.len() == MAXIMUM_PEERS {
            self.entries.remove(0);
        }
        self.entries.push((peer, now));
    }

    fn contains(&self, peer: SocketAddr) -> bool {
        let peer = canonical_address(peer);
        self.entries.iter().any(|(address, sent)| {
            *address == peer && Instant::now().duration_since(*sent) < IDLE_TIMEOUT
        })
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

struct Relay {
    endpoint: UdpSocket,
    buffer: Vec<u8>,
    source_ip: IpAddr,
    client: Option<SocketAddr>,
    snapshot: Arc<RuntimeSnapshot>,
    ipv4: Option<Upstream>,
    ipv6: Option<Upstream>,
    peers: PeerHistory,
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
        }
        let packet = tokio::select! {
            packet = self.endpoint.recv_from(&mut self.buffer) => Packet::Client(packet),
            packet = receive(&mut self.ipv4) => Packet::Upstream(packet, false),
            packet = receive(&mut self.ipv6) => Packet::Upstream(packet, true),
        };
        match packet {
            Packet::Client(Ok((length, source))) => self.send_upstream(length, source).await,
            Packet::Upstream(Ok((length, source)), ipv6) => {
                let upstream = if ipv6 { &mut self.ipv6 } else { &mut self.ipv4 };
                let Some(client) = self.client else {
                    return false;
                };
                let Some(upstream) = upstream else {
                    return false;
                };
                if length == DATAGRAM_CAPACITY || !self.peers.contains(source) {
                    return false;
                }
                let source = canonical_address(source);
                let Some(header) =
                    encode_socks5_udp_header(&Destination::Ip(source.ip()), source.port())
                else {
                    return false;
                };
                let header = header.as_bytes();
                let total = header.len() + length;
                if total > u16::MAX as usize {
                    return false;
                }
                upstream.buffer.copy_within(..length, header.len());
                upstream.buffer[..header.len()].copy_from_slice(header);
                self.endpoint
                    .send_to(&upstream.buffer[..total], client)
                    .await
                    .ok()
                    == Some(total)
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
        let Ok(Some(target)) = self.snapshot.udp_destination(&flow).await else {
            return false;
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
        if socket.send_to(packet.payload, target).await.ok() != Some(packet.payload.len()) {
            return false;
        }
        self.peers.record(target);
        true
    }
}

#[cfg(test)]
#[path = "udp_relay_tests.rs"]
mod tests;
