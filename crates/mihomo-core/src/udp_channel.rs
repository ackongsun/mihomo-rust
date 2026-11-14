//! Shared UDP protocol channel. Inbounds retain admission, routing, peer
//! authorization, reply addressing and their own finite socket caches.
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::ops::Range;

use crate::{
    RuntimeSnapshot, SsUdpProxy, TrojanUdpProxy, UdpProxy, UdpRoute, VlessUdpProxy, VmessUdpProxy,
};
use mihomo_common::Destination;
use mihomo_protocol::{
    encode_socks5_udp_header, parse_socks5_udp_datagram, socks_address_to_destination,
};
use tokio::io::{AsyncRead, AsyncReadExt};
use tokio::net::UdpSocket;

pub const DATAGRAM_CAPACITY: usize = 65536;

pub enum UdpChannel {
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
    Trojan {
        proxy: TrojanUdpProxy,
        source: Option<SocketAddr>,
    },
}

impl UdpChannel {
    pub async fn open(snapshot: &RuntimeSnapshot, route: UdpRoute) -> io::Result<Self> {
        match route {
            UdpRoute::Drop => Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "UDP route rejected",
            )),
            UdpRoute::Direct(target) => {
                let ip = if target.is_ipv4() {
                    IpAddr::V4(Ipv4Addr::UNSPECIFIED)
                } else {
                    IpAddr::V6(Ipv6Addr::UNSPECIFIED)
                };
                let socket = UdpSocket::bind(SocketAddr::new(ip, 0)).await?;
                mihomo_transport::configure_udp_buffers(&socket)?;
                socket.connect(target).await?;
                Ok(Self::Direct { socket, target })
            }
            UdpRoute::Socks5 { route, .. } => {
                snapshot.connect_udp_proxy(route).await.map(Self::Socks5)
            }
            UdpRoute::Shadowsocks { route, .. } => snapshot
                .connect_ss_udp_proxy(route)
                .await
                .map(Self::Shadowsocks),
            UdpRoute::Vmess { route, target } => snapshot
                .connect_vmess_udp_proxy(route, target)
                .await
                .map(|proxy| Self::Vmess(Box::new(proxy))),
            UdpRoute::Trojan { route, target } => snapshot
                .connect_trojan_udp_proxy(route, target)
                .await
                .map(|proxy| Self::Trojan {
                    proxy,
                    source: None,
                }),
            UdpRoute::Vless { route, .. } => {
                snapshot
                    .connect_vless_udp_proxy(route)
                    .await
                    .map(|proxy| Self::Vless {
                        proxy,
                        source: None,
                    })
            }
        }
    }

    /// Encode and send in the caller's reusable heap buffer. The payload range
    /// can start after an inbound header; no protocol allocates a packet Vec.
    /// `Ok(false)` rejects an unencodable packet before writing; an error can
    /// indicate a partial framed write and requires discarding the channel.
    pub async fn send(
        &mut self,
        target: SocketAddr,
        buffer: &mut [u8],
        payload: Range<usize>,
    ) -> io::Result<bool> {
        let Some(length) = self.encode(target, buffer, payload) else {
            return Ok(false);
        };
        let payload = &buffer[..length];
        match self {
            Self::Direct { socket, .. } => send_packet(socket, payload).await,
            Self::Vmess(proxy) => proxy.transport.send_packet(payload).await,
            Self::Vless { proxy, .. } => proxy.send(target, payload).await,
            Self::Trojan { proxy, .. } => proxy.send(target, payload).await,
            Self::Socks5(proxy) => send_packet(&proxy.socket, payload).await,
            Self::Shadowsocks(proxy) => send_packet(&proxy.socket, payload).await,
        }?;
        Ok(true)
    }

    fn encode(
        &mut self,
        target: SocketAddr,
        buffer: &mut [u8],
        payload: Range<usize>,
    ) -> Option<usize> {
        match self {
            Self::Direct { .. } | Self::Vmess(_) | Self::Vless { .. } | Self::Trojan { .. } => {
                buffer.copy_within(payload.clone(), 0);
                Some(payload.len())
            }
            Self::Shadowsocks(proxy) => proxy
                .session
                .encode_udp(target, buffer, payload.start, payload.end)
                .ok(),
            Self::Socks5(_) => {
                let header =
                    encode_socks5_udp_header(&Destination::Ip(target.ip()), target.port())?;
                let header = header.as_bytes();
                let total = header.len() + payload.len();
                if total > u16::MAX as usize || total > buffer.len() {
                    return None;
                }
                buffer.copy_within(payload, header.len());
                buffer[..header.len()].copy_from_slice(header);
                Some(total)
            }
        }
    }

    pub async fn recv(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        match self {
            Self::Direct { socket, .. } => socket.recv(buffer).await,
            Self::Socks5(proxy) => tokio::select! {
                received = proxy.socket.recv(buffer) => received,
                _ = discard_control(&mut proxy.control) => Err(io::Error::new(io::ErrorKind::UnexpectedEof, "SOCKS UDP control closed")),
            },
            Self::Shadowsocks(proxy) => proxy.socket.recv(buffer).await,
            Self::Vmess(proxy) => proxy.transport.recv_packet(buffer).await?.ok_or_else(|| {
                io::Error::new(io::ErrorKind::UnexpectedEof, "VMess UDP channel closed")
            }),
            Self::Trojan { proxy, source } => {
                let (length, address) = proxy.recv(buffer).await?.ok_or_else(|| {
                    io::Error::new(io::ErrorKind::UnexpectedEof, "Trojan UDP channel closed")
                })?;
                *source = Some(address);
                Ok(length)
            }
            Self::Vless { proxy, source } => {
                let (length, address) = proxy.recv(buffer).await?.ok_or_else(|| {
                    io::Error::new(io::ErrorKind::UnexpectedEof, "VLESS UDP channel closed")
                })?;
                *source = Some(address);
                Ok(length)
            }
        }
    }

    /// Decode only; the inbound must still authorize the claimed source.
    pub fn decode(&mut self, buffer: &mut [u8]) -> Option<(SocketAddr, Range<usize>)> {
        match self {
            Self::Direct { target, .. } => Some((*target, 0..buffer.len())),
            Self::Vmess(proxy) => Some((proxy.target, 0..buffer.len())),
            Self::Vless { source, .. } | Self::Trojan { source, .. } => {
                source.map(|source| (source, 0..buffer.len()))
            }
            Self::Shadowsocks(proxy) => proxy.session.decode_udp(buffer).ok(),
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

pub async fn discard_control(control: &mut (impl AsyncRead + Unpin)) -> io::Result<()> {
    let mut bytes = [0; 1024];
    while control.read(&mut bytes).await? != 0 {}
    Ok(())
}
