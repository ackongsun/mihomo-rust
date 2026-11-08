//! Rule-driven DNS connections. Proxy endpoint lookups use the separate bootstrap
//! resolver, and the dialer never owns the snapshot which owns its DNS clients.
use std::io;
use std::net::SocketAddr;
use std::sync::Weak;

use mihomo_common::{Destination, FlowMetadata, Network};
use mihomo_transport::dns_exchange::{DnsDatagram, DnsDialer, DnsFuture, DnsStream};

use crate::udp_channel::{UdpChannel, DATAGRAM_CAPACITY};
use crate::RuntimeSnapshot;

pub(crate) struct RuleDnsDialer(pub(crate) Weak<RuntimeSnapshot>);

impl DnsDialer for RuleDnsDialer {
    fn connect_tcp(&self, address: SocketAddr) -> DnsFuture<'_, Box<dyn DnsStream>> {
        Box::pin(async move {
            let snapshot = self.0.upgrade().ok_or_else(closed)?;
            let flow =
                FlowMetadata::new(Network::Tcp, Destination::Ip(address.ip()), address.port());
            let (route, resolved) = snapshot.tcp_decision_prepared(&flow).await?;
            let stream = snapshot.connect_tcp_leaf(&flow, route, resolved).await?;
            Ok(Box::new(stream) as Box<dyn DnsStream>)
        })
    }

    fn connect_udp(&self, address: SocketAddr) -> DnsFuture<'_, Box<dyn DnsDatagram>> {
        Box::pin(async move {
            let snapshot = self.0.upgrade().ok_or_else(closed)?;
            let flow =
                FlowMetadata::new(Network::Udp, Destination::Ip(address.ip()), address.port());
            let route = snapshot.udp_route_prepared(&flow).await?;
            let channel = UdpChannel::open(&snapshot, route).await?;
            Ok(Box::new(RoutedDatagram {
                channel,
                target: address,
                scratch: Vec::new(),
            }) as Box<dyn DnsDatagram>)
        })
    }
}

struct RoutedDatagram {
    channel: UdpChannel,
    target: SocketAddr,
    scratch: Vec<u8>,
}

impl DnsDatagram for RoutedDatagram {
    fn send<'a>(&'a mut self, wire: &'a [u8]) -> DnsFuture<'a, usize> {
        Box::pin(async move {
            if wire.len() > DATAGRAM_CAPACITY {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "DNS datagram exceeds capacity",
                ));
            }
            // Allow room for the existing SOCKS/SS encoders without retaining a
            // maximum-size packet for small DNS requests.
            self.scratch
                .resize((wire.len() + 128).min(DATAGRAM_CAPACITY), 0);
            self.scratch[..wire.len()].copy_from_slice(wire);
            if !self
                .channel
                .send(self.target, &mut self.scratch, 0..wire.len())
                .await?
            {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "DNS datagram cannot be encoded",
                ));
            }
            Ok(wire.len())
        })
    }

    fn recv<'a>(&'a mut self, buffer: &'a mut [u8]) -> DnsFuture<'a, (usize, SocketAddr)> {
        Box::pin(async move {
            let size = self.channel.recv(buffer).await?;
            let Some((source, payload)) = self.channel.decode(&mut buffer[..size]) else {
                // Let the DNS exchange's bounded discard counter account for
                // invalid proxy envelopes, just like an unexpected UDP peer.
                return Ok((0, "0.0.0.0:0".parse().expect("literal address")));
            };
            let length = payload.len();
            buffer.copy_within(payload, 0);
            Ok((length, source))
        })
    }
}

fn closed() -> io::Error {
    io::Error::new(
        io::ErrorKind::NotConnected,
        "DNS routing snapshot is unavailable",
    )
}
