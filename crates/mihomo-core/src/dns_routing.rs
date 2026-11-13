//! Rule-driven DNS connections. Proxy endpoint lookups use the separate bootstrap
//! resolver, and the dialer never owns the snapshot which owns its DNS clients.
use std::io;
use std::net::SocketAddr;
use std::sync::Weak;

use mihomo_common::{Destination, FlowMetadata, Network};
use mihomo_transport::dns_exchange::{
    DnsBootstrap, DnsDatagram, DnsDialTarget, DnsDialer, DnsFuture, DnsStream,
};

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

    fn connect_tcp_target<'a>(
        &'a self,
        target: DnsDialTarget<'a>,
    ) -> DnsFuture<'a, Box<dyn DnsStream>> {
        Box::pin(async move {
            let snapshot = self.0.upgrade().ok_or_else(closed)?;
            let mut flow = FlowMetadata::new(
                Network::Tcp,
                Destination::Ip(target.address.ip()),
                target.address.port(),
            );
            flow.dns_host = target.host.map(str::to_owned);
            let (route, resolved) = snapshot.tcp_decision_prepared(&flow).await?;
            // The hostname is only a routing/TLS identity. Proxy codecs must
            // receive the locally bootstrapped IP rather than resolve it anew.
            flow.dns_host = None;
            Ok(
                Box::new(snapshot.connect_tcp_leaf(&flow, route, resolved).await?)
                    as Box<dyn DnsStream>,
            )
        })
    }

    fn connect_tcp_hostname<'a>(
        &'a self,
        host: &'a str,
        port: u16,
        bootstrap: &'a DnsBootstrap<'_>,
    ) -> DnsFuture<'a, Box<dyn DnsStream>> {
        Box::pin(async move {
            let snapshot = self.0.upgrade().ok_or_else(closed)?;
            let flow = FlowMetadata::new(Network::Tcp, Destination::Domain(host.to_owned()), port);
            let catalog = snapshot.pin_rule_providers()?;
            let (route, resolved) = snapshot
                .tcp_decision_catalog(
                    &flow,
                    &catalog,
                    crate::providers::RuleResolveContext::DnsBootstrap(bootstrap),
                )
                .await?;
            let rejected = route == mihomo_outbound::REJECT_ROUTE
                || route == mihomo_outbound::REJECT_DROP_ROUTE
                || route
                    .checked_sub(mihomo_outbound::FIRST_ADAPTER_ROUTE)
                    .and_then(|index| snapshot.adapters.get(usize::from(index)))
                    .is_some_and(|adapter| matches!(adapter, crate::TcpAdapter::Reject));
            if rejected {
                return snapshot
                    .connect_tcp_leaf(&flow, route, resolved)
                    .await
                    .map(|stream| Box::new(stream) as Box<dyn DnsStream>);
            }
            let ip = match resolved {
                Some(ip) => ip,
                None => bootstrap.lookup(host).await?,
            };
            bootstrap.release();
            let flow = FlowMetadata::new(Network::Tcp, Destination::Ip(ip), port);
            Ok(
                Box::new(snapshot.connect_tcp_leaf(&flow, route, Some(ip)).await?)
                    as Box<dyn DnsStream>,
            )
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
            // maximum-size packet for small DNS requests. Seven SS2022
            // identity headers plus an IPv6 target need at most 174 bytes.
            self.scratch
                .resize((wire.len() + 192).min(DATAGRAM_CAPACITY), 0);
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
