//! Rule-driven DNS connections. Proxy endpoint lookups use the separate bootstrap
//! resolver, and the dialer never owns the snapshot which owns its DNS clients.
use std::io;
use std::net::SocketAddr;
use std::sync::{Arc, Weak};

use mihomo_common::{Destination, FlowMetadata, Network};
use mihomo_outbound::{RouteId, FIRST_ADAPTER_ROUTE, REJECT_DROP_ROUTE, REJECT_ROUTE};
use mihomo_transport::dns_exchange::{
    DnsBootstrap, DnsDatagram, DnsDialTarget, DnsDialer, DnsFuture, DnsStream, PreparedDnsTcp,
};

use crate::udp_channel::{UdpChannel, DATAGRAM_CAPACITY};
use crate::RuntimeSnapshot;

pub(crate) struct RuleDnsDialer(pub(crate) Weak<RuntimeSnapshot>);

impl RuleDnsDialer {
    async fn plan_target(&self, target: DnsDialTarget<'_>) -> io::Result<PreparedDnsTcp> {
        let snapshot = self.0.upgrade().ok_or_else(closed)?;
        let mut flow = FlowMetadata::new(
            Network::Tcp,
            Destination::Ip(target.address.ip()),
            target.address.port(),
        );
        flow.dns_host = target.host.map(str::to_owned);
        let (route, _) = snapshot.tcp_decision_prepared(&flow).await?;
        allow_route(&snapshot, route)?;
        Ok(prepared(snapshot, target.address, route))
    }

    async fn plan_hostname(
        &self,
        host: &str,
        port: u16,
        bootstrap: &DnsBootstrap<'_>,
    ) -> io::Result<PreparedDnsTcp> {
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
        // Domain rules and a final rejection precede independent bootstrap.
        allow_route(&snapshot, route)?;
        let ip = match resolved {
            Some(ip) => ip,
            None => bootstrap.lookup(host).await?,
        };
        bootstrap.release();
        Ok(prepared(snapshot, SocketAddr::new(ip, port), route))
    }
}

fn allow_route(snapshot: &RuntimeSnapshot, route: RouteId) -> io::Result<()> {
    let alias_reject = route
        .checked_sub(FIRST_ADAPTER_ROUTE)
        .and_then(|index| snapshot.adapters.get(usize::from(index)))
        .is_some_and(|adapter| matches!(adapter, crate::TcpAdapter::Reject));
    if route == REJECT_ROUTE || route == REJECT_DROP_ROUTE || alias_reject {
        return Err(crate::rejected(route == REJECT_DROP_ROUTE));
    }
    Ok(())
}

fn prepared(snapshot: Arc<RuntimeSnapshot>, address: SocketAddr, route: RouteId) -> PreparedDnsTcp {
    PreparedDnsTcp {
        address,
        route: u64::from(route),
        connect: Box::pin(async move {
            // Only the lazy connector retains the snapshot. A pool hit drops
            // it, and an idle stream owns neither this plan nor the snapshot.
            // The host was used for routing/TLS; proxy codecs receive the
            // independently resolved IP and cannot resolve that host anew.
            let flow =
                FlowMetadata::new(Network::Tcp, Destination::Ip(address.ip()), address.port());
            Ok(Box::new(
                snapshot
                    .connect_tcp_leaf(&flow, route, Some(address.ip()))
                    .await?,
            ) as Box<dyn DnsStream>)
        }),
    }
}

impl DnsDialer for RuleDnsDialer {
    fn connect_tcp(&self, address: SocketAddr) -> DnsFuture<'_, Box<dyn DnsStream>> {
        self.connect_tcp_target(DnsDialTarget {
            address,
            host: None,
        })
    }

    fn prepare_tcp_target<'a>(
        &'a self,
        target: DnsDialTarget<'a>,
    ) -> DnsFuture<'a, Option<PreparedDnsTcp>> {
        Box::pin(async move { self.plan_target(target).await.map(Some) })
    }

    fn prepare_tcp_hostname<'a>(
        &'a self,
        host: &'a str,
        port: u16,
        bootstrap: &'a DnsBootstrap<'_>,
    ) -> DnsFuture<'a, Option<PreparedDnsTcp>> {
        Box::pin(async move { self.plan_hostname(host, port, bootstrap).await.map(Some) })
    }

    fn connect_tcp_target<'a>(
        &'a self,
        target: DnsDialTarget<'a>,
    ) -> DnsFuture<'a, Box<dyn DnsStream>> {
        Box::pin(async move { self.plan_target(target).await?.connect.await })
    }

    fn connect_tcp_hostname<'a>(
        &'a self,
        host: &'a str,
        port: u16,
        bootstrap: &'a DnsBootstrap<'_>,
    ) -> DnsFuture<'a, Box<dyn DnsStream>> {
        Box::pin(async move {
            self.plan_hostname(host, port, bootstrap)
                .await?
                .connect
                .await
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
