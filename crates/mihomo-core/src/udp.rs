use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use mihomo_common::{Destination, FlowMetadata, Network};
use mihomo_outbound::{
    socks5_udp_associate, Kind, RouteId, DIRECT_ROUTE, FIRST_ADAPTER_ROUTE, REJECT_DROP_ROUTE,
    REJECT_ROUTE,
};
use mihomo_transport::ProxyStream;
use tokio::net::UdpSocket;

use crate::{builtin_host_ip, RoutingMode, RuntimeSnapshot, TcpAdapter};

/// A datagram's selected leaf and resolved destination. Proxy sessions remain
/// owned by the caller, so selecting a different leaf does not reuse stale
/// credentials or relay addresses from an earlier group selection.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub enum UdpRoute {
    Drop,
    Direct(SocketAddr),
    Socks5 { route: RouteId, target: SocketAddr },
    Shadowsocks { route: RouteId, target: SocketAddr },
    Vmess { route: RouteId, target: SocketAddr },
    Vless { route: RouteId, target: SocketAddr },
}

impl UdpRoute {
    /// The actual proxy leaf; DIRECT and policy drops have no health feedback.
    pub fn proxy_route_id(self) -> Option<RouteId> {
        match self {
            Self::Drop | Self::Direct(_) => None,
            Self::Socks5 { route, .. }
            | Self::Shadowsocks { route, .. }
            | Self::Vmess { route, .. }
            | Self::Vless { route, .. } => Some(route),
        }
    }
}

/// One initialized SOCKS5 UDP relay and its TCP lifetime owner. Dropping this
/// value closes both sockets; no background task is created by initialization.
#[derive(Debug)]
pub struct UdpProxy {
    pub control: ProxyStream,
    pub socket: UdpSocket,
}

enum UdpProxyKind {
    Direct,
    Socks5,
    Shadowsocks,
    Vmess,
    Vless,
}

impl RuntimeSnapshot {
    /// Resolve a datagram for a DIRECT-only caller. Proxy plans return a fixed
    /// unsupported error rather than exposing the target through DIRECT.
    pub async fn udp_destination(&self, flow: &FlowMetadata) -> io::Result<Option<SocketAddr>> {
        match self.udp_route(flow).await? {
            UdpRoute::Drop => Ok(None),
            UdpRoute::Direct(target) => Ok(Some(target)),
            UdpRoute::Socks5 { .. } => Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "DIRECT UDP routing cannot handle a SOCKS5 proxy",
            )),
            UdpRoute::Shadowsocks { .. } => Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "DIRECT UDP routing cannot handle a Shadowsocks proxy",
            )),
            UdpRoute::Vless { .. } => Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "DIRECT UDP routing cannot handle a VLESS proxy",
            )),
            UdpRoute::Vmess { .. } => Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "DIRECT UDP routing cannot handle a VMess proxy",
            )),
        }
    }

    /// Plan one UDP datagram through the current rules and select groups.
    /// Unsupported targets return an error and never fall through to DIRECT.
    /// The caller owns sockets, payloads and cancellation.
    ///
    /// Destination-IP rules resolve only when reached. Their first result or
    /// failure is retained for this datagram, including final DIRECT delivery;
    /// the next datagram may try DNS again. An earlier DNS failure does not
    /// prevent a later domain/source/MATCH rule from rejecting the datagram.
    pub async fn udp_route(&self, flow: &FlowMetadata) -> io::Result<UdpRoute> {
        let restored = self.restore_fake_destination(flow)?;
        self.udp_route_prepared(restored.as_ref()).await
    }

    pub(crate) async fn udp_route_prepared(&self, flow: &FlowMetadata) -> io::Result<UdpRoute> {
        if flow.network != Network::Udp {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "UDP routing cannot handle TCP",
            ));
        }
        if flow.destination_port == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "destination port is zero",
            ));
        }

        let mut resolution = flow
            .destination
            .as_ip()
            .or_else(|| builtin_host_ip(&flow.destination))
            .map(Ok);
        let mut route = DIRECT_ROUTE;
        let mode = self.mode();
        if mode == RoutingMode::Global {
            route = self.global_route(flow)?;
        } else if mode == RoutingMode::Rule {
            let identified = self.prepare_process_flow(flow).await;
            let flow = identified.as_ref();
            for (rule, target) in self.rules.rules().iter().zip(&self.rule_routes) {
                if rule.needs_resolution() && resolution.is_none() {
                    if let Destination::Domain(host) = &flow.destination {
                        // Resolver initialization failures are startup/resource
                        // failures, not a negative DNS answer to memoize.
                        resolution = Some(lookup_first(self.resolver()?, host).await);
                    }
                }
                let resolved_ip = resolution
                    .as_ref()
                    .and_then(|result| result.as_ref().ok())
                    .copied();
                if rule.matches_with_geoip(flow, resolved_ip, |ip, country| {
                    self.geoip_matches(ip, country)
                })? {
                    route = self.available_route(*target, flow).ok_or_else(|| {
                        io::Error::new(io::ErrorKind::Unsupported, "UDP route is unavailable")
                    })?;
                    break;
                }
            }
        }

        let proxy = match route {
            REJECT_ROUTE | REJECT_DROP_ROUTE => return Ok(UdpRoute::Drop),
            DIRECT_ROUTE => UdpProxyKind::Direct,
            _ => {
                let adapter = self.adapters.get(usize::from(route - FIRST_ADAPTER_ROUTE));
                match adapter {
                    Some(TcpAdapter::Direct) => UdpProxyKind::Direct,
                    Some(TcpAdapter::Reject) => return Ok(UdpRoute::Drop),
                    Some(TcpAdapter::Unsupported(reason)) => {
                        return Err(io::Error::new(io::ErrorKind::Unsupported, *reason));
                    }
                    Some(TcpAdapter::Socks5(_))
                        if self.registry.decide(route, Network::Udp).kind == Kind::Adapter =>
                    {
                        UdpProxyKind::Socks5
                    }
                    Some(TcpAdapter::Shadowsocks(settings))
                        if settings.udp
                            && self.registry.decide(route, Network::Udp).kind == Kind::Adapter =>
                    {
                        UdpProxyKind::Shadowsocks
                    }
                    Some(TcpAdapter::Vmess(settings))
                        if settings.udp
                            && self.registry.decide(route, Network::Udp).kind == Kind::Adapter =>
                    {
                        UdpProxyKind::Vmess
                    }
                    Some(TcpAdapter::Vless(settings))
                        if settings.udp
                            && self.registry.decide(route, Network::Udp).kind == Kind::Adapter =>
                    {
                        UdpProxyKind::Vless
                    }
                    Some(
                        TcpAdapter::Socks5(_)
                        | TcpAdapter::Http(_)
                        | TcpAdapter::Shadowsocks(_)
                        | TcpAdapter::Vmess(_)
                        | TcpAdapter::Vless(_),
                    )
                    | None => {
                        return Err(io::Error::new(
                            io::ErrorKind::Unsupported,
                            "proxy UDP transport is not yet supported",
                        ));
                    }
                }
            }
        };

        if matches!(proxy, UdpProxyKind::Direct)
            && flow.destination.as_domain().is_some()
            && self.direct_overrides_main()?
        {
            resolution = None;
        }
        let ip = match resolution {
            Some(result) => result?,
            None => match &flow.destination {
                Destination::Domain(host) => {
                    lookup_first(
                        if matches!(proxy, UdpProxyKind::Direct) {
                            self.direct_resolver()?
                        } else {
                            self.resolver()?
                        },
                        host,
                    )
                    .await?
                }
                Destination::Ip(ip) => *ip,
            },
        };
        let target = SocketAddr::new(ip, flow.destination_port);
        match proxy {
            UdpProxyKind::Shadowsocks => Ok(UdpRoute::Shadowsocks { route, target }),
            UdpProxyKind::Vmess => Ok(UdpRoute::Vmess { route, target }),
            UdpProxyKind::Vless => Ok(UdpRoute::Vless { route, target }),
            UdpProxyKind::Socks5 => Ok(UdpRoute::Socks5 { route, target }),
            UdpProxyKind::Direct => Ok(UdpRoute::Direct(target)),
        }
    }

    /// Initialize an explicitly UDP-enabled SOCKS5 leaf. The caller owns
    /// the setup deadline and cancellation. The returned UDP socket is bound
    /// to the relay's address family and connected to BND, filtering replies
    /// from other endpoints. BND domains use the shared bounded resolver.
    pub async fn connect_udp_proxy(&self, route: RouteId) -> io::Result<UdpProxy> {
        let settings = route
            .checked_sub(FIRST_ADAPTER_ROUTE)
            .and_then(|index| self.adapters.get(usize::from(index)))
            .and_then(|adapter| match adapter {
                TcpAdapter::Socks5(settings)
                    if self.registry.decide(route, Network::Udp).kind == Kind::Adapter =>
                {
                    Some(settings)
                }
                _ => None,
            })
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::Unsupported,
                    "route does not provide a SOCKS5 UDP transport",
                )
            })?;
        let stream = self.connect_proxy(settings).await?;
        let credentials = settings
            .username
            .as_deref()
            .zip(settings.password.as_deref())
            .map(|(username, password)| (username.as_bytes(), password.as_bytes()));
        let handshake = socks5_udp_associate(stream, credentials).await?;
        if handshake.port == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "SOCKS5 UDP bound port is zero",
            ));
        }
        let ip = match handshake.bound {
            Destination::Ip(ip) if ip.is_unspecified() => handshake.control.peer_addr()?.ip(),
            Destination::Ip(ip) => ip,
            Destination::Domain(host) => lookup_first(self.proxy_resolver()?, &host).await?,
        };
        let bind_ip = if ip.is_ipv4() {
            IpAddr::V4(Ipv4Addr::UNSPECIFIED)
        } else {
            IpAddr::V6(Ipv6Addr::UNSPECIFIED)
        };
        let socket = UdpSocket::bind(SocketAddr::new(bind_ip, 0)).await?;
        socket.connect(SocketAddr::new(ip, handshake.port)).await?;
        Ok(UdpProxy {
            control: handshake.control,
            socket,
        })
    }
}

pub(super) async fn lookup_first(
    resolver: &mihomo_transport::AddressResolver,
    host: &str,
) -> io::Result<IpAddr> {
    resolver
        .lookup_ip(host)
        .await?
        .into_iter()
        .next()
        .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "DNS lookup returned no addresses"))
}
