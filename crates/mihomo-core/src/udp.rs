use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::SystemTime;

use mihomo_common::{Destination, FlowMetadata, Network};
use mihomo_outbound::{
    socks5_udp_associate, Kind, RouteId, DIRECT_ROUTE, FIRST_ADAPTER_ROUTE, REJECT_DROP_ROUTE,
    REJECT_ROUTE,
};
use mihomo_transport::ProxyStream;
use tokio::net::UdpSocket;

use crate::connection::{canonical_source, ConnectionObservation};
use crate::{
    builtin_host_ip, ConnectionContext, ConnectionGuard, ConnectionInfo, ConnectionMetadata,
    ConnectionRegistry, RoutingMode, RuntimeSnapshot, TcpAdapter,
};

/// A single packet's route. Registration happens only after its channel is
/// ready; a captured cancelled generation must never be revived by that packet.
pub struct UdpTrackingPlan {
    pub route: UdpRoute,
    registry: Arc<ConnectionRegistry>,
    source: SocketAddr,
    info: Option<ConnectionInfo>,
    existing: Option<ConnectionGuard>,
}
impl std::fmt::Debug for UdpTrackingPlan {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("UdpTrackingPlan")
            .field("route", &self.route)
            .field("source", &self.source)
            .finish_non_exhaustive()
    }
}
impl UdpTrackingPlan {
    pub fn register(self) -> io::Result<ConnectionGuard> {
        if self.route == UdpRoute::Drop {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "UDP route rejected",
            ));
        }
        if let Some(guard) = self.existing {
            if guard.is_cancelled() {
                return Err(io::Error::new(
                    io::ErrorKind::Interrupted,
                    "UDP connection was closed during setup",
                ));
            }
            return Ok(guard);
        }
        self.registry.register_udp(
            self.info
                .ok_or_else(|| io::Error::other("UDP tracking metadata is unavailable"))?,
            self.source,
        )
    }
}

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
    Trojan { route: RouteId, target: SocketAddr },
}

impl UdpRoute {
    /// The actual proxy leaf; DIRECT and policy drops have no health feedback.
    pub fn proxy_route_id(self) -> Option<RouteId> {
        match self {
            Self::Drop | Self::Direct(_) => None,
            Self::Socks5 { route, .. }
            | Self::Shadowsocks { route, .. }
            | Self::Vmess { route, .. }
            | Self::Vless { route, .. }
            | Self::Trojan { route, .. } => Some(route),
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
    Trojan,
}

impl RuntimeSnapshot {
    pub fn udp_connection(&self, source: SocketAddr) -> Option<ConnectionGuard> {
        self.connections.udp_connection(source)
    }

    pub async fn udp_route_tracked(
        &self,
        flow: &FlowMetadata,
        context: ConnectionContext,
    ) -> io::Result<UdpTrackingPlan> {
        let source = match (flow.source_ip, flow.source_port) {
            (Some(ip), Some(port)) if port != 0 && flow.network == Network::Udp => {
                canonical_source(SocketAddr::new(ip, port))
            }
            _ => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "tracked UDP requires a client source endpoint",
                ))
            }
        };
        // Capture before the first DNS/process await. Keeping this lease in the
        // plan lets register reject an old packet even if a new source ID exists.
        let existing = self.udp_connection(source);
        if existing.is_none() {
            crate::connection::validate_input(flow, &context)?;
        }
        let restored = self.restore_fake_destination(flow)?;
        let prepared = restored.as_ref();
        let mut observation = existing.is_none().then(ConnectionObservation::default);
        let route = self
            .udp_route_observed(prepared, observation.as_mut())
            .await?;
        let info = if let (Some(observation), false) = (observation, route == UdpRoute::Drop) {
            let observed = observation.flow.as_ref().unwrap_or(prepared);
            let ip = match route {
                UdpRoute::Direct(target)
                | UdpRoute::Socks5 { target, .. }
                | UdpRoute::Shadowsocks { target, .. }
                | UdpRoute::Vmess { target, .. }
                | UdpRoute::Vless { target, .. }
                | UdpRoute::Trojan { target, .. } => target.ip().to_canonical(),
                UdpRoute::Drop => unreachable!("drop plans do not create metadata"),
            };
            let mut metadata = ConnectionMetadata::from_flow(
                observed,
                context,
                Some(ip),
                crate::connection::dns_mode(flow, prepared),
            );
            // Go's packet connection reports the configured proxy server host,
            // not this datagram's target or a separately resolved proxy IP.
            // The selected route already identifies the actual leaf.
            let server = route
                .proxy_route_id()
                .and_then(|leaf| leaf.checked_sub(FIRST_ADAPTER_ROUTE))
                .and_then(|index| self.adapters.get(usize::from(index)))
                .and_then(|adapter| match adapter {
                    TcpAdapter::Socks5(settings) => Some(&settings.server),
                    TcpAdapter::Shadowsocks(settings) => Some(&settings.server),
                    TcpAdapter::Vmess(settings) => Some(&settings.endpoint.server),
                    TcpAdapter::Vless(settings) => Some(&settings.endpoint.server),
                    TcpAdapter::Trojan(settings) => Some(&settings.endpoint.server),
                    _ => None,
                });
            if let Some(server) = server {
                metadata.remote_destination = server.to_string();
            }
            let (rule, rule_payload) = observation.rule_index.map_or_else(
                || (String::new(), String::new()),
                |index| crate::connection::rule_identity(&self.rules.rules()[index]),
            );
            Some(ConnectionInfo {
                id: String::new(),
                metadata,
                upload: 0,
                download: 0,
                start: SystemTime::now(),
                chains: observation
                    .chain
                    .iter()
                    .map(|route| self.routes.names()[*route as usize].clone())
                    .collect(),
                provider_chains: vec![String::new(); observation.chain.len()],
                rule,
                rule_payload,
            })
        } else {
            None
        };
        Ok(UdpTrackingPlan {
            route,
            registry: self.connections.clone(),
            source,
            info,
            existing,
        })
    }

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
            UdpRoute::Trojan { .. } => Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "DIRECT UDP routing cannot handle a Trojan proxy",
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
        self.udp_route_observed(flow, None).await
    }

    async fn udp_route_observed(
        &self,
        flow: &FlowMetadata,
        mut observation: Option<&mut ConnectionObservation>,
    ) -> io::Result<UdpRoute> {
        if flow.network != Network::Udp {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "UDP routing cannot handle TCP",
            ));
        }

        if let Some(observation) = observation.as_deref_mut() {
            observation.flow = Some(flow.clone());
        }
        if flow.destination_port == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "destination port is zero",
            ));
        }

        let catalog = self.pin_rule_providers()?;
        let mut resolution = flow
            .destination
            .as_ip()
            .or_else(|| builtin_host_ip(&flow.destination))
            .map(Ok);
        let mut route = DIRECT_ROUTE;
        let mode = self.mode();
        if mode == RoutingMode::Global {
            route = match observation.as_deref_mut() {
                Some(observation) => self
                    .routes
                    .lookup("GLOBAL")
                    .and_then(|global| {
                        self.available_route_observed(global, flow, Some(&mut observation.chain))
                    })
                    .ok_or_else(|| {
                        io::Error::new(io::ErrorKind::Unsupported, "GLOBAL route is unavailable")
                    })?,
                None => self.global_route(flow)?,
            };
        } else if mode == RoutingMode::Rule {
            let identified = self
                .prepare_process_flow(flow, catalog.needs_process())
                .await;
            let flow = identified.as_ref();
            if let Some(observation) = observation.as_deref_mut() {
                observation.flow = Some(flow.clone());
            }
            for (index, target) in self.rule_routes.iter().enumerate() {
                if self
                    .rule_matches_async(
                        index,
                        &catalog,
                        flow,
                        *target,
                        &mut resolution,
                        crate::providers::RuleResolveContext::Ordinary,
                    )
                    .await?
                {
                    route = self
                        .available_route_observed(
                            *target,
                            flow,
                            observation
                                .as_deref_mut()
                                .map(|observation| &mut observation.chain),
                        )
                        .ok_or_else(|| {
                            io::Error::new(io::ErrorKind::Unsupported, "UDP route is unavailable")
                        })?;
                    if let Some(observation) = observation.as_deref_mut() {
                        observation.rule_index = Some(index);
                    }
                    break;
                }
            }
        }

        if let Some(observation) = observation {
            if observation.chain.is_empty() {
                observation.chain.push(route);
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
                    Some(TcpAdapter::Trojan(settings))
                        if settings.udp
                            && self.registry.decide(route, Network::Udp).kind == Kind::Adapter =>
                    {
                        UdpProxyKind::Trojan
                    }
                    Some(
                        TcpAdapter::Socks5(_)
                        | TcpAdapter::Http(_)
                        | TcpAdapter::Shadowsocks(_)
                        | TcpAdapter::Vmess(_)
                        | TcpAdapter::Vless(_)
                        | TcpAdapter::Trojan(_),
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
            UdpProxyKind::Trojan => Ok(UdpRoute::Trojan { route, target }),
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

#[cfg(test)]
#[path = "udp_tracking_tests.rs"]
mod tracking_tests;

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
