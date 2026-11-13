use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;

use mihomo_common::{Destination, FlowMetadata, Network};
use mihomo_config::ProxyNode;
use mihomo_outbound::{Kind, RouteId, TunnelStream, FIRST_ADAPTER_ROUTE};
use mihomo_protocol::valid_endpoint_host;
use mihomo_shadowsocks::{SsConfig, SsContext, SsUdpSession};
use mihomo_transport::{connect_destination, ProxyStream};
use tokio::net::UdpSocket;

use crate::{udp::lookup_first, RuntimeSnapshot, TcpAdapter};

pub(super) struct SsSettings {
    pub(super) server: Destination,
    pub(super) port: u16,
    pub(super) config: Arc<SsConfig>,
    pub(super) udp: bool,
}

/// A connected Shadowsocks UDP channel with shared compiled keys and the
/// snapshot's bounded replay filter. It owns no TCP control socket or task.
#[derive(Debug)]
pub struct SsUdpProxy {
    pub socket: UdpSocket,
    pub context: SsContext,
    pub config: Arc<SsConfig>,
    pub(crate) session: Box<SsUdpSession>,
}

impl RuntimeSnapshot {
    pub(super) fn ss_context(&self) -> &SsContext {
        self.ss.get_or_init(SsContext::new)
    }

    pub(super) async fn connect_ss_tcp(
        &self,
        settings: &SsSettings,
        flow: &FlowMetadata,
    ) -> io::Result<TunnelStream> {
        let socket =
            connect_destination(self.proxy_resolver()?, &settings.server, settings.port).await?;
        let stream = self
            .ss_context()
            .connect(
                socket,
                &settings.config,
                &flow.destination,
                flow.destination_port,
            )
            .await?;
        Ok(TunnelStream::new(
            ProxyStream::Shadowsocks(Box::new(stream)),
            Vec::new(),
        ))
    }

    /// Connect an explicitly enabled SS leaf using the shared bounded resolver
    /// for its server only. Destination DNS stays in the per-datagram plan.
    /// A caller owns deadlines and cancellation; no background work is added.
    pub async fn connect_ss_udp_proxy(&self, route: RouteId) -> io::Result<SsUdpProxy> {
        let settings = route
            .checked_sub(FIRST_ADAPTER_ROUTE)
            .and_then(|index| self.adapters.get(usize::from(index)))
            .and_then(|adapter| match adapter {
                TcpAdapter::Shadowsocks(settings)
                    if settings.udp
                        && self.registry.decide(route, Network::Udp).kind == Kind::Adapter =>
                {
                    Some(settings)
                }
                _ => None,
            })
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::Unsupported,
                    "route does not provide a Shadowsocks UDP transport",
                )
            })?;
        let ip = match &settings.server {
            Destination::Ip(ip) => *ip,
            Destination::Domain(host) => lookup_first(self.proxy_resolver()?, host).await?,
        };
        let bind_ip = if ip.is_ipv4() {
            IpAddr::V4(Ipv4Addr::UNSPECIFIED)
        } else {
            IpAddr::V6(Ipv6Addr::UNSPECIFIED)
        };
        let socket = UdpSocket::bind(SocketAddr::new(bind_ip, 0)).await?;
        mihomo_transport::configure_udp_buffers(&socket)?;
        socket.connect(SocketAddr::new(ip, settings.port)).await?;
        let context = self.ss_context().clone();
        let session = Box::new(SsUdpSession::new(context.clone(), settings.config.clone())?);
        Ok(SsUdpProxy {
            socket,
            context,
            config: settings.config.clone(),
            session,
        })
    }
}

pub(super) fn compile_ss(node: &ProxyNode) -> TcpAdapter {
    let unsupported = TcpAdapter::Unsupported;
    if node.tls
        || node.username.is_some()
        || !node.headers.is_empty()
        || node.extra.iter().any(|(key, value)| match key.as_str() {
            "cipher" => value.as_str().is_none(),
            "udp" => value.as_bool().is_none(),
            _ => true,
        })
    {
        return unsupported("Shadowsocks proxy has unsupported options");
    }
    let Some(host) = node
        .server
        .as_deref()
        .filter(|host| valid_endpoint_host(host))
    else {
        return unsupported("Shadowsocks proxy endpoint is invalid");
    };
    let Some(port) = node.port.filter(|port| *port != 0) else {
        return unsupported("Shadowsocks proxy port is invalid");
    };
    let Some(password) = node.password.as_deref().filter(|value| !value.is_empty()) else {
        return unsupported("Shadowsocks proxy requires a non-empty password");
    };
    let Some(cipher) = node.extra.get("cipher").and_then(|value| value.as_str()) else {
        return unsupported("Shadowsocks cipher is not supported");
    };
    let server = host
        .parse::<IpAddr>()
        .map(Destination::Ip)
        .unwrap_or_else(|_| Destination::Domain(host.to_string()));
    let config = match SsConfig::new(&server, port, cipher, password) {
        Ok(config) => config,
        Err(error) if error.kind() == io::ErrorKind::Unsupported => {
            return unsupported("Shadowsocks cipher is not supported");
        }
        Err(_) => return unsupported("Shadowsocks cipher or key is invalid"),
    };
    TcpAdapter::Shadowsocks(SsSettings {
        server,
        port,
        config: Arc::new(config),
        udp: node.extra.get("udp").and_then(|value| value.as_bool()) == Some(true),
    })
}
