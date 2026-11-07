use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

use mihomo_common::{Destination, FlowMetadata, Network};
use mihomo_config::ProxyNode;
use mihomo_outbound::{Kind, RouteId, TunnelStream, FIRST_ADAPTER_ROUTE};
use mihomo_protocol::valid_endpoint_host;
use mihomo_transport::{valid_tls_server_name, ProxyStream};
use mihomo_vmess::{VmessConfig, VmessDatagram};

use crate::{ProxySettings, RuntimeSnapshot, TcpAdapter, TlsSettings};

pub(super) struct VmessSettings {
    pub(super) endpoint: ProxySettings,
    pub(super) config: Arc<VmessConfig>,
    pub(super) udp: bool,
}

/// One CommandUDP TCP/TLS tunnel bound to one resolved destination. The caller
/// must retain the target in its cache identity and drop this entire channel
/// when a send is cancelled after writing part of a frame.
#[derive(Debug)]
pub struct VmessUdpProxy {
    pub transport: VmessDatagram<ProxyStream>,
    pub target: SocketAddr,
}

impl RuntimeSnapshot {
    pub(super) async fn connect_vmess_tcp(
        &self,
        settings: &VmessSettings,
        flow: &FlowMetadata,
    ) -> io::Result<TunnelStream> {
        let endpoint = self.connect_proxy(&settings.endpoint).await?;
        let local = endpoint.local_addr()?;
        let peer = endpoint.peer_addr()?;
        let codec = mihomo_vmess::connect_tcp(
            endpoint,
            &settings.config,
            &flow.destination,
            flow.destination_port,
        )
        .await?;
        Ok(TunnelStream::new(
            ProxyStream::with_codec(codec, local, peer),
            Vec::new(),
        ))
    }

    /// Initialize an explicitly enabled VMess leaf for a fixed UDP target.
    /// Endpoint DNS, TLS and cancellation ownership use the ordinary shared
    /// connection path; each tunnel receives fresh cryptographic session keys.
    pub async fn connect_vmess_udp_proxy(
        &self,
        route: RouteId,
        target: SocketAddr,
    ) -> io::Result<VmessUdpProxy> {
        if target.port() == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "VMess UDP target port is zero",
            ));
        }
        let settings = route
            .checked_sub(FIRST_ADAPTER_ROUTE)
            .and_then(|index| self.adapters.get(usize::from(index)))
            .and_then(|adapter| match adapter {
                TcpAdapter::Vmess(settings)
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
                    "route does not provide a VMess UDP transport",
                )
            })?;
        let endpoint = self.connect_proxy(&settings.endpoint).await?;
        let transport = mihomo_vmess::connect_udp(endpoint, &settings.config, target).await?;
        Ok(VmessUdpProxy { transport, target })
    }
}

pub(super) fn compile_vmess(node: &ProxyNode) -> TcpAdapter {
    let unsupported = TcpAdapter::Unsupported;
    if node.username.is_some()
        || node.password.is_some()
        || !node.headers.is_empty()
        || node.extra.iter().any(|(key, value)| match key.as_str() {
            "uuid" | "cipher" | "network" | "servername" => value.as_str().is_none(),
            "udp" | "global-padding" | "authenticated-length" | "skip-cert-verify" => {
                value.as_bool().is_none()
            }
            "alterId" => value
                .as_u64()
                .is_none_or(|value| value > u64::from(u32::MAX)),
            "certificate" | "private-key" | "fingerprint" => {
                value.as_str().is_none_or(|value| !value.is_empty())
            }
            _ => true,
        })
    {
        return unsupported("VMess proxy has unsupported options");
    }
    if node
        .extra
        .get("network")
        .and_then(|value| value.as_str())
        .is_some_and(|value| !matches!(value, "" | "tcp"))
    {
        return unsupported("VMess transport is not yet supported");
    }
    if node
        .extra
        .get("authenticated-length")
        .and_then(|value| value.as_bool())
        == Some(true)
    {
        return unsupported("VMess authenticated length is not yet supported");
    }
    let Some(host) = node
        .server
        .as_deref()
        .filter(|host| valid_endpoint_host(host))
    else {
        return unsupported("VMess proxy endpoint is invalid");
    };
    let Some(port) = node.port.filter(|port| *port != 0) else {
        return unsupported("VMess proxy port is invalid");
    };
    let Some(uuid) = node
        .extra
        .get("uuid")
        .and_then(|value| value.as_str())
        .filter(|value| !value.is_empty())
    else {
        return unsupported("VMess UUID is missing");
    };
    let alter_id = node
        .extra
        .get("alterId")
        .and_then(|value| value.as_u64())
        .unwrap_or(0) as u32;
    let security = node
        .extra
        .get("cipher")
        .and_then(|value| value.as_str())
        .unwrap_or("auto");
    let padding = node
        .extra
        .get("global-padding")
        .and_then(|value| value.as_bool())
        .unwrap_or(false);
    let Ok(config) = VmessConfig::new(uuid, security, alter_id, padding) else {
        return unsupported("VMess security or legacy alterId is not supported");
    };
    let tls = if node.tls {
        let server_name = node
            .extra
            .get("servername")
            .and_then(|value| value.as_str())
            .filter(|value| !value.is_empty())
            .unwrap_or(host);
        if !valid_tls_server_name(server_name) {
            return unsupported("VMess TLS server name is invalid");
        }
        Some(TlsSettings {
            server_name: server_name.to_string(),
            skip_cert_verify: node
                .extra
                .get("skip-cert-verify")
                .and_then(|value| value.as_bool())
                .unwrap_or(false),
        })
    } else {
        None
    };
    TcpAdapter::Vmess(VmessSettings {
        endpoint: ProxySettings {
            server: host
                .parse::<IpAddr>()
                .map(Destination::Ip)
                .unwrap_or_else(|_| Destination::Domain(host.to_string())),
            port,
            username: None,
            password: None,
            headers: Vec::new(),
            tls,
        },
        config: Arc::new(config),
        udp: node.extra.get("udp").and_then(|value| value.as_bool()) == Some(true),
    })
}
