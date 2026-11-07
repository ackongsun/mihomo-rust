use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

use mihomo_common::{Destination, FlowMetadata, Network};
use mihomo_config::ProxyNode;
use mihomo_outbound::{Kind, RouteId, TunnelStream, FIRST_ADAPTER_ROUTE};
use mihomo_protocol::valid_endpoint_host;
use mihomo_transport::{valid_tls_server_name, ProxyStream, WebSocketConfig, WebSocketStream};
use mihomo_vmess::{VmessConfig, VmessDatagram};

use crate::{ProxySettings, RuntimeSnapshot, TcpAdapter, TlsSettings};

pub(super) struct VmessSettings {
    pub(super) endpoint: ProxySettings,
    websocket: Option<WebSocketConfig>,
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
        let endpoint = self
            .connect_ws_proxy(&settings.endpoint, settings.websocket.as_ref())
            .await?;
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
        let endpoint = self
            .connect_ws_proxy(&settings.endpoint, settings.websocket.as_ref())
            .await?;
        let transport = mihomo_vmess::connect_udp(endpoint, &settings.config, target).await?;
        Ok(VmessUdpProxy { transport, target })
    }

    /// Add the optional lazy WebSocket handshake after ordinary TCP/TLS. The
    /// codec's first request write drives early data and completes the upgrade.
    pub(super) async fn connect_ws_proxy(
        &self,
        settings: &ProxySettings,
        websocket: Option<&WebSocketConfig>,
    ) -> io::Result<ProxyStream> {
        let endpoint = self
            .connect_proxy_with_http1(settings, websocket.is_some())
            .await?;
        let Some(websocket) = websocket else {
            return Ok(endpoint);
        };
        let local = endpoint.local_addr()?;
        let peer = endpoint.peer_addr()?;
        Ok(ProxyStream::with_codec(
            WebSocketStream::new(endpoint, websocket),
            local,
            peer,
        ))
    }
}

pub(super) fn ws_host_override(node: &ProxyNode) -> Option<&str> {
    node.extra
        .get("ws-opts")?
        .as_mapping()?
        .get("headers")?
        .as_mapping()?
        .iter()
        .find(|(key, _)| {
            key.as_str()
                .is_some_and(|key| key.eq_ignore_ascii_case("host"))
        })
        .and_then(|(_, value)| value.as_str())
        .filter(|host| !host.is_empty())
}

pub(super) fn compile_websocket(
    node: &ProxyNode,
    host: &str,
    port: u16,
) -> Result<Option<WebSocketConfig>, &'static str> {
    if node.extra.get("network").and_then(|value| value.as_str()) != Some("ws") {
        return if node.extra.contains_key("ws-opts") {
            Err("WebSocket options require the WebSocket transport")
        } else {
            Ok(None)
        };
    }
    let options = node
        .extra
        .get("ws-opts")
        .map(|value| {
            value
                .as_mapping()
                .ok_or("WebSocket options must be a mapping")
        })
        .transpose()?;
    if options.is_some_and(|options| {
        options.iter().any(|(key, value)| match key.as_str() {
            Some("path" | "early-data-header-name") => value.as_str().is_none(),
            Some("headers") => value.as_mapping().is_none_or(|headers| {
                headers
                    .iter()
                    .any(|(key, value)| key.as_str().is_none() || value.as_str().is_none())
            }),
            Some("max-early-data") => value.as_u64().is_none(),
            Some("v2ray-http-upgrade" | "v2ray-http-upgrade-fast-open") => {
                value.as_bool() != Some(false)
            }
            _ => true,
        })
    }) {
        return Err("WebSocket options are invalid or unsupported");
    }
    let path = options
        .and_then(|options| options.get("path"))
        .and_then(|value| value.as_str())
        .unwrap_or("");
    let early_header = options
        .and_then(|options| options.get("early-data-header-name"))
        .and_then(|value| value.as_str())
        .unwrap_or("");
    let early_data = options
        .and_then(|options| options.get("max-early-data"))
        .and_then(|value| value.as_u64())
        .unwrap_or(0);
    let early_data =
        usize::try_from(early_data).map_err(|_| "WebSocket early data exceeds its bound")?;
    let headers: Vec<_> = options
        .and_then(|options| options.get("headers"))
        .and_then(|value| value.as_mapping())
        .into_iter()
        .flat_map(|headers| headers.iter())
        .map(|(key, value)| {
            (
                key.as_str().expect("validated header name").to_string(),
                value.as_str().expect("validated header value").to_string(),
            )
        })
        .collect();
    WebSocketConfig::new(host, port, path, &headers, early_data, early_header)
        .map(Some)
        .map_err(|_| "WebSocket path, headers or early data are invalid or unsupported")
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
            "ws-opts" => !value.is_mapping(),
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
        .is_some_and(|value| !matches!(value, "" | "tcp" | "ws"))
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
    let websocket = match compile_websocket(node, host, port) {
        Ok(websocket) => websocket,
        Err(reason) => return unsupported(reason),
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
            .or_else(|| websocket.as_ref().and_then(|_| ws_host_override(node)))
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
        websocket,
        config: Arc::new(config),
        udp: node.extra.get("udp").and_then(|value| value.as_bool()) == Some(true),
    })
}
