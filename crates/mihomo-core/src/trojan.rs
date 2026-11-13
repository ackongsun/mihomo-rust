use std::fmt;
use std::io;
use std::net::{IpAddr, SocketAddr};

use mihomo_common::{Destination, FlowMetadata, Network};
use mihomo_config::ProxyNode;
use mihomo_outbound::{Kind, RouteId, TunnelStream, FIRST_ADAPTER_ROUTE};
use mihomo_protocol::valid_endpoint_host;
use mihomo_transport::{
    connect_destination, valid_tls_server_name, ProxyStream, WebSocketConfig, WebSocketStream,
};
use mihomo_trojan::{TrojanConfig, TrojanDatagram};

use crate::{ProxySettings, RuntimeSnapshot, TcpAdapter, TlsSettings};

pub(super) struct TrojanSettings {
    pub(super) endpoint: ProxySettings,
    websocket: Option<WebSocketConfig>,
    config: TrojanConfig,
    pub(super) alpn: Vec<Vec<u8>>,
    pub(super) udp: bool,
}

/// A caller-owned TLS tunnel supporting multiple addressed UDP targets. Drop
/// the entire tunnel after cancellation during a potentially partial send.
pub struct TrojanUdpProxy {
    transport: TrojanDatagram<ProxyStream>,
}

impl fmt::Debug for TrojanUdpProxy {
    fn fmt(&self, output: &mut fmt::Formatter<'_>) -> fmt::Result {
        output
            .debug_struct("TrojanUdpProxy")
            .finish_non_exhaustive()
    }
}

impl TrojanUdpProxy {
    pub async fn send(&mut self, target: SocketAddr, payload: &[u8]) -> io::Result<()> {
        self.transport.send(target, payload).await
    }

    /// None is stream EOF; a zero length datagram remains Some((0, source)).
    pub async fn recv(&mut self, output: &mut [u8]) -> io::Result<Option<(usize, SocketAddr)>> {
        self.transport.recv(output).await
    }
}

impl RuntimeSnapshot {
    async fn connect_trojan_endpoint(&self, settings: &TrojanSettings) -> io::Result<ProxyStream> {
        let tls = settings
            .endpoint
            .tls
            .as_ref()
            .expect("Trojan always uses TLS");
        let socket = connect_destination(
            self.proxy_resolver()?,
            &settings.endpoint.server,
            settings.endpoint.port,
        )
        .await?;
        let endpoint = self
            .tls_client()?
            .connect_alpn(
                socket,
                &tls.server_name,
                tls.skip_cert_verify,
                &settings.alpn,
            )
            .await?;
        let Some(websocket) = &settings.websocket else {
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

    pub(super) async fn connect_trojan_tcp(
        &self,
        settings: &TrojanSettings,
        flow: &FlowMetadata,
    ) -> io::Result<TunnelStream> {
        let endpoint = self.connect_trojan_endpoint(settings).await?;
        let stream = mihomo_trojan::connect_tcp(
            endpoint,
            &settings.config,
            &flow.destination,
            flow.destination_port,
        )
        .await?;
        Ok(TunnelStream::new(stream, Vec::new()))
    }

    /// Initialize an explicitly enabled leaf. The initial target appears in the
    /// UDP associate header; subsequent frames can address different targets.
    pub async fn connect_trojan_udp_proxy(
        &self,
        route: RouteId,
        initial_target: SocketAddr,
    ) -> io::Result<TrojanUdpProxy> {
        if initial_target.port() == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "Trojan UDP target port is zero",
            ));
        }
        let settings = route
            .checked_sub(FIRST_ADAPTER_ROUTE)
            .and_then(|index| self.adapters.get(usize::from(index)))
            .and_then(|adapter| match adapter {
                TcpAdapter::Trojan(settings)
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
                    "route does not provide a Trojan UDP transport",
                )
            })?;
        let endpoint = self.connect_trojan_endpoint(settings).await?;
        let transport = mihomo_trojan::connect_udp(
            endpoint,
            &settings.config,
            &Destination::Ip(initial_target.ip()),
            initial_target.port(),
        )
        .await?;
        Ok(TrojanUdpProxy { transport })
    }
}

pub(super) fn compile_trojan(node: &ProxyNode) -> TcpAdapter {
    let unsupported = TcpAdapter::Unsupported;
    if node.username.is_some()
        || !node.headers.is_empty()
        || node.extra.iter().any(|(key, value)| match key.as_str() {
            "sni" | "network" | "client-fingerprint" => value.as_str().is_none(),
            "udp" | "skip-cert-verify" => value.as_bool().is_none(),
            "ws-opts" => !value.is_mapping(),
            "alpn" => value.as_sequence().is_none(),
            // Certificate material and pins change authentication semantics;
            // only empty values can use the ordinary verified TLS path.
            "certificate" | "private-key" | "fingerprint" => {
                value.as_str().is_none_or(|value| !value.is_empty())
            }
            _ => true,
        })
    {
        return unsupported("Trojan proxy has unsupported options");
    }
    let text = |key| node.extra.get(key).and_then(|value| value.as_str());
    if text("network").is_some_and(|value| !matches!(value, "" | "tcp" | "ws")) {
        return unsupported("Trojan transport is not yet supported");
    }
    let Some(host) = node
        .server
        .as_deref()
        .filter(|host| valid_endpoint_host(host))
    else {
        return unsupported("Trojan proxy endpoint is invalid");
    };
    let Some(port) = node.port.filter(|port| *port != 0) else {
        return unsupported("Trojan proxy port is invalid");
    };
    let password = node.password.as_deref().unwrap_or("");
    let Ok(config) = TrojanConfig::new(password) else {
        return unsupported("Trojan password exceeds its bound");
    };
    // Go Trojan uses sni, including over WebSocket. A custom Host header
    // changes only the HTTP authority, never the certificate identity.
    let server_name = text("sni")
        .filter(|value| !value.is_empty())
        .unwrap_or(host);
    if !valid_tls_server_name(server_name) {
        return unsupported("Trojan TLS server name is invalid");
    }
    let websocket = match crate::vmess::compile_websocket(node, server_name, port) {
        Ok(websocket) => websocket,
        Err(reason) => return unsupported(reason),
    };
    let alpn = match node.extra.get("alpn") {
        Some(value) => {
            let values = value.as_sequence().expect("validated ALPN sequence");
            if values.len() > 16 {
                return unsupported("Trojan ALPN exceeds its bound");
            }
            let mut protocols = Vec::with_capacity(values.len());
            let mut bytes = 0;
            for value in values {
                let Some(value) = value
                    .as_str()
                    .filter(|value| !value.is_empty() && value.len() <= 255)
                else {
                    return unsupported("Trojan ALPN contains an invalid protocol");
                };
                bytes += value.len() + 1;
                if bytes > 2048 {
                    return unsupported("Trojan ALPN exceeds its bound");
                }
                protocols.push(value.as_bytes().to_vec());
            }
            protocols
        }
        None if websocket.is_some() => vec![b"http/1.1".to_vec()],
        None => vec![b"h2".to_vec(), b"http/1.1".to_vec()],
    };
    // Browser fingerprints are optional camouflage: ordinary native TLS keeps
    // SNI, roots and explicit verification settings unchanged when unavailable.
    TcpAdapter::Trojan(TrojanSettings {
        endpoint: ProxySettings {
            server: host
                .parse::<IpAddr>()
                .map(Destination::Ip)
                .unwrap_or_else(|_| Destination::Domain(host.into())),
            port,
            username: None,
            password: None,
            headers: Vec::new(),
            tls: Some(TlsSettings {
                server_name: server_name.into(),
                skip_cert_verify: node
                    .extra
                    .get("skip-cert-verify")
                    .and_then(|value| value.as_bool())
                    .unwrap_or(false),
            }),
        },
        websocket,
        config,
        alpn,
        udp: node.extra.get("udp").and_then(|value| value.as_bool()) == Some(true),
    })
}
