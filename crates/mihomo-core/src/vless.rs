use std::fmt;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::task::{Context, Poll};

use mihomo_common::{Destination, FlowMetadata, Network};
use mihomo_config::ProxyNode;
use mihomo_outbound::{Kind, RouteId, TunnelStream, FIRST_ADAPTER_ROUTE};
use mihomo_protocol::valid_endpoint_host;
use mihomo_reality::{RealityConfig, RealityConfigError, RealityStream};
use mihomo_transport::{connect_destination, valid_tls_server_name, ProxyStream, WebSocketConfig};
use mihomo_vless::{VisionStream, VisionTransport, VlessConfig, VlessDatagram, VlessStream};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use crate::{ProxySettings, RuntimeSnapshot, TcpAdapter, TlsSettings};

pub(super) struct VlessSettings {
    pub(super) endpoint: ProxySettings,
    websocket: Option<WebSocketConfig>,
    config: VlessConfig,
    reality: Option<RealityConfig>,
    pub(super) udp: bool,
}

// Raw-capable variants retain their record-preserving concrete transport.
// Generic proxy streams never hand a tokio-rustls buffered socket to Vision.
enum VlessEndpoint {
    Ordinary(ProxyStream),
    RecordTls(Box<mihomo_tls::TlsRecordStream<tokio::net::TcpStream>>),
    Reality(Box<RealityStream>),
}

impl AsyncRead for VlessEndpoint {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Ordinary(stream) => Pin::new(stream).poll_read(cx, output),
            Self::RecordTls(stream) => Pin::new(stream.as_mut()).poll_read(cx, output),
            Self::Reality(stream) => Pin::new(stream.as_mut()).poll_read(cx, output),
        }
    }
}

impl AsyncWrite for VlessEndpoint {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        match self.get_mut() {
            Self::Ordinary(stream) => Pin::new(stream).poll_write(cx, bytes),
            Self::RecordTls(stream) => Pin::new(stream.as_mut()).poll_write(cx, bytes),
            Self::Reality(stream) => Pin::new(stream.as_mut()).poll_write(cx, bytes),
        }
    }
    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Ordinary(stream) => Pin::new(stream).poll_flush(cx),
            Self::RecordTls(stream) => Pin::new(stream.as_mut()).poll_flush(cx),
            Self::Reality(stream) => Pin::new(stream.as_mut()).poll_flush(cx),
        }
    }
    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Ordinary(stream) => Pin::new(stream).poll_shutdown(cx),
            Self::RecordTls(stream) => Pin::new(stream.as_mut()).poll_shutdown(cx),
            Self::Reality(stream) => Pin::new(stream.as_mut()).poll_shutdown(cx),
        }
    }
}

impl VisionTransport for VlessEndpoint {
    fn poll_read_direct(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Reality(stream) => Pin::new(stream.as_mut()).poll_read_direct(cx, output),
            Self::RecordTls(stream) => Pin::new(stream.as_mut()).poll_read_direct(cx, output),
            Self::Ordinary(_) => Poll::Ready(Err(unsupported_direct())),
        }
    }
    fn poll_write_direct(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        match self.get_mut() {
            Self::Reality(stream) => Pin::new(stream.as_mut()).poll_write_direct(cx, bytes),
            Self::RecordTls(stream) => Pin::new(stream.as_mut()).poll_write_direct(cx, bytes),
            Self::Ordinary(_) => Poll::Ready(Err(unsupported_direct())),
        }
    }
    fn poll_flush_direct(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Reality(stream) => Pin::new(stream.as_mut()).poll_flush_direct(cx),
            Self::RecordTls(stream) => Pin::new(stream.as_mut()).poll_flush_direct(cx),
            Self::Ordinary(_) => Poll::Ready(Err(unsupported_direct())),
        }
    }
    fn poll_shutdown_direct(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Reality(stream) => Pin::new(stream.as_mut()).poll_shutdown_direct(cx),
            Self::RecordTls(stream) => Pin::new(stream.as_mut()).poll_shutdown_direct(cx),
            Self::Ordinary(_) => Poll::Ready(Err(unsupported_direct())),
        }
    }
}

fn unsupported_direct() -> io::Error {
    io::Error::new(
        io::ErrorKind::Unsupported,
        "Vision requires a record-preserving authenticated TLS transport",
    )
}

enum DatagramTransport {
    Ordinary(Box<VlessDatagram<VlessStream<VlessEndpoint>>>),
    Vision(Box<VlessDatagram<VisionStream<VlessStream<VlessEndpoint>>>>),
}

/// One caller-owned XUDP connection. Dropping it cancels the complete transport;
/// callers must drop it after cancellation during a partially written frame.
pub struct VlessUdpProxy {
    transport: DatagramTransport,
}

impl fmt::Debug for VlessUdpProxy {
    fn fmt(&self, output: &mut fmt::Formatter<'_>) -> fmt::Result {
        output.debug_struct("VlessUdpProxy").finish_non_exhaustive()
    }
}

impl VlessUdpProxy {
    pub async fn send(&mut self, target: SocketAddr, payload: &[u8]) -> io::Result<()> {
        match &mut self.transport {
            DatagramTransport::Ordinary(stream) => stream.send(target, payload).await,
            DatagramTransport::Vision(stream) => stream.send(target, payload).await,
        }
    }
    /// None means TCP EOF; Some((0, source)) is an actual empty datagram.
    pub async fn recv(&mut self, output: &mut [u8]) -> io::Result<Option<(usize, SocketAddr)>> {
        match &mut self.transport {
            DatagramTransport::Ordinary(stream) => stream.recv(output).await,
            DatagramTransport::Vision(stream) => stream.recv(output).await,
        }
    }
}

impl RuntimeSnapshot {
    async fn connect_vless_endpoint(
        &self,
        settings: &VlessSettings,
    ) -> io::Result<(VlessEndpoint, SocketAddr, SocketAddr)> {
        if let Some(reality) = &settings.reality {
            let socket = connect_destination(
                self.proxy_resolver()?,
                &settings.endpoint.server,
                settings.endpoint.port,
            )
            .await?;
            let local = socket.local_addr()?;
            let peer = socket.peer_addr()?;
            let authenticated = mihomo_reality::connect(socket, reality).await?;
            Ok((VlessEndpoint::Reality(Box::new(authenticated)), local, peer))
        } else if settings.config.is_vision() {
            let tls = settings
                .endpoint
                .tls
                .as_ref()
                .ok_or_else(unsupported_direct)?;
            let socket = connect_destination(
                self.proxy_resolver()?,
                &settings.endpoint.server,
                settings.endpoint.port,
            )
            .await?;
            let local = socket.local_addr()?;
            let peer = socket.peer_addr()?;
            let authenticated = self
                .tls_client()?
                .connect_vision(socket, &tls.server_name, tls.skip_cert_verify)
                .await?;
            Ok((
                VlessEndpoint::RecordTls(Box::new(authenticated)),
                local,
                peer,
            ))
        } else {
            let stream = self
                .connect_ws_proxy(&settings.endpoint, settings.websocket.as_ref())
                .await?;
            let local = stream.local_addr()?;
            let peer = stream.peer_addr()?;
            Ok((VlessEndpoint::Ordinary(stream), local, peer))
        }
    }

    pub(super) async fn connect_vless_tcp(
        &self,
        settings: &VlessSettings,
        flow: &FlowMetadata,
    ) -> io::Result<TunnelStream> {
        let (endpoint, local, peer) = self.connect_vless_endpoint(settings).await?;
        let stream = if settings.config.is_vision() {
            let codec = mihomo_vless::connect_vision_tcp(
                endpoint,
                &settings.config,
                &flow.destination,
                flow.destination_port,
            )
            .await?;
            ProxyStream::with_codec(codec, local, peer)
        } else {
            let codec = mihomo_vless::connect_tcp(
                endpoint,
                &settings.config,
                &flow.destination,
                flow.destination_port,
            )
            .await?;
            ProxyStream::with_codec(codec, local, peer)
        };
        Ok(TunnelStream::new(stream, Vec::new()))
    }

    pub async fn connect_vless_udp_proxy(&self, route: RouteId) -> io::Result<VlessUdpProxy> {
        let settings = route
            .checked_sub(FIRST_ADAPTER_ROUTE)
            .and_then(|index| self.adapters.get(usize::from(index)))
            .and_then(|adapter| match adapter {
                TcpAdapter::Vless(settings)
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
                    "route does not provide a VLESS XUDP transport",
                )
            })?;
        let (endpoint, _, _) = self.connect_vless_endpoint(settings).await?;
        let transport = if settings.config.is_vision() {
            DatagramTransport::Vision(Box::new(
                mihomo_vless::connect_vision_mux(endpoint, &settings.config).await?,
            ))
        } else {
            DatagramTransport::Ordinary(Box::new(
                mihomo_vless::connect_mux(endpoint, &settings.config).await?,
            ))
        };
        Ok(VlessUdpProxy { transport })
    }
}

pub(super) fn compile_vless(node: &ProxyNode) -> TcpAdapter {
    let unsupported = TcpAdapter::Unsupported;
    if node.username.is_some()
        || node.password.is_some()
        || !node.headers.is_empty()
        || node.extra.iter().any(|(key, value)| match key.as_str() {
            "uuid" | "network" | "flow" | "encryption" | "servername" | "client-fingerprint"
            | "packet-encoding" => value.as_str().is_none(),
            "udp" | "skip-cert-verify" | "packet-addr" | "xudp" => value.as_bool().is_none(),
            "reality-opts" => !value.is_mapping(),
            // Go's Reality path ignores the top-level ALPN override. Keep
            // the profile's ALPN, but still require the declared list type.
            "alpn" => {
                !node.extra.contains_key("reality-opts")
                    || value
                        .as_sequence()
                        .is_none_or(|values| values.iter().any(|value| value.as_str().is_none()))
            }
            "ws-opts" => !value.is_mapping(),
            "certificate" | "private-key" | "fingerprint" => {
                value.as_str().is_none_or(|value| !value.is_empty())
            }
            _ => true,
        })
    {
        return unsupported("VLESS proxy has unsupported options");
    }
    let text = |key| node.extra.get(key).and_then(|value| value.as_str());
    if text("network").is_some_and(|value| !matches!(value, "" | "tcp" | "ws")) {
        return unsupported("VLESS transport is not yet supported");
    }
    if text("encryption").is_some_and(|value| !matches!(value, "" | "none")) {
        return unsupported("VLESS encryption is not supported");
    }
    if text("packet-encoding").is_some_and(|value| !matches!(value, "" | "xudp"))
        || node
            .extra
            .get("packet-addr")
            .and_then(|value| value.as_bool())
            == Some(true)
    {
        return unsupported("VLESS packet address encoding is not yet supported");
    }
    let Some(host) = node
        .server
        .as_deref()
        .filter(|host| valid_endpoint_host(host))
    else {
        return unsupported("VLESS proxy endpoint is invalid");
    };
    let Some(port) = node.port.filter(|port| *port != 0) else {
        return unsupported("VLESS proxy port is invalid");
    };
    let websocket = match crate::vmess::compile_websocket(node, host, port) {
        Ok(websocket) => websocket,
        Err(reason) => return unsupported(reason),
    };
    if websocket.is_some() && node.extra.contains_key("reality-opts") {
        return unsupported("Reality over WebSocket is not supported");
    }
    let Some(uuid) = text("uuid") else {
        return unsupported("VLESS UUID is missing");
    };
    let Ok(config) = VlessConfig::new(uuid, text("flow").unwrap_or("")) else {
        return unsupported("VLESS UUID or flow is unsupported");
    };
    let server_name = text("servername")
        .filter(|value| !value.is_empty())
        .or_else(|| {
            websocket
                .as_ref()
                .and_then(|_| crate::vmess::ws_host_override(node))
        })
        .unwrap_or(host);
    let reality = if let Some(options) = node
        .extra
        .get("reality-opts")
        .and_then(|value| value.as_mapping())
    {
        if !node.tls {
            return unsupported("Reality requires TLS");
        }
        if options.iter().any(|(key, value)| match key.as_str() {
            Some("public-key" | "short-id") => value.as_str().is_none(),
            // Both supported fixed profiles are classical. True preserves
            // their existing groups; it does not request a new PQ group.
            Some("support-x25519mlkem768") => value.as_bool().is_none(),
            _ => true,
        }) {
            return unsupported("Reality options are unsupported");
        }
        let Some(public_key) = options.get("public-key").and_then(|value| value.as_str()) else {
            return unsupported("Reality public key is missing");
        };
        let short_id = options
            .get("short-id")
            .and_then(|value| value.as_str())
            .unwrap_or("");
        let reality = match RealityConfig::new_with_fingerprint_fallback(
            server_name,
            public_key,
            short_id,
            text("client-fingerprint"),
        ) {
            Ok(reality) => reality,
            Err(error) => {
                let reason = match error
                    .get_ref()
                    .and_then(|error| error.downcast_ref::<RealityConfigError>())
                {
                    Some(RealityConfigError::ServerName) => {
                        "VLESS servername is invalid for Reality"
                    }
                    Some(RealityConfigError::PublicKey) => {
                        "VLESS reality-opts.public-key is invalid"
                    }
                    Some(RealityConfigError::ShortId) => "VLESS reality-opts.short-id is invalid",
                    Some(RealityConfigError::Fingerprint) => {
                        "VLESS Reality client-fingerprint could not be initialized"
                    }
                    None => "Reality configuration could not be initialized",
                };
                return unsupported(reason);
            }
        };
        Some(reality)
    } else {
        None
    };
    if config.is_vision() && websocket.is_some() {
        return unsupported("Vision over WebSocket is not supported");
    }
    if config.is_vision() && !node.tls {
        return unsupported("Vision requires TLS");
    }
    // Browser camouflage is optional for ordinary TLS. Unsupported fingerprint
    // metadata leaves the native TLS client and certificate verification intact.
    let tls = if node.tls && reality.is_none() {
        if !valid_tls_server_name(server_name) {
            return unsupported("VLESS TLS server name is invalid");
        }
        Some(TlsSettings {
            server_name: server_name.into(),
            skip_cert_verify: node
                .extra
                .get("skip-cert-verify")
                .and_then(|value| value.as_bool())
                .unwrap_or(false),
        })
    } else {
        None
    };
    TcpAdapter::Vless(VlessSettings {
        endpoint: ProxySettings {
            server: host
                .parse::<IpAddr>()
                .map(Destination::Ip)
                .unwrap_or_else(|_| Destination::Domain(host.into())),
            port,
            username: None,
            password: None,
            headers: Vec::new(),
            tls,
        },
        config,
        reality,
        websocket,
        udp: node.extra.get("udp").and_then(|value| value.as_bool()) == Some(true),
    })
}
