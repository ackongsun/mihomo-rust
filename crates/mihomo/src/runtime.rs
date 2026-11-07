use std::future::Future;
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use mihomo_auth::Authenticator;
use mihomo_common::{BoundedBuffer, Destination, FlowMetadata, Network};
use mihomo_config::Config;
use mihomo_core::RuntimeSnapshot;
use mihomo_inbound::{
    detect, Advance, InboundProtocol, Socks4Advance, Socks4Handshake, Socks5Handshake,
};
use mihomo_protocol::encode_socks5_reply;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{watch, Semaphore};
use tokio::task::JoinSet;

const MAX_CONNECTIONS: usize = 256;
const MAX_UDP_ASSOCIATIONS: usize = 32;
const HANDSHAKE_CAPACITY: usize = 8192;
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(15);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const REJECT_DROP_DELAY: Duration = Duration::from_secs(60);

#[derive(Clone, Copy)]
enum ListenerKind {
    Mixed,
    Http,
    Socks,
}

/// A fully initialized set of TCP listeners and their immutable runtime plan.
///
/// All required listeners are bound before construction succeeds. Dropping a
/// serving future cancels its listeners and connection tasks. A global budget
/// admits at most 256 active connections, with 8 KiB handshake buffers and
/// Tokio's bounded relay buffers. HTTP framing and streaming use Hyper.
/// SOCKS5 UDP has an additional global budget of 32 TCP-owned associations.
pub struct ProxyServer {
    listeners: Vec<(TcpListener, ListenerKind)>,
    snapshot: Arc<RuntimeSnapshot>,
    authenticator: Arc<Authenticator>,
    dns: Option<mihomo_dns::DnsServer>,
}

impl ProxyServer {
    /// Validate the complete TCP plan without binding ports (`mihomo -t`).
    pub fn validate(config: &Config) -> anyhow::Result<()> {
        Self::compile(config).map(|_| ())
    }

    fn compile(config: &Config) -> anyhow::Result<(Arc<RuntimeSnapshot>, Arc<Authenticator>)> {
        let snapshot = Arc::new(RuntimeSnapshot::from_config(config)?);
        let authenticator = Arc::new(
            Authenticator::from_credentials(&config.authentication)
                .map_err(|_| anyhow::anyhow!("invalid inbound authentication entry"))?,
        );
        Ok((snapshot, authenticator))
    }

    /// Compile configuration and bind every enabled TCP listener.
    pub async fn bind(config: &Config) -> anyhow::Result<Self> {
        Self::bind_in_dir(config, std::path::Path::new(".")).await
    }

    /// Initialize required local resources relative to the configured run directory.
    pub async fn bind_in_dir(config: &Config, directory: &std::path::Path) -> anyhow::Result<Self> {
        use anyhow::Context;

        let (snapshot, authenticator) = Self::compile(config)?;
        snapshot
            .initialize_dns(directory)
            .context("initializing DNS resources")?;
        snapshot
            .initialize_geoip(directory)
            .context("initializing GEOIP resources")?;
        snapshot
            .initialize_tls()
            .context("initializing TLS trust resources")?;
        snapshot
            .initialize_resolver()
            .context("initializing the system address resolver")?;
        let ip: IpAddr = if !config.general.allow_lan {
            Ipv4Addr::LOCALHOST.into()
        } else if config.general.bind_address == "*" {
            Ipv4Addr::UNSPECIFIED.into()
        } else {
            config
                .general
                .bind_address
                .parse()
                .context("invalid bind-address")?
        };
        let mut listeners = Vec::new();
        for (port, kind) in [
            (config.general.mixed_port, ListenerKind::Mixed),
            (config.general.port, ListenerKind::Http),
            (config.general.socks_port, ListenerKind::Socks),
        ] {
            if let Some(port) = port.filter(|port| *port != 0) {
                let listener = TcpListener::bind((ip, port))
                    .await
                    .context("binding a required TCP listener")?;
                listeners.push((listener, kind));
            }
        }
        let dns = if let Some(runtime) = snapshot.dns_runtime()? {
            match config.dns.listen_address()? {
                Some(address) => Some(
                    mihomo_dns::DnsServer::bind(address, runtime.clone())
                        .await
                        .context("binding required DNS listeners")?,
                ),
                None => None,
            }
        } else {
            None
        };
        Ok(Self {
            listeners,
            snapshot,
            authenticator,
            dns,
        })
    }

    /// Bound socket addresses, in mixed/HTTP/SOCKS order with disabled ports omitted.
    pub fn local_addrs(&self) -> io::Result<Vec<SocketAddr>> {
        self.listeners
            .iter()
            .map(|(listener, _)| listener.local_addr())
            .collect()
    }

    pub fn dns_addr(&self) -> io::Result<Option<SocketAddr>> {
        self.dns
            .as_ref()
            .map(mihomo_dns::DnsServer::local_addr)
            .transpose()
    }

    /// Number of configured proxy nodes isolated from the usable data path.
    pub fn unsupported_proxies(&self) -> &[mihomo_core::UnsupportedProxy] {
        self.snapshot.unsupported_proxies()
    }

    /// Serve until shutdown or a listener failure. Connection-local failures
    /// terminate that connection without traffic-triggered log amplification.
    pub async fn serve(self, shutdown: impl Future<Output = ()>) -> io::Result<()> {
        let mut listeners = JoinSet::new();
        let budget = Arc::new(Semaphore::new(MAX_CONNECTIONS));
        let udp_budget = Arc::new(Semaphore::new(MAX_UDP_ASSOCIATIONS));
        let (stop, stopped) = watch::channel(false);
        if let Some(dns) = self.dns {
            let mut stopped = stopped.clone();
            listeners.spawn(dns.serve(async move {
                let _ = stopped.changed().await;
            }));
        }
        if let Some(runtime) = self
            .snapshot
            .dns_runtime()?
            .filter(|runtime| runtime.has_persistence())
        {
            listeners.spawn(runtime.clone().serve_persistence(stopped.clone()));
        }
        for (listener, kind) in self.listeners {
            let snapshot = self.snapshot.clone();
            let authenticator = self.authenticator.clone();
            let udp_budget = udp_budget.clone();
            let mut stopped = stopped.clone();
            let shutdown = async move {
                let _ = stopped.changed().await;
            };
            listeners.spawn(mihomo_transport::serve_with_shutdown(
                listener,
                budget.clone(),
                shutdown,
                move |socket| {
                    let snapshot = snapshot.clone();
                    let authenticator = authenticator.clone();
                    let udp_budget = udp_budget.clone();
                    async move {
                        let _ =
                            handle_connection(socket, kind, snapshot, authenticator, udp_budget)
                                .await;
                    }
                },
            ));
        }
        tokio::pin!(shutdown);
        let mut result = tokio::select! {
            _ = &mut shutdown => Ok(()),
            result = listeners.join_next(), if !listeners.is_empty() => match result {
                Some(Ok(result)) => result,
                Some(Err(_)) => Err(io::Error::other("TCP listener task failed")),
                None => Ok(()),
            },
        };
        let _ = stop.send(true);
        while let Some(stopped) = listeners.join_next().await {
            if result.is_ok() {
                result = match stopped {
                    Ok(result) => result,
                    Err(_) => Err(io::Error::other("runtime task failed during shutdown")),
                };
            }
        }
        if let Some(runtime) = self.snapshot.dns_runtime()? {
            let saved = runtime.flush_final().await;
            if result.is_ok() {
                result = saved;
            }
        }
        self.snapshot.shutdown_resolver().await;
        result
    }
}

enum Reply {
    Socks5,
    Socks4([u8; 8]),
}

impl Reply {
    async fn write(&self, socket: &mut TcpStream, status: u8, bound: SocketAddr) -> io::Result<()> {
        match self {
            Self::Socks5 => {
                let bytes = encode_socks5_reply(status, &Destination::Ip(bound.ip()), bound.port())
                    .ok_or_else(|| io::Error::other("invalid bound socket address"))?;
                socket.write_all(bytes.as_bytes()).await
            }
            Self::Socks4(original) => {
                let mut bytes = *original;
                if status != 0 {
                    bytes[1] = 91;
                }
                socket.write_all(&bytes).await
            }
        }
    }
}

struct Request {
    destination: Destination,
    port: u16,
    reply: Reply,
}

enum Negotiated {
    Connect(Request),
    UdpAssociate,
}

fn unspecified_bound() -> SocketAddr {
    SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0))
}

async fn read_more(socket: &mut TcpStream, buffer: &mut BoundedBuffer) -> io::Result<bool> {
    if buffer.writable_tail() == 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "inbound handshake exceeds 8192 bytes",
        ));
    }
    let count = socket.read(buffer.tail_mut()).await?;
    buffer.commit(count).map_err(io::Error::other)?;
    Ok(count != 0)
}

async fn negotiate(
    socket: &mut TcpStream,
    protocol: InboundProtocol,
    auth: &Authenticator,
    buffer: &mut BoundedBuffer,
) -> io::Result<Option<Negotiated>> {
    if !read_more(socket, buffer).await? {
        return Ok(None);
    }
    let mut socks5 = Socks5Handshake::new();
    let mut socks4 = Socks4Handshake::new();
    loop {
        let accepted = match protocol {
            InboundProtocol::Socks5 => match socks5.advance(buffer.readable(), auth) {
                Advance::NeedMore => None,
                Advance::Continue { reply, consumed } => {
                    socket.write_all(&reply).await?;
                    buffer.consume(consumed).map_err(io::Error::other)?;
                    buffer.compact();
                    continue;
                }
                Advance::Close { reply } => {
                    socket.write_all(&reply).await?;
                    return Ok(None);
                }
                Advance::Connect {
                    destination,
                    port,
                    consumed,
                } => Some((
                    Request {
                        destination,
                        port,
                        reply: Reply::Socks5,
                    },
                    consumed,
                )),
                Advance::UdpAssociate { consumed } => {
                    buffer.consume(consumed).map_err(io::Error::other)?;
                    return Ok(Some(Negotiated::UdpAssociate));
                }
                Advance::Reject => {
                    Reply::Socks5.write(socket, 1, unspecified_bound()).await?;
                    return Ok(None);
                }
            },
            InboundProtocol::Socks4 => match socks4.advance(buffer.readable(), auth) {
                Socks4Advance::NeedMore => None,
                Socks4Advance::Close => return Ok(None),
                Socks4Advance::Reject { reply } => {
                    socket.write_all(&reply).await?;
                    return Ok(None);
                }
                Socks4Advance::Connect {
                    destination,
                    port,
                    consumed,
                    reply,
                } => Some((
                    Request {
                        destination,
                        port,
                        reply: Reply::Socks4(reply),
                    },
                    consumed,
                )),
            },
            // HTTP connections are dispatched to Hyper before entering this
            // SOCKS state machine.
            InboundProtocol::Http => return Ok(None),
        };
        if let Some((request, consumed)) = accepted {
            // Go acknowledges a valid authenticated CONNECT before dialing.
            // SOCKS5 BND is the inbound listener endpoint, not the outbound.
            let bound = socket.local_addr()?;
            request.reply.write(socket, 0, bound).await?;
            buffer.consume(consumed).map_err(io::Error::other)?;
            return Ok(Some(Negotiated::Connect(request)));
        }
        if !read_more(socket, buffer).await? {
            return Ok(None);
        }
    }
}

async fn handle_connection(
    mut socket: TcpStream,
    kind: ListenerKind,
    snapshot: Arc<RuntimeSnapshot>,
    auth: Arc<Authenticator>,
    udp_budget: Arc<Semaphore>,
) -> io::Result<()> {
    let source = socket.peer_addr()?.ip();
    let deadline = tokio::time::Instant::now() + HANDSHAKE_TIMEOUT;
    // Peek only the discriminator. Hyper can then read the original HTTP bytes
    // directly, without copying a prefix or parsing the same headers twice.
    let mut first = [0; 1];
    if tokio::time::timeout_at(deadline, socket.peek(&mut first)).await?? == 0 {
        return Ok(());
    }
    let Some(protocol) = detect(&first) else {
        return Ok(());
    };
    if matches!(
        (kind, protocol),
        (
            ListenerKind::Http,
            InboundProtocol::Socks4 | InboundProtocol::Socks5
        ) | (ListenerKind::Socks, InboundProtocol::Http)
    ) {
        return Ok(());
    }
    if protocol == InboundProtocol::Http {
        return crate::http_forward::serve(socket, Vec::new(), snapshot, auth).await;
    }
    let mut buffer = BoundedBuffer::with_capacity(HANDSHAKE_CAPACITY);
    let Some(request) = tokio::time::timeout_at(
        deadline,
        negotiate(&mut socket, protocol, &auth, &mut buffer),
    )
    .await??
    else {
        return Ok(());
    };
    let request = match request {
        Negotiated::Connect(request) => request,
        Negotiated::UdpAssociate => {
            drop(buffer);
            return crate::udp_relay::associate(socket, snapshot, udp_budget).await;
        }
    };
    let flow =
        FlowMetadata::new(Network::Tcp, request.destination, request.port).with_source_ip(source);
    // Bound DNS, TCP establishment and proxy negotiation as one operation.
    let upstream = tokio::time::timeout(CONNECT_TIMEOUT, snapshot.connect_tcp(&flow))
        .await
        .unwrap_or_else(|_| {
            Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "outbound setup timed out",
            ))
        });
    let mut upstream = match upstream {
        Ok(upstream) => upstream,
        Err(error) if mihomo_core::is_reject_drop(&error) => {
            drop(buffer);
            // Match Go's virtual DROP connection while retaining the global
            // connection budget. Server shutdown cancels this timer promptly.
            tokio::time::sleep(REJECT_DROP_DELAY).await;
            return Ok(());
        }
        // Acknowledgement has already been sent. Go closes on a route/dial
        // failure instead of injecting a second protocol reply into the tunnel.
        Err(_) => return Ok(()),
    };
    tokio::time::timeout(HANDSHAKE_TIMEOUT, async {
        upstream.write_all(buffer.readable()).await?;
        // Protocol codecs can accept an owned frame before the socket is
        // writable. The relay does not know about these preceding writes.
        upstream.flush().await
    })
    .await??;
    // Release the handshake allocation before entering the long-lived relay.
    drop(buffer);
    mihomo_transport::relay_bidirectional(socket, upstream).await?;
    Ok(())
}

#[cfg(test)]
#[path = "runtime_tests.rs"]
mod tests;
