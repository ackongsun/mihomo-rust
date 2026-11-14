use std::future::Future;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use mihomo_auth::Authenticator;
use mihomo_budget::Budget;
use mihomo_common::{BoundedBuffer, Destination, FlowMetadata, Network};
use mihomo_config::Config;
use mihomo_core::{ConnectionContext, RuntimeGenerations, RuntimeSnapshot, TrackedTcp};
use mihomo_inbound::{
    detect, Advance, InboundProtocol, Socks4Advance, Socks4Handshake, Socks5Handshake,
};
use mihomo_protocol::encode_socks5_reply;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{watch, Semaphore};
use tokio::task::{Id, JoinError, JoinSet};

use crate::service_diagnostics::{task_result, ServiceKind};

#[cfg(test)]
const MAX_CONNECTIONS: usize = 256;
#[cfg(test)]
const MAX_UDP_ASSOCIATIONS: usize = 64;
const HANDSHAKE_CAPACITY: usize = 8192;
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(15);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const REJECT_DROP_DELAY: Duration = Duration::from_secs(60);

#[derive(Clone, Copy)]
enum ListenerKind {
    Mixed,
    Http,
    Socks,
    Tproxy(SocketAddr),
    Redir(SocketAddr),
}

/// A fully initialized set of TCP listeners and their immutable runtime plan.
///
/// All required listeners are bound before construction succeeds. Dropping a
/// serving future cancels its listeners and connection tasks. A global budget
/// defaults to 256 active connections, with 8 KiB handshake buffers and
/// Tokio's bounded relay buffers. HTTP framing and streaming use Hyper.
/// SOCKS5 UDP shares a configurable global budget, defaulting to 64 associations.
pub struct ProxyServer {
    #[cfg(test)]
    test_services: Vec<(crate::service_diagnostics::ServiceKind, TestService)>,
    #[cfg(test)]
    test_background: Option<TestServiceFuture>,
    config: Config,
    directory: std::path::PathBuf,
    reload: crate::ReloadHandle,
    reload_requests: crate::reload::ReloadRequests,
    logging: Option<crate::logging::Control>,
    tcp_listeners: crate::tcp_listeners::Manager,
    tcp_control: crate::tcp_listeners::Control,
    listeners: Vec<(TcpListener, ListenerKind)>,
    snapshot: Arc<RuntimeSnapshot>,
    generations: RuntimeGenerations,
    dns: mihomo_dns::DnsListenerManager<crate::generation_source::SnapshotSource>,
    dns_control: mihomo_dns::DnsListenerControl,
    tproxy_udp: Vec<crate::transparent_udp::TransparentUdpServer>,
    redir_udp: Vec<crate::transparent_udp::TransparentUdpServer>,
    transparent_local_ips: Arc<[IpAddr]>,
    transparent_targets: Arc<[SocketAddr]>,
    controller: Option<mihomo_api::ApiServer>,
    resources: crate::generation_resources::GenerationResources,
    tun: Option<crate::tun_runtime::TunRuntime>,
    tcp_budget: Arc<Budget>,
    udp_budget: Arc<Budget>,
}

#[cfg(test)]
type TestServiceFuture = std::pin::Pin<Box<dyn Future<Output = io::Result<()>> + Send>>;
#[cfg(test)]
type TestService = Box<dyn FnOnce(watch::Receiver<bool>) -> TestServiceFuture + Send>;

impl ProxyServer {
    /// Validate the complete TCP plan without binding ports (`mihomo -t`).
    pub fn validate(config: &Config) -> anyhow::Result<()> {
        Self::compile(config).map(|_| ())
    }

    fn compile(config: &Config) -> anyhow::Result<RuntimeGenerations> {
        Ok(RuntimeGenerations::from_config(config)?)
    }

    /// Compile configuration and bind every enabled TCP listener.
    pub async fn bind(config: &Config) -> anyhow::Result<Self> {
        Self::bind_in_dir(config, std::path::Path::new(".")).await
    }

    /// Initialize required local resources relative to the configured run directory.
    pub async fn bind_in_dir(config: &Config, directory: &std::path::Path) -> anyhow::Result<Self> {
        Self::bind_with_stop(config, directory, None).await
    }

    /// Cooperatively stop initialization without dropping its IO futures.
    /// A shutdown request returns None only after owned preparation and
    /// cleanup finish. This does not make dropping this future a drain.
    pub async fn bind_in_dir_with_shutdown(
        config: &Config,
        directory: &std::path::Path,
        shutdown: impl Future<Output = ()>,
    ) -> anyhow::Result<Option<Self>> {
        let (stop, stopped) = watch::channel(false);
        let binding = Self::bind_with_stop(config, directory, Some(stopped));
        tokio::pin!(binding, shutdown);
        let result = tokio::select! {
            biased;
            _ = &mut shutdown => {
                let _ = stop.send(true);
                binding.await
            }
            result = &mut binding => result,
        };
        match result {
            Err(error) if crate::preparation::is_cancelled(&error) => Ok(None),
            result => result.map(Some),
        }
    }

    async fn bind_with_stop(
        config: &Config,
        directory: &std::path::Path,
        stopped: Option<watch::Receiver<bool>>,
    ) -> anyhow::Result<Self> {
        if let Some(stopped) = &stopped {
            crate::preparation::check_stopped(stopped)?;
        }
        let generations = Self::compile(config)?;
        let snapshot = generations.pin()?.snapshot().clone();
        let result =
            Self::bind_compiled(config, directory, snapshot.clone(), generations, stopped).await;
        if result.is_err() {
            snapshot.shutdown_resolver().await;
        }
        result
    }

    async fn bind_compiled(
        config: &Config,
        directory: &std::path::Path,
        snapshot: Arc<RuntimeSnapshot>,
        generations: RuntimeGenerations,
        requested_stop: Option<watch::Receiver<bool>>,
    ) -> anyhow::Result<Self> {
        use crate::preparation::check_stopped;
        use anyhow::Context;
        // Keep the uncancelled sender alive for the complete ordinary bind.
        let (_keepalive, never_stopped) = watch::channel(false);
        let stopped = requested_stop.as_ref().unwrap_or(&never_stopped);
        check_stopped(stopped)?;
        let resources = match requested_stop.as_ref() {
            Some(stopped) => {
                crate::generation_resources::GenerationResources::prepare_until(
                    config,
                    directory,
                    snapshot.clone(),
                    None,
                    stopped.clone(),
                )
                .await?
            }
            None => {
                crate::generation_resources::GenerationResources::prepare(
                    config,
                    directory,
                    snapshot.clone(),
                    None,
                )
                .await?
            }
        };
        check_stopped(stopped)?;
        let tcp_budget = Arc::new(Budget::new(config.runtime.tcp_max_connections));
        let udp_budget = Arc::new(Budget::new(config.runtime.udp_max_connections));
        let dns_work = Arc::new(Semaphore::new(32));
        let dns_clients = Arc::new(Semaphore::new(16));
        let tun = if config.tun.enable {
            Some(
                crate::tun_runtime::TunRuntime::bind(
                    config,
                    generations.clone(),
                    tcp_budget.clone(),
                    udp_budget.clone(),
                    dns_work.clone(),
                    dns_clients.clone(),
                )
                .context("initializing the required TUN device and stack")?,
            )
        } else {
            None
        };
        check_stopped(stopped)?;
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
            check_stopped(stopped)?;
            if let Some(port) = port.filter(|port| *port != 0) {
                let listener = TcpListener::bind((ip, port))
                    .await
                    .context("binding a required TCP listener")?;
                listeners.push((listener, kind));
            }
        }
        let transparent_ports = [
            (config.general.tproxy_port.filter(|port| *port != 0), false),
            (config.general.redir_port.filter(|port| *port != 0), true),
        ];
        let transparent_enabled = transparent_ports.iter().any(|(port, _)| port.is_some());
        let mut tproxy_udp = Vec::new();
        let mut redir_udp = Vec::new();
        let transparent_local_ips: Arc<[IpAddr]> = if transparent_enabled {
            mihomo_transport::transparent::local_ip_addresses()
                .context("loading transparent listener local addresses")?
                .into()
        } else {
            Arc::from([])
        };
        for (port, redir) in transparent_ports {
            check_stopped(stopped)?;
            let Some(port) = port else { continue };
            let label = if redir { "REDIR" } else { "TPROXY" };
            let udp_listeners = if redir {
                &mut redir_udp
            } else {
                &mut tproxy_udp
            };
            let wildcard = config.general.allow_lan && config.general.bind_address == "*";
            let addresses = if wildcard {
                vec![
                    SocketAddr::new(Ipv4Addr::UNSPECIFIED.into(), port),
                    SocketAddr::new(Ipv6Addr::UNSPECIFIED.into(), port),
                ]
            } else {
                vec![SocketAddr::new(ip, port)]
            };
            let mut unavailable = None;
            for address in addresses {
                check_stopped(stopped)?;
                match bind_transparent_pair(address, redir) {
                    Ok((tcp, udp)) => {
                        let kind = if redir {
                            ListenerKind::Redir(address)
                        } else {
                            ListenerKind::Tproxy(address)
                        };
                        listeners.push((tcp, kind));
                        udp_listeners.push(udp);
                    }
                    Err(error)
                        if wildcard
                            && mihomo_transport::transparent::is_address_family_unavailable(
                                &error,
                            ) =>
                    {
                        unavailable = Some(error)
                    }
                    Err(error) => {
                        // Unlike Go's warning-only UDP branch, both protocols
                        // are required: dropping the plan releases earlier binds.
                        return Err(error).with_context(|| {
                            format!("binding required {label} TCP/UDP listeners on {address}")
                        });
                    }
                }
            }
            if udp_listeners.is_empty() {
                return Err(unavailable.unwrap_or_else(|| {
                    io::Error::other("no transparent address family is available")
                }))
                .with_context(|| format!("binding required {label} TCP/UDP listeners"));
            }
        }
        check_stopped(stopped)?;
        let dns_address = if snapshot.dns_runtime()?.is_some() {
            config.dns.listen_address()?
        } else {
            None
        };
        let (dns_control, dns) = mihomo_dns::DnsListenerManager::bind(
            dns_address,
            crate::generation_source::SnapshotSource::from(generations.clone()),
            dns_work,
            dns_clients,
        )
        .await
        .context("binding required DNS listeners")?;
        check_stopped(stopped)?;
        let ui = mihomo_api::PreparedUi::prepare(&config.controller.ui, directory)
            .await
            .context("initializing required controller UI resources")?;
        check_stopped(stopped)?;
        let (reload, reload_requests) = crate::reload::channel();
        let controller = match config.controller.address {
            Some(address) => Some(
                mihomo_api::ApiServer::bind_with_generations(
                    address,
                    generations.clone(),
                    config,
                    ui,
                )
                .context("binding the required controller listener")?
                .with_config_reloader(Arc::new(reload.clone())),
            ),
            None => None,
        };
        // Capture actual bound endpoints, including DNS/controller listeners.
        // Dynamic SOCKS UDP associations are outside this startup plan.
        let mut targets = Vec::new();
        let mut udp_targets = Vec::new();
        if transparent_enabled {
            for (listener, _) in &listeners {
                targets.extend(mihomo_transport::transparent::tcp_listener_addresses(
                    listener,
                )?);
            }
            // Transparent IPv6 sockets are explicitly V6ONLY. A TCP-only
            // endpoint cannot form a UDP listener loop.
            for listener in tproxy_udp.iter().chain(redir_udp.iter()) {
                udp_targets.push(listener.local_addr()?);
            }
            targets.extend(dns_control.tcp_listener_addresses()?);
            udp_targets.extend(dns_control.udp_listener_addresses()?);
            if let Some(controller) = &controller {
                targets.extend(controller.tcp_listener_addresses()?);
            }
        }
        let transparent_targets: Arc<[SocketAddr]> = targets.into();
        let udp_targets: Arc<[SocketAddr]> = udp_targets.into();
        for udp in tproxy_udp.iter_mut().chain(redir_udp.iter_mut()) {
            udp.set_self_targets(udp_targets.clone());
        }
        check_stopped(stopped)?;
        if let Some(tun) = &tun {
            tun.activate()
                .context("activating the required TUN interface")?;
        }
        // No task is serving yet. Publish restored choices only after every
        // listener has bound, so a busy controller cannot overwrite a cache.
        let path = directory.to_path_buf();
        let resources = tokio::task::spawn_blocking(move || {
            resources.initialize_selected(&path)?;
            Ok::<_, anyhow::Error>(resources)
        })
        .await
        .map_err(|_| io::Error::other("selected-group initialization worker failed"))??;
        check_stopped(stopped)?;
        let directory = if directory.is_absolute() {
            directory.to_path_buf()
        } else {
            std::env::current_dir()?.join(directory)
        };
        let mut ordinary = Vec::new();
        let mut transparent = Vec::new();
        for (listener, kind) in listeners {
            let ordinary_kind = match kind {
                ListenerKind::Mixed => Some(crate::tcp_listeners::Kind::Mixed),
                ListenerKind::Http => Some(crate::tcp_listeners::Kind::Http),
                ListenerKind::Socks => Some(crate::tcp_listeners::Kind::Socks),
                ListenerKind::Tproxy(_) | ListenerKind::Redir(_) => None,
            };
            match ordinary_kind {
                Some(kind) => ordinary.push((listener, kind)),
                None => transparent.push((listener, kind)),
            }
        }
        let (tcp_control, tcp_listeners) = crate::tcp_listeners::Manager::new(ordinary)?;
        Ok(Self {
            #[cfg(test)]
            test_services: Vec::new(),
            #[cfg(test)]
            test_background: None,
            config: config.clone(),
            directory,
            reload,
            reload_requests,
            logging: None,
            tcp_listeners,
            tcp_control,
            listeners: transparent,
            snapshot,
            generations,
            dns,
            dns_control,
            tproxy_udp,
            redir_udp,
            transparent_local_ips,
            transparent_targets,
            controller,
            resources,
            tun,
            tcp_budget,
            udp_budget,
        })
    }

    /// Bound TCP addresses in mixed/HTTP/SOCKS/TPROXY/REDIR order. Disabled ports are omitted.
    pub fn local_addrs(&self) -> io::Result<Vec<SocketAddr>> {
        let mut addresses = self.tcp_control.local_addrs()?;
        for (listener, _) in &self.listeners {
            addresses.push(listener.local_addr()?);
        }
        Ok(addresses)
    }

    pub fn tproxy_udp_addrs(&self) -> io::Result<Vec<SocketAddr>> {
        self.tproxy_udp
            .iter()
            .map(|listener| listener.local_addr())
            .collect()
    }

    pub fn redir_udp_addrs(&self) -> io::Result<Vec<SocketAddr>> {
        self.redir_udp
            .iter()
            .map(|listener| listener.local_addr())
            .collect()
    }

    pub fn dns_addr(&self) -> io::Result<Option<SocketAddr>> {
        self.dns_control.local_addr()
    }

    pub fn controller_addr(&self) -> io::Result<Option<SocketAddr>> {
        self.controller
            .as_ref()
            .map(mihomo_api::ApiServer::local_addr)
            .transpose()
    }

    pub fn tun_device_name(&self) -> Option<&str> {
        self.tun
            .as_ref()
            .map(crate::tun_runtime::TunRuntime::device_name)
    }

    /// Number of configured proxy nodes isolated from the usable data path.
    pub fn unsupported_proxies(&self) -> &[mihomo_core::UnsupportedProxy] {
        self.snapshot.unsupported_proxies()
    }

    /// Attach the process's logger so admitted reloads can change its level
    /// and rotating file settings. Keep its worker guard alive until serving
    /// has stopped; the bound sink is reserved against runtime resource writes.
    pub fn with_logging(mut self, logging: crate::logging::Control) -> Self {
        self.logging = Some(logging);
        self
    }

    /// Reload rules, authentication and supported runtime resources.
    /// Changes requiring unsupported resource replacement return RequiresRestart.
    pub fn reload_handle(&self) -> crate::ReloadHandle {
        self.reload.clone()
    }

    /// Serve until shutdown or a listener failure. Connection-local failures
    /// terminate that connection without traffic-triggered log amplification.
    pub async fn serve(self, shutdown: impl Future<Output = ()>) -> io::Result<()> {
        if let Some(logging) = self
            .logging
            .clone()
            .filter(crate::logging::Control::has_sink)
        {
            let snapshot = self.snapshot.clone();
            let directory = self.directory.clone();
            let checked = tokio::task::spawn_blocking(move || {
                let path = logging
                    .bound_path()?
                    .ok_or_else(|| io::Error::other("logging sink is unavailable"))?;
                crate::log_resources::validate(&directory, &[path], &[snapshot.as_ref()])
            })
            .await
            .map_err(|_| io::Error::other("log resource validation worker failed"))
            .and_then(|result| result);
            if let Err(error) = checked {
                self.snapshot.shutdown_resolver().await;
                return Err(error);
            }
        }
        let mut listeners = JoinSet::new();
        let service_capacity =
            4 + self.listeners.len() + self.tproxy_udp.len() + self.redir_udp.len();
        #[cfg(test)]
        let service_capacity = service_capacity + self.test_services.len();
        let mut identities = Vec::with_capacity(service_capacity);
        let resources = self.resources.start(None).await?;
        #[cfg(test)]
        let resources = {
            let mut resources = resources;
            if let Some(task) = self.test_background {
                resources.add_background(task);
            }
            resources
        };
        // Long-lived listeners obtain a current pin per request/flow. This
        // startup-only owner must not keep the initial generation alive.
        drop(self.snapshot);
        let budget = self.tcp_budget.clone();
        let udp_budget = self.udp_budget.clone();
        let (stop, stopped) = watch::channel(false);
        let supervisor = crate::reload::Supervisor::new(
            resources,
            self.generations.clone(),
            self.config,
            self.directory,
        )
        .with_listeners(self.tcp_control)
        .with_dns_listener(self.dns_control)
        .with_capacity(crate::capacity::Control::new(
            budget.clone(),
            udp_budget.clone(),
        ));
        let supervisor = match self.logging {
            Some(logging) => supervisor.with_logging(logging),
            None => supervisor,
        };
        let supervisor = supervisor.run(self.reload_requests, stop.clone());
        let reload_control = self.reload;
        tokio::pin!(supervisor);
        let generations = self.generations.clone();
        let manager_udp_budget = udp_budget.clone();
        let local_ips = self.transparent_local_ips.clone();
        let self_targets = self.transparent_targets.clone();
        let mut tcp_stopped = stopped.clone();
        spawn_service(
            &mut listeners,
            &mut identities,
            ServiceKind::TcpListeners,
            self.tcp_listeners.serve(
                budget.clone(),
                async move {
                    let _ = tcp_stopped.changed().await;
                },
                move |socket, kind| {
                    let generations = generations.clone();
                    let udp_budget = manager_udp_budget.clone();
                    let local_ips = local_ips.clone();
                    let self_targets = self_targets.clone();
                    let kind = match kind {
                        crate::tcp_listeners::Kind::Mixed => ListenerKind::Mixed,
                        crate::tcp_listeners::Kind::Http => ListenerKind::Http,
                        crate::tcp_listeners::Kind::Socks => ListenerKind::Socks,
                    };
                    async move {
                        let _ = handle_connection(
                            socket,
                            kind,
                            generations,
                            udp_budget,
                            local_ips,
                            self_targets,
                        )
                        .await;
                    }
                },
            ),
        );
        if let Some(tun) = self.tun {
            let mut stopped = stopped.clone();
            spawn_service(
                &mut listeners,
                &mut identities,
                ServiceKind::Tun,
                tun.serve(async move {
                    let _ = stopped.changed().await;
                }),
            );
        }
        if let Some(controller) = self.controller {
            let mut stopped = stopped.clone();
            spawn_service(
                &mut listeners,
                &mut identities,
                ServiceKind::Controller,
                controller.serve(async move {
                    let _ = stopped.changed().await;
                }),
            );
        }
        let mut dns_stopped = stopped.clone();
        spawn_service(
            &mut listeners,
            &mut identities,
            ServiceKind::DnsListener,
            self.dns.serve(async move {
                let _ = dns_stopped.changed().await;
            }),
        );
        for listener in self.tproxy_udp.into_iter().chain(self.redir_udp) {
            let snapshots = self.generations.clone();
            let budget = udp_budget.clone();
            let mut stopped = stopped.clone();
            spawn_service(
                &mut listeners,
                &mut identities,
                ServiceKind::TransparentUdp,
                listener.serve(snapshots, budget, async move {
                    let _ = stopped.changed().await;
                }),
            );
        }
        for (listener, kind) in self.listeners {
            let generations = self.generations.clone();
            let udp_budget = udp_budget.clone();
            let local_ips = self.transparent_local_ips.clone();
            let self_targets = self.transparent_targets.clone();
            let mut stopped = stopped.clone();
            let shutdown = async move {
                let _ = stopped.changed().await;
            };
            let service = match kind {
                ListenerKind::Tproxy(_) => ServiceKind::TproxyTcp,
                ListenerKind::Redir(_) => ServiceKind::RedirTcp,
                ListenerKind::Mixed | ListenerKind::Http | ListenerKind::Socks => {
                    ServiceKind::TcpListeners
                }
            };
            spawn_service(
                &mut listeners,
                &mut identities,
                service,
                mihomo_transport::serve_with_shutdown(
                    listener,
                    budget.clone(),
                    shutdown,
                    move |socket| {
                        let generations = generations.clone();
                        let udp_budget = udp_budget.clone();
                        let local_ips = local_ips.clone();
                        let self_targets = self_targets.clone();
                        async move {
                            let _ = handle_connection(
                                socket,
                                kind,
                                generations,
                                udp_budget,
                                local_ips,
                                self_targets,
                            )
                            .await;
                        }
                    },
                ),
            );
        }
        #[cfg(test)]
        for (service, start) in self.test_services {
            spawn_service(
                &mut listeners,
                &mut identities,
                service,
                start(stopped.clone()),
            );
        }
        tokio::pin!(shutdown);
        let mut supervisor_exit = None;
        let mut result = tokio::select! {
            _ = &mut shutdown => Ok(()),
            result = listeners.join_next_with_id(), if !listeners.is_empty() => match result {
                Some(joined) => listener_result(&mut identities, joined, *stop.borrow()),
                None => Ok(()),
            },
            finished = &mut supervisor => {
                supervisor_exit = Some(finished);
                Ok(())
            },
        };
        reload_control.close();
        stop.send_replace(true);
        // This future owns every admitted prepare/commit job. Never drop it
        // when a signal or listener failure wins the serving select.
        let mut supervisor_exit = match supervisor_exit {
            Some(finished) => finished,
            None => supervisor.await,
        };
        let background = supervisor_exit.take_result();
        if result.is_ok() {
            result = background;
        }
        while let Some(joined) = listeners.join_next_with_id().await {
            let stopped = listener_result(&mut identities, joined, true);
            if result.is_ok() {
                result = stopped;
            }
        }
        let finished = supervisor_exit.finish().await;
        if result.is_ok() {
            result = finished;
        }
        result
    }
}

fn spawn_service(
    tasks: &mut JoinSet<io::Result<()>>,
    identities: &mut Vec<(Id, ServiceKind)>,
    service: ServiceKind,
    future: impl Future<Output = io::Result<()>> + Send + 'static,
) {
    identities.push((tasks.spawn(future).id(), service));
}

fn listener_result(
    identities: &mut Vec<(Id, ServiceKind)>,
    joined: Result<(Id, io::Result<()>), JoinError>,
    stopping: bool,
) -> io::Result<()> {
    let id = match &joined {
        Ok((id, _)) => *id,
        Err(error) => error.id(),
    };
    let index = identities
        .iter()
        .position(|(task, _)| *task == id)
        .expect("every service task has a registered identity");
    let (_, service) = identities.swap_remove(index);
    task_result(service, joined.map(|(_, result)| result), stopping)
}

fn bind_transparent_pair(
    address: SocketAddr,
    redir: bool,
) -> io::Result<(TcpListener, crate::transparent_udp::TransparentUdpServer)> {
    let tcp = if redir {
        mihomo_transport::transparent::bind_redir_tcp(address)?
    } else {
        mihomo_transport::transparent::bind_tproxy_tcp(address)?
    };
    let udp = crate::transparent_udp::TransparentUdpServer::bind(tcp.local_addr()?)?;
    Ok((tcp, udp))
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
    user: String,
}

enum Negotiated {
    Connect(Request),
    UdpAssociate { user: String },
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
    let mut user = String::new();
    loop {
        let accepted = match protocol {
            InboundProtocol::Socks5 => match socks5.advance(buffer.readable(), auth) {
                Advance::NeedMore => None,
                Advance::Continue { reply, consumed } => {
                    // Only an accepted RFC 1929 frame produces this reply.
                    if reply == [1, 0] {
                        let input = buffer.readable();
                        user = String::from_utf8(input[2..2 + usize::from(input[1])].to_vec())
                            .expect("authenticated SOCKS5 username is UTF-8");
                    }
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
                        user: user.clone(),
                    },
                    consumed,
                )),
                Advance::UdpAssociate { consumed } => {
                    buffer.consume(consumed).map_err(io::Error::other)?;
                    return Ok(Some(Negotiated::UdpAssociate { user }));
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
                        user: std::str::from_utf8(
                            buffer.readable()[8..consumed]
                                .split(|byte| *byte == 0)
                                .next()
                                .expect("SOCKS4 username field"),
                        )
                        .expect("authenticated SOCKS4 username is UTF-8")
                        .to_string(),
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

fn transparent_self_target(
    target: SocketAddr,
    listen: SocketAddr,
    local_ips: &[IpAddr],
    self_targets: &[SocketAddr],
) -> bool {
    crate::transparent_tcp::self_target(target, listen, local_ips)
        || self_targets
            .iter()
            .any(|listen| crate::transparent_tcp::self_target(target, *listen, local_ips))
}

async fn handle_connection(
    mut socket: TcpStream,
    kind: ListenerKind,
    generations: RuntimeGenerations,
    udp_budget: Arc<Budget>,
    local_ips: Arc<[IpAddr]>,
    self_targets: Arc<[SocketAddr]>,
) -> io::Result<()> {
    if let ListenerKind::Tproxy(listen) | ListenerKind::Redir(listen) = kind {
        let target = match kind {
            ListenerKind::Redir(_) => {
                mihomo_transport::transparent::redir_original_destination(&socket)?
            }
            _ => socket.local_addr()?,
        };
        if transparent_self_target(target, listen, &local_ips, &self_targets) {
            return Ok(());
        }
        let inbound_type = if matches!(kind, ListenerKind::Redir(_)) {
            "Redir"
        } else {
            "TProxy"
        };
        let generation = generations.pin()?;
        let result = crate::transparent_tcp::serve_tcp(
            socket,
            target,
            listen.port(),
            inbound_type,
            generation.snapshot().clone(),
        )
        .await;
        drop(generation);
        return result;
    }
    let source = socket.peer_addr()?;
    let inbound_addr = socket.local_addr()?;
    let inbound_port = inbound_addr.port();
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
    // Authentication is captured when the protocol handler starts, not when
    // TCP accept completes. A socket waiting for its first byte pins no config.
    let authentication = generations.pin()?;
    if protocol == InboundProtocol::Http {
        let name = if matches!(kind, ListenerKind::Mixed) {
            "DEFAULT-MIXED"
        } else {
            "DEFAULT-HTTP"
        };
        let result = crate::http_forward::serve(
            socket,
            Vec::new(),
            authentication.snapshot().clone(),
            authentication.authenticator().clone(),
            name,
        )
        .await;
        drop(authentication);
        return result;
    }
    let mut buffer = BoundedBuffer::with_capacity(HANDSHAKE_CAPACITY);
    let Some(request) = tokio::time::timeout_at(
        deadline,
        negotiate(
            &mut socket,
            protocol,
            authentication.authenticator(),
            &mut buffer,
        ),
    )
    .await??
    else {
        return Ok(());
    };
    drop(authentication);
    // Route selection occurs after the SOCKS handshake. Hold this generation
    // for the complete established flow, including DROP and half-close.
    let generation = generations.pin()?;
    let snapshot = generation.snapshot().clone();
    let request = match request {
        Negotiated::Connect(request) => request,
        Negotiated::UdpAssociate { user } => {
            drop(buffer);
            let mut context = ConnectionContext::new("Socks5", Some(inbound_addr));
            // Go's mixed UDP listener is the SOCKS UDP listener. Preserve
            // the authenticated control identity available to this owner.
            context.inbound_name = "DEFAULT-SOCKS".into();
            context.inbound_user = user;
            let result = crate::udp_relay::associate(socket, snapshot, udp_budget, context).await;
            drop(generation);
            return result;
        }
    };
    let mut flow = FlowMetadata::new(Network::Tcp, request.destination, request.port)
        .with_source_addr(source)
        .with_inbound_port(inbound_port);
    let captured =
        crate::tcp_sniff::inspect(&mut socket, buffer.readable(), &snapshot, &mut flow).await?;
    let mut context = ConnectionContext::new(
        if protocol == InboundProtocol::Socks4 {
            "Socks4"
        } else {
            "Socks5"
        },
        Some(inbound_addr),
    );
    context.inbound_name = if matches!(kind, ListenerKind::Mixed) {
        "DEFAULT-MIXED"
    } else {
        "DEFAULT-SOCKS"
    }
    .to_string();
    context.inbound_user = request.user;
    // Bound DNS, TCP establishment and proxy negotiation as one operation.
    let upstream = snapshot
        .connect_tcp_tracked(
            &flow,
            tokio::time::Instant::now() + CONNECT_TIMEOUT,
            context,
        )
        .await;
    let (mut upstream, guard) = match upstream {
        Ok(TrackedTcp::Stream(upstream, guard)) => (upstream, guard),
        Ok(TrackedTcp::Drop(guard)) => {
            drop(captured);
            drop(buffer);
            // The owner retains its permit throughout virtual DROP, while a
            // control close or listener shutdown can end the wait immediately.
            tokio::select! {
                _ = guard.cancelled() => {}
                _ = tokio::time::sleep(REJECT_DROP_DELAY) => {}
            }
            return Ok(());
        }
        // Acknowledgement has already been sent. Go closes on a route/dial
        // failure instead of injecting a second protocol reply into the tunnel.
        Err(_) => return Ok(()),
    };
    tokio::select! {
        _ = guard.cancelled() => return Ok(()),
        result = tokio::time::timeout(HANDSHAKE_TIMEOUT, async {
            upstream
                .write_all(captured.as_deref().unwrap_or_else(|| buffer.readable()))
                .await?;
            // Protocol codecs can accept an owned frame before the socket is
            // writable. The relay does not know about these preceding writes.
            upstream.flush().await
        }) => { result??; }
    }
    // Release the handshake allocation before entering the long-lived relay.
    drop(captured);
    drop(buffer);
    tokio::select! {
        _ = guard.cancelled() => {}
        result = mihomo_transport::relay_bidirectional(socket, upstream) => { result?; }
    }
    drop(generation);
    Ok(())
}

#[cfg(test)]
#[path = "runtime_tests.rs"]
mod tests;

#[cfg(test)]
#[path = "generation_runtime_tests.rs"]
mod generation_tests;

#[cfg(test)]
#[path = "runtime_prepare_cancel_tests.rs"]
mod prepare_cancel_tests;

#[cfg(test)]
#[path = "sniff_runtime_tests.rs"]
mod sniff_tests;

#[cfg(test)]
mod provider_runtime_tests {
    include!("provider_runtime_tests.rs");
}

#[cfg(test)]
#[path = "service_runtime_tests.rs"]
mod service_runtime_tests;
