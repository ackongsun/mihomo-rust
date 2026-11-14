//! Compiled runtime state shared by proxy listeners.
//!
//! Configuration, rules, outbound identities and select-group edges are built
//! together. Connections never read YAML; unsupported nodes remain named,
//! fail-closed entries, and a caller owns connection deadlines and cancellation.

use std::fmt;
use std::io;
use std::net::IpAddr;
#[cfg(test)]
use std::net::Ipv4Addr;
use std::sync::atomic::AtomicU8;
use std::sync::{Arc, Mutex, OnceLock};

use mihomo_common::{Destination, FlowMetadata, Network, ResourceEpoch};
use mihomo_config::{Config, ConfigError, ProxyNode};
use mihomo_geodata::CountryMatcher;
use mihomo_outbound::{
    http_connect, socks5_connect, AdapterType, Entry, Kind, OutboundRegistry, RegistryError,
    RouteId, TunnelStream, DIRECT_ROUTE, FIRST_ADAPTER_ROUTE, REJECT_DROP_ROUTE, REJECT_ROUTE,
};
use mihomo_protocol::{basic_authorization, encode_connect_request, valid_endpoint_host};
use mihomo_routing::{GroupKind, GroupSpec, RouteNameLayout, RouteTable, RouteTableError};
use mihomo_rules::{RuleError, RuleSet};
use mihomo_shadowsocks::SsContext;
use mihomo_transport::{
    connect_destination, valid_tls_server_name, AddressResolver, ProxyStream, TlsClient,
};

#[cfg(test)]
mod automatic_group_tests;
mod automatic_groups;
#[cfg(test)]
mod automatic_selection_tests;
mod connection;
mod control;
mod dns;
#[cfg(test)]
mod dns_compile_diagnostic_tests;
mod dns_policy;
#[cfg(test)]
mod dns_respect_tests;
mod dns_routing;
mod generation;
mod geoip;
mod geosite;
#[cfg(test)]
mod geosite_tests;
mod hosts;
#[cfg(test)]
mod hosts_tests;
mod sniffer;
#[cfg(test)]
mod sniffer_tests;
#[cfg(test)]
mod verified_tls_owner_tests;
pub use generation::{GenerationCommitError, RuntimeGeneration, RuntimeGenerations};
#[cfg(test)]
mod health_feedback_tests;
#[cfg(test)]
mod port_rule_tests;
mod process;
#[cfg(test)]
mod provider_bootstrap_tests;
#[cfg(test)]
mod provider_tests;
mod providers;
pub use providers::{
    provider_behavior, provider_format, rule_provider_error, RuleProviderInfo,
    RuleProviderUpdateRequest,
};
#[cfg(test)]
mod redir_host_tests;
#[cfg(test)]
mod reload_registry_tests;
mod selected;
pub use selected::SelectedPersistence;
mod ss;
mod trojan;
mod udp;
pub mod udp_channel;
mod vless;
mod vmess;
pub use automatic_groups::AutomaticGroupPlan;
pub use connection::{
    ConnectionCancellation, ConnectionContext, ConnectionGuard, ConnectionInfo, ConnectionMetadata,
    ConnectionRegistry, ConnectionSnapshot, MeteredTunnel, TrackedTcp,
};
pub use control::{ControlState, ProxyInfo, RoutingMode, SelectionError};
use ss::SsSettings;
pub use ss::SsUdpProxy;
use trojan::TrojanSettings;
pub use trojan::TrojanUdpProxy;
pub use udp::{UdpProxy, UdpRoute, UdpTrackingPlan};
use vless::VlessSettings;
pub use vless::VlessUdpProxy;
use vmess::VmessSettings;
pub use vmess::VmessUdpProxy;

#[derive(Debug, thiserror::Error)]
pub enum CoreError {
    #[error("invalid rule provider: {0}")]
    RuleProvider(#[from] mihomo_rule_provider::Error),
    #[error("rule refers to an unknown rule provider")]
    UnknownRuleProvider,
    #[error("rule-provider refers to an unknown proxy")]
    UnknownRuleProviderProxy,
    #[error("invalid configuration: {0}")]
    Config(#[from] ConfigError),
    #[error("{0}")]
    DnsCompile(mihomo_dns::CompileDiagnostic),
    #[error("invalid rule set: {0}")]
    Rule(#[from] RuleError),
    #[error("duplicate outbound name '{0}'")]
    DuplicateOutbound(String),
    #[error("invalid outbound registry: {0}")]
    Registry(#[from] RegistryError),
    #[error("invalid route table: {0}")]
    Routing(#[from] RouteTableError),
    #[error("rule refers to unknown target '{0}'")]
    UnknownRuleTarget(String),
}

/// A node deliberately retained without enabling unsupported behavior. The
/// diagnostic exposes only its configuration index and a fixed reason.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UnsupportedProxy {
    pub index: usize,
    pub reason: &'static str,
}

struct ProxySettings {
    server: Destination,
    port: u16,
    username: Option<String>,
    password: Option<String>,
    headers: Vec<(String, String)>,
    tls: Option<TlsSettings>,
}

struct TlsSettings {
    server_name: String,
    skip_cert_verify: bool,
}

enum TcpAdapter {
    Direct,
    Reject,
    Socks5(ProxySettings),
    Http(ProxySettings),
    Shadowsocks(SsSettings),
    Vmess(VmessSettings),
    Vless(VlessSettings),
    Trojan(TrojanSettings),
    Unsupported(&'static str),
}

impl TcpAdapter {
    /// Protocol capability; configured proxies still require explicit UDP admission.
    fn supports_udp(&self) -> bool {
        match self {
            Self::Direct
            | Self::Reject
            | Self::Socks5(_)
            | Self::Shadowsocks(_)
            | Self::Vmess(_)
            | Self::Vless(_)
            | Self::Trojan(_) => true,
            Self::Http(_) | Self::Unsupported(_) => false,
        }
    }

    fn tls_settings(&self) -> Option<&TlsSettings> {
        match self {
            Self::Http(settings) | Self::Socks5(settings) => settings.tls.as_ref(),
            Self::Vmess(settings) => settings.endpoint.tls.as_ref(),
            Self::Vless(settings) => settings.endpoint.tls.as_ref(),
            Self::Trojan(settings) => settings.endpoint.tls.as_ref(),
            Self::Direct | Self::Reject | Self::Shadowsocks(_) | Self::Unsupported(_) => None,
        }
    }
}

/// Immutable compiled state, except for atomic control and manual selections.
/// Secrets held by adapters are deliberately omitted from Debug output.
pub struct RuntimeSnapshot {
    hosts: mihomo_config::Hosts,
    connections: Arc<ConnectionRegistry>,
    resource_epoch: ResourceEpoch,
    rules: RuleSet,
    providers: providers::RuleProviders,
    rule_routes: Vec<RouteId>,
    registry: OutboundRegistry,
    routes: Arc<RouteTable>,
    automatic_groups: Vec<AutomaticGroupPlan>,
    group_probe_notify: Arc<tokio::sync::Notify>,
    sniffer: mihomo_config::Sniffer,
    health_check_concurrency: usize,
    health_probe_budget: Arc<mihomo_budget::Budget>,
    adapters: Vec<TcpAdapter>,
    unsupported: Vec<UnsupportedProxy>,
    control: AtomicU8,
    store_selected: bool,
    selected: Mutex<selected::SelectedState>,
    selected_io: Mutex<()>,
    resolver: OnceLock<io::Result<AddressResolver>>,
    tls: OnceLock<io::Result<TlsClient>>,
    verified_tls: Arc<mihomo_transport::VerifiedTls>,
    ss: OnceLock<SsContext>,
    geoip: OnceLock<io::Result<std::sync::Arc<CountryMatcher>>>,
    geosite_selectors: Vec<String>,
    geosite: OnceLock<Arc<mihomo_geodata::geosite::GeoSiteCatalog>>,
    dns_plan: Option<(mihomo_dns::CompiledDns, mihomo_config::Profile)>,
    dns: OnceLock<io::Result<std::sync::Arc<mihomo_dns::DnsRuntime>>>,
}

impl fmt::Debug for RuntimeSnapshot {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RuntimeSnapshot")
            .field("rule_count", &self.rule_count())
            .field("outbound_count", &self.outbound_count())
            .field("unsupported", &self.unsupported)
            .finish_non_exhaustive()
    }
}

impl RuntimeSnapshot {
    /// Validate and compile the complete name space before listeners start.
    pub fn from_config(config: &Config) -> Result<Self, CoreError> {
        Self::from_config_with_connections(config, Arc::new(ConnectionRegistry::new()))
    }

    /// Compile a replacement generation while retaining process-wide client
    /// observations and cumulative traffic. Compilation does not modify the
    /// supplied registry or publish the resulting snapshot to any listener.
    pub fn from_config_with_connections(
        config: &Config,
        connections: Arc<ConnectionRegistry>,
    ) -> Result<Self, CoreError> {
        config.validate()?;
        let budget = Arc::new(mihomo_budget::Budget::new(
            config.runtime.health_check_concurrency,
        ));
        Self::from_config_with_context(config, connections, ResourceEpoch::active(), budget)
    }

    fn from_config_with_context(
        config: &Config,
        connections: Arc<ConnectionRegistry>,
        resource_epoch: ResourceEpoch,
        health_probe_budget: Arc<mihomo_budget::Budget>,
    ) -> Result<Self, CoreError> {
        config.validate()?;
        let compiled_dns = if config.dns.enable {
            Some(
                mihomo_dns::CompiledDns::compile_with_hosts(&config.dns, config.hosts.clone())
                    .map_err(|error| {
                        CoreError::DnsCompile(
                            mihomo_dns::compile_diagnostic(&error).unwrap_or_default(),
                        )
                    })?,
            )
        } else {
            None
        };
        let rules = RuleSet::from_strings(&config.rules)?;
        let geosite_selectors = geosite::selectors(
            &rules,
            compiled_dns
                .as_ref()
                .map_or(&[], |dns| dns.geosite_selectors()),
        )?;
        let providers = providers::RuleProviders::compile(config, &rules)?;
        if let Some(dns) = &compiled_dns {
            let backend =
                dns_policy::DnsRuleSetBackend::new(&providers.plans, providers.reader.clone());
            dns.validate_rule_sets(&backend).map_err(|error| {
                CoreError::DnsCompile(mihomo_dns::compile_diagnostic(&error).unwrap_or_default())
            })?;
        }
        let mut names: Vec<&str> = mihomo_outbound::BUILTIN_NAMES.into_iter().collect();
        names.extend(config.proxies.iter().map(|node| node.name.as_str()));
        names.sort_unstable();
        if let Some(pair) = names.windows(2).find(|pair| pair[0] == pair[1]) {
            return Err(CoreError::DuplicateOutbound(pair[0].to_string()));
        }

        let mut unsupported = Vec::new();
        let adapters: Vec<_> = config
            .proxies
            .iter()
            .enumerate()
            .map(|(index, node)| {
                let adapter = compile_adapter(node);
                if let TcpAdapter::Unsupported(reason) = &adapter {
                    unsupported.push(UnsupportedProxy { index, reason });
                }
                adapter
            })
            .collect();
        let registry = OutboundRegistry::from_entries(
            config
                .proxies
                .iter()
                .zip(&adapters)
                .map(|(node, adapter)| Entry {
                    name: node.name.clone(),
                    adapter_type: match node.kind.as_str() {
                        "http" => AdapterType::Http,
                        "socks5" => AdapterType::Socks5,
                        "ss" => AdapterType::Shadowsocks,
                        "vmess" => AdapterType::Vmess,
                        "vless" => AdapterType::Vless,
                        "trojan" => AdapterType::Trojan,
                        _ => AdapterType::Unknown,
                    },
                    // Even isolated entries have a rejecting TCP factory; admitting
                    // their identity here must never turn them into DIRECT fallback.
                    tcp: true,
                    udp: adapter.supports_udp()
                        && (matches!(adapter, TcpAdapter::Direct | TcpAdapter::Reject)
                            || node.extra.get("udp").and_then(|value| value.as_bool())
                                == Some(true)),
                })
                .collect(),
        )?;
        let groups = config
            .proxy_groups
            .iter()
            .map(|group| GroupSpec {
                name: group.name.clone(),
                kind: match group.kind.as_str() {
                    "url-test" => GroupKind::UrlTest,
                    "fallback" => GroupKind::Fallback,
                    "load-balance" => GroupKind::LoadBalance,
                    _ => GroupKind::Select,
                },
                members: group.proxies.clone(),
                route_members: Vec::new(),
            })
            .collect();
        let routes = Arc::new(RouteTable::new_with_global(
            groups,
            registry.names().to_vec(),
            RouteNameLayout::CompleteNamespace,
        )?);
        for plan in config.rule_providers.values() {
            if plan
                .proxy
                .as_deref()
                .filter(|name| !name.is_empty())
                .is_some_and(|name| routes.lookup(name).is_none())
            {
                return Err(CoreError::UnknownRuleProviderProxy);
            }
        }
        let automatic_groups = Self::compile_automatic_groups(config, &routes)?;
        let rule_routes = rules
            .targets()
            .map(|target| {
                routes
                    .lookup(target)
                    .ok_or_else(|| CoreError::UnknownRuleTarget(target.to_string()))
            })
            .collect::<Result<Vec<_>, _>>()?;
        Ok(Self {
            hosts: config.hosts.clone(),
            connections,
            resource_epoch,
            rules,
            providers,
            rule_routes,
            registry,
            routes,
            automatic_groups,
            group_probe_notify: Arc::new(tokio::sync::Notify::new()),
            sniffer: config.sniffer.clone(),
            health_check_concurrency: config.runtime.health_check_concurrency,
            health_probe_budget,
            adapters,
            unsupported,
            control: AtomicU8::new(
                ControlState {
                    mode: match config.general.mode.to_ascii_lowercase().as_str() {
                        "direct" => RoutingMode::Direct,
                        "global" => RoutingMode::Global,
                        _ => RoutingMode::Rule,
                    },
                    log_level: config
                        .log
                        .log_level
                        .as_deref()
                        .and_then(mihomo_config::LogLevel::parse)
                        .unwrap_or(mihomo_config::LogLevel::Info),
                }
                .packed(),
            ),
            store_selected: config.profile.store_selected,
            selected: Mutex::new(selected::SelectedState::default()),
            selected_io: Mutex::new(()),
            resolver: OnceLock::new(),
            tls: OnceLock::new(),
            verified_tls: Arc::new(mihomo_transport::VerifiedTls::default()),
            ss: OnceLock::new(),
            geoip: OnceLock::new(),
            geosite_selectors,
            geosite: OnceLock::new(),
            dns_plan: compiled_dns.map(|dns| (dns, config.profile.clone())),
            dns: OnceLock::new(),
        })
    }

    pub fn resource_epoch(&self) -> &ResourceEpoch {
        &self.resource_epoch
    }

    /// Initialize the shared resolver before binding required listeners. Pure
    /// configuration compilation deliberately performs no OS initialization.
    pub fn initialize_resolver(&self) -> io::Result<()> {
        self.resolver().map(|_| ())
    }

    fn resolver(&self) -> io::Result<&AddressResolver> {
        if let Some(runtime) = self.dns_runtime()? {
            return Ok(runtime.route_resolver());
        }
        match self.resolver.get_or_init(|| {
            AddressResolver::from_system()
                .map(|resolver| resolver.with_custom_hosts(self.hosts.clone()))
        }) {
            Ok(resolver) => Ok(resolver),
            Err(error) => Err(io::Error::new(error.kind(), error.to_string())),
        }
    }

    /// Initialize this snapshot's shared proxy and DNS TLS configuration.
    /// Plain and isolated nodes, Reality, and disabled DNS do not require
    /// native trust. Pure compilation never accesses the certificate store.
    pub fn initialize_tls(&self) -> io::Result<()> {
        self.initialize_tls_with(TlsClient::from_system)
    }

    /// Verified material shared by this snapshot's proxy/DNS and HTTPS users.
    /// The owner has no snapshot back-reference. Obtaining it does not load
    /// trust; callers preparing required HTTPS resources must initialize it.
    pub fn verified_tls(&self) -> &Arc<mihomo_transport::VerifiedTls> {
        &self.verified_tls
    }

    /// Initialize TLS using a caller-owned trust source. The factory receives
    /// the combined verification requirement of this snapshot's DNS/proxies.
    /// It is not called when TLS is unused or already initialized. Both success
    /// and failure are cached; later calls cannot replace this trust policy.
    /// For verified TLS, an HTTPS consumer may already have prepared the shared
    /// owner; its first successful source takes precedence over this factory.
    /// Install custom verified trust before preparing other HTTPS consumers.
    /// The synchronous factory must not reenter TLS or DNS initialization on
    /// this snapshot, since initialization is serialized by a OnceLock.
    pub fn initialize_tls_with(
        &self,
        factory: impl FnOnce(bool) -> io::Result<TlsClient>,
    ) -> io::Result<()> {
        if self.tls_requirement().is_some() {
            self.tls_client_with(factory).map(|_| ())
        } else {
            Ok(())
        }
    }

    fn tls_requirement(&self) -> Option<bool> {
        if self
            .dns_plan
            .as_ref()
            .is_some_and(|(config, _)| config.requires_tls())
        {
            return Some(true);
        }
        let mut settings = self.adapters.iter().filter_map(TcpAdapter::tls_settings);
        let first = settings.next()?;
        Some(!first.skip_cert_verify || settings.any(|tls| !tls.skip_cert_verify))
    }

    fn tls_client(&self) -> io::Result<&TlsClient> {
        self.tls_client_with(TlsClient::from_system)
    }

    fn tls_client_with(
        &self,
        factory: impl FnOnce(bool) -> io::Result<TlsClient>,
    ) -> io::Result<&TlsClient> {
        match self.tls.get_or_init(|| {
            if self.tls_requirement().unwrap_or(false) {
                self.verified_tls.get_or_init(|| factory(true))
            } else {
                // A skip-only client has empty roots and must never prime
                // the independently verified HTTPS material.
                factory(false)
            }
        }) {
            Ok(client) => Ok(client),
            Err(error) => Err(io::Error::new(
                error.kind(),
                "cannot initialize runtime TLS client",
            )),
        }
    }

    async fn connect_proxy(&self, settings: &ProxySettings) -> io::Result<ProxyStream> {
        self.connect_proxy_with_http1(settings, false).await
    }

    async fn connect_proxy_with_http1(
        &self,
        settings: &ProxySettings,
        http1: bool,
    ) -> io::Result<ProxyStream> {
        let stream =
            connect_destination(self.proxy_resolver()?, &settings.server, settings.port).await?;
        match &settings.tls {
            Some(tls) if http1 => {
                self.tls_client()?
                    .connect_http1(stream, &tls.server_name, tls.skip_cert_verify)
                    .await
            }
            Some(tls) => {
                self.tls_client()?
                    .connect(stream, &tls.server_name, tls.skip_cert_verify)
                    .await
            }
            None => Ok(stream.into()),
        }
    }

    /// Cancel and drain owned DNS work after connection tasks have stopped.
    /// An unused snapshot never initializes its resolver during shutdown.
    pub async fn shutdown_resolver(&self) {
        if let Ok(Some(runtime)) = self.dns_runtime() {
            runtime.shutdown().await;
        }
        if let Some(Ok(resolver)) = self.resolver.get() {
            resolver.shutdown().await;
        }
    }

    pub fn rule_count(&self) -> usize {
        self.rules.len()
    }

    pub fn outbound_count(&self) -> usize {
        self.registry.names().len()
    }

    pub fn known_outbound(&self, name: &str) -> bool {
        self.routes.lookup(name).is_some()
    }

    pub fn unsupported_proxies(&self) -> &[UnsupportedProxy] {
        &self.unsupported
    }

    pub fn select_group(&self, group: &str, member: &str) -> bool {
        self.try_select_group(group, member).is_ok()
    }

    /// Pure matching for callers that already have any sniffed host and DNS
    /// result. Returns the rule target name, before group expansion.
    pub fn resolve_route(
        &self,
        flow: &FlowMetadata,
        sniffed_host: Option<&str>,
        resolved_ip: Option<IpAddr>,
    ) -> io::Result<Option<&str>> {
        let catalog = self.pin_rule_providers()?;
        let restored = self.restore_fake_destination(flow)?;
        let resolved_ip = if restored.dns_host.is_some() {
            restored.destination.as_ip()
        } else if matches!(restored, std::borrow::Cow::Owned(_)) {
            None
        } else {
            resolved_ip
        };
        let flow = restored.as_ref();
        match self.mode() {
            RoutingMode::Direct => return Ok(Some("DIRECT")),
            RoutingMode::Global => return Ok(Some("GLOBAL")),
            RoutingMode::Rule => {}
        }
        let mut sniffed_flow;
        let flow = if let Some(host) = sniffed_host.filter(|host| !host.is_empty()) {
            sniffed_flow = flow.clone();
            sniffed_flow.destination = Destination::Domain(host.to_string());
            &sniffed_flow
        } else {
            flow
        };
        let mapped = self.hosts_flow(flow);
        let flow = mapped.as_ref();
        let resolved_ip = self.host_ip(flow).or(resolved_ip);
        for (index, rule) in self.rules.rules().iter().enumerate() {
            if self.rule_matches_pure(index, rule, &catalog, flow, resolved_ip)?
                && self
                    .routes
                    .lookup(rule.target())
                    .and_then(|route| self.capable_route(route, flow.network))
                    .is_some()
            {
                return Ok(Some(rule.target()));
            }
        }
        Ok(None)
    }

    fn available_route(&self, route: RouteId, flow: &FlowMetadata) -> Option<RouteId> {
        self.available_route_observed(route, flow, None)
    }

    fn available_route_observed(
        &self,
        route: RouteId,
        flow: &FlowMetadata,
        chain: Option<&mut Vec<RouteId>>,
    ) -> Option<RouteId> {
        // Automatic groups can try another capable member. An unavailable
        // manual UDP target remains an error in udp_route, never a later rule.
        let accept = |leaf| self.registry.decide(leaf, flow.network).kind != Kind::Unsupported;
        if let Some(chain) = chain {
            let (leaf, selected) = self.routes.resolve_data_path_with_key_traced(
                route,
                Some(&accept),
                automatic_groups::flow_key(flow),
            )?;
            *chain = selected;
            Some(leaf)
        } else {
            self.routes.resolve_data_path_with_key(
                route,
                Some(&accept),
                automatic_groups::flow_key(flow),
            )
        }
    }

    fn capable_route(&self, route: RouteId, network: Network) -> Option<RouteId> {
        // Pure rule inspection must preserve an unsupported UDP target; the
        // matched data path either finds a capable automatic member or fails.
        if network == Network::Udp {
            return self.routes.resolve_data_path(route, None);
        }
        self.routes.resolve_data_path(
            route,
            Some(&|leaf| self.registry.decide(leaf, network).kind != Kind::Unsupported),
        )
    }

    /// Select a TCP leaf. DNS is deferred until an eligible destination-IP
    /// rule actually needs it; earlier domain matches and no-resolve rules do
    /// not disclose remote proxy destinations to the local resolver.
    pub async fn tcp_route(&self, flow: &FlowMetadata) -> io::Result<RouteId> {
        self.tcp_decision(flow).await.map(|(route, _)| route)
    }

    async fn tcp_decision(&self, flow: &FlowMetadata) -> io::Result<(RouteId, Option<IpAddr>)> {
        let restored = self.restore_fake_destination(flow)?;
        self.tcp_decision_prepared(restored.as_ref()).await
    }

    // Client flows are restored before this call. Internal DNS connections
    // intentionally retain their literal upstream endpoint for rule matching.
    async fn tcp_decision_prepared(
        &self,
        flow: &FlowMetadata,
    ) -> io::Result<(RouteId, Option<IpAddr>)> {
        let catalog = self.pin_rule_providers()?;
        self.tcp_decision_catalog(flow, &catalog, providers::RuleResolveContext::Ordinary)
            .await
    }

    async fn tcp_decision_catalog(
        &self,
        flow: &FlowMetadata,
        catalog: &mihomo_rule_provider::Catalog,
        bootstrap: providers::RuleResolveContext<'_>,
    ) -> io::Result<(RouteId, Option<IpAddr>)> {
        self.tcp_decision_catalog_observed(flow, catalog, bootstrap, None)
            .await
    }

    async fn tcp_decision_catalog_observed(
        &self,
        flow: &FlowMetadata,
        catalog: &mihomo_rule_provider::Catalog,
        bootstrap: providers::RuleResolveContext<'_>,
        mut observation: Option<&mut connection::ConnectionObservation>,
    ) -> io::Result<(RouteId, Option<IpAddr>)> {
        let mapped = self.hosts_flow(flow);
        let flow = mapped.as_ref();
        if flow.network != Network::Tcp {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "TCP connector cannot handle UDP",
            ));
        }
        if let Some(observation) = observation.as_deref_mut() {
            observation.flow = Some(flow.clone());
        }
        let mut resolution = self.host_ip(flow).map(Ok);
        match self.mode() {
            RoutingMode::Direct => {
                if let Some(observation) = observation {
                    observation.chain.push(DIRECT_ROUTE);
                }
                return Ok((DIRECT_ROUTE, resolution.and_then(Result::ok)));
            }
            RoutingMode::Global => {
                let global = self.routes.lookup("GLOBAL").ok_or_else(|| {
                    io::Error::new(io::ErrorKind::Unsupported, "GLOBAL route is unavailable")
                })?;
                return self
                    .available_route_observed(
                        global,
                        flow,
                        observation.map(|observation| &mut observation.chain),
                    )
                    .map(|route| (route, resolution.and_then(Result::ok)))
                    .ok_or_else(|| {
                        io::Error::new(io::ErrorKind::Unsupported, "GLOBAL route is unavailable")
                    });
            }
            RoutingMode::Rule => {}
        }
        let identified = self
            .prepare_process_flow(flow, catalog.needs_process())
            .await;
        let flow = identified.as_ref();
        if let Some(observation) = observation.as_deref_mut() {
            observation.flow = Some(flow.clone());
        }
        for (index, route) in self.rule_routes.iter().enumerate() {
            if self
                .rule_matches_async(index, catalog, flow, *route, &mut resolution, bootstrap)
                .await?
            {
                if let Some(leaf) = self.available_route_observed(
                    *route,
                    flow,
                    observation
                        .as_deref_mut()
                        .map(|observation| &mut observation.chain),
                ) {
                    if let Some(observation) = observation {
                        observation.rule_index = Some(index);
                    }
                    return Ok((leaf, resolution.and_then(Result::ok)));
                }
            }
        }
        if let Some(observation) = observation {
            observation.chain.push(DIRECT_ROUTE);
        }
        Ok((DIRECT_ROUTE, resolution.and_then(Result::ok)))
    }

    /// Establish a DIRECT or proxy tunnel. Deadlines and cancellation belong
    /// to the owning connection task. Use [`is_reject_drop`] to distinguish a
    /// policy-requested silent close from an upstream connection failure.
    pub async fn connect_tcp(&self, flow: &FlowMetadata) -> io::Result<TunnelStream> {
        let restored = self.restore_fake_destination(flow)?;
        let flow = restored.as_ref();
        if flow.destination_port == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "destination port is zero",
            ));
        }
        let (route, resolved_ip) = self.tcp_decision_prepared(flow).await?;
        self.connect_tcp_leaf_observed(flow, route, resolved_ip)
            .await
    }

    /// Bound rule/DNS evaluation and tunnel setup together. Only timeouts
    /// after selection of an actual leaf contribute to health feedback.
    pub async fn connect_tcp_with_deadline(
        &self,
        flow: &FlowMetadata,
        deadline: tokio::time::Instant,
    ) -> io::Result<TunnelStream> {
        let mut selected = None;
        let operation = async {
            let restored = self.restore_fake_destination(flow)?;
            let flow = restored.as_ref();
            if flow.destination_port == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "destination port is zero",
                ));
            }
            let (route, resolved_ip) = self.tcp_decision_prepared(flow).await?;
            selected = Some(route);
            self.connect_tcp_leaf_observed(flow, route, resolved_ip)
                .await
        };
        match tokio::time::timeout_at(deadline, operation).await {
            Ok(result) => result,
            Err(_) => {
                if let Some(route) = selected {
                    self.report_outbound_failure(route, io::ErrorKind::TimedOut);
                }
                Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "TCP connection deadline exceeded",
                ))
            }
        }
    }

    async fn connect_tcp_leaf_observed(
        &self,
        flow: &FlowMetadata,
        route: RouteId,
        resolved_ip: Option<IpAddr>,
    ) -> io::Result<TunnelStream> {
        match self.connect_tcp_leaf(flow, route, resolved_ip).await {
            Ok(stream) => {
                let routes = Arc::clone(&self.routes);
                let notify = Arc::clone(&self.group_probe_notify);
                Ok(stream.with_error_callback(move |kind| {
                    if routes.report_outbound_failure(route, kind) {
                        notify.notify_one();
                    }
                }))
            }
            Err(error) => {
                if !error
                    .get_ref()
                    .is_some_and(|source| source.is::<PolicyRejection>())
                {
                    self.report_outbound_failure(route, error.kind());
                }
                Err(error)
            }
        }
    }

    async fn connect_tcp_leaf(
        &self,
        flow: &FlowMetadata,
        route: RouteId,
        resolved_ip: Option<IpAddr>,
    ) -> io::Result<TunnelStream> {
        if route == REJECT_ROUTE {
            return Err(rejected(false));
        }
        if route == REJECT_DROP_ROUTE {
            return Err(rejected(true));
        }
        let mapped = self.hosts_target(flow)?;
        let flow = mapped.as_ref();
        if route == DIRECT_ROUTE {
            return self.connect_direct(flow, resolved_ip).await;
        }
        let Some(adapter) = self.adapters.get(usize::from(route - FIRST_ADAPTER_ROUTE)) else {
            return Err(rejected(false));
        };
        // Go retains both host and IP for rule matching. TCP proxy codecs use
        // the recovered host, while DIRECT and all UDP plans retain the real IP.
        let proxy_flow = flow
            .dns_host
            .as_ref()
            .filter(|_| {
                !matches!(
                    adapter,
                    TcpAdapter::Direct | TcpAdapter::Reject | TcpAdapter::Unsupported(_)
                )
            })
            .map(|host| {
                let mut mapped = flow.clone();
                mapped.destination = Destination::Domain(host.clone());
                mapped
            });
        let flow = proxy_flow.as_ref().unwrap_or(flow);
        match adapter {
            TcpAdapter::Direct => self.connect_direct(flow, resolved_ip).await,
            TcpAdapter::Reject => Err(rejected(false)),
            TcpAdapter::Unsupported(reason) => {
                Err(io::Error::new(io::ErrorKind::Unsupported, *reason))
            }
            TcpAdapter::Shadowsocks(settings) => self.connect_ss_tcp(settings, flow).await,
            TcpAdapter::Vmess(settings) => self.connect_vmess_tcp(settings, flow).await,
            TcpAdapter::Vless(settings) => self.connect_vless_tcp(settings, flow).await,
            TcpAdapter::Trojan(settings) => self.connect_trojan_tcp(settings, flow).await,
            TcpAdapter::Socks5(settings) => {
                let socket = self.connect_proxy(settings).await?;
                let credentials = settings
                    .username
                    .as_deref()
                    .zip(settings.password.as_deref())
                    .map(|(user, pass)| (user.as_bytes(), pass.as_bytes()));
                socks5_connect(
                    socket,
                    &flow.destination,
                    flow.destination_port,
                    credentials,
                )
                .await
            }
            TcpAdapter::Http(settings) => {
                let socket = self.connect_proxy(settings).await?;
                let headers: Vec<_> = settings
                    .headers
                    .iter()
                    .map(|(name, value)| (name.as_str(), value.as_str()))
                    .collect();
                let credentials = settings
                    .username
                    .as_deref()
                    .zip(settings.password.as_deref());
                http_connect(
                    socket,
                    &flow.destination,
                    flow.destination_port,
                    &headers,
                    credentials,
                )
                .await
            }
        }
    }
}

async fn direct(
    resolver: &AddressResolver,
    flow: &FlowMetadata,
    resolved_ip: Option<IpAddr>,
) -> io::Result<TunnelStream> {
    let resolved_destination = resolved_ip.map(Destination::Ip);
    let destination = resolved_destination.as_ref().unwrap_or(&flow.destination);
    connect_destination(resolver, destination, flow.destination_port)
        .await
        .map(|socket| TunnelStream::new(socket, Vec::new()))
}

#[derive(Debug)]
struct PolicyRejection {
    drop: bool,
}

impl fmt::Display for PolicyRejection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("connection rejected by routing policy")
    }
}

impl std::error::Error for PolicyRejection {}

/// Whether routing explicitly requested a silent REJECT-DROP close.
/// An ordinary upstream ConnectionAborted error must still receive an inbound
/// protocol failure reply and is not recognized as a policy decision.
pub fn is_reject_drop(error: &io::Error) -> bool {
    error
        .get_ref()
        .and_then(|source| source.downcast_ref::<PolicyRejection>())
        .is_some_and(|policy| policy.drop)
}

fn rejected(drop: bool) -> io::Error {
    io::Error::new(
        if drop {
            io::ErrorKind::ConnectionAborted
        } else {
            io::ErrorKind::PermissionDenied
        },
        PolicyRejection { drop },
    )
}

fn compile_adapter(node: &ProxyNode) -> TcpAdapter {
    if node.kind == "trojan" {
        return trojan::compile_trojan(node);
    }
    if node.kind == "ss" {
        return ss::compile_ss(node);
    }
    if node.kind == "vmess" {
        return vmess::compile_vmess(node);
    }
    if node.kind == "vless" {
        return vless::compile_vless(node);
    }
    let unsupported = TcpAdapter::Unsupported;
    if node.tls && !matches!(node.kind.as_str(), "http" | "socks5") {
        return unsupported("TLS is not supported for this proxy protocol");
    }
    if node.extra.iter().any(|(key, value)| match key.as_str() {
        "udp" => match value.as_bool() {
            Some(false) => false,
            Some(true) => node.kind != "socks5",
            None => true,
        },
        "skip-cert-verify" if matches!(node.kind.as_str(), "http" | "socks5") => {
            value.as_bool().is_none()
        }
        "sni" if node.kind == "http" => value.as_str().is_none(),
        "certificate" | "private-key" | "fingerprint"
            if matches!(node.kind.as_str(), "http" | "socks5") =>
        {
            value.as_str().is_none()
        }
        _ => true,
    }) {
        return unsupported("proxy has unsupported options");
    }
    if node.tls {
        if ["certificate", "private-key"].iter().any(|key| {
            node.extra
                .get(*key)
                .and_then(|value| value.as_str())
                .is_some_and(|value| !value.is_empty())
        }) {
            return unsupported("proxy TLS client certificates are not yet supported");
        }
        if node
            .extra
            .get("fingerprint")
            .and_then(|value| value.as_str())
            .is_some_and(|value| !value.is_empty())
        {
            return unsupported("proxy TLS certificate fingerprint pinning is not yet supported");
        }
    }
    if matches!(node.kind.as_str(), "direct" | "reject")
        && (node
            .username
            .as_ref()
            .is_some_and(|value| !value.is_empty())
            || node
                .password
                .as_ref()
                .is_some_and(|value| !value.is_empty())
            || !node.headers.is_empty())
    {
        return unsupported("built-in proxy alias has unsupported credentials or headers");
    }
    match node.kind.as_str() {
        "direct" => return TcpAdapter::Direct,
        "reject" => return TcpAdapter::Reject,
        "http" | "socks5" => {}
        _ => return unsupported("proxy protocol is not yet supported"),
    }
    let Some(server) = node
        .server
        .as_deref()
        .filter(|host| valid_endpoint_host(host))
    else {
        return unsupported("proxy endpoint is invalid");
    };
    let Some(port) = node.port.filter(|port| *port != 0) else {
        return unsupported("proxy port is invalid");
    };
    let tls = if node.tls {
        let server_name = node
            .extra
            .get("sni")
            .and_then(|value| value.as_str())
            .filter(|value| !value.is_empty())
            .unwrap_or(server);
        if !valid_tls_server_name(server_name) {
            return unsupported("proxy TLS server name is invalid");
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
    match (node.username.as_deref(), node.password.as_deref()) {
        (None, None) => {}
        (Some(user), Some(pass)) if !user.is_empty() && !pass.is_empty() => {}
        _ => {
            return unsupported("proxy credentials must contain a non-empty username and password")
        }
    }
    if node.kind == "socks5" {
        if !node.headers.is_empty() {
            return unsupported("SOCKS5 proxy cannot use HTTP headers");
        }
        if node
            .username
            .as_ref()
            .is_some_and(|value| value.len() > 255)
            || node
                .password
                .as_ref()
                .is_some_and(|value| value.len() > 255)
        {
            return unsupported("SOCKS5 credentials exceed the protocol field limit");
        }
    } else {
        let headers: Vec<_> = node
            .headers
            .iter()
            .map(|(name, value)| (name.as_str(), value.as_str()))
            .collect();
        if headers.len() > 32
            || encode_connect_request(
                &Destination::Domain("validation.invalid".into()),
                443,
                &headers,
            )
            .is_none()
        {
            return unsupported("HTTP proxy headers are invalid or exceed limits");
        }
        for (index, (name, _)) in headers.iter().enumerate() {
            if headers[..index]
                .iter()
                .any(|(other, _)| name.eq_ignore_ascii_case(other))
            {
                return unsupported("HTTP proxy headers contain duplicate names");
            }
        }
        if let (Some(user), Some(pass)) = (node.username.as_deref(), node.password.as_deref()) {
            if basic_authorization(user, pass).is_none() {
                return unsupported("HTTP proxy credentials exceed the protocol field limit");
            }
        }
    }
    let settings = ProxySettings {
        server: server
            .parse::<IpAddr>()
            .map(Destination::Ip)
            .unwrap_or_else(|_| Destination::Domain(server.to_string())),
        port,
        username: node.username.clone(),
        password: node.password.clone(),
        headers: node
            .headers
            .iter()
            .map(|(name, value)| (name.clone(), value.clone()))
            .collect(),
        tls,
    };
    if node.kind == "http" {
        TcpAdapter::Http(settings)
    } else {
        TcpAdapter::Socks5(settings)
    }
}

#[cfg(test)]
mod dns_tests;

#[cfg(test)]
mod dns_fallback_tests;

#[cfg(test)]
mod geoip_tests;

#[cfg(test)]
mod tcp_tests;

#[cfg(test)]
mod ss_tests;

#[cfg(test)]
mod ss2022_tests;

#[cfg(test)]
mod vless_tests;
#[cfg(test)]
mod vmess_tests;

#[cfg(test)]
mod tls_tests;

#[cfg(test)]
mod udp_tests;

#[cfg(test)]
mod tests {
    use super::*;
    use mihomo_common::Network;
    use mihomo_config::{Dns, General, ProxyNode};
    use std::net::Ipv4Addr;

    /// Build a [`Config`] with the given rule strings and `(name, type)` proxy
    /// nodes. Non-built-in nodes get a synthetic server/port so validation
    /// passes; tests never reference real endpoints.
    fn config<'a, RI, PI>(rules: RI, proxies: PI) -> Config
    where
        RI: IntoIterator<Item = &'a str>,
        PI: IntoIterator<Item = (&'a str, &'a str)>,
    {
        Config {
            general: General::default(),
            dns: Dns::default(),
            proxies: proxies
                .into_iter()
                .map(|(name, kind)| {
                    let builtin = matches!(kind, "direct" | "reject");
                    ProxyNode {
                        name: name.to_string(),
                        kind: kind.to_string(),
                        server: if builtin {
                            None
                        } else {
                            Some("127.0.0.1".into())
                        },
                        port: if builtin { None } else { Some(1080) },
                        ..ProxyNode::default()
                    }
                })
                .collect(),
            rules: rules.into_iter().map(|rule| rule.to_string()).collect(),
            ..Config::default()
        }
    }

    fn tcp_domain(host: &str, port: u16) -> FlowMetadata {
        FlowMetadata::new(Network::Tcp, Destination::Domain(host.into()), port)
    }

    fn tcp_ip(ip: IpAddr, port: u16) -> FlowMetadata {
        FlowMetadata::new(Network::Tcp, Destination::Ip(ip), port)
    }

    #[test]
    fn from_config_compiles_rules_and_freezes_name_space() {
        let snapshot = RuntimeSnapshot::from_config(&config(
            ["DOMAIN,a.com,p1", "MATCH,DIRECT"],
            [("p1", "ss"), ("p2", "trojan")],
        ))
        .expect("valid config builds");
        assert_eq!(snapshot.rule_count(), 2);
        // DIRECT + REJECT + REJECT-DROP built-ins + p1 + p2.
        assert_eq!(snapshot.outbound_count(), 5);
        assert!(snapshot.known_outbound("DIRECT"));
        assert!(snapshot.known_outbound("REJECT"));
        assert!(snapshot.known_outbound("REJECT-DROP"));
        assert!(snapshot.known_outbound("p1"));
        assert!(snapshot.known_outbound("p2"));
        assert!(!snapshot.known_outbound("missing"));
    }

    #[test]
    fn builtin_only_name_space_when_no_proxies() {
        let snapshot = RuntimeSnapshot::from_config(&config(["MATCH,DIRECT"], [])).unwrap();
        assert_eq!(snapshot.outbound_count(), 3);
        assert!(snapshot.known_outbound("DIRECT"));
        assert!(snapshot.known_outbound("REJECT"));
        assert!(snapshot.known_outbound("REJECT-DROP"));
    }

    #[test]
    fn duplicate_proxy_name_is_rejected() {
        let err = RuntimeSnapshot::from_config(&config([], [("dup", "ss"), ("dup", "ss")]))
            .expect_err("duplicate names must fail");
        assert!(matches!(err, CoreError::DuplicateOutbound(name) if name == "dup"));
    }

    #[test]
    fn proxy_colliding_with_builtin_is_rejected() {
        let err = RuntimeSnapshot::from_config(&config([], [("DIRECT", "ss")]))
            .expect_err("colliding with a built-in must fail");
        assert!(matches!(err, CoreError::DuplicateOutbound(name) if name == "DIRECT"));
    }

    #[test]
    fn name_space_lookup_is_case_sensitive() {
        let snapshot = RuntimeSnapshot::from_config(&config([], [])).unwrap();
        assert!(snapshot.known_outbound("DIRECT"));
        assert!(!snapshot.known_outbound("direct"));
    }

    #[test]
    fn invalid_config_propagates() {
        let mut cfg = config([], []);
        cfg.dns.enhanced_mode = Some("unknown-mode".into());
        let err = RuntimeSnapshot::from_config(&cfg).expect_err("unknown DNS mode must fail");
        assert!(
            matches!(err, CoreError::Config(ConfigError::Validation { path, .. }) if path == "dns.enhanced-mode")
        );
    }

    #[test]
    fn invalid_rule_propagates() {
        let err = RuntimeSnapshot::from_config(&config(["BOGUS,x,Y"], []))
            .expect_err("unknown rule type must fail");
        assert!(matches!(err, CoreError::Rule(_)));
    }

    #[test]
    fn resolve_route_matches_domain_without_sniff() {
        let snapshot = RuntimeSnapshot::from_config(&config(
            ["DOMAIN,a.com,PROXY", "MATCH,DIRECT"],
            [("PROXY", "socks5")],
        ))
        .unwrap();
        assert_eq!(
            snapshot
                .resolve_route(&tcp_domain("a.com", 443), None, None)
                .unwrap(),
            Some("PROXY")
        );
        assert_eq!(
            snapshot
                .resolve_route(&tcp_domain("b.com", 443), None, None)
                .unwrap(),
            Some("DIRECT")
        );
    }

    #[test]
    fn sniffed_host_overrides_ip_destination() {
        let snapshot = RuntimeSnapshot::from_config(&config(
            ["DOMAIN,example.com,PROXY", "MATCH,DIRECT"],
            [("PROXY", "socks5")],
        ))
        .unwrap();
        let flow = tcp_ip(Ipv4Addr::new(1, 2, 3, 4).into(), 443);
        // Without a sniff the IP destination falls through to MATCH.
        assert_eq!(
            snapshot.resolve_route(&flow, None, None).unwrap(),
            Some("DIRECT")
        );
        // A sniffed domain overrides the IP and hits the DOMAIN rule.
        assert_eq!(
            snapshot
                .resolve_route(&flow, Some("example.com"), None)
                .unwrap(),
            Some("PROXY")
        );
    }

    #[test]
    fn empty_sniffed_host_is_ignored() {
        let snapshot = RuntimeSnapshot::from_config(&config(
            ["DOMAIN,a.com,PROXY", "MATCH,DIRECT"],
            [("PROXY", "socks5")],
        ))
        .unwrap();
        let flow = tcp_domain("a.com", 443);
        assert_eq!(
            snapshot.resolve_route(&flow, Some(""), None).unwrap(),
            Some("PROXY"),
            "empty sniff must not override the real destination"
        );
    }

    #[test]
    fn sniffed_flow_preserves_source_ip_for_src_rules() {
        let snapshot = RuntimeSnapshot::from_config(&config(
            ["SRC-IP-CIDR,192.168.0.0/16,LAN", "MATCH,WAN"],
            [("LAN", "direct"), ("WAN", "direct")],
        ))
        .unwrap();
        let flow = tcp_ip(Ipv4Addr::new(1, 2, 3, 4).into(), 443)
            .with_source_ip(Ipv4Addr::new(192, 168, 5, 5).into());
        assert_eq!(
            snapshot
                .resolve_route(&flow, Some("example.com"), None)
                .unwrap(),
            Some("LAN"),
            "source IP must survive the sniff override"
        );
    }

    #[test]
    fn ip_rule_uses_resolved_ip() {
        let snapshot = RuntimeSnapshot::from_config(&config(
            ["IP-CIDR,1.2.3.0/24,DIRECT", "MATCH,PROXY"],
            [("PROXY", "socks5")],
        ))
        .unwrap();
        let flow = tcp_domain("a.com", 443);
        assert_eq!(
            snapshot.resolve_route(&flow, None, None).unwrap(),
            Some("PROXY")
        );
        assert_eq!(
            snapshot
                .resolve_route(&flow, None, Some(Ipv4Addr::new(1, 2, 3, 9).into()))
                .unwrap(),
            Some("DIRECT")
        );
    }

    #[test]
    fn no_match_returns_none() {
        let snapshot =
            RuntimeSnapshot::from_config(&config(["DOMAIN,a.com,PROXY"], [("PROXY", "socks5")]))
                .unwrap();
        assert_eq!(
            snapshot
                .resolve_route(&tcp_domain("b.com", 443), None, None)
                .unwrap(),
            None
        );
    }
}

#[cfg(test)]
mod dns_advanced_tests;

#[cfg(test)]
#[path = "health_budget_tests.rs"]
mod health_budget_tests;

#[cfg(test)]
mod dot_runtime_tests;

#[cfg(test)]
mod trojan_tests;

#[cfg(test)]
mod fake_ip_rule_set_tests;
