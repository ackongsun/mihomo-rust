//! Rule-provider identity, flow-pinned matching and the single update owner.
use std::collections::BTreeMap;
use std::io;
use std::net::IpAddr;
use std::path::Path;
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, SystemTime};

use mihomo_common::{Destination, FlowMetadata, Network};
use mihomo_config::{
    Config, RuleProviderBehavior, RuleProviderConfig, RuleProviderFormat, RuleProviderType,
};
use mihomo_outbound::{RouteId, TunnelStream, DIRECT_ROUTE};
use mihomo_rule_provider::{
    Behavior, Catalog, Format, Limits, ProviderData, RegistryLimits, RegistryReader, RegistryWriter,
};
use mihomo_rules::{Rule, RuleSet};
use tokio::sync::{mpsc, oneshot};

use crate::{CoreError, RuntimeSnapshot, TcpAdapter};

pub struct RuleProviderInfo {
    pub name: String,
    pub behavior: &'static str,
    pub format: &'static str,
    pub vehicle_type: &'static str,
    pub rule_count: usize,
    pub updated_at: Option<SystemTime>,
}

pub struct RuleProviderUpdateRequest {
    pub index: usize,
    pub requested_at: tokio::time::Instant,
    pub response: oneshot::Sender<io::Result<()>>,
}

#[derive(Clone, Copy)]
pub(super) enum RuleResolveContext<'a> {
    Ordinary,
    ResourceBootstrap,
    DnsBootstrap(&'a mihomo_transport::dns_exchange::DnsBootstrap<'a>),
}

pub(super) struct RuleProviders {
    pub(super) reader: RegistryReader,
    writer: Mutex<Option<RegistryWriter>>,
    pub(super) plans: Vec<(String, RuleProviderConfig)>,
    bindings: Vec<Option<usize>>,
    updates: OnceLock<mpsc::Sender<RuleProviderUpdateRequest>>,
}

pub fn provider_behavior(value: RuleProviderBehavior) -> Behavior {
    match value {
        RuleProviderBehavior::Domain => Behavior::Domain,
        RuleProviderBehavior::IpCidr => Behavior::IpCidr,
        RuleProviderBehavior::Classical => Behavior::Classical,
    }
}

pub fn provider_format(value: RuleProviderFormat) -> Format {
    match value {
        RuleProviderFormat::Yaml => Format::Yaml,
        RuleProviderFormat::Text => Format::Text,
        RuleProviderFormat::Mrs => Format::Mrs,
    }
}

pub fn rule_provider_error(error: mihomo_rule_provider::Error) -> io::Error {
    let kind = match error {
        mihomo_rule_provider::Error::Limit(_) => io::ErrorKind::OutOfMemory,
        _ => io::ErrorKind::InvalidData,
    };
    io::Error::new(kind, error)
}

pub(super) fn not_ready() -> io::Error {
    io::Error::new(io::ErrorKind::NotConnected, "rule providers are not ready")
}

impl RuleProviders {
    pub(super) fn inline_needs_geoip(&self) -> bool {
        let catalog = self.reader.pin();
        self.plans.iter().enumerate().any(|(index, (_, plan))| {
            plan.kind == RuleProviderType::Inline
                && catalog
                    .version(index)
                    .is_some_and(|version| version.data().needs_geoip())
        })
    }

    pub(super) fn compile(config: &Config, rules: &RuleSet) -> Result<Self, CoreError> {
        let plans = config
            .rule_providers
            .iter()
            .map(|(name, plan)| (name.clone(), plan.clone()))
            .collect::<Vec<_>>();
        let names = plans
            .iter()
            .enumerate()
            .map(|(index, (name, _))| (name.as_str(), index))
            .collect::<BTreeMap<_, _>>();
        let bindings = rules
            .rules()
            .iter()
            .map(|rule| match rule {
                Rule::RuleSet { provider, .. } => names
                    .get(provider.as_str())
                    .copied()
                    .map(Some)
                    .ok_or(CoreError::UnknownRuleProvider),
                _ => Ok(None),
            })
            .collect::<Result<_, _>>()?;
        let (mut writer, reader) = RegistryWriter::new(plans.len(), RegistryLimits::default())?;
        for (index, (_, plan)) in plans.iter().enumerate() {
            if plan.kind == RuleProviderType::Inline || !plan.payload.is_empty() {
                let data = mihomo_rule_provider::compile_inline(
                    provider_behavior(plan.behavior),
                    &plan.payload,
                    &Limits::default(),
                )?;
                let updated = if plan.kind == RuleProviderType::Inline {
                    SystemTime::now()
                } else {
                    SystemTime::UNIX_EPOCH
                        .checked_sub(Duration::from_secs(62_135_596_800))
                        .unwrap_or(SystemTime::UNIX_EPOCH)
                };
                writer.prepare_update(index, data, updated)?.commit();
            }
        }
        if plans
            .iter()
            .all(|(_, plan)| plan.kind == RuleProviderType::Inline)
        {
            writer.mark_ready()?;
        }
        Ok(Self {
            reader,
            writer: Mutex::new(Some(writer)),
            plans,
            bindings,
            updates: OnceLock::new(),
        })
    }
}

impl RuntimeSnapshot {
    pub fn rule_provider_plans(&self) -> &[(String, RuleProviderConfig)] {
        &self.providers.plans
    }
    pub fn rule_provider_reader(&self) -> RegistryReader {
        self.providers.reader.clone()
    }

    /// Transfer the sole publisher to the resource lifecycle owner once.
    pub fn take_rule_provider_writer(&self) -> io::Result<RegistryWriter> {
        self.providers
            .writer
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take()
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::AlreadyExists,
                    "rule-provider owner is already installed",
                )
            })
    }

    pub fn install_rule_provider_updates(
        &self,
        sender: mpsc::Sender<RuleProviderUpdateRequest>,
    ) -> io::Result<()> {
        self.providers.updates.set(sender).map_err(|_| {
            io::Error::new(
                io::ErrorKind::AlreadyExists,
                "rule-provider control is already installed",
            )
        })
    }

    pub fn rule_provider_infos(&self) -> Vec<RuleProviderInfo> {
        let catalog = self.providers.reader.pin();
        self.providers
            .plans
            .iter()
            .enumerate()
            .map(|(index, (name, plan))| {
                let version = catalog.version(index);
                RuleProviderInfo {
                    name: name.clone(),
                    behavior: match plan.behavior {
                        RuleProviderBehavior::Domain => "Domain",
                        RuleProviderBehavior::IpCidr => "IPCIDR",
                        RuleProviderBehavior::Classical => "Classical",
                    },
                    format: if plan.kind == RuleProviderType::Inline {
                        ""
                    } else {
                        match plan.format {
                            RuleProviderFormat::Yaml => "YamlRule",
                            RuleProviderFormat::Text => "TextRule",
                            RuleProviderFormat::Mrs => "MrsRule",
                        }
                    },
                    vehicle_type: match plan.kind {
                        RuleProviderType::File => "File",
                        RuleProviderType::Http => "HTTP",
                        RuleProviderType::Inline => "Inline",
                    },
                    rule_count: version.map_or(0, |version| version.data().rule_count()),
                    updated_at: version.map(|version| version.updated_at()),
                }
            })
            .collect()
    }

    pub async fn update_rule_provider(&self, name: &str) -> io::Result<()> {
        let index = self
            .providers
            .plans
            .iter()
            .position(|(candidate, _)| candidate == name)
            .ok_or_else(|| {
                io::Error::new(io::ErrorKind::NotFound, "rule provider does not exist")
            })?;
        let sender = self.providers.updates.get().ok_or_else(not_ready)?;
        let (response, received) = oneshot::channel();
        sender
            .try_send(RuleProviderUpdateRequest {
                index,
                requested_at: tokio::time::Instant::now(),
                response,
            })
            .map_err(|error| match error {
                mpsc::error::TrySendError::Full(_) => io::Error::new(
                    io::ErrorKind::WouldBlock,
                    "rule-provider update queue is full",
                ),
                mpsc::error::TrySendError::Closed(_) => not_ready(),
            })?;
        tokio::time::timeout(Duration::from_secs(30), received)
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "rule-provider update timed out"))?
            .map_err(|_| not_ready())?
    }

    pub fn preflight_rule_provider(&self, data: &ProviderData, directory: &Path) -> io::Result<()> {
        if data.needs_geoip() {
            self.ensure_geoip(directory)?;
        }
        Ok(())
    }

    pub(super) fn pin_rule_providers(&self) -> io::Result<std::sync::Arc<Catalog>> {
        self.providers.reader.pin_serving().map_err(|_| not_ready())
    }

    pub(super) fn provider_data<'a>(
        &self,
        rule_index: usize,
        catalog: &'a Catalog,
        bootstrap: bool,
    ) -> io::Result<Option<&'a ProviderData>> {
        let index =
            self.providers.bindings[rule_index].expect("provider rule has a compiled binding");
        match catalog.version(index) {
            Some(version) => Ok(Some(version.data())),
            None if bootstrap => Ok(None),
            None => Err(not_ready()),
        }
    }

    pub(super) fn rule_matches_pure(
        &self,
        index: usize,
        rule: &Rule,
        catalog: &Catalog,
        flow: &FlowMetadata,
        resolved: Option<IpAddr>,
    ) -> io::Result<bool> {
        if let Rule::RuleSet { source, .. } = rule {
            let data = self
                .provider_data(index, catalog, false)?
                .ok_or_else(not_ready)?;
            let swapped = source.then(|| source_flow(flow, resolved));
            let flow = swapped.as_ref().unwrap_or(flow);
            return data.matches_with_geoip(
                flow,
                if *source { None } else { resolved },
                |ip, country| self.geoip_matches(ip, country),
            );
        }
        rule.matches_with_geoip(flow, resolved, |ip, country| {
            self.geoip_matches(ip, country)
        })
    }

    /// Classical children retain their evaluation order. Their aggregate
    /// needs_resolution flag must never disclose a host before an earlier match.
    pub(super) async fn rule_matches_async(
        &self,
        index: usize,
        catalog: &Catalog,
        flow: &FlowMetadata,
        route: RouteId,
        resolution: &mut Option<io::Result<IpAddr>>,
        bootstrap: RuleResolveContext<'_>,
    ) -> io::Result<bool> {
        let rule = &self.rules.rules()[index];
        if let Rule::RuleSet {
            source, no_resolve, ..
        } = rule
        {
            let Some(data) = self.provider_data(
                index,
                catalog,
                matches!(bootstrap, RuleResolveContext::ResourceBootstrap),
            )?
            else {
                return Ok(false);
            };
            let known = resolution
                .as_ref()
                .and_then(|result| result.as_ref().ok())
                .copied();
            let swapped = source.then(|| source_flow(flow, known));
            let flow = swapped.as_ref().unwrap_or(flow);
            let mut source_resolution = None;
            let resolution = if *source {
                &mut source_resolution
            } else {
                resolution
            };
            if let Some(children) = data.classical_rules() {
                for child in children {
                    if self
                        .match_child(child, flow, route, resolution, !no_resolve, bootstrap)
                        .await?
                    {
                        return Ok(true);
                    }
                }
                return Ok(false);
            }
            if data.needs_resolution()
                && !no_resolve
                && !self
                    .resolve_rule_ip(flow, route, resolution, bootstrap)
                    .await?
            {
                return Ok(false);
            }
            let resolved = resolution
                .as_ref()
                .and_then(|result| result.as_ref().ok())
                .copied();
            return data.matches_with_geoip(flow, resolved, |ip, country| {
                self.geoip_matches(ip, country)
            });
        }
        self.match_child(rule, flow, route, resolution, true, bootstrap)
            .await
    }

    async fn match_child(
        &self,
        rule: &Rule,
        flow: &FlowMetadata,
        route: RouteId,
        resolution: &mut Option<io::Result<IpAddr>>,
        resolve: bool,
        bootstrap: RuleResolveContext<'_>,
    ) -> io::Result<bool> {
        if resolve
            && rule.needs_resolution()
            && !self
                .resolve_rule_ip(flow, route, resolution, bootstrap)
                .await?
        {
            return Ok(false);
        }
        let resolved = resolution
            .as_ref()
            .and_then(|result| result.as_ref().ok())
            .copied();
        rule.matches_with_geoip(flow, resolved, |ip, country| {
            self.geoip_matches(ip, country)
        })
    }

    async fn resolve_rule_ip(
        &self,
        flow: &FlowMetadata,
        route: RouteId,
        resolution: &mut Option<io::Result<IpAddr>>,
        bootstrap: RuleResolveContext<'_>,
    ) -> io::Result<bool> {
        if resolution.is_none() {
            if let Destination::Domain(host) = &flow.destination {
                if flow.network == Network::Tcp && self.capable_route(route, Network::Tcp).is_none()
                {
                    return Ok(false);
                }
                *resolution = Some(match bootstrap {
                    RuleResolveContext::Ordinary => {
                        crate::udp::lookup_first(self.resolver()?, host).await
                    }
                    RuleResolveContext::ResourceBootstrap => {
                        crate::udp::lookup_first(self.proxy_resolver()?, host).await
                    }
                    RuleResolveContext::DnsBootstrap(lookup) => lookup.lookup(host).await,
                });
            }
        }
        Ok(true)
    }

    /// Startup-only resource routing sees explicit seeds, skips missing sets
    /// privately, and uses the independent proxy bootstrap resolver. Ordinary
    /// flows always require a ready catalog and retain normal DNS role semantics.
    pub async fn connect_initial_rule_provider(
        &self,
        flow: &FlowMetadata,
        proxy: Option<&str>,
    ) -> io::Result<TunnelStream> {
        if flow.network != Network::Tcp || flow.destination_port == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid provider TCP destination",
            ));
        }
        let catalog = self.providers.reader.pin();
        let (route, mut resolved) = match proxy.filter(|name| !name.is_empty()) {
            Some(name) => {
                let route = self
                    .routes
                    .lookup(name)
                    .and_then(|route| self.available_route(route, flow))
                    .ok_or_else(|| {
                        io::Error::new(
                            io::ErrorKind::Unsupported,
                            "provider download proxy is unavailable",
                        )
                    })?;
                (route, None)
            }
            None => {
                self.tcp_decision_catalog(flow, &catalog, RuleResolveContext::ResourceBootstrap)
                    .await?
            }
        };
        let direct = route == DIRECT_ROUTE
            || route
                .checked_sub(mihomo_outbound::FIRST_ADAPTER_ROUTE)
                .and_then(|index| self.adapters.get(usize::from(index)))
                .is_some_and(|adapter| matches!(adapter, TcpAdapter::Direct));
        if direct {
            if resolved.is_none() {
                if let Destination::Domain(host) = &flow.destination {
                    resolved = Some(crate::udp::lookup_first(self.proxy_resolver()?, host).await?);
                }
            }
            return crate::direct(self.proxy_resolver()?, flow, resolved).await;
        }
        self.connect_tcp_leaf_observed(flow, route, resolved).await
    }
}

fn source_flow(flow: &FlowMetadata, resolved: Option<IpAddr>) -> FlowMetadata {
    let mut swapped = flow.clone();
    swapped.source_ip = flow.destination.as_ip().or(resolved);
    swapped.source_port = Some(flow.destination_port);
    swapped.destination_port = flow.source_port.unwrap_or(0);
    swapped.dns_host = flow.routing_host().map(str::to_owned);
    swapped.destination = flow
        .source_ip
        .map(Destination::Ip)
        .unwrap_or_else(|| Destination::Domain(flow.routing_host().unwrap_or("").to_owned()));
    swapped
}
