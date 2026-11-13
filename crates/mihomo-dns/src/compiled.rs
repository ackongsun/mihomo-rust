//! Pure DNS compilation. Runtime bindings never accept a second raw config.
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;

use ipnet::Ipv4Net;
use mihomo_config::{Dns, EnhancedMode, FakeIpFilterMode, NameserverPolicy};
use mihomo_transport::dns_exchange::DnsEndpoint;

use crate::fallback::FallbackPlan;
use crate::filter::{DomainFilter, FakeFilterPlan};
use crate::policy::{PolicyPlan, PolicyRuleSets};
use crate::DnsRuntime;

/// Immutable syntax and match data, without catalogs, clients, caches, pools,
/// tasks, trust stores or persistence. A plan can bind multiple independent
/// runtimes; sharing a live Fake-IP pool always requires explicit resources.
pub struct CompiledDns {
    pub(super) config: Arc<Dns>,
    pub(super) mode: Option<EnhancedMode>,
    pub(super) fake_range: Option<Ipv4Net>,
    pub(super) bootstrap_forbidden_range: Option<Ipv4Net>,
    pub(super) filter: FakeFilterPlan,
    pub(super) policy: PolicyPlan,
    pub(super) proxy_policy: PolicyPlan,
    pub(super) fallback_filter: Option<FallbackPlan>,
    pub(super) main: Vec<DnsEndpoint>,
    pub(super) proxy: Vec<DnsEndpoint>,
    pub(super) direct: Vec<DnsEndpoint>,
    pub(super) fallback: Vec<DnsEndpoint>,
    pub(super) bootstrap: Vec<DnsEndpoint>,
    geosite_selectors: Vec<String>,
    requires_tls: bool,
}

impl CompiledDns {
    /// Compile definitions without reading resources or creating a runtime.
    /// Like the standalone runtime constructors, this also parses definitions
    /// needed to construct clients when passed a disabled DNS configuration.
    /// Owners that disable DNS should keep it inert and omit compilation.
    pub fn compile(config: &Dns) -> io::Result<Self> {
        config.validate().map_err(|_| invalid_options())?;
        // Disabled standalone construction still builds these clients. Apply
        // their existing capacity contract before retaining any parsed data;
        // DnsRuntime::validate deliberately keeps disabled metadata inert.
        if config.nameserver.is_empty()
            || [
                &config.nameserver,
                &config.proxy_server_nameserver,
                &config.direct_nameserver,
            ]
            .iter()
            .any(|role| role.len() > 8)
        {
            return Err(invalid_options());
        }
        let mode = config
            .resolved_enhanced_mode()
            .map_err(|_| invalid_options())?;
        let fake = config.enable && matches!(mode, Some(EnhancedMode::FakeIp));
        let filter = if fake {
            FakeFilterPlan::compile(
                &config.fake_ip_filter,
                matches!(
                    config
                        .resolved_filter_mode()
                        .map_err(|_| invalid_options())?,
                    FakeIpFilterMode::Whitelist
                ),
            )?
        } else {
            if config.enable {
                DomainFilter::validate_fake(&config.fake_ip_filter)?;
            }
            FakeFilterPlan::compile(&[], false)?
        };
        let empty_policy = NameserverPolicy::default();
        let policy = PolicyPlan::compile(if config.enable {
            &config.nameserver_policy
        } else {
            &empty_policy
        })?;
        let proxy_policy = PolicyPlan::compile(if config.enable {
            &config.proxy_server_nameserver_policy
        } else {
            &empty_policy
        })?;
        let endpoints = |list: &[String]| {
            list.iter()
                .map(|text| DnsEndpoint::parse(text))
                .collect::<io::Result<Vec<_>>>()
        };
        let plan = Self {
            mode,
            fake_range: fake
                .then(|| config.fake_ip_network().map_err(|_| invalid_options()))
                .transpose()?,
            bootstrap_forbidden_range: (!config.default_nameserver.is_empty()
                && matches!(mode, Some(EnhancedMode::FakeIp)))
            .then(|| config.fake_ip_network().map_err(|_| invalid_options()))
            .transpose()?,
            filter,
            policy,
            proxy_policy,
            fallback_filter: (config.enable && !config.fallback.is_empty())
                .then(|| FallbackPlan::compile(&config.fallback_filter))
                .transpose()?,
            main: endpoints(&config.nameserver)?,
            proxy: endpoints(&config.proxy_server_nameserver)?,
            direct: endpoints(&config.direct_nameserver)?,
            fallback: if config.enable {
                endpoints(&config.fallback)?
            } else {
                Vec::new()
            },
            bootstrap: endpoints(&config.default_nameserver)?,
            geosite_selectors: config.geosite_selectors().map_err(|_| invalid_options())?,
            requires_tls: DnsRuntime::requires_tls(config),
            config: Arc::new(config.clone()),
        };
        if config.enable {
            if let Some(listen) = config.listen_address().map_err(|_| invalid_options())? {
                for endpoint in plan
                    .main
                    .iter()
                    .chain(&plan.proxy)
                    .chain(&plan.direct)
                    .chain(&plan.fallback)
                    .chain(&plan.bootstrap)
                    .chain(plan.policy.endpoints())
                    .chain(plan.proxy_policy.endpoints())
                {
                    validate_listener(endpoint, listen)?;
                }
            }
        }
        Ok(plan)
    }

    /// The exact definitions owned by this plan. Mutating the original input
    /// after compilation cannot change future resource bindings.
    pub fn config(&self) -> &Dns {
        &self.config
    }

    pub fn requires_tls(&self) -> bool {
        self.requires_tls
    }

    pub fn enhanced_mode(&self) -> Option<EnhancedMode> {
        self.mode
    }

    /// The active synthetic allocation range; absent for inactive metadata.
    pub fn fake_ip_range(&self) -> Option<Ipv4Net> {
        self.fake_range
    }

    pub fn geosite_selectors(&self) -> &[String] {
        &self.geosite_selectors
    }

    /// Validate provider definitions without pinning serving content or
    /// retaining the backend. Binding repeats validation for its own backend.
    pub fn validate_rule_sets(&self, backend: &dyn PolicyRuleSets) -> io::Result<()> {
        self.policy.validate_rule_sets(Some(backend))?;
        self.proxy_policy.validate_rule_sets(Some(backend))?;
        self.filter.validate_rule_sets(Some(backend))
    }
}

pub(super) fn validate_listener(endpoint: &DnsEndpoint, listen: SocketAddr) -> io::Result<()> {
    if let Some(address) = endpoint.literal_address() {
        if address.port() == listen.port()
            && (address.ip().to_canonical() == listen.ip().to_canonical()
                || listen.ip().is_unspecified()
                    && (address.ip().is_loopback() || address.ip().is_unspecified()))
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "DNS upstream refers to its own listener",
            ));
        }
    }
    Ok(())
}

fn invalid_options() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidInput,
        "invalid or unsupported DNS options",
    )
}
