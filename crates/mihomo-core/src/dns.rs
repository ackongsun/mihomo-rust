use std::borrow::Cow;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::path::Path;
use std::sync::Arc;

use crate::RuntimeSnapshot;
use mihomo_common::{Destination, FlowMetadata};
use mihomo_config::EnhancedMode;
use mihomo_dns::DnsRuntime;
use mihomo_transport::AddressResolver;

impl RuntimeSnapshot {
    pub fn initialize_dns(&self, directory: &Path) -> io::Result<()> {
        self.initialize_dns_impl(directory, None, None)
    }

    /// Install rule-driven upstream routing without retaining this snapshot.
    pub fn initialize_dns_with_router(self: &Arc<Self>, directory: &Path) -> io::Result<()> {
        let dialer = Arc::new(crate::dns_routing::RuleDnsDialer(Arc::downgrade(self)));
        self.initialize_dns_impl(directory, Some(dialer), None)
    }

    /// Prepare an unpublished generation using the live Fake-IP allocation
    /// domain. Sharing the pool also includes allocations made after this
    /// call; copying a saved or in-memory snapshot would race those updates.
    /// Incompatible mode/range changes need a separate migration transaction.
    /// The previous owner must be current, and the caller must serialize this
    /// preparation with generation publication.
    pub fn initialize_dns_with_router_from(
        self: &Arc<Self>,
        previous: &Self,
        directory: &Path,
    ) -> io::Result<()> {
        if !self.resource_epoch().is_unpublished()
            || !Arc::ptr_eq(self.connections(), previous.connections())
            || !self
                .resource_epoch()
                .shares_fence(previous.resource_epoch())
            || !previous.resource_epoch().is_current()?
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "DNS inheritance requires an unpublished related generation",
            ));
        }
        let inherited = previous
            .dns_runtime()?
            .and_then(|runtime| runtime.pool())
            .cloned();
        if let Some(pool) = &inherited {
            let compatible = self.dns_config.as_ref().is_some_and(|(config, _)| {
                matches!(
                    config.resolved_enhanced_mode(),
                    Ok(Some(EnhancedMode::FakeIp))
                ) && config
                    .fake_ip_network()
                    .is_ok_and(|range| range == pool.range())
            });
            if !compatible {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "incompatible live Fake-IP pool for DNS runtime",
                ));
            }
            if let Some(Ok(runtime)) = self.dns.get() {
                if !runtime
                    .pool()
                    .is_some_and(|current| Arc::ptr_eq(current, pool))
                {
                    return Err(io::Error::new(
                        io::ErrorKind::AlreadyExists,
                        "DNS runtime was initialized without the inherited Fake-IP pool",
                    ));
                }
            }
        }
        let dialer = Arc::new(crate::dns_routing::RuleDnsDialer(Arc::downgrade(self)));
        self.initialize_dns_impl(directory, Some(dialer), inherited.clone())?;
        // A different initializer may have won OnceLock after the precheck.
        // Never acknowledge inheritance unless the installed pool is shared.
        if let Some(pool) = inherited {
            if !self
                .dns_runtime()?
                .and_then(|runtime| runtime.pool())
                .is_some_and(|current| Arc::ptr_eq(current, &pool))
            {
                return Err(io::Error::new(
                    io::ErrorKind::AlreadyExists,
                    "DNS runtime was initialized without the inherited Fake-IP pool",
                ));
            }
        }
        Ok(())
    }

    fn initialize_dns_impl(
        &self,
        directory: &Path,
        dialer: Option<Arc<dyn mihomo_transport::dns_exchange::DnsDialer>>,
        inherited_fake_ip_pool: Option<Arc<mihomo_dns::FakeIpPool>>,
    ) -> io::Result<()> {
        let Some((config, profile)) = &self.dns_config else {
            return Ok(());
        };
        self.initialize_geosite(directory)?;
        self.dns
            .get_or_init(|| {
                let geoip = if config.fallback_needs_geoip() {
                    self.initialize_geoip(directory)?;
                    Some(
                        self.geoip
                            .get()
                            .ok_or_else(|| {
                                io::Error::new(
                                    io::ErrorKind::NotConnected,
                                    "GEOIP database is not initialized",
                                )
                            })?
                            .as_ref()
                            .map_err(copy_error)?
                            .clone(),
                    )
                } else {
                    None
                };
                let rule_sets = Arc::new(crate::dns_policy::DnsRuleSetBackend::new(
                    self.rule_provider_plans(),
                    self.rule_provider_reader(),
                ));
                DnsRuntime::from_config_with_resources(
                    config,
                    profile,
                    directory,
                    mihomo_dns::DnsRuntimeResources {
                        geoip,
                        geosite: self.geosite.get().cloned(),
                        dialer,
                        rule_sets: Some(rule_sets),
                        tls: if DnsRuntime::requires_tls(config) {
                            Some(Arc::new(self.tls_client()?.clone()))
                        } else {
                            None
                        },
                        inherited_fake_ip_pool,
                        resource_epoch: Some(self.resource_epoch().clone()),
                        defer_persistence: !self.resource_epoch().is_current()?,
                    },
                )
            })
            .as_ref()
            .map(|_| ())
            .map_err(copy_error)
    }
    pub fn dns_runtime(&self) -> io::Result<Option<&Arc<DnsRuntime>>> {
        if self.dns_config.is_none() {
            return Ok(None);
        }
        self.dns
            .get()
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::NotConnected,
                    "DNS runtime is not initialized",
                )
            })?
            .as_ref()
            .map(Some)
            .map_err(copy_error)
    }
    pub(super) fn proxy_resolver(&self) -> io::Result<&AddressResolver> {
        match self.dns_runtime()? {
            Some(runtime) => Ok(runtime.proxy_resolver()),
            None => self.resolver(),
        }
    }
    pub(super) async fn connect_direct(
        &self,
        flow: &FlowMetadata,
        resolved: Option<IpAddr>,
    ) -> io::Result<mihomo_outbound::TunnelStream> {
        let pinned = if flow.destination.as_domain().is_some() && self.direct_overrides_main()? {
            None
        } else {
            resolved
        };
        crate::direct(self.direct_resolver()?, flow, pinned).await
    }
    pub(super) fn direct_overrides_main(&self) -> io::Result<bool> {
        Ok(self
            .dns_runtime()?
            .is_some_and(|runtime| runtime.direct_overrides_main()))
    }
    pub(super) fn direct_resolver(&self) -> io::Result<&AddressResolver> {
        match self.dns_runtime()? {
            Some(runtime) => Ok(runtime.direct_resolver()),
            None => self.resolver(),
        }
    }
    pub(super) fn restore_fake_destination<'a>(
        &self,
        flow: &'a FlowMetadata,
    ) -> io::Result<Cow<'a, FlowMetadata>> {
        if flow.dns_host.is_some() {
            return Ok(Cow::Borrowed(flow));
        }
        let Some(ip) = destination_ip(&flow.destination) else {
            return Ok(Cow::Borrowed(flow));
        };
        let redir_host = self.dns_config.as_ref().is_some_and(|(config, _)| {
            matches!(
                config.resolved_enhanced_mode(),
                Ok(Some(EnhancedMode::RedirHost))
            )
        });
        if redir_host {
            let runtime = self.dns_runtime()?.ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::NotConnected,
                    "DNS runtime is not initialized",
                )
            })?;
            if let Some(host) = runtime.mapped_host(ip) {
                let mut restored = flow.clone();
                restored.destination = Destination::Ip(ip.to_canonical());
                restored.dns_host = Some(host);
                return Ok(Cow::Owned(restored));
            }
            return Ok(Cow::Borrowed(flow));
        }
        let fake = self.dns_config.as_ref().is_some_and(|(config, _)| {
            matches!(
                config.resolved_enhanced_mode(),
                Ok(Some(EnhancedMode::FakeIp))
            )
        });
        if !fake {
            return Ok(Cow::Borrowed(flow));
        }
        let runtime = self.dns_runtime()?.ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::NotConnected,
                "DNS runtime is not initialized",
            )
        })?;
        let Some(pool) = runtime.pool() else {
            return Ok(Cow::Borrowed(flow));
        };
        if !pool.contains_range(ip) {
            return Ok(Cow::Borrowed(flow));
        }
        let host = pool.reverse(ip).ok_or_else(|| {
            io::Error::new(io::ErrorKind::NotFound, "unknown fake-IP destination")
        })?;
        let mut restored = flow.clone();
        restored.destination = Destination::Domain(host.to_string());
        Ok(Cow::Owned(restored))
    }
    /// Explicit probes retain their URL target. Only synthetic Fake-IP targets
    /// need restoration; redir-host hints belong to ordinary client routing.
    pub(super) fn restore_probe_destination<'a>(
        &self,
        flow: &'a FlowMetadata,
    ) -> io::Result<Cow<'a, FlowMetadata>> {
        if self.dns_config.as_ref().is_some_and(|(config, _)| {
            matches!(
                config.resolved_enhanced_mode(),
                Ok(Some(EnhancedMode::FakeIp))
            )
        }) {
            self.restore_fake_destination(flow)
        } else {
            Ok(Cow::Borrowed(flow))
        }
    }

    /// The client-facing response alias is recorded only after an authorized
    /// upstream send. This never authorizes an upstream peer by itself.
    pub fn fake_reply_target(&self, flow: &FlowMetadata) -> io::Result<Option<SocketAddr>> {
        let Some(ip) = destination_ip(&flow.destination) else {
            return Ok(None);
        };
        Ok(self
            .dns_runtime()?
            .and_then(|runtime| runtime.pool())
            .filter(|pool| pool.contains_range(ip))
            .map(|_| SocketAddr::new(ip.to_canonical(), flow.destination_port)))
    }
}
fn copy_error(error: &io::Error) -> io::Error {
    io::Error::new(error.kind(), error.to_string())
}

// SOCKS domain-form addresses may still contain IP literals. Apply the same
// Fake-IP guard and reply alias to these as to ATYP_IPV4/ATYP_IPV6 addresses.
fn destination_ip(destination: &Destination) -> Option<IpAddr> {
    match destination {
        Destination::Ip(ip) => Some(*ip),
        Destination::Domain(host) => host.trim_end_matches('.').parse().ok(),
    }
}

#[cfg(test)]
#[path = "dns_handoff_tests.rs"]
mod handoff_tests;
