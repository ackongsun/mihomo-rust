use std::io;
use std::net::IpAddr;
use std::sync::Arc;

use ipnet::IpNet;
use mihomo_config::{ConfigError, DnsFallbackFilter as Options};
use mihomo_geodata::{geosite::GeoSiteCatalog, CountryMatcher};
use mihomo_transport::dns_exchange::DnsFallbackFilter as Filter;

use crate::diagnostics::{self, CompileReason};
use crate::filter::{go_lower, DomainFilter};

pub(super) struct FallbackFilter {
    domains: DomainFilter,
    geoip: GeoIpFilter,
    cidrs: Arc<[IpNet]>,
    geosite: Option<Arc<GeoSiteCatalog>>,
    selectors: Arc<[String]>,
}

enum GeoIpFilter {
    Disabled,
    Lan,
    Country {
        code: String,
        matcher: Arc<CountryMatcher>,
    },
}

impl FallbackFilter {
    #[cfg(test)]
    pub(super) fn new(options: &Options, geoip: Option<Arc<CountryMatcher>>) -> io::Result<Self> {
        Self::new_with_geosite(options, geoip, None)
    }

    #[cfg(test)]
    pub(super) fn new_with_geosite(
        options: &Options,
        geoip: Option<Arc<CountryMatcher>>,
        geosite: Option<Arc<GeoSiteCatalog>>,
    ) -> io::Result<Self> {
        FallbackPlan::compile(options)?.bind(geoip, geosite)
    }
}

/// Fallback syntax and immutable match data without runtime resource owners.
pub(super) struct FallbackPlan {
    domains: DomainFilter,
    geoip_code: Option<String>,
    cidrs: Arc<[IpNet]>,
    selectors: Arc<[String]>,
}

impl FallbackPlan {
    pub(super) fn compile(options: &Options) -> io::Result<Self> {
        options.validate().map_err(|error| {
            let kind = if matches!(error, ConfigError::Unsupported(_)) {
                io::ErrorKind::Unsupported
            } else {
                io::ErrorKind::InvalidInput
            };
            diagnostics::from_config_error(error, "dns.fallback-filter", kind)
        })?;
        let cidrs = options
            .ipcidr
            .iter()
            .map(|value| {
                value.parse().map_err(|_| {
                    diagnostics::error(
                        io::ErrorKind::InvalidInput,
                        "dns.fallback-filter.ipcidr",
                        CompileReason::InvalidFallback,
                    )
                })
            })
            .collect::<io::Result<Vec<_>>>()?;
        Ok(Self {
            domains: DomainFilter::new_fallback(&options.domain).map_err(|error| {
                diagnostics::context(
                    error,
                    "dns.fallback-filter.domain",
                    CompileReason::InvalidFallback,
                )
            })?,
            geoip_code: options.geoip.then(|| go_lower(&options.geoip_code)),
            cidrs: cidrs.into(),
            selectors: options.geosite.clone().into(),
        })
    }

    pub(super) fn bind(
        &self,
        geoip: Option<Arc<CountryMatcher>>,
        geosite: Option<Arc<GeoSiteCatalog>>,
    ) -> io::Result<FallbackFilter> {
        if !self.selectors.is_empty() {
            let catalog = geosite.as_ref().ok_or_else(|| {
                diagnostics::error(
                    io::ErrorKind::NotFound,
                    "dns.fallback-filter.geosite",
                    CompileReason::ResourceBinding,
                )
            })?;
            for selector in self.selectors.iter() {
                catalog.matches(selector, "").map_err(|error| {
                    diagnostics::context(
                        error,
                        "dns.fallback-filter.geosite",
                        CompileReason::ResourceBinding,
                    )
                })?;
            }
        }
        let geoip = match &self.geoip_code {
            None => GeoIpFilter::Disabled,
            Some(code) if code == "lan" => GeoIpFilter::Lan,
            Some(code) => GeoIpFilter::Country {
                code: code.clone(),
                matcher: geoip.ok_or_else(|| {
                    diagnostics::error(
                        io::ErrorKind::NotFound,
                        "dns.fallback-filter.geoip",
                        CompileReason::ResourceBinding,
                    )
                })?,
            },
        };
        Ok(FallbackFilter {
            domains: self.domains.clone(),
            geoip,
            cidrs: self.cidrs.clone(),
            geosite,
            selectors: self.selectors.clone(),
        })
    }
}

impl Filter for FallbackFilter {
    fn matches_domain(&self, name: &str) -> bool {
        // Immutable catalog membership was checked during construction. Query
        // matching cannot fail after this preflight and never performs IO.
        self.domains.matches(name)
            || self.geosite.as_ref().is_some_and(|catalog| {
                self.selectors
                    .iter()
                    .any(|selector| catalog.matches(selector, name).unwrap_or(false))
            })
    }

    fn rejects_main_ip(&self, ip: IpAddr) -> io::Result<bool> {
        // Go extracts and unmaps Answer IPs before applying its ordered
        // GeoIP then CIDR filters. Keep this pure entry point canonical too.
        let ip = ip.to_canonical();
        if !mihomo_common::is_lan_ip(ip) {
            let rejected = match &self.geoip {
                GeoIpFilter::Disabled => false,
                GeoIpFilter::Lan => true,
                GeoIpFilter::Country { code, matcher } => !matcher.matches(ip, code)?,
            };
            if rejected {
                return Ok(true);
            }
        }
        // LAN bypasses the GeoIP filter only; explicit CIDRs can still reject.
        Ok(self.cidrs.iter().any(|network| network.contains(&ip)))
    }
}
