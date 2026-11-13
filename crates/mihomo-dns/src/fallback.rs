use std::io;
use std::net::IpAddr;
use std::sync::Arc;

use ipnet::IpNet;
use mihomo_config::{ConfigError, DnsFallbackFilter as Options};
use mihomo_geodata::{geosite::GeoSiteCatalog, CountryMatcher};
use mihomo_transport::dns_exchange::DnsFallbackFilter as Filter;

use crate::filter::{go_lower, DomainFilter};

pub(super) struct FallbackFilter {
    domains: DomainFilter,
    geoip: GeoIpFilter,
    cidrs: Vec<IpNet>,
    geosite: Option<Arc<GeoSiteCatalog>>,
    selectors: Vec<String>,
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

    pub(super) fn new_with_geosite(
        options: &Options,
        geoip: Option<Arc<CountryMatcher>>,
        geosite: Option<Arc<GeoSiteCatalog>>,
    ) -> io::Result<Self> {
        options.validate().map_err(|error| {
            io::Error::new(
                if matches!(error, ConfigError::Unsupported(_)) {
                    io::ErrorKind::Unsupported
                } else {
                    io::ErrorKind::InvalidInput
                },
                "invalid or unsupported DNS fallback filter",
            )
        })?;
        if !options.geosite.is_empty() {
            let catalog = geosite.as_ref().ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::NotFound,
                    "DNS fallback GeoSite database is required",
                )
            })?;
            for selector in &options.geosite {
                catalog.matches(selector, "")?;
            }
        }
        let geoip = if !options.geoip {
            GeoIpFilter::Disabled
        } else {
            let code = go_lower(&options.geoip_code);
            if code == "lan" {
                GeoIpFilter::Lan
            } else {
                GeoIpFilter::Country {
                    code,
                    matcher: geoip.ok_or_else(|| {
                        io::Error::new(
                            io::ErrorKind::NotFound,
                            "DNS fallback GeoIP database is required",
                        )
                    })?,
                }
            }
        };
        let cidrs = options
            .ipcidr
            .iter()
            .map(|value| {
                value.parse().map_err(|_| {
                    io::Error::new(io::ErrorKind::InvalidInput, "invalid DNS fallback CIDR")
                })
            })
            .collect::<io::Result<Vec<_>>>()?;
        Ok(Self {
            domains: DomainFilter::new_fallback(&options.domain)?,
            geoip,
            cidrs,
            geosite,
            selectors: options.geosite.clone(),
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
