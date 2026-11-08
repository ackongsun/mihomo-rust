use std::io;
use std::net::IpAddr;
use std::sync::Arc;

use ipnet::IpNet;
use mihomo_config::{ConfigError, DnsFallbackFilter as Options};
use mihomo_geodata::CountryMatcher;
use mihomo_transport::dns_exchange::DnsFallbackFilter as Filter;

use crate::filter::{go_lower, DomainFilter};

pub(super) struct FallbackFilter {
    domains: DomainFilter,
    geoip: GeoIpFilter,
    cidrs: Vec<IpNet>,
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
    pub(super) fn new(options: &Options, geoip: Option<Arc<CountryMatcher>>) -> io::Result<Self> {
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
        })
    }
}

impl Filter for FallbackFilter {
    fn matches_domain(&self, name: &str) -> bool {
        self.domains.matches(name)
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
