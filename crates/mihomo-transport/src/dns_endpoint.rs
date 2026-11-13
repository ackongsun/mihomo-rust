//! Parsed DNS upstream identity, kept separate from bootstrap IP addresses.
use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::{fmt, io};

use url::{Host, Position, Url};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DnsProtocol {
    Udp,
    Tcp,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum DnsEndpoint {
    Plain {
        protocol: DnsProtocol,
        address: SocketAddr,
    },
    Https(Arc<DohEndpoint>),
    Tls(Arc<DotEndpoint>),
}

#[derive(Eq, PartialEq)]
pub struct DotEndpoint {
    pub host: String,
    pub port: u16,
    pub ip: Option<IpAddr>,
}

impl fmt::Debug for DotEndpoint {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("DotEndpoint")
            .field("port", &self.port)
            .field("needs_bootstrap", &self.ip.is_none())
            .finish_non_exhaustive()
    }
}

#[derive(Eq, PartialEq)]
pub struct DohEndpoint {
    pub host: String,
    pub port: u16,
    pub authority: String,
    pub path: String,
    pub ip: Option<IpAddr>,
}

impl fmt::Debug for DohEndpoint {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("DohEndpoint")
            .field("port", &self.port)
            .field("needs_bootstrap", &self.ip.is_none())
            .finish_non_exhaustive()
    }
}

fn invalid() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, "invalid DNS endpoint")
}
fn unsupported() -> io::Error {
    io::Error::new(
        io::ErrorKind::Unsupported,
        "DNS endpoint options are unsupported",
    )
}

impl DnsEndpoint {
    pub fn new(address: SocketAddr, protocol: DnsProtocol) -> io::Result<Self> {
        if address.port() == 0 {
            return Err(invalid());
        }
        Ok(Self::Plain { protocol, address })
    }

    pub fn literal_address(&self) -> Option<SocketAddr> {
        match self {
            Self::Plain { address, .. } => Some(*address),
            Self::Https(endpoint) => endpoint.ip.map(|ip| SocketAddr::new(ip, endpoint.port)),
            Self::Tls(endpoint) => endpoint.ip.map(|ip| SocketAddr::new(ip, endpoint.port)),
        }
    }

    pub fn needs_bootstrap(&self) -> bool {
        self.literal_address().is_none()
    }

    pub fn parse(value: &str) -> io::Result<Self> {
        if value.is_empty() || value.len() > 4096 || value.chars().any(char::is_control) {
            return Err(invalid());
        }
        if let Some(remainder) = value.strip_prefix("tls://") {
            let authority_end = remainder.find(['/', '?', '#']).unwrap_or(remainder.len());
            let authority = &remainder[..authority_end];
            let raw_path = remainder[authority_end..]
                .split(['?', '#'])
                .next()
                .unwrap_or("");
            if value.trim() != value {
                return Err(invalid());
            }
            if authority.contains('@') || !matches!(raw_path, "" | "/") {
                return Err(unsupported());
            }
            let url = Url::parse(value).map_err(|_| invalid())?;
            if !url[Position::BeforeUsername..Position::BeforeHost].is_empty()
                || url.query().is_some()
                || url.fragment().is_some_and(|fragment| !fragment.is_empty())
                || !matches!(url.path(), "" | "/")
            {
                return Err(unsupported());
            }
            let port = url.port().unwrap_or(853);
            if port == 0 {
                return Err(invalid());
            }
            // Non-special URL schemes classify IPv4 as a domain. Parse that
            // host again so literals never enter the bootstrap resolver.
            let host = url.host().ok_or_else(invalid)?;
            let host = match host {
                Host::Domain(host) => Host::parse(host).map_err(|_| invalid())?,
                host => host.to_owned(),
            };
            let (host, ip) = match host {
                Host::Ipv4(ip) => (ip.to_string(), Some(ip.into())),
                Host::Ipv6(ip) => (ip.to_string(), Some(ip.into())),
                Host::Domain(host) if !host.is_empty() && host.len() <= 253 => (host, None),
                Host::Domain(_) => return Err(invalid()),
            };
            if !crate::valid_tls_server_name(&host) {
                return Err(invalid());
            }
            return Ok(Self::Tls(Arc::new(DotEndpoint { host, port, ip })));
        }
        if value.starts_with("https://") {
            let url = Url::parse(value).map_err(|_| invalid())?;
            if !url[Position::BeforeUsername..Position::BeforeHost].is_empty()
                || url.query().is_some()
                || url.fragment().is_some_and(|fragment| !fragment.is_empty())
            {
                return Err(unsupported());
            }
            let port = url
                .port_or_known_default()
                .filter(|&port| port != 0)
                .ok_or_else(invalid)?;
            let (host, ip) = match url.host().ok_or_else(invalid)? {
                Host::Ipv4(ip) => (ip.to_string(), Some(ip.into())),
                Host::Ipv6(ip) => (ip.to_string(), Some(ip.into())),
                Host::Domain(host) if !host.is_empty() && host.len() <= 253 => {
                    (host.to_owned(), None)
                }
                Host::Domain(_) => return Err(invalid()),
            };
            return Ok(Self::Https(Arc::new(DohEndpoint {
                host,
                port,
                ip,
                authority: url[Position::BeforeHost..Position::AfterPort].to_owned(),
                path: url.path().to_owned(),
            })));
        }
        let (protocol, address) = if let Some(value) = value.strip_prefix("udp://") {
            (DnsProtocol::Udp, value)
        } else if let Some(value) = value.strip_prefix("tcp://") {
            (DnsProtocol::Tcp, value)
        } else if value.contains("://") {
            return Err(unsupported());
        } else {
            (DnsProtocol::Udp, value)
        };
        let parsed = if let Ok(ip) = address.parse::<IpAddr>() {
            SocketAddr::new(ip, 53)
        } else if let Some(ip) = address
            .strip_prefix('[')
            .and_then(|value| value.strip_suffix(']'))
        {
            SocketAddr::new(ip.parse::<Ipv6Addr>().map_err(|_| invalid())?.into(), 53)
        } else {
            address.parse::<SocketAddr>().map_err(|_| invalid())?
        };
        Self::new(parsed, protocol)
    }
}

#[cfg(test)]
#[path = "dns_endpoint_tests.rs"]
mod tests;
