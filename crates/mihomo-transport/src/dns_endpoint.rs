//! Parsed DNS upstream identity, kept separate from bootstrap IP addresses.
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::{fmt, io};

use mihomo_dns_endpoint::{Endpoint, ParseError, Transport};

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
        let endpoint = mihomo_dns_endpoint::parse(value).map_err(|error| match error {
            ParseError::Invalid | ParseError::InvalidPlain => invalid(),
            ParseError::UnsupportedProtocol
            | ParseError::UnsupportedTlsOptions
            | ParseError::UnsupportedHttpsOptions => unsupported(),
        })?;
        Ok(match endpoint {
            Endpoint::Plain { transport, address } => Self::Plain {
                protocol: match transport {
                    Transport::Udp => DnsProtocol::Udp,
                    Transport::Tcp => DnsProtocol::Tcp,
                },
                address,
            },
            Endpoint::Tls(endpoint) => Self::Tls(Arc::new(DotEndpoint {
                host: endpoint.host,
                port: endpoint.port,
                ip: endpoint.ip,
            })),
            Endpoint::Https(endpoint) => Self::Https(Arc::new(DohEndpoint {
                host: endpoint.host,
                port: endpoint.port,
                ip: endpoint.ip,
                authority: endpoint.authority,
                path: endpoint.path,
            })),
        })
    }
}

#[cfg(test)]
#[path = "dns_endpoint_tests.rs"]
mod tests;
