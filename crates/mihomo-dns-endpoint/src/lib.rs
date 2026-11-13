//! Pure DNS upstream grammar, independent of configuration and network IO.
use std::fmt;
use std::net::{IpAddr, Ipv6Addr, SocketAddr};

use rustls_pki_types::ServerName;
use url::{Host, Position, Url};

pub const MAX_ENDPOINT_BYTES: usize = 4096;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Transport {
    Udp,
    Tcp,
}

#[derive(Clone, Eq, PartialEq)]
pub enum Endpoint {
    Plain {
        transport: Transport,
        address: SocketAddr,
    },
    Tls(TlsEndpoint),
    Https(HttpsEndpoint),
}

#[derive(Clone, Eq, PartialEq)]
pub struct TlsEndpoint {
    pub host: String,
    pub port: u16,
    pub ip: Option<IpAddr>,
}

#[derive(Clone, Eq, PartialEq)]
pub struct HttpsEndpoint {
    pub host: String,
    pub port: u16,
    pub ip: Option<IpAddr>,
    pub authority: String,
    pub path: String,
}

impl fmt::Debug for Endpoint {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Plain { transport, .. } => formatter
                .debug_struct("Plain")
                .field("transport", transport)
                .finish_non_exhaustive(),
            Self::Tls(endpoint) => fmt::Debug::fmt(endpoint, formatter),
            Self::Https(endpoint) => fmt::Debug::fmt(endpoint, formatter),
        }
    }
}

impl fmt::Debug for TlsEndpoint {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("TlsEndpoint")
            .field("port", &self.port)
            .field("needs_bootstrap", &self.ip.is_none())
            .finish_non_exhaustive()
    }
}

impl fmt::Debug for HttpsEndpoint {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("HttpsEndpoint")
            .field("port", &self.port)
            .field("needs_bootstrap", &self.ip.is_none())
            .finish_non_exhaustive()
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ParseError {
    Invalid,
    InvalidPlain,
    UnsupportedProtocol,
    UnsupportedTlsOptions,
    UnsupportedHttpsOptions,
}

impl fmt::Display for ParseError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::Invalid => "invalid DNS endpoint",
            Self::InvalidPlain => "invalid literal DNS endpoint",
            Self::UnsupportedProtocol => "DNS endpoint protocol is unsupported",
            Self::UnsupportedTlsOptions => "DNS TLS endpoint options are unsupported",
            Self::UnsupportedHttpsOptions => "DNS HTTPS endpoint options are unsupported",
        })
    }
}

impl std::error::Error for ParseError {}

pub fn parse(value: &str) -> Result<Endpoint, ParseError> {
    if value.is_empty()
        || value.len() > MAX_ENDPOINT_BYTES
        || value.trim() != value
        || value.chars().any(char::is_control)
    {
        return Err(ParseError::Invalid);
    }
    if let Some(remainder) = value.strip_prefix("tls://") {
        let authority_end = remainder.find(['/', '?', '#']).unwrap_or(remainder.len());
        let authority = &remainder[..authority_end];
        let raw_path = remainder[authority_end..]
            .split(['?', '#'])
            .next()
            .unwrap_or("");
        if authority.contains('@') || !matches!(raw_path, "" | "/") {
            return Err(ParseError::UnsupportedTlsOptions);
        }
        let url = Url::parse(value).map_err(|_| ParseError::Invalid)?;
        if !url[Position::BeforeUsername..Position::BeforeHost].is_empty()
            || url.query().is_some()
            || url.fragment().is_some_and(|fragment| !fragment.is_empty())
            || !matches!(url.path(), "" | "/")
        {
            return Err(ParseError::UnsupportedTlsOptions);
        }
        let (host, ip) = identity(&url, true)?;
        if ServerName::try_from(host.as_str()).is_err() {
            return Err(ParseError::Invalid);
        }
        let port = url.port().unwrap_or(853);
        if port == 0 {
            return Err(ParseError::Invalid);
        }
        return Ok(Endpoint::Tls(TlsEndpoint { host, port, ip }));
    }
    if let Some(remainder) = value.strip_prefix("https://") {
        let authority = remainder.split(['/', '?', '#']).next().unwrap_or_default();
        let url = Url::parse(value).map_err(|_| ParseError::Invalid)?;
        if authority.contains('@')
            || url.query().is_some()
            || url.fragment().is_some_and(|fragment| !fragment.is_empty())
        {
            return Err(ParseError::UnsupportedHttpsOptions);
        }
        if authority.is_empty() {
            return Err(ParseError::Invalid);
        }
        let (host, ip) = identity(&url, false)?;
        let port = url.port().unwrap_or(443);
        if port == 0 {
            return Err(ParseError::Invalid);
        }
        return Ok(Endpoint::Https(HttpsEndpoint {
            host,
            port,
            ip,
            authority: url[Position::BeforeHost..Position::AfterPort].to_owned(),
            path: if url.path().is_empty() {
                "/".into()
            } else {
                url.path().to_owned()
            },
        }));
    }
    let (transport, address) = if let Some(address) = value.strip_prefix("udp://") {
        (Transport::Udp, address)
    } else if let Some(address) = value.strip_prefix("tcp://") {
        (Transport::Tcp, address)
    } else if value.contains("://") {
        return Err(ParseError::UnsupportedProtocol);
    } else {
        (Transport::Udp, value)
    };
    let address = address
        .parse::<SocketAddr>()
        .ok()
        .or_else(|| {
            address
                .parse::<IpAddr>()
                .ok()
                .map(|ip| SocketAddr::new(ip, 53))
        })
        .or_else(|| {
            address
                .strip_prefix('[')
                .and_then(|value| value.strip_suffix(']'))
                .and_then(|value| value.parse::<Ipv6Addr>().ok())
                .map(|ip| SocketAddr::new(ip.into(), 53))
        })
        .filter(|address| address.port() != 0)
        .ok_or(ParseError::InvalidPlain)?;
    Ok(Endpoint::Plain { transport, address })
}

fn identity(url: &Url, normalize_literal: bool) -> Result<(String, Option<IpAddr>), ParseError> {
    // A non-special TLS URL classifies IPv4 as a domain. Normalize it again so
    // literals never enter bootstrap resolution or acquire a DNS-name identity.
    let host = match url.host().ok_or(ParseError::Invalid)? {
        Host::Domain(host) if normalize_literal => {
            Host::parse(host).map_err(|_| ParseError::Invalid)?
        }
        host => host.to_owned(),
    };
    match host {
        Host::Domain(host) if !host.is_empty() && host.len() <= 253 => Ok((host, None)),
        Host::Ipv4(ip) => Ok((ip.to_string(), Some(ip.into()))),
        Host::Ipv6(ip) => Ok((ip.to_string(), Some(ip.into()))),
        Host::Domain(_) => Err(ParseError::Invalid),
    }
}

#[cfg(test)]
mod tests;
