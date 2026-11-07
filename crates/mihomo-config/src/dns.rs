use std::collections::BTreeMap;
use std::fmt;
use std::net::{IpAddr, SocketAddr};

use ipnet::Ipv4Net;
use serde::{Deserialize, Deserializer};
use serde_yaml::Value;

use crate::{ConfigError, EnhancedMode};

pub(crate) fn deserialize_redacted<'de, D, T>(deserializer: D) -> Result<T, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de>,
{
    T::deserialize(deserializer)
        .map_err(|_| serde::de::Error::custom("invalid DNS or profile option types"))
}

#[derive(Clone, PartialEq, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct Dns {
    pub enable: bool,
    pub listen: String,
    pub enhanced_mode: Option<String>,
    pub ipv6: bool,
    pub use_hosts: bool,
    pub use_system_hosts: bool,
    #[serde(deserialize_with = "deserialize_strings")]
    pub nameserver: Vec<String>,
    #[serde(deserialize_with = "deserialize_strings")]
    pub proxy_server_nameserver: Vec<String>,
    #[serde(deserialize_with = "deserialize_strings")]
    pub direct_nameserver: Vec<String>,
    pub fake_ip_range: Option<String>,
    #[serde(deserialize_with = "deserialize_ttl")]
    pub fake_ip_ttl: u32,
    #[serde(deserialize_with = "deserialize_strings")]
    pub fake_ip_filter: Vec<String>,
    pub fake_ip_filter_mode: String,
    #[serde(flatten)]
    pub extra: BTreeMap<String, Value>,
}

impl Default for Dns {
    fn default() -> Self {
        Self {
            enable: false,
            listen: String::new(),
            enhanced_mode: None,
            ipv6: false,
            use_hosts: true,
            use_system_hosts: true,
            nameserver: Vec::new(),
            proxy_server_nameserver: Vec::new(),
            direct_nameserver: Vec::new(),
            fake_ip_range: Some("198.18.0.1/16".into()),
            fake_ip_ttl: 1,
            fake_ip_filter: [
                "dns.msftnsci.com",
                "www.msftnsci.com",
                "www.msftconnecttest.com",
            ]
            .map(str::to_owned)
            .into(),
            fake_ip_filter_mode: "blacklist".into(),
            extra: BTreeMap::new(),
        }
    }
}

impl fmt::Debug for Dns {
    fn fmt(&self, output: &mut fmt::Formatter<'_>) -> fmt::Result {
        output
            .debug_struct("Dns")
            .field("enable", &self.enable)
            .field("ipv6", &self.ipv6)
            .field("nameserver_count", &self.nameserver.len())
            .field(
                "proxy_nameserver_count",
                &self.proxy_server_nameserver.len(),
            )
            .field("direct_nameserver_count", &self.direct_nameserver.len())
            .field("filter_count", &self.fake_ip_filter.len())
            .finish_non_exhaustive()
    }
}

// serde_yaml's String visitor coerces boolean/number scalars into strings.
// DNS list values must retain their declared YAML string type.
fn deserialize_strings<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<Vec<String>, D::Error> {
    Vec::<Value>::deserialize(deserializer)?
        .into_iter()
        .map(|value| match value {
            Value::String(value) => Ok(value),
            _ => Err(serde::de::Error::custom("DNS lists require string entries")),
        })
        .collect()
}

fn deserialize_ttl<'de, D: Deserializer<'de>>(deserializer: D) -> Result<u32, D::Error> {
    let value = i64::deserialize(deserializer)
        .map_err(|_| serde::de::Error::custom("DNS fake IP TTL must be an integer"))?;
    u32::try_from(value.max(1))
        .map_err(|_| serde::de::Error::custom("DNS fake IP TTL exceeds its bound"))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DnsTransport {
    Udp,
    Tcp,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DnsUpstream {
    pub transport: DnsTransport,
    pub address: SocketAddr,
}

impl DnsUpstream {
    pub fn parse(value: &str) -> Result<Self, ConfigError> {
        let (transport, address) = if let Some(address) = value.strip_prefix("udp://") {
            (DnsTransport::Udp, address)
        } else if let Some(address) = value.strip_prefix("tcp://") {
            (DnsTransport::Tcp, address)
        } else {
            (DnsTransport::Udp, value)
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
                    .and_then(|value| value.parse::<std::net::Ipv6Addr>().ok())
                    .map(|ip| SocketAddr::new(ip.into(), 53))
            })
            .filter(|address| address.port() != 0)
            .ok_or_else(|| {
                ConfigError::validation(
                    "dns",
                    "nameservers require literal UDP/TCP IP endpoints with a nonzero port",
                )
            })?;
        Ok(Self { transport, address })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FakeIpFilterMode {
    Blacklist,
    Whitelist,
}

impl Dns {
    pub fn resolved_enhanced_mode(&self) -> Result<Option<EnhancedMode>, ConfigError> {
        self.enhanced_mode
            .as_deref()
            .map(EnhancedMode::parse)
            .transpose()
    }

    pub fn resolved_filter_mode(&self) -> Result<FakeIpFilterMode, ConfigError> {
        match self.fake_ip_filter_mode.to_ascii_lowercase().as_str() {
            "blacklist" => Ok(FakeIpFilterMode::Blacklist),
            "whitelist" => Ok(FakeIpFilterMode::Whitelist),
            _ => Err(ConfigError::Unsupported(
                "DNS fake IP filter mode is not supported".into(),
            )),
        }
    }

    /// Go's empty listen address and port zero disable the external listener.
    pub fn listen_address(&self) -> Result<Option<SocketAddr>, ConfigError> {
        if self.listen.is_empty() {
            return Ok(None);
        }
        let text = if self.listen.starts_with(':') && self.listen.matches(':').count() == 1 {
            format!("[::]{}", self.listen)
        } else {
            self.listen.clone()
        };
        let address = text.parse::<SocketAddr>().map_err(|_| {
            ConfigError::validation("dns.listen", "expected a literal IP address and port")
        })?;
        Ok((address.port() != 0).then_some(address))
    }

    pub fn fake_ip_network(&self) -> Result<Ipv4Net, ConfigError> {
        self.fake_ip_range
            .as_deref()
            .unwrap_or("198.18.0.1/16")
            .parse::<Ipv4Net>()
            .ok()
            .filter(|network| network.prefix_len() <= 29)
            .map(|network| {
                Ipv4Net::new(network.network(), network.prefix_len()).expect("validated prefix")
            })
            .ok_or_else(|| {
                ConfigError::validation(
                    "dns.fake-ip-range",
                    "expected an IPv4 prefix containing at least eight addresses",
                )
            })
    }

    pub fn validate(&self) -> Result<(), ConfigError> {
        self.resolved_enhanced_mode()?;
        // Previously unmodeled DNS metadata remains inert when DNS is disabled.
        if !self.enable {
            return Ok(());
        }
        self.listen_address()?;
        if self.nameserver.is_empty() {
            return Err(ConfigError::validation(
                "dns.nameserver",
                "at least one explicit nameserver is required",
            ));
        }
        for servers in [
            &self.nameserver,
            &self.proxy_server_nameserver,
            &self.direct_nameserver,
        ] {
            if servers.len() > 8 {
                return Err(ConfigError::validation(
                    "dns",
                    "at most eight nameservers per role are allowed",
                ));
            }
            for server in servers {
                DnsUpstream::parse(server)?;
            }
        }
        self.fake_ip_network()?;
        self.resolved_filter_mode()?;
        if self.fake_ip_filter.len() > 1024
            || self
                .fake_ip_filter
                .iter()
                .any(|pattern| !valid_filter(pattern))
        {
            return Err(ConfigError::validation(
                "dns.fake-ip-filter",
                "invalid or unsupported domain filter, or filter count exceeds its bound",
            ));
        }
        if self
            .extra
            .iter()
            .any(|(key, value)| !harmless_option(key, value))
        {
            return Err(ConfigError::Unsupported(
                "DNS options are unsupported in this batch".into(),
            ));
        }
        Ok(())
    }
}

fn valid_filter(pattern: &str) -> bool {
    let lower = pattern.to_ascii_lowercase();
    if pattern.is_empty()
        || pattern.len() > 253
        || pattern.trim() != pattern
        || pattern.chars().any(char::is_control)
        || lower.starts_with("geosite:")
        || lower.starts_with("rule-set:")
        || pattern.ends_with('.')
        || !pattern.is_ascii()
    {
        return false;
    }
    let labels: Vec<_> = pattern.split('.').collect();
    labels.iter().enumerate().all(|(index, label)| {
        if label.is_empty() {
            return index == 0 && labels.len() > 1;
        }
        if *label == "+" {
            return index == 0 && labels.len() > 1;
        }
        label.len() <= 63
            && (*label == "*"
                || label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_')))
    })
}

fn harmless_option(key: &str, value: &Value) -> bool {
    match key {
        "default-nameserver" | "fallback" => value.as_sequence().is_some_and(Vec::is_empty),
        "nameserver-policy" | "proxy-server-nameserver-policy" => value
            .as_mapping()
            .is_some_and(serde_yaml::Mapping::is_empty),
        "respect-rules" | "direct-nameserver-follow-policy" | "prefer-h3" => {
            value.as_bool() == Some(false)
        }
        "listen-routing-mark" => value.as_i64() == Some(0),
        "fake-ip-range6" => value.as_str() == Some(""),
        // Nonempty fallback is rejected above; Go never constructs filters
        // when fallback is absent. Retain mapping metadata without using it.
        "fallback-filter" => value.as_mapping().is_some_and(|options| {
            options.iter().all(|(key, value)| match key.as_str() {
                Some("geoip") => value.is_bool(),
                Some("geoip-code") => value.is_string(),
                Some("ipcidr" | "domain" | "geosite") => value
                    .as_sequence()
                    .is_some_and(|values| values.iter().all(Value::is_string)),
                // Go's struct decoder ignores unrecognized mapping fields.
                Some(_) => true,
                None => false,
            })
        }),
        _ => false,
    }
}

#[derive(Clone, PartialEq, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct Profile {
    pub store_fake_ip: bool,
    pub store_selected: bool,
    #[serde(flatten)]
    pub extra: BTreeMap<String, Value>,
}

impl Profile {
    pub fn validate(&self) -> Result<(), ConfigError> {
        if !self.extra.is_empty() {
            return Err(ConfigError::Unsupported(
                "profile options are unsupported in this batch".into(),
            ));
        }
        Ok(())
    }
}

impl Default for Profile {
    fn default() -> Self {
        Self {
            store_fake_ip: false,
            store_selected: true,
            extra: BTreeMap::new(),
        }
    }
}

impl fmt::Debug for Profile {
    fn fmt(&self, output: &mut fmt::Formatter<'_>) -> fmt::Result {
        output
            .debug_struct("Profile")
            .field("store_fake_ip", &self.store_fake_ip)
            .field("store_selected", &self.store_selected)
            .finish_non_exhaustive()
    }
}
