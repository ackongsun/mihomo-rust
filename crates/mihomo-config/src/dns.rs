use std::collections::BTreeMap;
use std::fmt;
use std::net::{IpAddr, SocketAddr};

use ipnet::{IpNet, Ipv4Net};
use serde::de::{self, DeserializeSeed, IgnoredAny, MapAccess, SeqAccess, Visitor};
use serde::{Deserialize, Deserializer};
use serde_yaml::Value;

use crate::{parse::MAXIMUM_CONFIG_BYTES, ConfigError, EnhancedMode};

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
    pub respect_rules: bool,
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
    #[serde(deserialize_with = "deserialize_fallback_strings")]
    pub fallback: Vec<String>,
    #[serde(deserialize_with = "deserialize_redacted")]
    pub fallback_filter: DnsFallbackFilter,
    pub fallback_lazy_query: bool,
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
            respect_rules: false,
            listen: String::new(),
            enhanced_mode: None,
            ipv6: false,
            use_hosts: true,
            use_system_hosts: true,
            nameserver: Vec::new(),
            proxy_server_nameserver: Vec::new(),
            direct_nameserver: Vec::new(),
            fallback: Vec::new(),
            fallback_filter: DnsFallbackFilter::default(),
            fallback_lazy_query: false,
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
            .field("respect_rules", &self.respect_rules)
            .field("ipv6", &self.ipv6)
            .field("nameserver_count", &self.nameserver.len())
            .field(
                "proxy_nameserver_count",
                &self.proxy_server_nameserver.len(),
            )
            .field("direct_nameserver_count", &self.direct_nameserver.len())
            .field("fallback_nameserver_count", &self.fallback.len())
            .field("fallback_filter", &self.fallback_filter)
            .field("fallback_lazy_query", &self.fallback_lazy_query)
            .field("filter_count", &self.fake_ip_filter.len())
            .finish_non_exhaustive()
    }
}

#[derive(Clone, PartialEq)]
pub struct DnsFallbackFilter {
    pub geoip: bool,
    pub geoip_code: String,
    pub ipcidr: Vec<String>,
    pub domain: Vec<String>,
    pub geosite: Vec<String>,
    pub extra: BTreeMap<String, Value>,
}

impl Default for DnsFallbackFilter {
    fn default() -> Self {
        Self {
            geoip: true,
            geoip_code: "CN".into(),
            ipcidr: Vec::new(),
            domain: Vec::new(),
            geosite: Vec::new(),
            extra: BTreeMap::new(),
        }
    }
}

impl fmt::Debug for DnsFallbackFilter {
    fn fmt(&self, output: &mut fmt::Formatter<'_>) -> fmt::Result {
        output
            .debug_struct("DnsFallbackFilter")
            .field("geoip", &self.geoip)
            .field("ipcidr_count", &self.ipcidr.len())
            .field("domain_count", &self.domain.len())
            .field("geosite_count", &self.geosite.len())
            .finish_non_exhaustive()
    }
}

impl DnsFallbackFilter {
    fn resource_bytes(&self) -> Result<usize, ConfigError> {
        let mut budget = FallbackBudget::default();
        for value in std::iter::once(&self.geoip_code)
            .chain(&self.ipcidr)
            .chain(&self.domain)
            .chain(&self.geosite)
        {
            budget.add(value.len()).map_err(fallback_resource_error)?;
        }
        for (key, value) in &self.extra {
            if value != &Value::Null {
                return Err(fallback_resource_error(
                    "DNS fallback unknown fields require null placeholders",
                ));
            }
            budget.add(key.len()).map_err(fallback_resource_error)?;
        }
        Ok(budget.bytes)
    }

    /// Active semantic checks follow the unconditional decoded-resource bound.
    pub fn validate(&self) -> Result<(), ConfigError> {
        self.resource_bytes()?;
        let count = self
            .ipcidr
            .len()
            .checked_add(self.domain.len())
            .and_then(|count| count.checked_add(self.geosite.len()));
        if count.is_none_or(|count| count > 1024) {
            return Err(ConfigError::validation(
                "dns.fallback-filter",
                "at most 1024 aggregate filter entries are allowed",
            ));
        }
        if !self.geosite.is_empty() {
            return Err(ConfigError::Unsupported(
                "DNS fallback GeoSite filters are not supported".into(),
            ));
        }
        if self
            .ipcidr
            .iter()
            .any(|cidr| cidr.parse::<IpNet>().is_err())
        {
            return Err(ConfigError::validation(
                "dns.fallback-filter.ipcidr",
                "expected IPv4 or IPv6 CIDR prefixes",
            ));
        }
        if self
            .domain
            .iter()
            .any(|domain| !valid_fallback_domain(domain))
        {
            return Err(ConfigError::validation(
                "dns.fallback-filter.domain",
                "invalid domain pattern",
            ));
        }
        // Go's RawFallbackFilter ignores unrecognized mapping fields.
        Ok(())
    }
}

const FALLBACK_BUDGET_ERROR: &str = "DNS fallback metadata exceeds the 4 MiB size limit";

#[derive(Default)]
struct FallbackBudget {
    bytes: usize,
}
impl FallbackBudget {
    fn add(&mut self, bytes: usize) -> Result<(), &'static str> {
        self.bytes = self
            .bytes
            .checked_add(bytes)
            .filter(|bytes| *bytes <= MAXIMUM_CONFIG_BYTES)
            .ok_or(FALLBACK_BUDGET_ERROR)?;
        Ok(())
    }
}

fn fallback_resource_error(message: &'static str) -> ConfigError {
    ConfigError::validation("dns.fallback", message)
}

struct FallbackString<'a>(&'a mut FallbackBudget);
impl<'de> DeserializeSeed<'de> for FallbackString<'_> {
    type Value = String;

    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<String, D::Error> {
        deserializer.deserialize_any(self)
    }
}
impl<'de> Visitor<'de> for FallbackString<'_> {
    type Value = String;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("a DNS fallback string")
    }

    fn visit_str<E: de::Error>(self, value: &str) -> Result<String, E> {
        self.0.add(value.len()).map_err(E::custom)?;
        Ok(value.to_owned())
    }

    fn visit_string<E: de::Error>(self, value: String) -> Result<String, E> {
        self.0.add(value.len()).map_err(E::custom)?;
        Ok(value)
    }
}

struct FallbackStrings<'a>(&'a mut FallbackBudget);
impl<'de> DeserializeSeed<'de> for FallbackStrings<'_> {
    type Value = Vec<String>;

    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<Vec<String>, D::Error> {
        deserializer.deserialize_seq(self)
    }
}
impl<'de> Visitor<'de> for FallbackStrings<'_> {
    type Value = Vec<String>;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("a list of DNS fallback strings")
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut sequence: A) -> Result<Vec<String>, A::Error> {
        // Do not reserve from an untrusted sequence length. Charge every string
        // before its owned copy, including a YAML alias's decoded scalar.
        let mut values = Vec::new();
        while let Some(value) = sequence.next_element_seed(FallbackString(&mut *self.0))? {
            values.push(value);
        }
        Ok(values)
    }
}

fn deserialize_fallback_strings<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<Vec<String>, D::Error> {
    FallbackStrings(&mut FallbackBudget::default())
        .deserialize(deserializer)
        .map_err(|_| de::Error::custom("invalid DNS fallback strings or decoded size"))
}

enum FallbackKey {
    GeoIp,
    GeoIpCode,
    IpCidr,
    Domain,
    GeoSite,
    Extra(String),
}
impl FallbackKey {
    fn known(value: &str) -> Option<Self> {
        match value {
            "geoip" => Some(Self::GeoIp),
            "geoip-code" => Some(Self::GeoIpCode),
            "ipcidr" => Some(Self::IpCidr),
            "domain" => Some(Self::Domain),
            "geosite" => Some(Self::GeoSite),
            _ => None,
        }
    }
}

struct FallbackKeySeed<'a>(&'a mut FallbackBudget);
impl<'de> DeserializeSeed<'de> for FallbackKeySeed<'_> {
    type Value = FallbackKey;

    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<FallbackKey, D::Error> {
        deserializer.deserialize_identifier(self)
    }
}
impl<'de> Visitor<'de> for FallbackKeySeed<'_> {
    type Value = FallbackKey;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("a DNS fallback filter field")
    }

    fn visit_str<E: de::Error>(self, value: &str) -> Result<FallbackKey, E> {
        if let Some(key) = FallbackKey::known(value) {
            return Ok(key);
        }
        self.0.add(value.len()).map_err(E::custom)?;
        Ok(FallbackKey::Extra(value.to_owned()))
    }

    fn visit_string<E: de::Error>(self, value: String) -> Result<FallbackKey, E> {
        if let Some(key) = FallbackKey::known(&value) {
            return Ok(key);
        }
        self.0.add(value.len()).map_err(E::custom)?;
        Ok(FallbackKey::Extra(value))
    }
}

impl<'de> Deserialize<'de> for DnsFallbackFilter {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct FilterVisitor;
        impl<'de> Visitor<'de> for FilterVisitor {
            type Value = DnsFallbackFilter;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("a DNS fallback filter map")
            }

            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
                let mut filter = DnsFallbackFilter::default();
                let mut budget = FallbackBudget::default();
                let mut seen = 0u8;
                while let Some(key) = map.next_key_seed(FallbackKeySeed(&mut budget))? {
                    let bit = match &key {
                        FallbackKey::GeoIp => 1,
                        FallbackKey::GeoIpCode => 2,
                        FallbackKey::IpCidr => 4,
                        FallbackKey::Domain => 8,
                        FallbackKey::GeoSite => 16,
                        FallbackKey::Extra(_) => 0,
                    };
                    if seen & bit != 0 {
                        return Err(de::Error::custom("duplicate DNS fallback filter field"));
                    }
                    seen |= bit;
                    match key {
                        FallbackKey::GeoIp => filter.geoip = map.next_value()?,
                        FallbackKey::GeoIpCode => {
                            filter.geoip_code = map.next_value_seed(FallbackString(&mut budget))?;
                        }
                        FallbackKey::IpCidr => {
                            filter.ipcidr = map.next_value_seed(FallbackStrings(&mut budget))?;
                        }
                        FallbackKey::Domain => {
                            filter.domain = map.next_value_seed(FallbackStrings(&mut budget))?;
                        }
                        FallbackKey::GeoSite => {
                            filter.geosite = map.next_value_seed(FallbackStrings(&mut budget))?;
                        }
                        FallbackKey::Extra(key) => {
                            // Go ignores unknown values. Never materialize an
                            // alias-expanded Value tree merely to discard it.
                            map.next_value::<IgnoredAny>()?;
                            filter.extra.insert(key, Value::Null);
                        }
                    }
                }
                filter.resource_bytes().map_err(de::Error::custom)?;
                Ok(filter)
            }
        }
        deserializer
            .deserialize_map(FilterVisitor)
            .map_err(|_| de::Error::custom("invalid DNS fallback filter metadata"))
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
    fn validate_fallback_resources(&self) -> Result<(), ConfigError> {
        let mut budget = FallbackBudget {
            bytes: self.fallback_filter.resource_bytes()?,
        };
        for endpoint in &self.fallback {
            budget
                .add(endpoint.len())
                .map_err(fallback_resource_error)?;
        }
        Ok(())
    }

    /// Pure resource requirement; disabled DNS retains the existing Rust policy.
    pub fn fallback_needs_geoip(&self) -> bool {
        self.enable
            && !self.fallback.is_empty()
            && self.fallback_filter.geoip
            && !self.fallback_filter.geoip_code.eq_ignore_ascii_case("lan")
    }

    /// Pure active fallback checks, independent of the temporary runtime gate.
    pub fn validate_fallback(&self) -> Result<(), ConfigError> {
        self.validate_fallback_resources()?;
        if !self.enable || self.fallback.is_empty() {
            return Ok(());
        }
        if self.fallback.len() > 8 {
            return Err(ConfigError::validation(
                "dns.fallback",
                "at most eight fallback nameservers are allowed",
            ));
        }
        for server in &self.fallback {
            DnsUpstream::parse(server)?;
        }
        self.fallback_filter.validate()
    }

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
        self.validate_fallback_resources()?;
        self.resolved_enhanced_mode()?;
        if self.respect_rules && self.proxy_server_nameserver.is_empty() {
            return Err(ConfigError::validation(
                "dns.proxy-server-nameserver",
                "at least one explicit bootstrap nameserver is required when dns.respect-rules is true",
            ));
        }
        // Previously unmodeled DNS metadata remains inert when DNS is disabled.
        if !self.enable {
            return Ok(());
        }
        self.validate_fallback()?;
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
        let mut unsupported = false;
        let mut names = Vec::new();
        for (key, value) in &self.extra {
            if !harmless_option(key, value) {
                unsupported = true;
                if let Some(name) = known_option_name(key) {
                    names.push(name);
                }
            }
        }
        if unsupported {
            let reason = "DNS options are unsupported in this batch";
            return Err(ConfigError::Unsupported(if names.is_empty() {
                reason.into()
            } else {
                format!("{reason}: {}", names.join(", "))
            }));
        }
        Ok(())
    }
}

fn valid_fallback_domain(domain: &str) -> bool {
    if domain.is_empty()
        || domain.ends_with('.')
        || domain.chars().next().is_some_and(char::is_whitespace)
        || domain.chars().next_back().is_some_and(char::is_whitespace)
    {
        return false;
    }
    let multi_label = domain.contains('.');
    domain.split('.').enumerate().all(|(index, label)| {
        (index == 0 || !label.is_empty())
            && (!label.contains('+') || index == 0 && label == "+" && multi_label)
            && (!label.contains('*') || label == "*")
    })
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
        "default-nameserver" => value.as_sequence().is_some_and(Vec::is_empty),
        "nameserver-policy" | "proxy-server-nameserver-policy" => value
            .as_mapping()
            .is_some_and(serde_yaml::Mapping::is_empty),
        "direct-nameserver-follow-policy" | "prefer-h3" => value.as_bool() == Some(false),
        "listen-routing-mark" => value.as_i64() == Some(0),
        "fake-ip-range6" => value.as_str() == Some(""),
        _ => false,
    }
}

// Only fixed, recognized names may appear in diagnostics. Unknown keys and
// their values may contain credentials or control characters.
fn known_option_name(key: &str) -> Option<&'static str> {
    match key {
        "default-nameserver" => Some("dns.default-nameserver"),
        "nameserver-policy" => Some("dns.nameserver-policy"),
        "proxy-server-nameserver-policy" => Some("dns.proxy-server-nameserver-policy"),
        "direct-nameserver-follow-policy" => Some("dns.direct-nameserver-follow-policy"),
        "prefer-h3" => Some("dns.prefer-h3"),
        "listen-routing-mark" => Some("dns.listen-routing-mark"),
        "fake-ip-range6" => Some("dns.fake-ip-range6"),
        "cache-algorithm" => Some("dns.cache-algorithm"),
        "cache-max-size" => Some("dns.cache-max-size"),
        "ipv6-timeout" => Some("dns.ipv6-timeout"),
        _ => None,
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

#[cfg(test)]
#[path = "respect_rules_config_tests.rs"]
mod respect_rules_config_tests;
