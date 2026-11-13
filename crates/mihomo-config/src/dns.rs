use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::net::{IpAddr, SocketAddr};

use ipnet::{IpNet, Ipv4Net};
use mihomo_geodata::geosite::validate_selector;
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
    #[serde(deserialize_with = "deserialize_cache_algorithm")]
    pub cache_algorithm: String,
    #[serde(deserialize_with = "deserialize_cache_max_size")]
    pub cache_max_size: usize,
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
    #[serde(deserialize_with = "deserialize_nameservers")]
    pub default_nameserver: Vec<String>,
    pub nameserver_policy: NameserverPolicy,
    pub proxy_server_nameserver_policy: NameserverPolicy,
    pub direct_nameserver_follow_policy: bool,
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
            cache_algorithm: "lru".into(),
            cache_max_size: 0,
            listen: String::new(),
            enhanced_mode: None,
            ipv6: false,
            use_hosts: true,
            use_system_hosts: true,
            nameserver: Vec::new(),
            proxy_server_nameserver: Vec::new(),
            direct_nameserver: Vec::new(),
            default_nameserver: Vec::new(),
            nameserver_policy: NameserverPolicy::default(),
            proxy_server_nameserver_policy: NameserverPolicy::default(),
            direct_nameserver_follow_policy: false,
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
            .field("cache_algorithm_bytes", &self.cache_algorithm.len())
            .field("cache_max_size", &self.cache_max_size)
            .field("ipv6", &self.ipv6)
            .field("nameserver_count", &self.nameserver.len())
            .field(
                "proxy_nameserver_count",
                &self.proxy_server_nameserver.len(),
            )
            .field("direct_nameserver_count", &self.direct_nameserver.len())
            .field("default_nameserver_count", &self.default_nameserver.len())
            .field("nameserver_policy", &self.nameserver_policy)
            .field(
                "proxy_nameserver_policy",
                &self.proxy_server_nameserver_policy,
            )
            .field(
                "direct_nameserver_follow_policy",
                &self.direct_nameserver_follow_policy,
            )
            .field("fallback_nameserver_count", &self.fallback.len())
            .field("fallback_filter", &self.fallback_filter)
            .field("fallback_lazy_query", &self.fallback_lazy_query)
            .field("filter_count", &self.fake_ip_filter.len())
            .finish_non_exhaustive()
    }
}

const DEFAULT_CACHE_CAPACITY: usize = 4096;
const MAX_CACHE_CAPACITY: usize = 65536;
const MAX_CACHE_ALGORITHM_BYTES: usize = 64;

fn deserialize_cache_algorithm<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<String, D::Error> {
    struct AlgorithmVisitor;
    impl<'de> Visitor<'de> for AlgorithmVisitor {
        type Value = String;
        fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
            formatter.write_str("a bounded DNS cache algorithm string or null")
        }
        fn visit_unit<E: de::Error>(self) -> Result<String, E> {
            Ok("lru".into())
        }
        fn visit_str<E: de::Error>(self, value: &str) -> Result<String, E> {
            if value.len() > MAX_CACHE_ALGORITHM_BYTES {
                return Err(E::custom("DNS cache algorithm exceeds its byte bound"));
            }
            Ok(value.to_owned())
        }
    }
    deserializer
        .deserialize_any(AlgorithmVisitor)
        .map_err(|_| de::Error::custom("invalid DNS cache algorithm type or byte bound"))
}

fn deserialize_cache_max_size<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<usize, D::Error> {
    let size = usize::deserialize(deserializer)
        .map_err(|_| de::Error::custom("DNS cache size must be a bounded nonnegative integer"))?;
    if size > MAX_CACHE_CAPACITY {
        return Err(de::Error::custom(
            "DNS cache size exceeds its capacity bound",
        ));
    }
    Ok(size)
}

const MAX_POLICY_ENTRIES: usize = 256;
const MAX_POLICY_KEY_BYTES: usize = 1024;
const MAX_NAMESERVERS: usize = 8;
const MAX_ENDPOINT_BYTES: usize = 4096;
const MAX_POLICY_BYTES: usize = 1024 * 1024;

/// Mapping order is semantic: domain and classifier precedence is compiled by
/// the runtime. Keep the original key and scalar/list values without sorting.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct NameserverPolicy(pub Vec<(String, Vec<String>)>);

impl fmt::Debug for NameserverPolicy {
    fn fmt(&self, output: &mut fmt::Formatter<'_>) -> fmt::Result {
        output
            .debug_struct("NameserverPolicy")
            .field("entry_count", &self.0.len())
            .field(
                "endpoint_count",
                &self.0.iter().map(|(_, values)| values.len()).sum::<usize>(),
            )
            .finish()
    }
}

#[derive(Default)]
struct PolicyBudget(usize);

impl PolicyBudget {
    fn add(&mut self, bytes: usize) -> Result<(), &'static str> {
        self.0 = self
            .0
            .checked_add(bytes)
            .filter(|total| *total <= MAX_POLICY_BYTES)
            .ok_or("DNS nameserver policy exceeds its decoded byte budget")?;
        Ok(())
    }
}

struct PolicyString<'a> {
    budget: &'a mut PolicyBudget,
    limit: usize,
}

impl<'de> DeserializeSeed<'de> for PolicyString<'_> {
    type Value = String;
    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<String, D::Error> {
        deserializer.deserialize_any(self)
    }
}

impl<'de> Visitor<'de> for PolicyString<'_> {
    type Value = String;
    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("a bounded DNS nameserver string")
    }
    fn visit_str<E: de::Error>(self, value: &str) -> Result<String, E> {
        if value.len() > self.limit {
            return Err(E::custom("DNS nameserver string exceeds its byte bound"));
        }
        self.budget.add(value.len()).map_err(E::custom)?;
        Ok(value.to_owned())
    }
    fn visit_string<E: de::Error>(self, value: String) -> Result<String, E> {
        if value.len() > self.limit {
            return Err(E::custom("DNS nameserver string exceeds its byte bound"));
        }
        self.budget.add(value.len()).map_err(E::custom)?;
        Ok(value)
    }
}

struct PolicyServers<'a>(&'a mut PolicyBudget);

struct ExtraPolicyEntry;

impl<'de> DeserializeSeed<'de> for ExtraPolicyEntry {
    type Value = ();
    fn deserialize<D: Deserializer<'de>>(self, _: D) -> Result<(), D::Error> {
        // Refuse an extra item before traversing even an alias-expanded value.
        Err(de::Error::custom(
            "DNS nameserver policy count bound exceeded",
        ))
    }
}

impl<'de> DeserializeSeed<'de> for PolicyServers<'_> {
    type Value = Vec<String>;
    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<Self::Value, D::Error> {
        deserializer.deserialize_any(self)
    }
}

impl<'de> Visitor<'de> for PolicyServers<'_> {
    type Value = Vec<String>;
    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("a DNS nameserver string or bounded list of strings")
    }
    fn visit_str<E: de::Error>(self, value: &str) -> Result<Self::Value, E> {
        PolicyString {
            budget: self.0,
            limit: MAX_ENDPOINT_BYTES,
        }
        .visit_str(value)
        .map(|value| vec![value])
    }
    fn visit_string<E: de::Error>(self, value: String) -> Result<Self::Value, E> {
        PolicyString {
            budget: self.0,
            limit: MAX_ENDPOINT_BYTES,
        }
        .visit_string(value)
        .map(|value| vec![value])
    }
    fn visit_seq<A: SeqAccess<'de>>(self, mut sequence: A) -> Result<Self::Value, A::Error> {
        let mut values = Vec::new();
        loop {
            if values.len() == MAX_NAMESERVERS {
                let _: Option<()> = sequence.next_element_seed(ExtraPolicyEntry)?;
                return Ok(values);
            }
            let Some(value) = sequence.next_element_seed(PolicyString {
                budget: &mut *self.0,
                limit: MAX_ENDPOINT_BYTES,
            })?
            else {
                return Ok(values);
            };
            values.push(value);
        }
    }
}

impl<'de> Deserialize<'de> for NameserverPolicy {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct PolicyVisitor;
        impl<'de> Visitor<'de> for PolicyVisitor {
            type Value = NameserverPolicy;
            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("a DNS nameserver policy mapping")
            }
            fn visit_unit<E: de::Error>(self) -> Result<Self::Value, E> {
                Ok(NameserverPolicy::default())
            }
            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
                let mut entries = Vec::new();
                let mut budget = PolicyBudget::default();
                loop {
                    if entries.len() == MAX_POLICY_ENTRIES {
                        let _: Option<()> = map.next_key_seed(ExtraPolicyEntry)?;
                        break;
                    }
                    let Some(key) = map.next_key_seed(PolicyString {
                        budget: &mut budget,
                        limit: MAX_POLICY_KEY_BYTES,
                    })?
                    else {
                        break;
                    };
                    if entries.iter().any(|(seen, _)| seen == &key) {
                        return Err(de::Error::custom("duplicate DNS nameserver policy key"));
                    }
                    let values = map.next_value_seed(PolicyServers(&mut budget))?;
                    entries.push((key, values));
                }
                Ok(NameserverPolicy(entries))
            }
        }
        deserializer
            .deserialize_any(PolicyVisitor)
            .map_err(|_| de::Error::custom("invalid DNS nameserver policy shape or decoded bounds"))
    }
}

fn deserialize_nameservers<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<Vec<String>, D::Error> {
    // Unlike a policy value, this field must be a native list, including [].
    deserializer
        .deserialize_seq(PolicyServers(&mut PolicyBudget::default()))
        .map_err(|_| de::Error::custom("invalid DNS default nameserver list or decoded bounds"))
}

impl NameserverPolicy {
    fn validate_resources(&self) -> Result<(), ConfigError> {
        let mut budget = PolicyBudget::default();
        let mut keys = BTreeSet::new();
        if self.0.len() > MAX_POLICY_ENTRIES {
            return Err(policy_error());
        }
        for (key, servers) in &self.0 {
            if key.len() > MAX_POLICY_KEY_BYTES
                || !keys.insert(key)
                || servers.len() > MAX_NAMESERVERS
            {
                return Err(policy_error());
            }
            budget.add(key.len()).map_err(|_| policy_error())?;
            for server in servers {
                if server.len() > MAX_ENDPOINT_BYTES {
                    return Err(policy_error());
                }
                budget.add(server.len()).map_err(|_| policy_error())?;
            }
        }
        Ok(())
    }
}

fn policy_error() -> ConfigError {
    ConfigError::validation(
        "dns.nameserver-policy",
        "invalid policy structure or resource bounds",
    )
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
        for selector in &self.geosite {
            validate_selector(selector).map_err(|_| {
                ConfigError::validation("dns.fallback-filter.geosite", "invalid GeoSite selector")
            })?;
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

#[derive(Clone, PartialEq, Eq)]
pub enum DnsUpstream {
    Plain {
        transport: DnsTransport,
        address: SocketAddr,
    },
    Tls {
        host: String,
        port: u16,
    },
    Https {
        host: String,
        port: u16,
        path: String,
    },
}

impl fmt::Debug for DnsUpstream {
    fn fmt(&self, output: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Plain { transport, .. } => output
                .debug_struct("Plain")
                .field("transport", transport)
                .finish_non_exhaustive(),
            Self::Https { .. } => output.debug_struct("Https").finish_non_exhaustive(),
            Self::Tls { .. } => output.debug_struct("Tls").finish_non_exhaustive(),
        }
    }
}

impl DnsUpstream {
    pub fn parse(value: &str) -> Result<Self, ConfigError> {
        if value.is_empty()
            || value.len() > MAX_ENDPOINT_BYTES
            || value.trim() != value
            || value.chars().any(char::is_control)
        {
            return Err(upstream_error());
        }
        if let Some(remainder) = value.strip_prefix("tls://") {
            let authority_end = remainder.find(['/', '?', '#']).unwrap_or(remainder.len());
            let authority = &remainder[..authority_end];
            let raw_path = remainder[authority_end..]
                .split(['?', '#'])
                .next()
                .unwrap_or("");
            if authority.contains('@') || !matches!(raw_path, "" | "/") {
                return Err(tls_options_error());
            }
            let url = url::Url::parse(value).map_err(|_| upstream_error())?;
            if !url[url::Position::BeforeUsername..url::Position::BeforeHost].is_empty()
                || url.query().is_some()
                || url.fragment().is_some_and(|fragment| !fragment.is_empty())
                || !matches!(url.path(), "" | "/")
            {
                return Err(tls_options_error());
            }
            let host = match url.host().ok_or_else(upstream_error)? {
                url::Host::Domain(host) => url::Host::parse(host).map_err(|_| upstream_error())?,
                host => host.to_owned(),
            };
            let host = match host {
                url::Host::Domain(host) if valid_tls_identity(&host) => host,
                url::Host::Ipv4(ip) => ip.to_string(),
                url::Host::Ipv6(ip) => ip.to_string(),
                _ => return Err(upstream_error()),
            };
            let port = url.port().unwrap_or(853);
            if port == 0 {
                return Err(upstream_error());
            }
            return Ok(Self::Tls { host, port });
        }
        if let Some(authority) = value.strip_prefix("https://") {
            let raw_authority = authority.split(['/', '?', '#']).next().unwrap_or_default();
            let url = url::Url::parse(value).map_err(|_| upstream_error())?;
            if raw_authority.contains('@')
                || url.query().is_some()
                || url.fragment().is_some_and(|fragment| !fragment.is_empty())
            {
                return Err(ConfigError::Unsupported(
                    "DNS HTTPS userinfo, query and fragment options are not supported".into(),
                ));
            }
            if raw_authority.is_empty() {
                return Err(upstream_error());
            }
            let host = match url.host().ok_or_else(upstream_error)? {
                url::Host::Domain(host) if !host.is_empty() && host.len() <= 253 => host.to_owned(),
                url::Host::Ipv4(ip) => ip.to_string(),
                url::Host::Ipv6(ip) => ip.to_string(),
                _ => return Err(upstream_error()),
            };
            let port = url.port().unwrap_or(443);
            if port == 0 {
                return Err(upstream_error());
            }
            return Ok(Self::Https {
                host,
                port,
                path: if url.path().is_empty() {
                    "/".into()
                } else {
                    url.path().into()
                },
            });
        }
        if value.contains("://") && !value.starts_with("udp://") && !value.starts_with("tcp://") {
            return Err(ConfigError::Unsupported(
                "DNS upstream protocol is not supported".into(),
            ));
        }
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
        Ok(Self::Plain { transport, address })
    }
}

// The normalized DNS identity follows rustls-pki-types' DNS name grammar.
// IP identities are handled separately above; no trust-store IO is needed here.
fn valid_tls_identity(host: &str) -> bool {
    let labels = host.strip_suffix('.').unwrap_or(host);
    host.len() <= 253
        && labels.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-'))
        })
        && labels
            .rsplit('.')
            .next()
            .is_some_and(|label| !label.bytes().all(|byte| byte.is_ascii_digit()))
}

fn tls_options_error() -> ConfigError {
    ConfigError::Unsupported(
        "DNS TLS userinfo, query, fragment and path options are not supported".into(),
    )
}

fn upstream_error() -> ConfigError {
    ConfigError::validation("dns", "invalid DNS upstream URL, host or port")
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FakeIpFilterMode {
    Blacklist,
    Whitelist,
}

impl Dns {
    /// Zero selects the bounded default; it does not disable ordinary caching.
    pub fn cache_capacity(&self) -> usize {
        if self.cache_max_size == 0 {
            DEFAULT_CACHE_CAPACITY
        } else {
            self.cache_max_size
        }
    }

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

    /// Collect active GeoSite requirements without reading a database.
    pub fn geosite_selectors(&self) -> Result<Vec<String>, ConfigError> {
        if !self.enable {
            return Ok(Vec::new());
        }
        let mut selectors = Vec::new();
        let mut add = |selector: &str| -> Result<(), ConfigError> {
            validate_selector(selector)
                .map_err(|_| ConfigError::validation("dns", "invalid GeoSite selector"))?;
            if !selectors.iter().any(|seen| seen == selector) {
                if selectors.len() == 64 {
                    return Err(ConfigError::validation(
                        "dns",
                        "at most 64 GeoSite selectors are allowed",
                    ));
                }
                selectors.push(selector.to_owned());
            }
            Ok(())
        };
        for policy in [
            &self.nameserver_policy,
            &self.proxy_server_nameserver_policy,
        ] {
            for (key, _) in &policy.0 {
                if key.to_ascii_lowercase().starts_with("geosite:") {
                    for selector in key[8..].split(',') {
                        add(selector)?;
                    }
                }
            }
        }
        if !self.fallback.is_empty() {
            for selector in &self.fallback_filter.geosite {
                add(selector)?;
            }
        }
        if self.resolved_enhanced_mode()? == Some(EnhancedMode::FakeIp) {
            for pattern in &self.fake_ip_filter {
                if let Some(payload) = fake_ip_geosite_payload(pattern) {
                    for selector in payload.split(',') {
                        add(selector)?;
                    }
                }
            }
        }
        Ok(selectors)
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
            self.validate_upstream(server)?;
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
        if self.cache_algorithm.len() > MAX_CACHE_ALGORITHM_BYTES {
            return Err(ConfigError::validation(
                "dns.cache-algorithm",
                "cache algorithm exceeds its byte bound",
            ));
        }
        if self.cache_max_size > MAX_CACHE_CAPACITY {
            return Err(ConfigError::validation(
                "dns.cache-max-size",
                "cache size exceeds its capacity bound",
            ));
        }
        self.validate_fallback_resources()?;
        self.nameserver_policy.validate_resources()?;
        self.proxy_server_nameserver_policy.validate_resources()?;
        if self.default_nameserver.len() > MAX_NAMESERVERS
            || self
                .default_nameserver
                .iter()
                .any(|server| server.len() > MAX_ENDPOINT_BYTES)
        {
            return Err(ConfigError::validation(
                "dns.default-nameserver",
                "default nameserver resources exceed their bounds",
            ));
        }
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
        if !self.proxy_server_nameserver_policy.0.is_empty()
            && self.proxy_server_nameserver.is_empty()
        {
            return Err(ConfigError::validation(
                "dns.proxy-server-nameserver",
                "explicit proxy nameservers are required when dns.proxy-server-nameserver-policy is set",
            ));
        }
        self.validate_fallback()?;
        self.geosite_selectors()?;
        self.listen_address()?;
        if self.nameserver.is_empty() {
            return Err(ConfigError::validation(
                "dns.nameserver",
                "at least one explicit nameserver is required",
            ));
        }
        for server in &self.default_nameserver {
            if !matches!(DnsUpstream::parse(server)?, DnsUpstream::Plain { .. }) {
                return Err(ConfigError::Unsupported(
                    "DNS default-nameserver requires literal UDP/TCP endpoints".into(),
                ));
            }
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
                self.validate_upstream(server)?;
            }
        }
        for (path, policy) in [
            ("dns.nameserver-policy", &self.nameserver_policy),
            (
                "dns.proxy-server-nameserver-policy",
                &self.proxy_server_nameserver_policy,
            ),
        ] {
            for (key, servers) in &policy.0 {
                let lower = key.to_ascii_lowercase();
                let valid = if lower.starts_with("geosite:") {
                    key[8..]
                        .split(',')
                        .all(|selector| validate_selector(selector).is_ok())
                } else if lower.starts_with("rule-set:") {
                    key[9..].split(',').all(|name| !name.is_empty())
                } else {
                    key.split(',').all(valid_policy_domain)
                };
                if !valid {
                    return Err(ConfigError::validation(path, "invalid DNS policy selector"));
                }
                for server in servers {
                    self.validate_upstream(server)?;
                }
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

    fn validate_upstream(&self, server: &str) -> Result<(), ConfigError> {
        if let DnsUpstream::Https { host, .. } | DnsUpstream::Tls { host, .. } =
            DnsUpstream::parse(server)?
        {
            if host.parse::<IpAddr>().is_err() && self.default_nameserver.is_empty() {
                return Err(ConfigError::validation(
                    "dns.default-nameserver",
                    "DNS encrypted hostname endpoints require explicit literal bootstrap nameservers",
                ));
            }
        }
        Ok(())
    }
}

/// Go DomainTrie grammar, including Unicode and arbitrary literal label bytes.
/// Comma expansion and classifier prefixes are handled by the policy owner.
pub fn valid_policy_domain(domain: &str) -> bool {
    valid_fallback_domain(domain)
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

/// Extract Go parseDomain's GeoSite payload, ignoring further colon segments.
pub fn fake_ip_geosite_payload(pattern: &str) -> Option<&str> {
    if !pattern.get(..8)?.eq_ignore_ascii_case("geosite:") {
        return None;
    }
    Some(pattern[8..].split(':').next().unwrap_or_default())
}

fn valid_filter(pattern: &str) -> bool {
    if pattern.is_empty()
        || pattern.len() > 253
        || pattern.trim() != pattern
        || pattern.chars().any(char::is_control)
    {
        return false;
    }
    if let Some(payload) = fake_ip_geosite_payload(pattern) {
        return payload
            .split(',')
            .all(|selector| validate_selector(selector).is_ok());
    }
    if pattern.to_ascii_lowercase().starts_with("rule-set:")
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
        "prefer-h3" => value.as_bool() == Some(false),
        "listen-routing-mark" => value.as_i64() == Some(0),
        "fake-ip-range6" => value.as_str() == Some(""),
        _ => false,
    }
}

// Only fixed, recognized names may appear in diagnostics. Unknown keys and
// their values may contain credentials or control characters.
fn known_option_name(key: &str) -> Option<&'static str> {
    match key {
        "prefer-h3" => Some("dns.prefer-h3"),
        "listen-routing-mark" => Some("dns.listen-routing-mark"),
        "fake-ip-range6" => Some("dns.fake-ip-range6"),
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

#[cfg(test)]
#[path = "dns_advanced_tests.rs"]
mod dns_advanced_tests;

#[cfg(test)]
#[path = "dns_cache_config_tests.rs"]
mod dns_cache_config_tests;

#[cfg(test)]
#[path = "dot_config_tests.rs"]
mod dot_config_tests;
