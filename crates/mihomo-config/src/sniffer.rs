//! Bounded TCP sniff policy. Protocol parsing and stream ownership belong to callers.
use std::{fmt, marker::PhantomData, net::IpAddr};

use ipnet::IpNet;
use serde::{
    de::{MapAccess, SeqAccess, Visitor},
    Deserialize, Deserializer,
};

use crate::{valid_policy_domain, ConfigError};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SniffPlan {
    pub http: Option<bool>,
    pub tls: Option<bool>,
}

#[derive(Clone, PartialEq, Deserialize)]
#[serde(default, rename_all = "kebab-case", deny_unknown_fields)]
pub struct Sniffer {
    pub enable: bool,
    pub override_destination: bool,
    pub parse_pure_ip: bool,
    pub force_dns_mapping: bool,
    #[serde(deserialize_with = "protocols")]
    sniff: Vec<(String, ProtocolOptions)>,
    #[serde(deserialize_with = "strings")]
    sniffing: Vec<String>,
    #[serde(deserialize_with = "ports")]
    port_whitelist: Vec<PortRange>,
    #[serde(deserialize_with = "strings")]
    force_domain: Vec<String>,
    #[serde(deserialize_with = "strings")]
    skip_domain: Vec<String>,
    #[serde(deserialize_with = "addresses")]
    skip_src_address: Vec<Address>,
    #[serde(deserialize_with = "addresses")]
    skip_dst_address: Vec<Address>,
}
impl Default for Sniffer {
    fn default() -> Self {
        Self {
            enable: false,
            override_destination: true,
            parse_pure_ip: true,
            force_dns_mapping: true,
            sniff: Vec::new(),
            sniffing: Vec::new(),
            port_whitelist: Vec::new(),
            force_domain: Vec::new(),
            skip_domain: Vec::new(),
            skip_src_address: Vec::new(),
            skip_dst_address: Vec::new(),
        }
    }
}
impl fmt::Debug for Sniffer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Sniffer")
            .field("enable", &self.enable)
            .field("protocol_count", &self.sniff.len())
            .finish_non_exhaustive()
    }
}
#[derive(Clone, PartialEq, Default, Deserialize)]
#[serde(default, rename_all = "kebab-case", deny_unknown_fields)]
struct ProtocolOptions {
    #[serde(deserialize_with = "ports")]
    ports: Vec<PortRange>,
    override_destination: Option<bool>,
}
#[derive(Clone, PartialEq)]
struct PortRange(u16, u16);
impl<'de> Deserialize<'de> for PortRange {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct Port;
        impl Visitor<'_> for Port {
            type Value = PortRange;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a port or port range")
            }
            fn visit_u64<E: serde::de::Error>(self, n: u64) -> Result<Self::Value, E> {
                let n = u16::try_from(n)
                    .ok()
                    .ok_or_else(|| E::custom("invalid sniff port"))?;
                Ok(PortRange(n, n))
            }
            fn visit_i64<E: serde::de::Error>(self, n: i64) -> Result<Self::Value, E> {
                self.visit_u64(n.try_into().map_err(|_| E::custom("invalid sniff port"))?)
            }
            fn visit_str<E: serde::de::Error>(self, s: &str) -> Result<Self::Value, E> {
                if s.len() > 11 {
                    return Err(E::custom("invalid sniff port range"));
                }
                let (a, b) = s.split_once('-').unwrap_or((s, s));
                let parse = |s: &str| s.parse::<u16>().ok();
                let (a, b) = parse(a)
                    .zip(parse(b))
                    .ok_or_else(|| E::custom("invalid sniff port range"))?;
                Ok(PortRange(a.min(b), a.max(b)))
            }
        }
        d.deserialize_any(Port)
    }
}
#[derive(Clone, PartialEq)]
struct Address(IpNet);
impl<'de> Deserialize<'de> for Address {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let raw = Text::<64>::deserialize(d)?.0;
        let mut address = raw
            .parse::<IpAddr>()
            .map(|ip| IpNet::from(ip.to_canonical()))
            .or_else(|_| raw.parse::<IpNet>())
            .map_err(|_| serde::de::Error::custom("invalid sniff address"))?;
        if let IpNet::V6(net) = address {
            if let Some(ip) = net
                .addr()
                .to_ipv4_mapped()
                .filter(|_| net.prefix_len() >= 96)
            {
                address = IpNet::new(ip.into(), net.prefix_len() - 96)
                    .map_err(|_| serde::de::Error::custom("invalid sniff address"))?;
            }
        }
        Ok(Self(address))
    }
}
fn list<'de, D: Deserializer<'de>, T: Deserialize<'de>, const MAX: usize>(
    d: D,
) -> Result<Vec<T>, D::Error> {
    struct Items<T, const MAX: usize>(PhantomData<T>);
    impl<'de, T: Deserialize<'de>, const MAX: usize> Visitor<'de> for Items<T, MAX> {
        type Value = Vec<T>;
        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("a bounded sniff option list")
        }
        fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
            let mut out = Vec::new();
            while let Some(item) = seq.next_element()? {
                if out.len() == MAX {
                    return Err(serde::de::Error::custom(
                        "sniff option list exceeds capacity",
                    ));
                }
                out.push(item);
            }
            Ok(out)
        }
    }
    d.deserialize_seq(Items::<T, MAX>(PhantomData))
}
struct Text<const MAX: usize>(String);
impl<'de, const MAX: usize> Deserialize<'de> for Text<MAX> {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct BoundedText<const MAX: usize>;
        impl<const MAX: usize> Visitor<'_> for BoundedText<MAX> {
            type Value = Text<MAX>;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a bounded sniff option string")
            }
            fn visit_str<E: serde::de::Error>(self, value: &str) -> Result<Self::Value, E> {
                if value.len() > MAX {
                    return Err(E::custom("sniff option exceeds its byte bound"));
                }
                Ok(Text(value.to_owned()))
            }
        }
        d.deserialize_any(BoundedText::<MAX>)
    }
}
fn strings<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<String>, D::Error> {
    list::<D, Text<253>, 256>(d).map(|items| items.into_iter().map(|text| text.0).collect())
}
fn addresses<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<Address>, D::Error> {
    list::<D, Address, 256>(d)
}
fn ports<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<PortRange>, D::Error> {
    list::<D, PortRange, 64>(d)
}
fn protocols<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<(String, ProtocolOptions)>, D::Error> {
    struct Protocols;
    impl<'de> Visitor<'de> for Protocols {
        type Value = Vec<(String, ProtocolOptions)>;
        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("a sniff protocol map")
        }
        fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
            let mut out: Self::Value = Vec::new();
            while let Some(Text(name)) = map.next_key::<Text<32>>()? {
                if name.len() > 32
                    || out.len() == 8
                    || out
                        .iter()
                        .any(|(prior, _)| prior.eq_ignore_ascii_case(&name))
                {
                    return Err(serde::de::Error::custom(
                        "invalid or repeated sniff protocol",
                    ));
                }
                out.push((name, map.next_value()?));
            }
            Ok(out)
        }
    }
    d.deserialize_map(Protocols)
}
fn domain_pattern(value: &str) -> bool {
    value.len() <= 253
        && valid_policy_domain(value)
        && !value.chars().any(|c| {
            c.is_whitespace() || c.is_control() || matches!(c, '/' | ':' | '@' | '?' | '#' | '\\')
        })
        && value.split('.').all(|label| label.len() <= 63)
}
fn matches(pattern: &str, host: &str) -> bool {
    let (suffix, recursive, apex) = if let Some(s) = pattern.strip_prefix("+.") {
        (s, true, true)
    } else if let Some(s) = pattern.strip_prefix('.') {
        (s, true, false)
    } else {
        (pattern, false, false)
    };
    let n = suffix.split('.').count();
    let count = host.split('.').count();
    (if recursive {
        count > n || apex && count == n
    } else {
        count == n
    }) && suffix
        .rsplit('.')
        .zip(host.rsplit('.'))
        .all(|(a, b)| a == "*" || a.eq_ignore_ascii_case(b))
}
impl Sniffer {
    pub(crate) fn validate(&self) -> Result<(), ConfigError> {
        if self
            .force_domain
            .iter()
            .chain(&self.skip_domain)
            .any(|value| !domain_pattern(value))
            || self
                .sniffing
                .iter()
                .any(|name| name.len() > 32 || name.chars().any(char::is_control))
        {
            return Err(ConfigError::validation(
                "sniffer",
                "invalid bounded domain or protocol option",
            ));
        }
        let supported =
            |name: &str| name.eq_ignore_ascii_case("HTTP") || name.eq_ignore_ascii_case("TLS");
        if self.enable
            && if self.sniff.is_empty() {
                self.sniffing.iter().any(|name| !supported(name))
            } else {
                self.sniff.iter().any(|(name, _)| !supported(name))
            }
        {
            return Err(ConfigError::Unsupported(
                "sniffer protocol is not yet supported; only TCP HTTP and TLS are available".into(),
            ));
        }
        Ok(())
    }
    pub fn allows_host(&self, host: &str) -> bool {
        !host.is_empty()
            && host.parse::<IpAddr>().is_err()
            && domain_pattern(host)
            && !host.starts_with('.')
            && !host.contains(['*', '+'])
            && host.split('.').all(|label| {
                !label.is_empty()
                    && !label.starts_with('-')
                    && !label.ends_with('-')
                    && label
                        .chars()
                        .all(|c| c.is_alphanumeric() || matches!(c, '-' | '_'))
            })
            && !self
                .skip_domain
                .iter()
                .any(|pattern| matches(pattern, host))
    }
    pub fn plan(
        &self,
        host: Option<&str>,
        dns_mapping: bool,
        source: Option<IpAddr>,
        destination: Option<IpAddr>,
        port: u16,
    ) -> Option<SniffPlan> {
        if !self.enable
            || port == 0
            || source.is_some_and(|ip| {
                self.skip_src_address
                    .iter()
                    .any(|net| net.0.contains(&ip.to_canonical()))
            })
            || destination.is_some_and(|ip| {
                self.skip_dst_address
                    .iter()
                    .any(|net| net.0.contains(&ip.to_canonical()))
            })
        {
            return None;
        }
        let eligible = host.is_none() && destination.is_some() && self.parse_pure_ip
            || dns_mapping && self.force_dns_mapping
            || host.is_some_and(|host| {
                self.force_domain
                    .iter()
                    .any(|pattern| matches(pattern, host))
            });
        if !eligible {
            return None;
        }
        let includes = |ports: &[PortRange], default_port: u16| {
            if ports.is_empty() {
                port == default_port
            } else {
                ports.iter().any(|r| (r.0..=r.1).contains(&port))
            }
        };
        let selected = |name: &str, default_port: u16| {
            if self.sniff.is_empty() {
                (self.sniffing.iter().any(|p| p.eq_ignore_ascii_case(name))
                    && includes(&self.port_whitelist, default_port))
                .then_some(self.override_destination)
            } else {
                self.sniff
                    .iter()
                    .find(|(p, _)| p.eq_ignore_ascii_case(name))
                    .filter(|(_, options)| includes(&options.ports, default_port))
                    .map(|(_, options)| {
                        options
                            .override_destination
                            .unwrap_or(self.override_destination)
                    })
            }
        };
        let plan = SniffPlan {
            http: selected("HTTP", 80),
            tls: selected("TLS", 443),
        };
        (plan.http.is_some() || plan.tls.is_some()).then_some(plan)
    }
}

#[cfg(test)]
#[path = "sniffer_tests.rs"]
mod tests;
