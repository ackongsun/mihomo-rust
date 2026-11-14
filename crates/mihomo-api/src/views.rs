//! Inventory serialization borrows graph names and writes one entry at a time.
//! The bounded writer can stop before a large graph becomes a JSON DOM.
use std::fmt;
use std::fmt::Write as _;

use mihomo_core::ProxyInfo;
use mihomo_rules::{PortKind, Rule};
use serde::ser::{SerializeMap, SerializeSeq};
use serde::{Serialize, Serializer};
use serde_json::Value;

use crate::ApiState;

pub(crate) struct Proxy<'a> {
    state: &'a ApiState,
    info: ProxyInfo<'a>,
}
impl<'a> Proxy<'a> {
    pub(crate) fn new(state: &'a ApiState, name: &str) -> Option<Self> {
        Some(Self {
            state,
            info: state.snapshot.proxy_info(name)?,
        })
    }
    pub(crate) fn is_group(&self) -> bool {
        !self.info.all.is_empty()
    }
}
impl Serialize for Proxy<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut map = serializer.serialize_map(None)?;
        map.serialize_entry("name", self.info.name)?;
        map.serialize_entry("type", self.info.kind)?;
        map.serialize_entry("udp", &self.info.udp)?;
        if self.is_group() {
            map.serialize_entry("all", &self.info.all)?;
            map.serialize_entry("now", &self.info.now)?;
        }
        if let Some(fixed) = self.info.fixed {
            map.serialize_entry("fixed", fixed)?;
        }
        if let Some(stale) = self.info.health_stale {
            map.serialize_entry("health-stale", &stale)?;
            map.serialize_entry(
                "last-probe-age-ms",
                &self
                    .info
                    .last_probe_age
                    .map(|age| age.as_millis().min(u128::from(u64::MAX)) as u64),
            )?;
        }
        if let Some(reason) = self.info.unsupported_reason {
            map.serialize_entry("unsupported", reason)?;
        }
        let mut health = Value::Object(Default::default());
        self.state.health.overlay_proxy(self.info.name, &mut health);
        if let Some(fields) = health.as_object() {
            for (key, value) in fields {
                map.serialize_entry(key, value)?;
            }
        }
        map.end()
    }
}

pub(crate) struct Inventory<'a>(pub(crate) &'a ApiState);
impl Serialize for Inventory<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut map = serializer.serialize_map(Some(1))?;
        map.serialize_entry("proxies", &ProxyMap(self.0))?;
        map.end()
    }
}
struct ProxyMap<'a>(&'a ApiState);
impl Serialize for ProxyMap<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut map = serializer.serialize_map(None)?;
        for name in self.0.snapshot.proxy_names() {
            if let Some(proxy) = Proxy::new(self.0, name) {
                map.serialize_entry(name, &proxy)?;
            }
        }
        map.end()
    }
}

pub(crate) struct Groups<'a>(pub(crate) &'a ApiState);
impl Serialize for Groups<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut map = serializer.serialize_map(Some(1))?;
        map.serialize_entry("proxies", &GroupList(self.0))?;
        map.end()
    }
}
struct GroupList<'a>(&'a ApiState);
impl Serialize for GroupList<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut list = serializer.serialize_seq(None)?;
        for name in self.0.snapshot.proxy_names() {
            if let Some(proxy) = Proxy::new(self.0, name).filter(Proxy::is_group) {
                list.serialize_element(&proxy)?;
            }
        }
        list.end()
    }
}

pub(crate) struct Rules<'a>(pub(crate) &'a [Rule]);
impl Serialize for Rules<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut map = serializer.serialize_map(Some(1))?;
        map.serialize_entry("rules", &RuleList(self.0))?;
        map.end()
    }
}
struct RuleList<'a>(&'a [Rule]);
impl Serialize for RuleList<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut list = serializer.serialize_seq(Some(self.0.len()))?;
        for (index, rule) in self.0.iter().enumerate() {
            list.serialize_element(&RuleEntry { index, rule })?;
        }
        list.end()
    }
}
struct RuleEntry<'a> {
    index: usize,
    rule: &'a Rule,
}
impl Serialize for RuleEntry<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut map = serializer.serialize_map(Some(5))?;
        map.serialize_entry("index", &self.index)?;
        match self.rule {
            Rule::Match { .. } => {
                map.serialize_entry("type", "Match")?;
                map.serialize_entry("payload", "")?;
            }
            Rule::Domain { host, .. } => {
                map.serialize_entry("type", "Domain")?;
                map.serialize_entry("payload", host)?;
            }
            Rule::DomainSuffix { suffix, .. } => {
                map.serialize_entry("type", "DomainSuffix")?;
                map.serialize_entry("payload", suffix)?;
            }
            Rule::DomainKeyword { keyword, .. } => {
                map.serialize_entry("type", "DomainKeyword")?;
                map.serialize_entry("payload", keyword)?;
            }
            Rule::RuleSet { provider, .. } => {
                map.serialize_entry("type", "RuleSet")?;
                map.serialize_entry("payload", provider)?;
            }
            Rule::ProcessName { name, .. } => {
                map.serialize_entry("type", "ProcessName")?;
                map.serialize_entry("payload", name)?;
            }
            Rule::IpCidr { net, .. } => {
                map.serialize_entry("type", "IPCIDR")?;
                map.serialize_entry("payload", &DisplayPayload(net))?;
            }
            Rule::SrcIpCidr { net, .. } => {
                map.serialize_entry("type", "SrcIPCIDR")?;
                map.serialize_entry("payload", &DisplayPayload(net))?;
            }
            Rule::IpSuffix {
                source, payload, ..
            } => {
                map.serialize_entry("type", if *source { "SrcIPSuffix" } else { "IPSuffix" })?;
                map.serialize_entry("payload", payload)?;
            }
            Rule::Network { network, .. } => {
                map.serialize_entry("type", "Network")?;
                map.serialize_entry("payload", network.as_str())?;
            }
            Rule::Port { kind, payload, .. } => {
                map.serialize_entry(
                    "type",
                    match kind {
                        PortKind::Source => "SrcPort",
                        PortKind::Destination => "DstPort",
                        PortKind::Inbound => "InPort",
                    },
                )?;
                map.serialize_entry("payload", payload)?;
            }
            Rule::GeoIp { country, .. } => {
                map.serialize_entry("type", "GeoIP")?;
                map.serialize_entry("payload", &DisplayPayload(&UpperAscii(country)))?;
            }
            Rule::GeoSite { category, .. } => {
                map.serialize_entry("type", "GeoSite")?;
                map.serialize_entry("payload", category)?;
            }
        }
        map.serialize_entry("proxy", self.rule.target())?;
        map.serialize_entry("size", &-1)?;
        map.end()
    }
}
struct DisplayPayload<'a, T: fmt::Display + ?Sized>(&'a T);
impl<T: fmt::Display + ?Sized> Serialize for DisplayPayload<'_, T> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(self.0)
    }
}
struct UpperAscii<'a>(&'a str);
impl fmt::Display for UpperAscii<'_> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        for character in self.0.chars() {
            formatter.write_char(character.to_ascii_uppercase())?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::Rules;

    #[test]
    fn geosite_inventory_keeps_selector_identity_without_opening_resources() {
        let rules = [mihomo_rules::parse_rule("GEOSITE,!Test@mobile,Choice").unwrap()];
        assert_eq!(
            serde_json::to_value(Rules(&rules)).unwrap(),
            serde_json::json!({"rules":[{"index":0,"type":"GeoSite","payload":"!Test@mobile","proxy":"Choice","size":-1}]})
        );
    }

    #[test]
    fn rule_set_views_keep_go_fields_without_modifier_specific_extra() {
        let rules = ["", ",src", ",no-resolve", ",no-resolve,src"].map(|modifiers| {
            mihomo_rules::parse_rule(&format!("RULE-SET,Provider Name,Outer Target{modifiers}"))
                .unwrap()
        });
        let actual = serde_json::to_value(Rules(&rules)).unwrap();
        let expected = serde_json::json!({"rules": [
            {"index":0,"type":"RuleSet","payload":"Provider Name","proxy":"Outer Target","size":-1},
            {"index":1,"type":"RuleSet","payload":"Provider Name","proxy":"Outer Target","size":-1},
            {"index":2,"type":"RuleSet","payload":"Provider Name","proxy":"Outer Target","size":-1},
            {"index":3,"type":"RuleSet","payload":"Provider Name","proxy":"Outer Target","size":-1},
        ]});
        assert_eq!(actual, expected);
    }
}
