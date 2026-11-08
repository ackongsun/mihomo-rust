use std::collections::BTreeMap;
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use ipnet::{IpNet, Ipv4Net, Ipv6Net};
use serde::{Deserialize, Deserializer};
use serde_yaml::Value;

use crate::{ConfigError, Dns};

/// Linux TUN configuration for the bounded Rust TCP/UDP stack. `mixed` is the
/// compatible configuration name; it does not load the Go gVisor implementation.
/// This first Rust subset defaults to mixed and local ICMP echo replies; Go
/// defaults to gVisor and permits real ICMP forwarding. Route automation is off.
#[derive(Clone, PartialEq, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct Tun {
    pub enable: bool,
    #[serde(deserialize_with = "deserialize_string")]
    pub device: String,
    #[serde(deserialize_with = "deserialize_stack")]
    pub stack: String,
    #[serde(deserialize_with = "deserialize_mtu")]
    pub mtu: u16,
    #[serde(deserialize_with = "deserialize_strings")]
    pub dns_hijack: Vec<String>,
    pub disable_icmp_forwarding: bool,
    pub auto_route: bool,
    pub auto_redirect: bool,
    pub auto_detect_interface: bool,
    pub strict_route: bool,
    pub gso: bool,
    /// Retained only to reject unsupported active options; never included in Debug.
    #[serde(flatten)]
    pub extra: BTreeMap<String, Value>,
}

impl Default for Tun {
    fn default() -> Self {
        Self {
            enable: false,
            device: "mihomo-tun".into(),
            stack: "mixed".into(),
            mtu: 9000,
            dns_hijack: vec!["0.0.0.0:53".into()],
            disable_icmp_forwarding: true,
            auto_route: false,
            auto_redirect: false,
            auto_detect_interface: false,
            strict_route: false,
            gso: false,
            extra: BTreeMap::new(),
        }
    }
}

impl fmt::Debug for Tun {
    fn fmt(&self, output: &mut fmt::Formatter<'_>) -> fmt::Result {
        output
            .debug_struct("Tun")
            .field("enable", &self.enable)
            .field("mtu", &self.mtu)
            .field("dns_hijack_count", &self.dns_hijack.len())
            .finish_non_exhaustive()
    }
}

/// A DNS destination intercepted for both TCP and UDP. Wildcards currently
/// accept port 53 only, matching the common Go TUN DNS configuration.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TunDnsHijack {
    Any(u16),
    Address(SocketAddr),
}

impl TunDnsHijack {
    pub fn matches(self, destination: SocketAddr) -> bool {
        match self {
            Self::Any(port) => destination.port() == port,
            Self::Address(address) => destination == address,
        }
    }
}

impl Tun {
    pub fn validate(&self) -> Result<(), ConfigError> {
        if !self.enable {
            return Ok(());
        }
        if self.device.is_empty()
            || self.device.len() > 15
            || matches!(self.device.as_str(), "." | ".." | "lo")
            || !self
                .device
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'.' | b'-'))
        {
            return Err(ConfigError::validation(
                "tun.device",
                "expected a nonreserved interface name of 1 to 15 ASCII letters, digits, _, . or -",
            ));
        }
        if !self.stack.eq_ignore_ascii_case("mixed") {
            return Err(ConfigError::Unsupported(
                "tun.stack only mixed is supported".into(),
            ));
        }
        if !(1280..=9000).contains(&self.mtu) {
            return Err(ConfigError::validation(
                "tun.mtu",
                "expected an MTU from 1280 to 9000",
            ));
        }
        for (enabled, reason) in [
            (self.auto_route, "tun.auto-route is not yet supported"),
            (self.auto_redirect, "tun.auto-redirect is not yet supported"),
            (
                self.auto_detect_interface,
                "tun.auto-detect-interface is not yet supported",
            ),
            (self.strict_route, "tun.strict-route is not yet supported"),
            (self.gso, "tun.gso is not yet supported"),
            (
                !self.disable_icmp_forwarding,
                "tun ICMP forwarding is not yet supported; enable disable-icmp-forwarding for local echo replies",
            ),
        ] {
            if enabled {
                return Err(ConfigError::Unsupported(reason.into()));
            }
        }
        if self
            .extra
            .iter()
            .any(|(key, value)| !inert_option(key, value))
        {
            return Err(ConfigError::Unsupported(
                "tun contains unsupported options".into(),
            ));
        }
        self.explicit_dns_hijack()?;
        if !cfg!(target_os = "linux") {
            return Err(ConfigError::Unsupported("tun requires Linux".into()));
        }
        Ok(())
    }

    /// Interface addresses retain the host part of Go's DNS fake-IP prefix.
    /// Assigning these addresses can create connected/local kernel routes;
    /// callers must not interpret auto-route=false as suppressing those routes.
    pub fn resolved_addresses(&self, dns: &Dns, ipv6: bool) -> Result<Vec<IpNet>, ConfigError> {
        let prefix = match dns.fake_ip_range.as_deref() {
            None | Some("") => {
                Ipv4Net::new(Ipv4Addr::new(198, 18, 0, 1), 16).expect("fixed IPv4 prefix")
            }
            Some(value) => value.parse::<Ipv4Net>().map_err(|_| {
                ConfigError::validation("dns.fake-ip-range", "expected an IPv4 prefix")
            })?,
        };
        let address = Ipv4Net::new(prefix.addr(), 30).expect("fixed IPv4 prefix length");
        if !u32::from(prefix.addr())
            .checked_add(1)
            .map(Ipv4Addr::from)
            .is_some_and(|next| address.contains(&next))
        {
            return Err(ConfigError::validation(
                "dns.fake-ip-range",
                "TUN interface prefix must contain the next IPv4 address",
            ));
        }
        let mut addresses = vec![IpNet::V4(address)];
        if ipv6 {
            addresses.push(IpNet::V6(
                Ipv6Net::new(Ipv6Addr::new(0xfdfe, 0xdcba, 0x9876, 0, 0, 0, 0, 1), 126)
                    .expect("fixed IPv6 prefix"),
            ));
        }
        Ok(addresses)
    }

    /// Go additionally intercepts the next address in every interface prefix,
    /// even when the explicit dns-hijack list is empty.
    pub fn resolved_dns_hijack(
        &self,
        dns: &Dns,
        ipv6: bool,
    ) -> Result<Vec<TunDnsHijack>, ConfigError> {
        let mut targets = self.explicit_dns_hijack()?;
        for prefix in self.resolved_addresses(dns, ipv6)? {
            let next = match prefix.addr() {
                IpAddr::V4(address) => IpAddr::V4(Ipv4Addr::from(
                    u32::from(address).checked_add(1).expect("validated peer"),
                )),
                IpAddr::V6(address) => IpAddr::V6(Ipv6Addr::from(
                    u128::from(address).checked_add(1).expect("fixed IPv6 peer"),
                )),
            };
            let target = TunDnsHijack::Address(SocketAddr::new(next, 53));
            if !targets.contains(&target) {
                targets.push(target);
            }
        }
        Ok(targets)
    }

    fn explicit_dns_hijack(&self) -> Result<Vec<TunDnsHijack>, ConfigError> {
        if self.dns_hijack.len() > 32 {
            return Err(ConfigError::validation(
                "tun.dns-hijack",
                "at most 32 DNS hijack targets are allowed",
            ));
        }
        self.dns_hijack
            .iter()
            .map(|value| parse_dns_hijack(value))
            .collect()
    }
}

fn parse_dns_hijack(value: &str) -> Result<TunDnsHijack, ConfigError> {
    let invalid = || {
        ConfigError::validation(
            "tun.dns-hijack",
            "expected any:53, *:53 or a literal IP address and nonzero port, optionally prefixed tcp:// or udp://",
        )
    };
    let value = value
        .strip_prefix("tcp://")
        .or_else(|| value.strip_prefix("udp://"))
        .unwrap_or(value);
    let address = if let Some(port) = value
        .strip_prefix("any:")
        .or_else(|| value.strip_prefix("*:"))
    {
        SocketAddr::new(
            IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            port.parse().map_err(|_| invalid())?,
        )
    } else {
        value.parse::<SocketAddr>().map_err(|_| invalid())?
    };
    if address.port() == 0 {
        return Err(invalid());
    }
    if address.ip().is_unspecified() {
        if address.port() != 53 {
            // Fixed Go ignores the configured port for unspecified addresses
            // and always hijacks :53. Reject that ambiguous form explicitly.
            return Err(ConfigError::Unsupported(
                "tun.dns-hijack wildcard ports other than 53 are not yet supported".into(),
            ));
        }
        Ok(TunDnsHijack::Any(53))
    } else {
        Ok(TunDnsHijack::Address(address))
    }
}

fn inert_option(key: &str, value: &Value) -> bool {
    match key {
        "inet4-address"
        | "inet6-address"
        | "loopback-address"
        | "route-address"
        | "route-address-set"
        | "route-exclude-address"
        | "route-exclude-address-set"
        | "inet4-route-address"
        | "inet6-route-address"
        | "inet4-route-exclude-address"
        | "inet6-route-exclude-address"
        | "include-interface"
        | "exclude-interface"
        | "include-uid"
        | "include-uid-range"
        | "exclude-uid"
        | "exclude-uid-range"
        | "exclude-src-port"
        | "exclude-src-port-range"
        | "exclude-dst-port"
        | "exclude-dst-port-range"
        | "include-android-user"
        | "include-package"
        | "exclude-package"
        | "include-mac-address"
        | "exclude-mac-address" => value.as_sequence().is_some_and(Vec::is_empty),
        "gso-max-size"
        | "iproute2-table-index"
        | "iproute2-rule-index"
        | "auto-redirect-input-mark"
        | "auto-redirect-output-mark"
        | "auto-redirect-iproute2-fallback-rule-index"
        | "udp-timeout"
        | "icmp-timeout"
        | "file-descriptor" => value.as_u64() == Some(0),
        "endpoint-independent-nat" | "recvmsgx" | "sendmsgx" => value.as_bool() == Some(false),
        _ => false,
    }
}

fn deserialize_string<'de, D: Deserializer<'de>>(deserializer: D) -> Result<String, D::Error> {
    match Value::deserialize(deserializer)? {
        Value::String(value) => Ok(value),
        _ => Err(serde::de::Error::custom("TUN option requires a string")),
    }
}

fn deserialize_stack<'de, D: Deserializer<'de>>(deserializer: D) -> Result<String, D::Error> {
    deserialize_string(deserializer).map(|value| value.to_ascii_lowercase())
}

fn deserialize_strings<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<Vec<String>, D::Error> {
    Vec::<Value>::deserialize(deserializer)?
        .into_iter()
        .map(|value| match value {
            Value::String(value) => Ok(value),
            _ => Err(serde::de::Error::custom("TUN DNS targets require strings")),
        })
        .collect()
}

fn deserialize_mtu<'de, D: Deserializer<'de>>(deserializer: D) -> Result<u16, D::Error> {
    u16::deserialize(deserializer).map(|value| if value == 0 { 9000 } else { value })
}
