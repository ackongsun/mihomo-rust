//! Runtime snapshot for mihomo-rust.
//!
//! [`RuntimeSnapshot`] is the immutable view the data plane reads: compiled
//! rules plus the frozen outbound name space. It is built once from a validated
//! [`Config`] and, in later batches, swapped atomically on reload; routing
//! parses no strings and holds no YAML on the hot path.
//!
//! This first slice covers rule compilation, the built-in + proxy name space
//! with duplicate detection, and route resolution that folds an optional
//! sniffed host into the flow before matching — mirroring Go mihomo, where a
//! successful sniff overrides the destination host used for rule matching.

use std::net::IpAddr;

use mihomo_common::{Destination, FlowMetadata};
use mihomo_config::{Config, ConfigError};
use mihomo_rules::{RuleError, RuleSet};

/// Outbound names always present in the name space, matching the mihomo-cpp
/// built-in `DIRECT`/`REJECT`/`REJECT-DROP` adapters (RouteId 0/1/2).
const BUILTIN_OUTBOUNDS: [&str; 3] = ["DIRECT", "REJECT", "REJECT-DROP"];

/// Errors produced while building a [`RuntimeSnapshot`].
#[derive(Debug, thiserror::Error)]
pub enum CoreError {
    /// The source configuration failed semantic validation.
    #[error("invalid configuration: {0}")]
    Config(#[from] ConfigError),
    /// A rule string failed to compile.
    #[error("invalid rule set: {0}")]
    Rule(#[from] RuleError),
    /// Two outbounds (built-in or proxy) claimed the same name.
    #[error("duplicate outbound name '{0}'")]
    DuplicateOutbound(String),
}

/// An immutable, hot-path-friendly runtime view compiled from a [`Config`].
#[derive(Debug)]
pub struct RuntimeSnapshot {
    rules: RuleSet,
    /// Sorted, deduplicated outbound name space (built-ins + proxy nodes).
    /// Sorted so membership is a branch-free binary search with no allocation.
    outbounds: Vec<String>,
}

impl RuntimeSnapshot {
    /// Validate `config`, compile its rules and freeze the outbound name space.
    ///
    /// Fails if the configuration is invalid, a rule does not compile, or two
    /// outbounds share a name. On success the snapshot is ready to serve routing
    /// decisions.
    pub fn from_config(config: &Config) -> Result<Self, CoreError> {
        config.validate()?;
        let rules = RuleSet::from_strings(&config.rules)?;

        let mut outbounds: Vec<String> =
            Vec::with_capacity(config.proxies.len() + BUILTIN_OUTBOUNDS.len());
        outbounds.extend(BUILTIN_OUTBOUNDS.iter().map(|name| (*name).to_string()));
        for node in &config.proxies {
            outbounds.push(node.name.trim().to_string());
        }
        outbounds.sort();
        if let Some(window) = outbounds.windows(2).find(|pair| pair[0] == pair[1]) {
            return Err(CoreError::DuplicateOutbound(window[0].clone()));
        }

        Ok(Self { rules, outbounds })
    }

    /// Number of compiled rules.
    pub fn rule_count(&self) -> usize {
        self.rules.len()
    }

    /// Number of names in the frozen outbound name space.
    pub fn outbound_count(&self) -> usize {
        self.outbounds.len()
    }

    /// Whether `name` is a known outbound (a built-in or a configured proxy).
    /// Comparison is case-sensitive, matching the frozen name space.
    pub fn known_outbound(&self, name: &str) -> bool {
        self.outbounds
            .binary_search_by(|candidate| candidate.as_str().cmp(name))
            .is_ok()
    }

    /// Resolve the route target for a flow, or `None` when no rule matches.
    ///
    /// When `sniffed_host` is a non-empty name it overrides the destination host
    /// used for matching, so a sniffed domain wins over an IP-literal
    /// destination (Go mihomo behavior). `resolved_ip` is an already-resolved
    /// destination IP forwarded to IP rules; the snapshot never resolves DNS
    /// itself.
    pub fn resolve_route(
        &self,
        flow: &FlowMetadata,
        sniffed_host: Option<&str>,
        resolved_ip: Option<IpAddr>,
    ) -> Option<&str> {
        match sniffed_host {
            Some(host) if !host.is_empty() => {
                let mut sniffed_flow = FlowMetadata::new(
                    flow.network,
                    Destination::Domain(host.to_string()),
                    flow.destination_port,
                );
                if let Some(source_ip) = flow.source_ip {
                    sniffed_flow = sniffed_flow.with_source_ip(source_ip);
                }
                self.rules.resolve(&sniffed_flow, resolved_ip)
            }
            _ => self.rules.resolve(flow, resolved_ip),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use mihomo_common::Network;
    use mihomo_config::{Dns, General, ProxyNode};
    use std::net::Ipv4Addr;

    /// Build a [`Config`] with the given rule strings and `(name, type)` proxy
    /// nodes. Non-built-in nodes get a synthetic server/port so validation
    /// passes; tests never reference real endpoints.
    fn config<'a, RI, PI>(rules: RI, proxies: PI) -> Config
    where
        RI: IntoIterator<Item = &'a str>,
        PI: IntoIterator<Item = (&'a str, &'a str)>,
    {
        Config {
            general: General::default(),
            dns: Dns::default(),
            proxies: proxies
                .into_iter()
                .map(|(name, kind)| {
                    let builtin = matches!(kind, "direct" | "reject");
                    ProxyNode {
                        name: name.to_string(),
                        kind: kind.to_string(),
                        server: if builtin {
                            None
                        } else {
                            Some("127.0.0.1".into())
                        },
                        port: if builtin { None } else { Some(1080) },
                    }
                })
                .collect(),
            rules: rules.into_iter().map(|rule| rule.to_string()).collect(),
        }
    }

    fn tcp_domain(host: &str, port: u16) -> FlowMetadata {
        FlowMetadata::new(Network::Tcp, Destination::Domain(host.into()), port)
    }

    fn tcp_ip(ip: IpAddr, port: u16) -> FlowMetadata {
        FlowMetadata::new(Network::Tcp, Destination::Ip(ip), port)
    }

    #[test]
    fn from_config_compiles_rules_and_freezes_name_space() {
        let snapshot = RuntimeSnapshot::from_config(&config(
            ["DOMAIN,a.com,P1", "MATCH,DIRECT"],
            [("p1", "ss"), ("p2", "trojan")],
        ))
        .expect("valid config builds");
        assert_eq!(snapshot.rule_count(), 2);
        // DIRECT + REJECT + REJECT-DROP built-ins + p1 + p2.
        assert_eq!(snapshot.outbound_count(), 5);
        assert!(snapshot.known_outbound("DIRECT"));
        assert!(snapshot.known_outbound("REJECT"));
        assert!(snapshot.known_outbound("REJECT-DROP"));
        assert!(snapshot.known_outbound("p1"));
        assert!(snapshot.known_outbound("p2"));
        assert!(!snapshot.known_outbound("missing"));
    }

    #[test]
    fn builtin_only_name_space_when_no_proxies() {
        let snapshot = RuntimeSnapshot::from_config(&config(["MATCH,DIRECT"], [])).unwrap();
        assert_eq!(snapshot.outbound_count(), 3);
        assert!(snapshot.known_outbound("DIRECT"));
        assert!(snapshot.known_outbound("REJECT"));
        assert!(snapshot.known_outbound("REJECT-DROP"));
    }

    #[test]
    fn duplicate_proxy_name_is_rejected() {
        let err = RuntimeSnapshot::from_config(&config([], [("dup", "ss"), ("dup", "ss")]))
            .expect_err("duplicate names must fail");
        assert!(matches!(err, CoreError::DuplicateOutbound(name) if name == "dup"));
    }

    #[test]
    fn proxy_colliding_with_builtin_is_rejected() {
        let err = RuntimeSnapshot::from_config(&config([], [("DIRECT", "ss")]))
            .expect_err("colliding with a built-in must fail");
        assert!(matches!(err, CoreError::DuplicateOutbound(name) if name == "DIRECT"));
    }

    #[test]
    fn name_space_lookup_is_case_sensitive() {
        let snapshot = RuntimeSnapshot::from_config(&config([], [])).unwrap();
        assert!(snapshot.known_outbound("DIRECT"));
        assert!(!snapshot.known_outbound("direct"));
    }

    #[test]
    fn invalid_config_propagates() {
        let mut cfg = config([], []);
        cfg.dns.enhanced_mode = Some("redir-host".into());
        let err = RuntimeSnapshot::from_config(&cfg).expect_err("redir-host is unsupported");
        assert!(matches!(err, CoreError::Config(_)));
    }

    #[test]
    fn invalid_rule_propagates() {
        let err = RuntimeSnapshot::from_config(&config(["BOGUS,x,Y"], []))
            .expect_err("unknown rule type must fail");
        assert!(matches!(err, CoreError::Rule(_)));
    }

    #[test]
    fn resolve_route_matches_domain_without_sniff() {
        let snapshot =
            RuntimeSnapshot::from_config(&config(["DOMAIN,a.com,PROXY", "MATCH,DIRECT"], []))
                .unwrap();
        assert_eq!(
            snapshot.resolve_route(&tcp_domain("a.com", 443), None, None),
            Some("PROXY")
        );
        assert_eq!(
            snapshot.resolve_route(&tcp_domain("b.com", 443), None, None),
            Some("DIRECT")
        );
    }

    #[test]
    fn sniffed_host_overrides_ip_destination() {
        let snapshot =
            RuntimeSnapshot::from_config(&config(["DOMAIN,example.com,PROXY", "MATCH,DIRECT"], []))
                .unwrap();
        let flow = tcp_ip(Ipv4Addr::new(1, 2, 3, 4).into(), 443);
        // Without a sniff the IP destination falls through to MATCH.
        assert_eq!(snapshot.resolve_route(&flow, None, None), Some("DIRECT"));
        // A sniffed domain overrides the IP and hits the DOMAIN rule.
        assert_eq!(
            snapshot.resolve_route(&flow, Some("example.com"), None),
            Some("PROXY")
        );
    }

    #[test]
    fn empty_sniffed_host_is_ignored() {
        let snapshot =
            RuntimeSnapshot::from_config(&config(["DOMAIN,a.com,PROXY", "MATCH,DIRECT"], []))
                .unwrap();
        let flow = tcp_domain("a.com", 443);
        assert_eq!(
            snapshot.resolve_route(&flow, Some(""), None),
            Some("PROXY"),
            "empty sniff must not override the real destination"
        );
    }

    #[test]
    fn sniffed_flow_preserves_source_ip_for_src_rules() {
        let snapshot = RuntimeSnapshot::from_config(&config(
            ["SRC-IP-CIDR,192.168.0.0/16,LAN", "MATCH,WAN"],
            [],
        ))
        .unwrap();
        let flow = tcp_ip(Ipv4Addr::new(1, 2, 3, 4).into(), 443)
            .with_source_ip(Ipv4Addr::new(192, 168, 5, 5).into());
        assert_eq!(
            snapshot.resolve_route(&flow, Some("example.com"), None),
            Some("LAN"),
            "source IP must survive the sniff override"
        );
    }

    #[test]
    fn ip_rule_uses_resolved_ip() {
        let snapshot =
            RuntimeSnapshot::from_config(&config(["IP-CIDR,1.2.3.0/24,DIRECT", "MATCH,PROXY"], []))
                .unwrap();
        let flow = tcp_domain("a.com", 443);
        assert_eq!(snapshot.resolve_route(&flow, None, None), Some("PROXY"));
        assert_eq!(
            snapshot.resolve_route(&flow, None, Some(Ipv4Addr::new(1, 2, 3, 9).into())),
            Some("DIRECT")
        );
    }

    #[test]
    fn no_match_returns_none() {
        let snapshot = RuntimeSnapshot::from_config(&config(["DOMAIN,a.com,PROXY"], [])).unwrap();
        assert_eq!(
            snapshot.resolve_route(&tcp_domain("b.com", 443), None, None),
            None
        );
    }
}
