use std::net::IpAddr;

use mihomo_common::{Destination, FlowMetadata};

use crate::rule::{parse_rule, Rule, RuleError};

/// An ordered, immutable set of compiled rules. Resolution returns the target of
/// the first matching rule; the hot path parses nothing and holds no YAML.
#[derive(Debug)]
pub struct RuleSet {
    rules: Vec<Rule>,
}

impl RuleSet {
    pub fn new(rules: Vec<Rule>) -> Self {
        Self { rules }
    }

    /// Parse and compile an iterator of rule strings, preserving order. Fails on
    /// the first invalid/unsupported rule.
    pub fn from_strings<I, S>(iter: I) -> Result<Self, RuleError>
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        let mut rules = Vec::new();
        for raw in iter {
            rules.push(parse_rule(raw.as_ref())?);
        }
        Ok(Self::new(rules))
    }

    pub fn len(&self) -> usize {
        self.rules.len()
    }

    pub fn is_empty(&self) -> bool {
        self.rules.is_empty()
    }

    /// Return the target of the first matching rule, or `None`.
    ///
    /// `resolved_ip` is the destination IP already resolved by an upper layer; it
    /// lets IP rules match domain flows without the matcher triggering resolution.
    /// A `no-resolve` IP rule therefore simply does not match when the only
    /// destination is an unresolved domain (candidate IP is `None`).
    pub fn resolve(&self, flow: &FlowMetadata, resolved_ip: Option<IpAddr>) -> Option<&str> {
        let host_lower = match &flow.destination {
            Destination::Domain(domain) => Some(domain.to_ascii_lowercase()),
            Destination::Ip(_) => None,
        };
        let dest_ip = flow.destination.as_ip().or(resolved_ip);

        for rule in &self.rules {
            let matched = match rule {
                Rule::Match { .. } => true,
                Rule::Domain { host, .. } => host_lower.as_deref() == Some(host.as_str()),
                Rule::DomainSuffix { suffix, .. } => match host_lower.as_deref() {
                    Some(host) => suffix_matches(host, suffix),
                    None => false,
                },
                Rule::DomainKeyword { keyword, .. } => match host_lower.as_deref() {
                    Some(host) => host.contains(keyword.as_str()),
                    None => false,
                },
                Rule::IpCidr { net, .. } => match dest_ip {
                    Some(ip) => net.contains(&ip),
                    None => false,
                },
                Rule::SrcIpCidr { net, .. } => match flow.source_ip {
                    Some(ip) => net.contains(&ip),
                    None => false,
                },
            };
            if matched {
                return Some(rule.target());
            }
        }
        None
    }
}

/// `host` matches `suffix` when equal, or when it is a subdomain (`suffix` preceded
/// by a `.`). Compared without allocation; both inputs are already lowercase.
fn suffix_matches(host: &str, suffix: &str) -> bool {
    if host == suffix {
        return true;
    }
    if host.len() <= suffix.len() {
        return false;
    }
    let tail_start = host.len() - suffix.len();
    host[tail_start..] == *suffix && host.as_bytes()[tail_start - 1] == b'.'
}

#[cfg(test)]
mod tests {
    use super::*;
    use mihomo_common::Network;
    use std::net::{Ipv4Addr, Ipv6Addr};

    fn tcp_domain(host: &str, port: u16) -> FlowMetadata {
        FlowMetadata::new(Network::Tcp, Destination::Domain(host.into()), port)
    }

    fn tcp_ip(ip: IpAddr, port: u16) -> FlowMetadata {
        FlowMetadata::new(Network::Tcp, Destination::Ip(ip), port)
    }

    #[test]
    fn empty_ruleset_resolves_none() {
        let set = RuleSet::new(Vec::new());
        assert!(set.is_empty());
        assert_eq!(set.resolve(&tcp_domain("a.com", 443), None), None);
    }

    #[test]
    fn from_strings_preserves_order_and_len() {
        let set = RuleSet::from_strings(["DOMAIN,a.com,P1", "MATCH,P2"]).unwrap();
        assert_eq!(set.len(), 2);
        assert!(!set.is_empty());
    }

    #[test]
    fn from_strings_propagates_error() {
        let err = RuleSet::from_strings(["MATCH,DIRECT", "BOGUS,x,Y"]).unwrap_err();
        assert!(matches!(err, RuleError::Unsupported(_)));
    }

    #[test]
    fn first_match_wins() {
        let set = RuleSet::from_strings([
            "DOMAIN-SUFFIX,example.com,FIRST",
            "DOMAIN,api.example.com,SECOND",
            "MATCH,FALLBACK",
        ])
        .unwrap();
        assert_eq!(
            set.resolve(&tcp_domain("api.example.com", 443), None),
            Some("FIRST")
        );
    }

    #[test]
    fn domain_exact_is_case_insensitive() {
        let set = RuleSet::from_strings(["DOMAIN,example.com,P"]).unwrap();
        assert_eq!(set.resolve(&tcp_domain("Example.COM", 80), None), Some("P"));
        assert_eq!(set.resolve(&tcp_domain("sub.example.com", 80), None), None);
    }

    #[test]
    fn domain_suffix_matches_apex_and_subdomain_only() {
        let set = RuleSet::from_strings(["DOMAIN-SUFFIX,example.com,P"]).unwrap();
        assert_eq!(set.resolve(&tcp_domain("example.com", 80), None), Some("P"));
        assert_eq!(
            set.resolve(&tcp_domain("a.b.example.com", 80), None),
            Some("P")
        );
        // A lookalike that is not a subdomain must NOT match.
        assert_eq!(set.resolve(&tcp_domain("notexample.com", 80), None), None);
        assert_eq!(
            set.resolve(&tcp_domain("example.com.evil.net", 80), None),
            None
        );
    }

    #[test]
    fn domain_keyword_substring() {
        let set = RuleSet::from_strings(["DOMAIN-KEYWORD,google,P"]).unwrap();
        assert_eq!(
            set.resolve(&tcp_domain("mail.google.com", 80), None),
            Some("P")
        );
        assert_eq!(set.resolve(&tcp_domain("goggle.com", 80), None), None);
    }

    #[test]
    fn domain_rules_do_not_match_ip_destinations() {
        let set = RuleSet::from_strings(["DOMAIN-SUFFIX,example.com,P", "MATCH,END"]).unwrap();
        let ip = IpAddr::V4(Ipv4Addr::new(1, 2, 3, 4));
        assert_eq!(set.resolve(&tcp_ip(ip, 80), None), Some("END"));
    }

    #[test]
    fn ip_cidr_matches_ip_destination() {
        let set = RuleSet::from_strings(["IP-CIDR,1.2.3.0/24,DIRECT", "MATCH,PROXY"]).unwrap();
        assert_eq!(
            set.resolve(&tcp_ip(Ipv4Addr::new(1, 2, 3, 9).into(), 80), None),
            Some("DIRECT")
        );
        assert_eq!(
            set.resolve(&tcp_ip(Ipv4Addr::new(1, 2, 4, 9).into(), 80), None),
            Some("PROXY")
        );
    }

    #[test]
    fn ip_cidr6_matches_ipv6_destination() {
        let set = RuleSet::from_strings(["IP-CIDR6,2001:db8::/32,DIRECT", "MATCH,PROXY"]).unwrap();
        let inside = IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1));
        let outside = IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb9, 0, 0, 0, 0, 0, 1));
        assert_eq!(set.resolve(&tcp_ip(inside, 80), None), Some("DIRECT"));
        assert_eq!(set.resolve(&tcp_ip(outside, 80), None), Some("PROXY"));
    }

    #[test]
    fn ip_cidr_matches_domain_via_resolved_ip() {
        let set = RuleSet::from_strings(["IP-CIDR,1.2.3.0/24,DIRECT", "MATCH,PROXY"]).unwrap();
        let flow = tcp_domain("a.com", 80);
        // Unresolved domain: IP rule skipped, MATCH wins.
        assert_eq!(set.resolve(&flow, None), Some("PROXY"));
        // Resolved into the CIDR: IP rule matches.
        assert_eq!(
            set.resolve(&flow, Some(Ipv4Addr::new(1, 2, 3, 4).into())),
            Some("DIRECT")
        );
    }

    #[test]
    fn no_resolve_rule_skips_unresolved_domain() {
        let set =
            RuleSet::from_strings(["IP-CIDR,1.2.3.0/24,DIRECT,no-resolve", "MATCH,PROXY"]).unwrap();
        // With no resolved IP the no-resolve rule must not match.
        assert_eq!(set.resolve(&tcp_domain("a.com", 80), None), Some("PROXY"));
    }

    #[test]
    fn src_ip_cidr_matches_source() {
        let set = RuleSet::from_strings(["SRC-IP-CIDR,192.168.0.0/16,LAN", "MATCH,WAN"]).unwrap();
        let lan = tcp_domain("a.com", 80).with_source_ip(Ipv4Addr::new(192, 168, 5, 5).into());
        let wan = tcp_domain("a.com", 80).with_source_ip(Ipv4Addr::new(8, 8, 8, 8).into());
        let no_src = tcp_domain("a.com", 80);
        assert_eq!(set.resolve(&lan, None), Some("LAN"));
        assert_eq!(set.resolve(&wan, None), Some("WAN"));
        assert_eq!(set.resolve(&no_src, None), Some("WAN"));
    }

    #[test]
    fn match_is_fallback() {
        let set = RuleSet::from_strings(["DOMAIN,a.com,P", "MATCH,DIRECT"]).unwrap();
        assert_eq!(set.resolve(&tcp_domain("b.com", 80), None), Some("DIRECT"));
    }

    #[test]
    fn no_match_returns_none() {
        let set = RuleSet::from_strings(["DOMAIN,a.com,P"]).unwrap();
        assert_eq!(set.resolve(&tcp_domain("b.com", 80), None), None);
    }

    #[test]
    fn suffix_matches_helper_boundaries() {
        assert!(suffix_matches("example.com", "example.com"));
        assert!(suffix_matches("x.example.com", "example.com"));
        assert!(!suffix_matches("notexample.com", "example.com"));
        assert!(!suffix_matches("com", "example.com"));
        assert!(!suffix_matches("", "example.com"));
    }
}
