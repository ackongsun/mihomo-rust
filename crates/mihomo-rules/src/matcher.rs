use std::io;
use std::net::IpAddr;

use mihomo_common::{is_lan_ip as is_lan, FlowMetadata};

use crate::rule::{parse_rule, Rule, RuleError};
use crate::PortKind;

/// An ordered, immutable set of compiled rules. Resolution returns the target of
/// the first matching rule; the hot path parses nothing and holds no YAML.
#[derive(Debug)]
pub struct RuleSet {
    rules: Vec<Rule>,
    needs_process: bool,
}

impl RuleSet {
    pub fn new(rules: Vec<Rule>) -> Self {
        let needs_process = rules
            .iter()
            .any(|rule| matches!(rule, Rule::ProcessName { .. }));
        Self {
            rules,
            needs_process,
        }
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

    /// Compiled rules in their original evaluation order.
    pub fn rules(&self) -> &[Rule] {
        &self.rules
    }

    /// Targets referenced by the compiled rules, including repeated targets.
    pub fn targets(&self) -> impl Iterator<Item = &str> {
        self.rules.iter().map(Rule::target)
    }

    /// Whether startup must initialize a GeoIP database. LAN is a local
    /// address classification and does not require any external resource.
    pub fn needs_geoip(&self) -> bool {
        self.rules.iter().any(Rule::needs_geoip)
    }

    /// Whether the data path needs one local process lookup for each flow.
    pub fn needs_process(&self) -> bool {
        self.needs_process
    }

    /// Return the first matching target without DNS or database access.
    /// Database-backed GeoIP rules do not match through this pure interface;
    /// resource-owning callers must evaluate [`Rule::matches_with_geoip`].
    /// Provider references also do not match without runtime-owned provider data.
    pub fn resolve(&self, flow: &FlowMetadata, resolved_ip: Option<IpAddr>) -> Option<&str> {
        self.resolve_with(flow, resolved_ip, |_| true)
    }

    /// Continue matching when an otherwise matching target is unavailable.
    pub fn resolve_with(
        &self,
        flow: &FlowMetadata,
        resolved_ip: Option<IpAddr>,
        mut accept: impl FnMut(&str) -> bool,
    ) -> Option<&str> {
        self.rules
            .iter()
            .find(|rule| rule.matches(flow, resolved_ip) && accept(rule.target()))
            .map(Rule::target)
    }
}

/// Compare the suffix boundary as bytes so arbitrary UTF-8 cannot panic.
fn suffix_matches(host: &str, suffix: &str) -> bool {
    if host.eq_ignore_ascii_case(suffix) {
        return true;
    }
    let Some(start) = host.len().checked_sub(suffix.len()) else {
        return false;
    };
    start > 0
        && host.as_bytes()[start - 1] == b'.'
        && host.as_bytes()[start..].eq_ignore_ascii_case(suffix.as_bytes())
}

impl Rule {
    /// Whether this inline destination-IP rule may request DNS from its caller.
    /// Provider references return false: their runtime owner preserves each
    /// provider generation's resource needs and classical rule evaluation order.
    pub fn needs_resolution(&self) -> bool {
        matches!(
            self,
            Self::IpCidr {
                no_resolve: false,
                ..
            } | Self::GeoIp {
                no_resolve: false,
                ..
            } | Self::IpSuffix {
                source: false,
                no_resolve: false,
                ..
            }
        )
    }

    pub fn needs_geoip(&self) -> bool {
        matches!(self, Self::GeoIp { country, .. } if country != "lan")
    }

    /// Match through a caller-owned database. Missing IPs and unknown labels
    /// are nonmatches; lookup failures propagate rather than changing routes.
    /// No DNS, file IO, cache or per-flow allocation is introduced here.
    pub fn matches_with_geoip(
        &self,
        flow: &FlowMetadata,
        resolved_ip: Option<IpAddr>,
        mut lookup: impl FnMut(IpAddr, &str) -> io::Result<bool>,
    ) -> io::Result<bool> {
        if let Self::GeoIp { country, .. } = self {
            let Some(ip) = flow.destination.as_ip().or(resolved_ip) else {
                return Ok(false);
            };
            if country != "lan" {
                return lookup(ip, country);
            }
        }
        Ok(self.matches(flow, resolved_ip))
    }

    /// Match normalized flow metadata and an optional IP already resolved by
    /// the caller. Matching itself never performs network I/O or allocates.
    /// Database-backed GeoIP and provider references are false; LAN is evaluated
    /// locally. Provider matching requires the runtime's pinned provider data.
    pub fn matches(&self, flow: &FlowMetadata, resolved_ip: Option<IpAddr>) -> bool {
        let host = flow.routing_host();
        match self {
            Self::Match { .. } => true,
            Self::RuleSet { .. } | Self::GeoSite { .. } => false,
            Self::Network { network, .. } => flow.network == *network,
            Self::Port { kind, ranges, .. } => ranges.contains(match kind {
                PortKind::Source => flow.source_port.unwrap_or(0),
                PortKind::Destination => flow.destination_port,
                PortKind::Inbound => flow.inbound_port.unwrap_or(0),
            }),
            Self::Domain { host: expected, .. } => {
                host.is_some_and(|host| host.eq_ignore_ascii_case(expected))
            }
            Self::DomainSuffix { suffix, .. } => {
                host.is_some_and(|host| suffix_matches(host, suffix))
            }
            Self::DomainKeyword { keyword, .. } => host.is_some_and(|host| {
                !keyword.is_empty()
                    && host
                        .as_bytes()
                        .windows(keyword.len())
                        .any(|window| window.eq_ignore_ascii_case(keyword.as_bytes()))
            }),
            // Match a complete executable basename; ASCII case folding covers
            // the common process-name payloads without allocating per rule.
            Self::ProcessName { name, .. } => flow
                .process_name
                .as_deref()
                .is_some_and(|process| process.eq_ignore_ascii_case(name)),
            Self::IpCidr { net, .. } => flow
                .destination
                .as_ip()
                .or(resolved_ip)
                .is_some_and(|ip| net.contains(&ip)),
            Self::SrcIpCidr { net, .. } => flow.source_ip.is_some_and(|ip| net.contains(&ip)),
            Self::IpSuffix { suffix, source, .. } => {
                let address = if *source {
                    flow.source_ip
                } else {
                    flow.destination.as_ip().or(resolved_ip)
                };
                address.is_some_and(|address| suffix.contains(address))
            }
            Self::GeoIp { country, .. } => {
                country == "lan" && flow.destination.as_ip().or(resolved_ip).is_some_and(is_lan)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use mihomo_common::{Destination, Network};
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
    fn process_rules_match_complete_names_case_insensitively_and_unknown_falls_through() {
        let set = RuleSet::from_strings(["PROCESS-NAME,Curl.EXE,APP", "MATCH,FALLBACK"]).unwrap();
        assert!(set.needs_process());
        let flow = tcp_domain("example.test", 443);
        assert_eq!(set.resolve(&flow, None), Some("FALLBACK"));
        assert_eq!(
            set.resolve(&flow.clone().with_process_name("curl.exe"), None),
            Some("APP")
        );
        assert_eq!(
            set.resolve(&flow.clone().with_process_name("curl.exe.old"), None),
            Some("FALLBACK")
        );
        assert_eq!(
            set.resolve_with(&flow.with_process_name("CURL.EXE"), None, |target| target
                != "APP"),
            Some("FALLBACK")
        );
        assert!(!RuleSet::from_strings(["MATCH,DIRECT"])
            .unwrap()
            .needs_process());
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

    #[test]
    fn resolve_with_continues_after_an_unavailable_target() {
        let rules = RuleSet::from_strings(["DOMAIN,a.com,UNAVAILABLE", "MATCH,DIRECT"]).unwrap();
        assert_eq!(
            rules.resolve_with(&tcp_domain("a.com", 443), None, |target| target
                != "UNAVAILABLE"),
            Some("DIRECT")
        );
        assert_eq!(
            rules.targets().collect::<Vec<_>>(),
            ["UNAVAILABLE", "DIRECT"]
        );
    }

    #[test]
    fn unicode_domains_never_slice_inside_a_character() {
        let rules = RuleSet::from_strings(["DOMAIN-SUFFIX,a,DIRECT", "MATCH,REJECT"]).unwrap();
        assert_eq!(rules.resolve(&tcp_domain("é", 443), None), Some("REJECT"));
        assert_eq!(rules.resolve(&tcp_domain("é.a", 443), None), Some("DIRECT"));
    }
}
