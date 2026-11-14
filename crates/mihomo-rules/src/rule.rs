use ipnet::IpNet;
use thiserror::Error;

use crate::{IpSuffix, PortKind, PortRanges};

/// A single compiled routing rule.
///
/// Domain arguments are lowercased at parse time so matching is case-insensitive
/// without per-call allocation on the rule side.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Rule {
    Match {
        target: String,
    },
    Domain {
        host: String,
        target: String,
    },
    DomainSuffix {
        suffix: String,
        target: String,
    },
    DomainKeyword {
        keyword: String,
        target: String,
    },
    /// Provider data and its resource requirements belong to the runtime owner.
    RuleSet {
        provider: String,
        target: String,
        no_resolve: bool,
        source: bool,
    },
    Network {
        network: mihomo_common::Network,
        target: String,
    },
    Port {
        kind: PortKind,
        payload: String,
        ranges: PortRanges,
        target: String,
    },
    ProcessName {
        name: String,
        target: String,
    },
    IpCidr {
        net: IpNet,
        target: String,
        /// Carried for the DNS/routing layer: when set, the rule must not trigger
        /// resolution of a domain destination. The matcher itself only compares
        /// against IPs it is already given.
        no_resolve: bool,
    },
    SrcIpCidr {
        net: IpNet,
        target: String,
        no_resolve: bool,
    },
    IpSuffix {
        suffix: IpSuffix,
        payload: String,
        target: String,
        source: bool,
        no_resolve: bool,
    },
    GeoIp {
        country: String,
        target: String,
        no_resolve: bool,
    },
    /// Local GeoSite data is initialized by the runtime, never by this parser.
    GeoSite {
        category: String,
        target: String,
    },
}

impl Rule {
    /// The routing target (proxy/group name, `DIRECT`, or `REJECT`).
    pub fn target(&self) -> &str {
        match self {
            Rule::Match { target }
            | Rule::Domain { target, .. }
            | Rule::DomainSuffix { target, .. }
            | Rule::DomainKeyword { target, .. }
            | Rule::RuleSet { target, .. }
            | Rule::ProcessName { target, .. }
            | Rule::Network { target, .. }
            | Rule::Port { target, .. }
            | Rule::IpCidr { target, .. }
            | Rule::SrcIpCidr { target, .. }
            | Rule::IpSuffix { target, .. }
            | Rule::GeoIp { target, .. }
            | Rule::GeoSite { target, .. } => target,
        }
    }
}

/// Rule parse errors. Unknown/unsupported rule types are reported distinctly from
/// malformed ones, mirroring the mihomo-cpp unsupported-vs-invalid split.
#[derive(Debug, Error)]
pub enum RuleError {
    #[error("invalid rule '{raw}': {reason}")]
    Invalid { raw: String, reason: String },
    #[error("unsupported rule type '{0}'")]
    Unsupported(String),
}

fn invalid(raw: &str, reason: impl Into<String>) -> RuleError {
    RuleError::Invalid {
        raw: raw.to_string(),
        reason: reason.into(),
    }
}

fn target_or_err(raw: &str, target: &str) -> Result<String, RuleError> {
    if target.is_empty() {
        return Err(invalid(raw, "empty target"));
    }
    Ok(target.to_string())
}

fn is_ip_type(t: &str) -> bool {
    matches!(t, "IP-CIDR" | "IP-CIDR6" | "SRC-IP-CIDR" | "GEOIP")
}

fn parse_provider_rule(raw: &str, tokens: &[&str]) -> Result<Rule, RuleError> {
    if !(3..=5).contains(&tokens.len()) {
        return Err(invalid(
            raw,
            "RULE-SET expects TYPE,PROVIDER,TARGET[,src][,no-resolve]",
        ));
    }
    let provider = tokens[1];
    // Validate the original field as well: token trimming must not erase a
    // leading/trailing control character from an invalid provider name.
    let has_control = raw
        .split(',')
        .nth(1)
        .is_some_and(|field| field.chars().any(char::is_control));
    if provider.is_empty() || provider.len() > 256 || has_control {
        return Err(invalid(
            raw,
            "expected a provider name of 1..256 bytes without control characters",
        ));
    }
    let mut source = false;
    let mut no_resolve = false;
    for modifier in &tokens[3..] {
        if modifier.eq_ignore_ascii_case("src") && !source {
            source = true;
        } else if modifier.eq_ignore_ascii_case("no-resolve") && !no_resolve {
            no_resolve = true;
        } else {
            return Err(invalid(raw, "unknown or duplicate RULE-SET modifier"));
        }
    }
    Ok(Rule::RuleSet {
        provider: provider.to_string(),
        target: target_or_err(raw, tokens[2])?,
        no_resolve: no_resolve || source,
        source,
    })
}

fn parse_ip_suffix_rule(raw: &str, tokens: &[&str], source_alias: bool) -> Result<Rule, RuleError> {
    if !(3..=5).contains(&tokens.len()) {
        return Err(invalid(
            raw,
            "IP suffix rules expect TYPE,ADDRESS/BITS,TARGET[,src][,no-resolve]",
        ));
    }
    let suffix = IpSuffix::parse(tokens[1]).map_err(|reason| invalid(raw, reason))?;
    let mut source = source_alias;
    let mut no_resolve = false;
    for modifier in &tokens[3..] {
        if modifier.eq_ignore_ascii_case("src") && !source {
            source = true;
        } else if modifier.eq_ignore_ascii_case("no-resolve") && !no_resolve {
            no_resolve = true;
        } else {
            return Err(invalid(raw, "unknown or duplicate IP suffix modifier"));
        }
    }
    Ok(Rule::IpSuffix {
        suffix,
        payload: tokens[1].to_string(),
        target: target_or_err(raw, tokens[2])?,
        source,
        no_resolve: no_resolve || source,
    })
}

/// Parse a mihomo rule string of the form `TYPE,ARGUMENT,TARGET[,no-resolve]`.
///
/// Supported types: `MATCH`, `DOMAIN`, `DOMAIN-SUFFIX`, `DOMAIN-KEYWORD`,
/// `PROCESS-NAME`, `IP-CIDR` (IPv4), `IP-CIDR6` (IPv6),
/// `SRC-IP-CIDR` (IPv4/IPv6), `IP-SUFFIX`, `SRC-IP-SUFFIX`, `GEOIP`, `GEOSITE`,
/// `NETWORK`, `SRC-PORT`, `DST-PORT`,
/// `IN-PORT`, and `RULE-SET`. Port unions use `/`, with at most 28 values or
/// ranges. RULE-SET permits `src` and `no-resolve` in either order; `src`
/// also disables resolution. Its provider data is resolved by the runtime.
/// IP-SUFFIX uses the low bits of either address family, accepts the same
/// modifiers, and preserves its original payload; SRC-IP-SUFFIX is the source
/// alias and permits only an optional no-resolve modifier.
/// Type tokens are case-insensitive. GeoIP labels are lowercased without
/// restricting them to ISO codes: Meta databases may contain arbitrary tags.
/// Parsing never opens a GeoIP database. Other types yield [`RuleError::Unsupported`].
pub fn parse_rule(raw: &str) -> Result<Rule, RuleError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(invalid(raw, "empty rule"));
    }

    let mut tokens: Vec<&str> = trimmed.split(',').map(str::trim).collect();
    if tokens.len() < 2 {
        return Err(invalid(raw, "expected at least TYPE,TARGET"));
    }

    let type_token = tokens[0].to_ascii_uppercase();

    if type_token == "RULE-SET" {
        return parse_provider_rule(raw, &tokens);
    }
    if matches!(type_token.as_str(), "IP-SUFFIX" | "SRC-IP-SUFFIX") {
        return parse_ip_suffix_rule(raw, &tokens, type_token == "SRC-IP-SUFFIX");
    }

    // Optional trailing no-resolve token (IP rules only).
    let mut no_resolve = false;
    if tokens.len() >= 2 && tokens[tokens.len() - 1].eq_ignore_ascii_case("no-resolve") {
        no_resolve = true;
        tokens.pop();
    }
    if no_resolve && !is_ip_type(&type_token) {
        return Err(invalid(
            raw,
            "'no-resolve' is only valid on IP-CIDR/IP-CIDR6/SRC-IP-CIDR/GEOIP",
        ));
    }

    match type_token.as_str() {
        "GEOSITE" => {
            if tokens.len() != 3 {
                return Err(invalid(raw, "GEOSITE expects TYPE,CATEGORY,TARGET"));
            }
            mihomo_geodata::geosite::validate_selector(tokens[1])
                .map_err(|_| invalid(raw, "invalid GeoSite selector or resource limit exceeded"))?;
            Ok(Rule::GeoSite {
                category: tokens[1].to_string(),
                target: target_or_err(raw, tokens[2])?,
            })
        }
        "MATCH" => {
            if tokens.len() != 2 {
                return Err(invalid(raw, "MATCH expects exactly TYPE,TARGET"));
            }
            Ok(Rule::Match {
                target: target_or_err(raw, tokens[1])?,
            })
        }
        "DOMAIN" | "DOMAIN-SUFFIX" | "DOMAIN-KEYWORD" => {
            if tokens.len() != 3 {
                return Err(invalid(
                    raw,
                    format!("{type_token} expects TYPE,ARGUMENT,TARGET"),
                ));
            }
            let arg = tokens[1];
            if arg.is_empty() {
                return Err(invalid(raw, "empty domain argument"));
            }
            let target = target_or_err(raw, tokens[2])?;
            let arg_lower = arg.to_ascii_lowercase();
            Ok(match type_token.as_str() {
                "DOMAIN" => Rule::Domain {
                    host: arg_lower,
                    target,
                },
                "DOMAIN-SUFFIX" => Rule::DomainSuffix {
                    suffix: arg_lower,
                    target,
                },
                _ => Rule::DomainKeyword {
                    keyword: arg_lower,
                    target,
                },
            })
        }
        "NETWORK" => {
            if tokens.len() != 3 {
                return Err(invalid(raw, "NETWORK expects TYPE,TCP/UDP,TARGET"));
            }
            let network = if tokens[1].eq_ignore_ascii_case("tcp") {
                mihomo_common::Network::Tcp
            } else if tokens[1].eq_ignore_ascii_case("udp") {
                mihomo_common::Network::Udp
            } else {
                return Err(invalid(raw, "NETWORK expects either TCP or UDP"));
            };
            Ok(Rule::Network {
                network,
                target: target_or_err(raw, tokens[2])?,
            })
        }
        "SRC-PORT" | "DST-PORT" | "IN-PORT" => {
            if tokens.len() != 3 {
                return Err(invalid(raw, "port rules expect TYPE,PORTS,TARGET"));
            }
            let ranges = PortRanges::parse(tokens[1]).map_err(|reason| invalid(raw, reason))?;
            let kind = match type_token.as_str() {
                "SRC-PORT" => PortKind::Source,
                "DST-PORT" => PortKind::Destination,
                _ => PortKind::Inbound,
            };
            Ok(Rule::Port {
                kind,
                payload: tokens[1].to_string(),
                ranges,
                target: target_or_err(raw, tokens[2])?,
            })
        }
        "GEOIP" => {
            if tokens.len() != 3 {
                return Err(invalid(
                    raw,
                    "GEOIP expects TYPE,COUNTRY,TARGET[,no-resolve]",
                ));
            }
            if tokens[1].is_empty() {
                return Err(invalid(raw, "empty GeoIP country or tag"));
            }
            Ok(Rule::GeoIp {
                country: tokens[1].to_lowercase(),
                target: target_or_err(raw, tokens[2])?,
                no_resolve,
            })
        }
        "PROCESS-NAME" => {
            if tokens.len() != 3 {
                return Err(invalid(raw, "PROCESS-NAME expects TYPE,NAME,TARGET"));
            }
            let name = tokens[1];
            if name.is_empty() || name.len() > 4096 || name.chars().any(char::is_control) {
                return Err(invalid(
                    raw,
                    "expected a process name of 1..4096 bytes without control characters",
                ));
            }
            Ok(Rule::ProcessName {
                name: name.to_string(),
                target: target_or_err(raw, tokens[2])?,
            })
        }
        "IP-CIDR" | "IP-CIDR6" | "SRC-IP-CIDR" => {
            if tokens.len() != 3 {
                return Err(invalid(
                    raw,
                    format!("{type_token} expects TYPE,CIDR,TARGET[,no-resolve]"),
                ));
            }
            let cidr = tokens[1];
            let net: IpNet = cidr
                .parse()
                .map_err(|e| invalid(raw, format!("invalid CIDR '{cidr}': {e}")))?;
            match type_token.as_str() {
                "IP-CIDR" if net.addr().is_ipv6() => {
                    return Err(invalid(
                        raw,
                        "IP-CIDR requires an IPv4 network; use IP-CIDR6 for IPv6",
                    ))
                }
                "IP-CIDR6" if net.addr().is_ipv4() => {
                    return Err(invalid(raw, "IP-CIDR6 requires an IPv6 network"))
                }
                _ => {}
            }
            let target = target_or_err(raw, tokens[2])?;
            Ok(if type_token.as_str() == "SRC-IP-CIDR" {
                Rule::SrcIpCidr {
                    net,
                    target,
                    no_resolve,
                }
            } else {
                Rule::IpCidr {
                    net,
                    target,
                    no_resolve,
                }
            })
        }
        other => Err(RuleError::Unsupported(other.to_string())),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_match() {
        match parse_rule("MATCH,DIRECT").unwrap() {
            Rule::Match { target } => assert_eq!(target, "DIRECT"),
            other => panic!("unexpected rule: {other:?}"),
        }
    }

    #[test]
    fn parse_domain_variants_lowercase_arg() {
        match parse_rule("DOMAIN,Example.COM,PROXY").unwrap() {
            Rule::Domain { host, target } => {
                assert_eq!(host, "example.com");
                assert_eq!(target, "PROXY");
            }
            other => panic!("unexpected rule: {other:?}"),
        }
        assert!(matches!(
            parse_rule("DOMAIN-SUFFIX,google.com,PROXY").unwrap(),
            Rule::DomainSuffix { .. }
        ));
        assert!(matches!(
            parse_rule("DOMAIN-KEYWORD,google,PROXY").unwrap(),
            Rule::DomainKeyword { .. }
        ));
    }

    #[test]
    fn parse_type_is_case_insensitive() {
        assert!(matches!(
            parse_rule("domain-suffix,a.com,X").unwrap(),
            Rule::DomainSuffix { .. }
        ));
        assert!(matches!(parse_rule("match,X").unwrap(), Rule::Match { .. }));
    }

    #[test]
    fn process_name_preserves_payload_and_requires_exact_shape() {
        let rule = parse_rule("process-name,Curl.EXE,PROXY").unwrap();
        assert_eq!(
            rule,
            Rule::ProcessName {
                name: "Curl.EXE".into(),
                target: "PROXY".into()
            }
        );
        assert!(!rule.needs_resolution());
        assert!(!rule.needs_geoip());
        for raw in [
            "PROCESS-NAME,curl",
            "PROCESS-NAME,,DIRECT",
            "PROCESS-NAME,curl,",
            "PROCESS-NAME,curl,DIRECT,extra",
            "PROCESS-NAME,curl,DIRECT,no-resolve",
        ] {
            assert!(matches!(parse_rule(raw), Err(RuleError::Invalid { .. })));
        }
    }

    #[test]
    fn parse_ip_cidr_v4_and_v6() {
        match parse_rule("IP-CIDR,1.2.3.0/24,DIRECT").unwrap() {
            Rule::IpCidr {
                net, no_resolve, ..
            } => {
                assert!(net.addr().is_ipv4());
                assert!(!no_resolve);
            }
            other => panic!("unexpected rule: {other:?}"),
        }
        match parse_rule("IP-CIDR6,2001:db8::/32,DIRECT").unwrap() {
            Rule::IpCidr { net, .. } => assert!(net.addr().is_ipv6()),
            other => panic!("unexpected rule: {other:?}"),
        }
        assert!(matches!(
            parse_rule("SRC-IP-CIDR,192.168.0.0/16,DIRECT").unwrap(),
            Rule::SrcIpCidr { .. }
        ));
    }

    #[test]
    fn parse_no_resolve_flag() {
        match parse_rule("IP-CIDR,1.2.3.4/32,DIRECT,no-resolve").unwrap() {
            Rule::IpCidr { no_resolve, .. } => assert!(no_resolve),
            other => panic!("unexpected rule: {other:?}"),
        }
        // no-resolve is case-insensitive on the token
        match parse_rule("IP-CIDR,1.2.3.4/32,DIRECT,NO-RESOLVE").unwrap() {
            Rule::IpCidr { no_resolve, .. } => assert!(no_resolve),
            other => panic!("unexpected rule: {other:?}"),
        }
    }

    #[test]
    fn no_resolve_on_domain_rule_is_invalid() {
        let err = parse_rule("DOMAIN,a.com,PROXY,no-resolve").unwrap_err();
        assert!(matches!(err, RuleError::Invalid { .. }));
    }

    #[test]
    fn family_mismatch_is_invalid() {
        assert!(matches!(
            parse_rule("IP-CIDR,2001:db8::/32,DIRECT").unwrap_err(),
            RuleError::Invalid { .. }
        ));
        assert!(matches!(
            parse_rule("IP-CIDR6,1.2.3.0/24,DIRECT").unwrap_err(),
            RuleError::Invalid { .. }
        ));
    }

    #[test]
    fn bad_cidr_is_invalid() {
        let err = parse_rule("IP-CIDR,not-a-cidr,DIRECT").unwrap_err();
        assert!(matches!(err, RuleError::Invalid { .. }));
    }

    #[test]
    fn wrong_field_count_is_invalid() {
        assert!(matches!(
            parse_rule("MATCH,A,B").unwrap_err(),
            RuleError::Invalid { .. }
        ));
        assert!(matches!(
            parse_rule("DOMAIN,onlytwo").unwrap_err(),
            RuleError::Invalid { .. }
        ));
        assert!(matches!(
            parse_rule("IP-CIDR,1.2.3.0/24").unwrap_err(),
            RuleError::Invalid { .. }
        ));
    }

    #[test]
    fn empty_target_or_arg_is_invalid() {
        assert!(matches!(
            parse_rule("MATCH,").unwrap_err(),
            RuleError::Invalid { .. }
        ));
        assert!(matches!(
            parse_rule("DOMAIN,,PROXY").unwrap_err(),
            RuleError::Invalid { .. }
        ));
    }

    #[test]
    fn empty_rule_is_invalid() {
        assert!(matches!(
            parse_rule("   ").unwrap_err(),
            RuleError::Invalid { .. }
        ));
    }

    #[test]
    fn unknown_type_is_unsupported() {
        match parse_rule("UNKNOWN,CN,DIRECT").unwrap_err() {
            RuleError::Unsupported(t) => assert_eq!(t, "UNKNOWN"),
            other => panic!("unexpected error: {other:?}"),
        }
    }

    #[test]
    fn target_accessor() {
        assert_eq!(parse_rule("MATCH,REJECT").unwrap().target(), "REJECT");
    }
}
