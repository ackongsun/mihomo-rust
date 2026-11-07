use super::*;
use mihomo_common::{Destination, FlowMetadata, Network};
use std::cell::Cell;
use std::io;
use std::net::IpAddr;

fn ip_flow(ip: &str) -> FlowMetadata {
    FlowMetadata::new(Network::Tcp, Destination::Ip(ip.parse().unwrap()), 443)
}

fn domain_flow() -> FlowMetadata {
    FlowMetadata::new(
        Network::Tcp,
        Destination::Domain("synthetic.invalid".into()),
        443,
    )
}

#[test]
fn geoip_parser_normalizes_country_without_restricting_database_labels() {
    for (text, country, no_resolve) in [
        ("GEOIP,CN,PROXY", "cn", false),
        (" geoip , Us , DIRECT , no-resolve ", "us", true),
        ("GEOIP,LaN,LOCAL,NO-RESOLVE", "lan", true),
        ("GEOIP,PRIVATE,LOCAL", "private", false),
        ("GEOIP,custom-region-17,PROXY", "custom-region-17", false),
    ] {
        let rule = parse_rule(text).unwrap();
        assert!(
            matches!(&rule, Rule::GeoIp { country: actual, no_resolve: actual_no_resolve, .. }
            if actual == country && *actual_no_resolve == no_resolve)
        );
        assert_eq!(rule.needs_resolution(), !no_resolve);
        assert_eq!(rule.needs_geoip(), country != "lan");
        assert!(!rule.target().is_empty());
    }
}

#[test]
fn geoip_parser_rejects_missing_or_extra_fields_and_unsupported_modifiers() {
    for text in [
        "GEOIP",
        "GEOIP,CN",
        "GEOIP,,DIRECT",
        "GEOIP,CN,",
        "GEOIP,CN,DIRECT,",
        "GEOIP,CN,DIRECT,unexpected",
        "GEOIP,CN,DIRECT,no-resolve,extra",
        "GEOIP,CN,DIRECT,no-resolve,no-resolve",
        "GEOIP,CN,DIRECT,src",
    ] {
        assert!(
            matches!(parse_rule(text), Err(RuleError::Invalid { .. })),
            "{text}"
        );
    }
    assert!(matches!(
        parse_rule("SRC-GEOIP,CN,DIRECT"),
        Err(RuleError::Unsupported(_))
    ));
}

#[test]
fn geoip_resource_scan_only_requires_database_for_non_lan_rules() {
    for (rules, expected) in [
        (vec![], false),
        (vec!["MATCH,DIRECT"], false),
        (vec!["GEOIP,LAN,DIRECT"], false),
        (vec!["GEOIP,LAN,DIRECT,no-resolve", "MATCH,REJECT"], false),
        (
            vec!["DOMAIN,synthetic.invalid,DIRECT", "GEOIP,CN,PROXY"],
            true,
        ),
        (vec!["GEOIP,PRIVATE,DIRECT,no-resolve"], true),
    ] {
        assert_eq!(
            RuleSet::from_strings(rules).unwrap().needs_geoip(),
            expected
        );
    }
}

#[test]
fn geoip_passes_ipv4_ipv6_and_arbitrary_labels_to_caller_owned_database() {
    let calls = Cell::new(0);
    for (label, address) in [
        ("CN", "192.0.2.7"),
        ("US", "2001:db8::7"),
        ("PRIVATE", "10.1.2.3"),
    ] {
        let rule = parse_rule(&format!("GEOIP,{label},PROXY")).unwrap();
        assert!(rule
            .matches_with_geoip(&ip_flow(address), None, |ip, country| {
                calls.set(calls.get() + 1);
                assert_eq!(ip, address.parse::<IpAddr>().unwrap());
                assert_eq!(country, label.to_lowercase());
                Ok(true)
            })
            .unwrap());
    }
    assert_eq!(calls.get(), 3);
}

#[test]
fn geoip_no_resolve_preserves_existing_ip_without_performing_dns() {
    let address: IpAddr = "2001:db8::42".parse().unwrap();
    for suffix in ["", ",no-resolve"] {
        let rule = parse_rule(&format!("GEOIP,CN,PROXY{suffix}")).unwrap();
        assert!(!rule
            .matches_with_geoip(&domain_flow(), None, |_, _| panic!(
                "unresolved names cannot query GeoIP"
            ))
            .unwrap());
        assert!(rule
            .matches_with_geoip(&domain_flow(), Some(address), |ip, _| Ok(ip == address))
            .unwrap());
    }
    let rule = parse_rule("GEOIP,CN,PROXY").unwrap();
    assert!(rule
        .matches_with_geoip(&ip_flow("192.0.2.1"), Some(address), |ip, _| Ok(
            ip == "192.0.2.1".parse::<IpAddr>().unwrap()
        ))
        .unwrap());
}

#[test]
fn geoip_unknown_country_and_lookup_failure_are_distinct() {
    let rule = parse_rule("GEOIP,not-a-real-country,PROXY").unwrap();
    assert!(!rule
        .matches_with_geoip(&ip_flow("192.0.2.1"), None, |_, _| Ok(false))
        .unwrap());
    let error = rule
        .matches_with_geoip(&ip_flow("192.0.2.1"), None, |_, _| {
            Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "synthetic lookup failure",
            ))
        })
        .unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::InvalidData);
    assert_eq!(error.to_string(), "synthetic lookup failure");
}

#[test]
fn ordinary_rules_and_lan_never_invoke_database_callback() {
    for (raw, flow, expected) in [
        ("MATCH,DIRECT", domain_flow(), true),
        ("DOMAIN,synthetic.invalid,DIRECT", domain_flow(), true),
        ("IP-CIDR,192.0.2.0/24,DIRECT", ip_flow("192.0.2.1"), true),
        ("GEOIP,LAN,DIRECT", ip_flow("10.1.2.3"), true),
        ("GEOIP,LAN,DIRECT", ip_flow("192.0.2.1"), false),
    ] {
        assert_eq!(
            parse_rule(raw)
                .unwrap()
                .matches_with_geoip(&flow, None, |_, _| panic!("unexpected database lookup"))
                .unwrap(),
            expected
        );
    }
}

#[test]
fn lan_matches_exact_go_private_unspecified_loopback_multicast_and_link_local_sets() {
    let rule = parse_rule("GEOIP,LAN,LOCAL").unwrap();
    for ip in [
        "0.0.0.0",
        "10.0.0.0",
        "10.255.255.255",
        "172.16.0.0",
        "172.31.255.255",
        "192.168.0.0",
        "192.168.255.255",
        "127.0.0.1",
        "127.255.255.255",
        "169.254.0.1",
        "224.0.0.1",
        "239.255.255.255",
        "::",
        "::1",
        "fc00::1",
        "fdff:ffff::1",
        "fe80::1",
        "febf:ffff::1",
        "ff00::1",
        "ffff::1",
        "::ffff:10.1.2.3",
        "::ffff:127.0.0.1",
        "::ffff:169.254.0.1",
        "::ffff:224.0.0.1",
    ] {
        assert!(rule.matches(&ip_flow(ip), None), "{ip}");
    }
    for ip in [
        "0.0.0.1",
        "9.255.255.255",
        "11.0.0.0",
        "172.15.255.255",
        "172.32.0.0",
        "192.167.255.255",
        "192.169.0.0",
        "100.64.0.1",
        "169.253.255.255",
        "169.255.0.0",
        "192.0.2.1",
        "198.18.0.1",
        "203.0.113.1",
        "240.0.0.1",
        "255.255.255.255",
        "2001:db8::1",
        "fbff::1",
        "fe00::1",
        "fe7f:ffff::1",
        "fec0::1",
        "feff::1",
        "::ffff:0.0.0.0",
        "::ffff:192.0.2.1",
        "::ffff:100.64.0.1",
        "::10.1.2.3",
    ] {
        assert!(!rule.matches(&ip_flow(ip), None), "{ip}");
    }
}

#[test]
fn lan_no_resolve_still_matches_a_previously_resolved_domain() {
    let rule = parse_rule("GEOIP,LAN,LOCAL,no-resolve").unwrap();
    assert!(!rule.needs_resolution());
    assert!(!rule.matches(&domain_flow(), None));
    assert!(rule.matches(&domain_flow(), Some("192.168.1.1".parse().unwrap())));
}

#[test]
fn legacy_pure_matching_keeps_order_and_treats_database_geoip_as_unavailable() {
    let rules = RuleSet::from_strings([
        "GEOIP,CN,COUNTRY",
        "GEOIP,LAN,LOCAL",
        "DOMAIN,synthetic.invalid,DOMAIN",
        "MATCH,OTHER",
    ])
    .unwrap();
    assert_eq!(rules.resolve(&ip_flow("192.168.1.1"), None), Some("LOCAL"));
    assert_eq!(rules.resolve(&ip_flow("192.0.2.1"), None), Some("OTHER"));
    assert_eq!(rules.resolve(&domain_flow(), None), Some("DOMAIN"));
    assert_eq!(
        rules.resolve_with(&ip_flow("192.168.1.1"), None, |target| target != "LOCAL"),
        Some("OTHER")
    );
}
