use mihomo_common::{Destination, FlowMetadata, Network};

use crate::{parse_rule, PortKind, Rule, RuleError, RuleSet};

fn flow(network: Network, destination: u16) -> FlowMetadata {
    FlowMetadata::new(
        network,
        Destination::Domain("never-resolve.test".into()),
        destination,
    )
}

#[test]
fn network_is_case_insensitive_single_transport_and_needs_no_resources() {
    for (payload, network) in [("tcp", Network::Tcp), ("uDp", Network::Udp)] {
        let rule = parse_rule(&format!("network,{payload},selected")).unwrap();
        assert_eq!(
            rule,
            Rule::Network {
                network,
                target: "selected".into()
            }
        );
        assert!(rule.matches(&flow(network, 443), None));
        let other = if network == Network::Tcp {
            Network::Udp
        } else {
            Network::Tcp
        };
        assert!(!rule.matches(&flow(other, 443), None));
        assert!(!rule.needs_resolution());
        assert!(!rule.needs_geoip());
        assert_eq!(rule.target(), "selected");
    }
    for raw in [
        "NETWORK,,DIRECT",
        "NETWORK,QUIC,DIRECT",
        "NETWORK,TCP/UDP,DIRECT",
        "NETWORK,TCP,",
        "NETWORK,TCP,DIRECT,extra",
        "NETWORK,TCP,DIRECT,no-resolve",
    ] {
        assert!(
            matches!(parse_rule(raw), Err(RuleError::Invalid { .. })),
            "{raw}"
        );
    }
}

#[test]
fn each_port_facet_reads_only_its_own_metadata_and_unknown_is_zero() {
    let mut packet = flow(Network::Tcp, 443).with_source_addr("192.0.2.1:12345".parse().unwrap());
    packet.inbound_port = Some(7890);
    for (token, kind, matching, other) in [
        ("SRC-PORT", PortKind::Source, 12345, 443),
        ("DST-PORT", PortKind::Destination, 443, 7890),
        ("IN-PORT", PortKind::Inbound, 7890, 12345),
    ] {
        let rule = parse_rule(&format!("{token},{matching},selected")).unwrap();
        assert!(matches!(&rule, Rule::Port { kind: actual, .. } if *actual == kind));
        assert!(rule.matches(&packet, None));
        assert!(!parse_rule(&format!("{token},{other},selected"))
            .unwrap()
            .matches(&packet, None));
        assert!(!rule.needs_resolution());
        assert!(!rule.needs_geoip());
        assert_eq!(rule.target(), "selected");
    }
    for token in ["SRC-PORT", "IN-PORT"] {
        let unknown = flow(Network::Udp, 53);
        assert!(parse_rule(&format!("{token},0,DIRECT"))
            .unwrap()
            .matches(&unknown, None));
        assert!(!parse_rule(&format!("{token},1-65535,DIRECT"))
            .unwrap()
            .matches(&unknown, None));
    }
}

#[test]
fn port_unions_ranges_and_reversed_bounds_are_inclusive() {
    let rule = parse_rule(" DST-PORT , 53/443/1002-1000/[2000-2002]/65535/0 , selected ").unwrap();
    let Rule::Port {
        payload, ranges, ..
    } = &rule
    else {
        panic!("expected port rule")
    };
    assert_eq!(payload, "53/443/1002-1000/[2000-2002]/65535/0");
    for value in [0, 53, 443, 1000, 1001, 1002, 2000, 2001, 2002, 65535] {
        assert!(ranges.contains(value));
        assert!(rule.matches(&flow(Network::Udp, value), None));
    }
    for value in [1, 52, 54, 442, 444, 999, 1003, 1999, 2003, 65534] {
        assert!(!ranges.contains(value));
    }
}

#[test]
fn range_grammar_preserves_go_empty_segment_and_bracket_behavior() {
    for payload in ["/80//443/", "[80]/[443]", "[ 80 ] / [ 443 ]", "00080/00443"] {
        let rule = parse_rule(&format!("DST-PORT,{payload},DIRECT")).unwrap();
        for port in [80, 443] {
            assert!(rule.matches(&flow(Network::Tcp, port), None));
        }
        assert!(!rule.matches(&flow(Network::Tcp, 0), None));
    }
    // Go skips exactly empty fragments but compiles a nonempty whitespace
    // fragment as zero. The whole payload still cannot be empty or wildcard.
    let rule = parse_rule("DST-PORT,80/ /443,DIRECT").unwrap();
    assert!(rule.matches(&flow(Network::Tcp, 0), None));
    assert!(parse_rule("DST-PORT,80/\t/443,DIRECT")
        .unwrap()
        .matches(&flow(Network::Tcp, 0), None));
    for payload in [
        "",
        " ",
        "*",
        "/",
        "///",
        "[]",
        "80-",
        "-80",
        "80-90-100",
        "80/x",
        "80_0",
        "+80",
        "８０",
        "80/例",
        "80−90",
    ] {
        assert!(
            matches!(
                parse_rule(&format!("DST-PORT,{payload},DIRECT")),
                Err(RuleError::Invalid { .. })
            ),
            "{payload:?}"
        );
    }
}

#[test]
fn port_fragment_budget_counts_empty_fragments_and_does_not_expand_ranges() {
    let allowed = std::iter::repeat_n("1", 28).collect::<Vec<_>>().join("/");
    assert!(parse_rule(&format!("DST-PORT,{allowed},DIRECT")).is_ok());
    let over = format!("{allowed}/");
    assert!(matches!(
        parse_rule(&format!("DST-PORT,{over},DIRECT")),
        Err(RuleError::Invalid { .. })
    ));
    let entire = parse_rule("DST-PORT,0-65535,DIRECT").unwrap();
    for value in [0, 1, 32768, 65535] {
        assert!(entire.matches(&flow(Network::Tcp, value), None));
    }
}

#[test]
fn port_overflow_is_rejected_instead_of_wrapping_like_go_uint16_conversion() {
    for payload in [
        "65536",
        "65537",
        "18446744073709551615",
        "18446744073709551616",
        "0-65536",
        "65536-0",
        "1/65536",
    ] {
        for token in ["SRC-PORT", "DST-PORT", "IN-PORT"] {
            assert!(
                matches!(
                    parse_rule(&format!("{token},{payload},DIRECT")),
                    Err(RuleError::Invalid { .. })
                ),
                "{token},{payload}"
            );
        }
    }
}

#[test]
fn malformed_port_rule_shape_and_no_resolve_are_rejected() {
    for token in ["SRC-PORT", "DST-PORT", "IN-PORT"] {
        for fields in [
            "80",
            "80,",
            "80,DIRECT,extra",
            "80,DIRECT,no-resolve",
            "80,443,DIRECT",
        ] {
            assert!(matches!(
                parse_rule(&format!("{token},{fields}")),
                Err(RuleError::Invalid { .. })
            ));
        }
    }
}

#[test]
fn transport_and_port_rules_preserve_first_match_order_without_resolution() {
    let rules = RuleSet::from_strings([
        "NETWORK,UDP,udp",
        "SRC-PORT,12345,source",
        "IN-PORT,7890,inbound",
        "DST-PORT,443/8443,destination",
        "MATCH,fallback",
    ])
    .unwrap();
    let mut tcp = flow(Network::Tcp, 443);
    assert_eq!(rules.resolve(&tcp, None), Some("destination"));
    tcp.inbound_port = Some(7890);
    assert_eq!(rules.resolve(&tcp, None), Some("inbound"));
    tcp.source_port = Some(12345);
    assert_eq!(rules.resolve(&tcp, None), Some("source"));
    tcp.network = Network::Udp;
    assert_eq!(rules.resolve(&tcp, None), Some("udp"));
    assert!(!rules.needs_geoip());
    assert!(!rules.needs_process());
    assert!(rules.rules().iter().all(|rule| !rule.needs_resolution()));
    assert_eq!(
        rules.targets().collect::<Vec<_>>(),
        ["udp", "source", "inbound", "destination", "fallback"]
    );
}
