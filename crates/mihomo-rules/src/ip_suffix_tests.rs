use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use mihomo_common::{Destination, FlowMetadata, Network};

use crate::{parse_rule, IpSuffix, Rule, RuleError, RuleSet};

fn flow(destination: Destination) -> FlowMetadata {
    FlowMetadata::new(Network::Tcp, destination, 443)
}

#[test]
fn suffix_compares_low_bits_without_masking_the_configured_address() {
    for (payload, matching, different) in [
        ("192.0.2.129/24", "203.0.2.129", "192.0.2.1"),
        ("192.0.2.129/9", "198.51.0.129", "192.0.3.129"),
        ("2001:db8::cafe/64", "fd00::cafe", "2001:db8::1"),
        (
            "2001:db8::1234:5678/33",
            "fd00::1234:5678",
            "2001:db8::1:1234:5678",
        ),
    ] {
        let suffix = IpSuffix::parse(payload).unwrap();
        assert!(suffix.contains(matching.parse().unwrap()), "{payload}");
        assert!(!suffix.contains(different.parse().unwrap()), "{payload}");
    }
}

fn reference_match(pattern: IpAddr, candidate: IpAddr, bits: u8) -> bool {
    let (pattern, candidate, length) = match (pattern, candidate) {
        (IpAddr::V4(pattern), IpAddr::V4(candidate)) => {
            let mut left = [0; 16];
            let mut right = [0; 16];
            left[..4].copy_from_slice(&pattern.octets());
            right[..4].copy_from_slice(&candidate.octets());
            (left, right, 4)
        }
        (IpAddr::V6(pattern), IpAddr::V6(candidate)) => (pattern.octets(), candidate.octets(), 16),
        _ => return false,
    };
    (0..usize::from(bits)).all(|bit| {
        let index = length - 1 - bit / 8;
        (pattern[index] >> (bit % 8)) & 1 == (candidate[index] >> (bit % 8)) & 1
    })
}

#[test]
fn every_ipv4_width_matches_the_independent_bit_oracle() {
    for original in [0, u32::MAX, 0xc000_0281] {
        let pattern = IpAddr::V4(Ipv4Addr::from(original));
        for bits in 0..=32 {
            let suffix = IpSuffix::parse(&format!("{pattern}/{bits}")).unwrap();
            assert!(suffix.contains(pattern));
            for flipped in 0..32 {
                let candidate = IpAddr::V4(Ipv4Addr::from(original ^ (1u32 << flipped)));
                assert_eq!(
                    suffix.contains(candidate),
                    reference_match(pattern, candidate, bits),
                    "{pattern}/{bits} compared with {candidate}"
                );
            }
        }
    }
}

#[test]
fn every_ipv6_width_matches_the_independent_bit_oracle() {
    for original in [0, u128::MAX, 0x2001_0db8_1234_5678_9abc_def0_1357_2468] {
        let pattern = IpAddr::V6(Ipv6Addr::from(original));
        for bits in 0..=128 {
            let suffix = IpSuffix::parse(&format!("{pattern}/{bits}")).unwrap();
            assert!(suffix.contains(pattern));
            for flipped in 0..128 {
                let candidate = IpAddr::V6(Ipv6Addr::from(original ^ (1u128 << flipped)));
                assert_eq!(
                    suffix.contains(candidate),
                    reference_match(pattern, candidate, bits),
                    "{pattern}/{bits} compared with {candidate}"
                );
            }
        }
    }
}

#[test]
fn zero_width_still_requires_a_known_ip_of_the_same_family() {
    let v4 = IpSuffix::parse("192.0.2.129/0").unwrap();
    let v6 = IpSuffix::parse("2001:db8::cafe/0").unwrap();
    assert!(v4.contains("0.0.0.0".parse().unwrap()));
    assert!(v6.contains("::".parse().unwrap()));
    assert!(!v4.contains("::ffff:192.0.2.129".parse().unwrap()));
    assert!(!v6.contains("192.0.2.129".parse().unwrap()));
    let unknown = flow(Destination::Domain("never-resolve.test".into()));
    assert!(!parse_rule("IP-SUFFIX,0.0.0.0/0,selected,no-resolve")
        .unwrap()
        .matches(&unknown, None));
    assert!(!parse_rule("SRC-IP-SUFFIX,0.0.0.0/0,selected")
        .unwrap()
        .matches(&unknown, Some("192.0.2.129".parse().unwrap())));
}

#[test]
fn mapped_ipv6_keeps_its_family_without_matcher_side_unmapping() {
    let mapped = "::ffff:192.0.2.129".parse().unwrap();
    let v4 = "192.0.2.129".parse().unwrap();
    let suffix = IpSuffix::parse("::ffff:192.0.2.129/32").unwrap();
    assert!(suffix.contains(mapped));
    assert!(!suffix.contains(v4));
    assert!(!IpSuffix::parse("192.0.2.129/32").unwrap().contains(mapped));

    // Existing trusted source-address normalization is deliberately unchanged.
    let packet =
        flow(Destination::Ip(v4)).with_source_addr("[::ffff:192.0.2.129]:12345".parse().unwrap());
    assert!(parse_rule("SRC-IP-SUFFIX,192.0.2.129/32,selected")
        .unwrap()
        .matches(&packet, None));
    assert!(!parse_rule("SRC-IP-SUFFIX,::ffff:192.0.2.129/32,selected")
        .unwrap()
        .matches(&packet, None));
}

#[test]
fn prefix_grammar_rejects_bad_addresses_widths_and_zones() {
    for payload in [
        "",
        "192.0.2.1",
        "192.0.2.1/",
        "192.0.2.1/33",
        "::1/129",
        "192.0.2.1/-1",
        "192.0.2.1/+1",
        "192.0.2.1/01",
        "::1/00",
        "::1/012",
        "192.0.2.1/ 8",
        "192.0.2.1/8 ",
        "192.0.2.01/8",
        "192.00.2.1/8",
        "192.0.2.256/8",
        "fe80::1%en0/64",
        "[::1]/128",
        "::1/64/8",
        "::1/８",
        "localhost/8",
        "192.0.2.1/9999999999999999999",
    ] {
        assert!(IpSuffix::parse(payload).is_err(), "{payload:?}");
    }
    for payload in [
        "192.0.2.129/0",
        "192.0.2.129/32",
        "2001:DB8::aBcD/128",
        "::ffff:192.0.2.1/96",
    ] {
        assert!(IpSuffix::parse(payload).is_ok(), "{payload}");
    }
}

#[test]
fn parser_keeps_original_payload_and_normalizes_only_type_and_modifiers() {
    let rule = parse_rule(" ip-suffix , 2001:0DB8:0:0::CaFe/65 , selected , No-ReSoLvE ").unwrap();
    assert!(matches!(
        &rule,
        Rule::IpSuffix { payload, target, source: false, no_resolve: true, .. }
            if payload == "2001:0DB8:0:0::CaFe/65" && target == "selected"
    ));
    assert_eq!(rule.target(), "selected");
    assert!(!rule.needs_geoip());
    assert!(!rule.needs_resolution());
}

#[test]
fn source_alias_and_explicit_source_disable_resolution_in_either_parameter_order() {
    for raw in [
        "SRC-IP-SUFFIX,192.0.2.1/8,selected",
        "SRC-IP-SUFFIX,192.0.2.1/8,selected,no-resolve",
        "IP-SUFFIX,192.0.2.1/8,selected,src",
        "IP-SUFFIX,192.0.2.1/8,selected,src,no-resolve",
        "IP-SUFFIX,192.0.2.1/8,selected,NO-RESOLVE,SRC",
    ] {
        let rule = parse_rule(raw).unwrap();
        assert!(matches!(
            rule,
            Rule::IpSuffix {
                source: true,
                no_resolve: true,
                ..
            }
        ));
        assert!(!rule.needs_resolution());
        let packet = flow(Destination::Domain("never-resolve.test".into()))
            .with_source_ip("198.51.100.1".parse().unwrap());
        assert!(rule.matches(&packet, None));
        let different = packet.with_source_ip("192.0.2.2".parse().unwrap());
        assert!(!rule.matches(&different, Some("192.0.2.1".parse().unwrap())));
    }
}

#[test]
fn suffix_rule_shape_modifiers_and_old_ip_cidr_strictness_are_preserved() {
    for raw in [
        "IP-SUFFIX,192.0.2.1/8",
        "IP-SUFFIX,,selected",
        "IP-SUFFIX,192.0.2.1/8,",
        "IP-SUFFIX,192.0.2.1/8,selected,",
        "IP-SUFFIX,192.0.2.1/8,selected,extra",
        "IP-SUFFIX,192.0.2.1/8,selected,src,SRC",
        "IP-SUFFIX,192.0.2.1/8,selected,no-resolve,NO-RESOLVE",
        "SRC-IP-SUFFIX,192.0.2.1/8,selected,src",
        "SRC-IP-SUFFIX,192.0.2.1/8,selected,no-resolve,no-resolve",
        "IP-CIDR,192.0.2.0/24,selected,src",
        "IP-CIDR6,2001:db8::/32,selected,src",
    ] {
        assert!(
            matches!(parse_rule(raw), Err(RuleError::Invalid { .. })),
            "{raw}"
        );
    }
}

#[test]
fn destination_suffix_resolution_is_lazy_and_known_ip_precedes_resolved_ip() {
    let resolving = parse_rule("IP-SUFFIX,192.0.2.129/8,selected").unwrap();
    let no_resolve = parse_rule("IP-SUFFIX,192.0.2.129/8,selected,no-resolve").unwrap();
    assert!(resolving.needs_resolution());
    assert!(!no_resolve.needs_resolution());
    let unknown = flow(Destination::Domain("needs-resolution.test".into()));
    let matching = "198.51.100.129".parse().unwrap();
    assert!(!resolving.matches(&unknown, None));
    assert!(resolving.matches(&unknown, Some(matching)));
    assert!(no_resolve.matches(&unknown, Some(matching)));
    let known = flow(Destination::Ip("192.0.2.130".parse().unwrap()));
    assert!(!resolving.matches(&known, Some(matching)));
    assert!(resolving
        .matches_with_geoip(&unknown, Some(matching), |_, _| panic!(
            "unexpected GeoIP lookup"
        ))
        .unwrap());
}

#[test]
fn suffix_rules_share_first_match_order_and_accept_filter_without_resources() {
    let rules = RuleSet::from_strings([
        "SRC-IP-SUFFIX,192.0.2.129/8,source",
        "IP-SUFFIX,192.0.2.129/8,destination,no-resolve",
        "IP-SUFFIX,0.0.0.0/0,family,no-resolve",
        "MATCH,fallback",
    ])
    .unwrap();
    let packet = flow(Destination::Ip("198.51.100.129".parse().unwrap()));
    assert_eq!(rules.resolve(&packet, None), Some("destination"));
    assert_eq!(
        rules.resolve_with(&packet, None, |target| target != "destination"),
        Some("family")
    );
    assert_eq!(
        rules.resolve(
            &packet.with_source_ip("203.0.113.129".parse().unwrap()),
            None
        ),
        Some("source")
    );
    assert_eq!(
        rules.resolve(&flow(Destination::Domain("unknown.test".into())), None),
        Some("fallback")
    );
    assert!(!rules.needs_process());
    assert!(!rules.needs_geoip());
    assert!(rules.rules().iter().all(|rule| !rule.needs_resolution()));
    assert_eq!(
        rules.targets().collect::<Vec<_>>(),
        ["source", "destination", "family", "fallback"]
    );
}
