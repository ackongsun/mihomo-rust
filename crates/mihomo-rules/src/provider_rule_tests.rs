use mihomo_common::{Destination, FlowMetadata, Network};

use crate::{parse_rule, Rule, RuleError, RuleSet};

#[test]
fn rule_set_parser_preserves_names_outer_targets_and_modifier_semantics() {
    for (modifiers, source, no_resolve) in [
        ("", false, false),
        (",no-resolve", false, true),
        (",src", true, true),
        (",src,no-resolve", true, true),
        (",no-resolve,src", true, true),
        (", SRC , No-Resolve ", true, true),
    ] {
        let rule = parse_rule(&format!(
            " rule-set , MixedCase Provider , Outer Target {modifiers}"
        ))
        .unwrap();
        assert_eq!(
            rule,
            Rule::RuleSet {
                provider: "MixedCase Provider".into(),
                target: "Outer Target".into(),
                no_resolve,
                source,
            }
        );
        assert_eq!(rule.target(), "Outer Target");
    }
    assert_eq!(
        parse_rule("RULE-SET,provider,no-resolve").unwrap().target(),
        "no-resolve"
    );
}

#[test]
fn rule_set_provider_names_have_a_utf8_byte_bound_and_reject_all_control_positions() {
    for name in ["a".repeat(256), format!("{}a", "例".repeat(85))] {
        let rule = parse_rule(&format!("RULE-SET,{name},DIRECT")).unwrap();
        assert!(matches!(rule, Rule::RuleSet { provider, .. } if provider == name));
    }
    for name in [
        "a".repeat(257),
        "例".repeat(86),
        String::new(),
        "   ".into(),
        "a\0b".into(),
        "a\u{1b}b".into(),
        "a\nb".into(),
        "a\u{85}b".into(),
        "\tprovider".into(),
        "provider\r".into(),
    ] {
        assert!(
            matches!(
                parse_rule(&format!("RULE-SET,{name},DIRECT")),
                Err(RuleError::Invalid { .. })
            ),
            "{name:?}"
        );
    }
}

#[test]
fn rule_set_rejects_missing_fields_unknown_duplicate_and_extra_modifiers() {
    for raw in [
        "RULE-SET",
        "RULE-SET,provider",
        "RULE-SET,provider,",
        "RULE-SET,provider,DIRECT,",
        "RULE-SET,provider,DIRECT,unknown",
        "RULE-SET,provider,DIRECT,src,src",
        "RULE-SET,provider,DIRECT,src,SRC",
        "RULE-SET,provider,DIRECT,no-resolve,no-resolve",
        "RULE-SET,provider,DIRECT,no-resolve,NO-RESOLVE",
        "RULE-SET,provider,DIRECT,src,no-resolve,extra",
        "RULE-SET,provider,DIRECT,src,unknown",
        "RULE-SET,provider,DIRECT,no-resolve,unknown",
        "RULE-SET,provider,DIRECT,src,no-resolve,",
    ] {
        assert!(
            matches!(parse_rule(raw), Err(RuleError::Invalid { .. })),
            "{raw:?}"
        );
    }
}

#[test]
fn pure_rule_set_interfaces_never_guess_provider_matches_or_request_resources() {
    for modifiers in ["", ",src", ",no-resolve", ",src,no-resolve"] {
        let rule = parse_rule(&format!("RULE-SET,provider,outer{modifiers}")).unwrap();
        assert!(!rule.needs_resolution());
        assert!(!rule.needs_geoip());
        for network in [Network::Tcp, Network::Udp] {
            for destination in [
                Destination::Domain("provider.test".into()),
                Destination::Ip("192.0.2.1".parse().unwrap()),
            ] {
                let flow = FlowMetadata::new(network, destination, 443)
                    .with_source_addr("192.0.2.2:12345".parse().unwrap())
                    .with_inbound_port(7890)
                    .with_process_name("worker");
                assert!(!rule.matches(&flow, None));
                assert!(!rule
                    .matches_with_geoip(&flow, Some("192.0.2.3".parse().unwrap()), |_, _| panic!(
                        "provider rule must not query GeoIP through the pure interface"
                    ))
                    .unwrap());
            }
        }
    }
}

#[test]
fn pure_ordered_rules_retain_outer_targets_and_continue_past_provider_placeholders() {
    let set = RuleSet::from_strings([
        "RULE-SET,provider,outer,src",
        "DOMAIN,a.test,domain",
        "MATCH,fallback",
    ])
    .unwrap();
    assert_eq!(
        set.targets().collect::<Vec<_>>(),
        ["outer", "domain", "fallback"]
    );
    assert!(!set.needs_process());
    assert!(!set.needs_geoip());
    let flow = FlowMetadata::new(Network::Tcp, Destination::Domain("a.test".into()), 443);
    assert_eq!(set.resolve(&flow, None), Some("domain"));
    let flow = FlowMetadata::new(Network::Udp, Destination::Domain("b.test".into()), 53);
    assert_eq!(set.resolve(&flow, None), Some("fallback"));
}
