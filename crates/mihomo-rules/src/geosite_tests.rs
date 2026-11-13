use crate::{parse_rule, Rule, RuleSet};
use mihomo_common::{Destination, FlowMetadata, Network};

#[test]
fn geosite_keeps_payload_target_and_has_no_ip_or_process_requirements() {
    for payload in ["CN", "!private", "Ads@cn@mobile", " test @ @tag "] {
        let rule = parse_rule(&format!("geosite,{payload},choice")).unwrap();
        assert!(matches!(&rule, Rule::GeoSite { category, .. } if category == payload.trim()));
        assert_eq!(rule.target(), "choice");
        assert!(!rule.needs_resolution());
        assert!(!rule.needs_geoip());
        let set = RuleSet::new(vec![rule]);
        assert!(!set.needs_process());
    }
}

#[test]
fn geosite_rejects_invalid_selectors_and_modifiers() {
    for raw in [
        "GEOSITE,,DIRECT",
        "GEOSITE,!,DIRECT",
        "GEOSITE,@tag,DIRECT",
        "GEOSITE,test,",
        "GEOSITE,test,DIRECT,no-resolve",
        "GEOSITE,test,DIRECT,src",
        "GEOSITE,test,DIRECT,unknown",
    ] {
        assert!(parse_rule(raw).is_err(), "{raw}");
    }
    assert!(parse_rule(&format!("GEOSITE,{},DIRECT", "a".repeat(1025))).is_err());
}

#[test]
fn pure_rules_do_not_invent_geosite_matches_without_resources() {
    let set = RuleSet::from_strings(["GEOSITE,!test,blocked", "MATCH,DIRECT"]).unwrap();
    for destination in [
        Destination::Domain("host.test".into()),
        Destination::Ip("192.0.2.1".parse().unwrap()),
    ] {
        let flow = FlowMetadata::new(Network::Tcp, destination, 443);
        assert!(!set.rules()[0].matches(&flow, None));
        assert_eq!(set.resolve(&flow, None), Some("DIRECT"));
    }
}
