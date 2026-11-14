use std::borrow::Cow;

use crate::{
    fake_ip_rule_provider_names, parse_fake_ip_rule, validate_fake_ip_rules, ConfigError, Dns,
    EnhancedMode, FakeIpFilterMode, FakeIpRuleAction, FakeIpRuleKind, NameserverPolicy,
};

fn options(mode: &str, filters: &[&str]) -> Dns {
    Dns {
        enable: true,
        nameserver: vec!["127.0.0.1:9".into()],
        enhanced_mode: Some(mode.into()),
        fake_ip_filter_mode: "rule".into(),
        fake_ip_filter: filters.iter().map(|raw| (*raw).into()).collect(),
        ..Dns::default()
    }
}

#[test]
fn fake_ip_rule_parser_accepts_exactly_the_eight_domain_rule_kinds() {
    for (kind, payload, expected) in [
        ("DOMAIN", "exact.test", FakeIpRuleKind::Domain),
        ("DOMAIN-SUFFIX", "suffix.test", FakeIpRuleKind::DomainSuffix),
        ("DOMAIN-KEYWORD", "keyword", FakeIpRuleKind::DomainKeyword),
        (
            "DOMAIN-REGEX",
            "^regex[.]test$",
            FakeIpRuleKind::DomainRegex,
        ),
        (
            "DOMAIN-WILDCARD",
            "*.wild?test",
            FakeIpRuleKind::DomainWildcard,
        ),
        ("GEOSITE", "!category@ads", FakeIpRuleKind::GeoSite),
        ("RULE-SET", "!Case@tag:literal", FakeIpRuleKind::RuleSet),
    ] {
        let raw = format!("{kind},{payload},ReAl-Ip");
        let rule = parse_fake_ip_rule(&raw).unwrap();
        assert_eq!(rule.kind, expected);
        assert_eq!(rule.payload, payload);
        assert_eq!(rule.action, FakeIpRuleAction::RealIp);
        assert!(!rule.src);
        assert!(!rule.no_resolve);
    }
    let rule = parse_fake_ip_rule("match,FAKE-IP").unwrap();
    assert_eq!(rule.kind, FakeIpRuleKind::Match);
    assert_eq!(rule.payload, "");
    assert_eq!(rule.action, FakeIpRuleAction::FakeIp);
    for kind in [
        "IP-CIDR",
        "GEOIP",
        "NETWORK",
        "SRC-PORT",
        "PROCESS-NAME",
        "AND",
        "OR",
        "NOT",
        "FINAL",
    ] {
        assert!(parse_fake_ip_rule(&format!("{kind},payload,real-ip")).is_err());
    }
}

#[test]
fn fake_ip_rule_fields_trim_only_ascii_space_and_fold_simple_unicode_case() {
    let rule = parse_fake_ip_rule(" DOMAIN , \tpayload\t , ReAl-Ip ").unwrap();
    assert_eq!(rule.payload, "\tpayload\t");
    assert!(matches!(rule.payload, Cow::Borrowed(_)));
    for raw in [
        "\tDOMAIN,payload,real-ip",
        "\u{a0}DOMAIN,payload,real-ip",
        "DOMAIN,payload,real-ip\t",
        "DOMAIN,payload,real-ip\u{a0}",
    ] {
        assert!(parse_fake_ip_rule(raw).is_err(), "{raw:?}");
    }
    assert_eq!(
        parse_fake_ip_rule("domain-ſuffix,payload,real-ip")
            .unwrap()
            .kind,
        FakeIpRuleKind::DomainSuffix
    );
    assert_eq!(
        parse_fake_ip_rule("domaın,payload,FAKE-İP").unwrap().kind,
        FakeIpRuleKind::Domain
    );
    assert_eq!(
        parse_fake_ip_rule("DOMAIN,payload,REAL-İP").unwrap().action,
        FakeIpRuleAction::RealIp
    );
    assert!(parse_fake_ip_rule("DOMAIN-SUﬃX,payload,real-ip").is_err());
    assert_eq!(
        parse_fake_ip_rule("DOMAIN,\u{a0}payload\u{a0},real-ip")
            .unwrap()
            .payload,
        "\u{a0}payload\u{a0}"
    );
}

#[test]
fn fake_ip_rule_regex_rejoins_trimmed_commas_and_uses_the_final_action() {
    let rule = parse_fake_ip_rule("DOMAIN-REGEX, a{1 , 2} , (foo|bar) , REAL-IP ").unwrap();
    assert_eq!(rule.payload, "a{1,2},(foo|bar)");
    assert!(matches!(rule.payload, Cow::Owned(_)));
    assert_eq!(rule.action, FakeIpRuleAction::RealIp);
    assert!(parse_fake_ip_rule("DOMAIN-REGEX,foo,real-ip,no-resolve").is_err());
    assert!(parse_fake_ip_rule("DOMAIN-REGEX,foo,real-ip,").is_err());
    assert_eq!(
        parse_fake_ip_rule("DOMAIN-REGEX,foo,real-ip,fake-ip")
            .unwrap()
            .payload,
        "foo,real-ip"
    );
    // Regex syntax belongs to complete runtime compilation, not this parser.
    validate_fake_ip_rules(&["DOMAIN-REGEX,(,real-ip".into()]).unwrap();
}

#[test]
fn fake_ip_rule_match_ignores_extra_tokens_and_nonmatch_payloads_stay_nonempty() {
    let rule = parse_fake_ip_rule("MATCH,real-ip,,unknown,fake-ip").unwrap();
    assert_eq!(rule.action, FakeIpRuleAction::RealIp);
    assert_eq!(rule.payload, "");
    for raw in [
        "",
        "MATCH",
        "MATCH,,real-ip",
        "DOMAIN,,real-ip",
        "DOMAIN, ,real-ip",
        "DOMAIN-REGEX,real-ip",
        "DOMAIN-REGEX,,real-ip",
        "GEOSITE,!,real-ip",
        "RULE-SET,,real-ip",
        "DOMAIN,payload,DIRECT",
        "MATCH,unknown",
    ] {
        assert!(parse_fake_ip_rule(raw).is_err(), "{raw:?}");
    }
    for kind in [
        "DOMAIN",
        "DOMAIN-SUFFIX",
        "DOMAIN-KEYWORD",
        "DOMAIN-WILDCARD",
    ] {
        let raw = format!("{kind},not/a hostname..,real-ip,src,no-resolve,unknown,");
        let rule = parse_fake_ip_rule(&raw).unwrap();
        assert_eq!(rule.payload, "not/a hostname..");
        assert!(!rule.src);
        assert!(!rule.no_resolve);
    }
}

#[test]
fn fake_ip_rule_geosite_and_provider_use_one_literal_payload_and_distinct_params() {
    let rule = parse_fake_ip_rule("GEOSITE,!分类@ads,real-ip,src,no-resolve,other").unwrap();
    assert_eq!(rule.payload, "!分类@ads");
    assert!(!rule.src);
    assert!(!rule.no_resolve);
    for (params, src, no_resolve) in [
        ("", false, false),
        (",src", true, true),
        (",no-resolve", false, true),
        (",src,src,no-resolve,no-resolve,unknown", true, true),
        (",SRC,NO-RESOLVE,unknown,", false, false),
        (", src , no-resolve ", true, true),
    ] {
        let raw = format!("RULE-SET, !Case@tag:literal ,real-ip{params}");
        let rule = parse_fake_ip_rule(&raw).unwrap();
        assert_eq!(rule.payload, "!Case@tag:literal");
        assert_eq!((rule.src, rule.no_resolve), (src, no_resolve));
    }
    assert!(parse_fake_ip_rule("RULE-SET,first,second,real-ip").is_err());
    assert!(parse_fake_ip_rule("GEOSITE,first,second,real-ip").is_err());
    assert!(parse_fake_ip_rule("RULE-SET,Case\t,real-ip").is_err());
    assert!(parse_fake_ip_rule("RULE-SET,Case\0,real-ip").is_err());
    parse_fake_ip_rule(&format!("RULE-SET,{},real-ip", "名".repeat(85))).unwrap();
    assert!(parse_fake_ip_rule(&format!("RULE-SET,{},real-ip", "名".repeat(86))).is_err());
    parse_fake_ip_rule(&format!("RULE-SET,{},real-ip", "x".repeat(256))).unwrap();
    assert!(parse_fake_ip_rule(&format!("RULE-SET,{},real-ip", "x".repeat(257))).is_err());
}

#[test]
fn fake_ip_rule_source_preflight_enforces_count_entry_and_total_bytes() {
    let exact = format!(
        "DOMAIN,{},real-ip",
        "x".repeat(4096 - "DOMAIN,,real-ip".len())
    );
    assert_eq!(exact.len(), 4096);
    parse_fake_ip_rule(&exact).unwrap();
    assert!(parse_fake_ip_rule(&format!("{exact} ")).is_err());
    validate_fake_ip_rules(&vec!["MATCH,fake-ip".into(); 1024]).unwrap();
    assert!(validate_fake_ip_rules(&vec!["MATCH,fake-ip".into(); 1025]).is_err());
    let mut total = vec![exact; 256];
    assert_eq!(total.iter().map(String::len).sum::<usize>(), 1024 * 1024);
    validate_fake_ip_rules(&total).unwrap();
    for mode in ["fake-ip", "normal", "redir-host"] {
        let mut config = options(mode, &[]);
        config.fake_ip_filter = total.clone();
        config.validate().unwrap();
        config.fake_ip_filter.push("MATCH,real-ip".into());
        assert!(config.validate().is_err());
    }
    total.push("MATCH,real-ip".into());
    assert!(validate_fake_ip_rules(&total).is_err());
}

#[test]
fn fake_ip_rule_provider_collection_validates_all_source_then_retains_raw_distinct_names() {
    let source = [
        "RULE-SET,Case,real-ip",
        "rule-set,case,fake-ip",
        "RULE-SET,!literal@tag:tail,real-ip",
        "RULE-SET,分类,real-ip",
        "RULE-SET,Case,fake-ip",
        "GEOSITE,fixture,real-ip",
        "MATCH,real-ip",
    ]
    .map(str::to_owned);
    assert_eq!(
        fake_ip_rule_provider_names(&source).unwrap(),
        ["Case", "case", "!literal@tag:tail", "分类"]
    );
    let mut many = (0..64)
        .map(|index| format!("RULE-SET,p{index},real-ip"))
        .collect::<Vec<_>>();
    many.push("RULE-SET,p0,fake-ip".into());
    assert_eq!(fake_ip_rule_provider_names(&many).unwrap().len(), 64);
    many.push("RULE-SET,P0,fake-ip".into());
    assert!(fake_ip_rule_provider_names(&many).is_err());
    for malformed in [
        "DOMAIN,,real-ip".to_owned(),
        "MATCH,private-secret-sentinel".into(),
        format!("MATCH,real-ip,{}", "x".repeat(4096)),
    ] {
        let source = vec![
            "MATCH,real-ip".into(),
            "RULE-SET,Case,real-ip".into(),
            malformed,
        ];
        let error = fake_ip_rule_provider_names(&source).unwrap_err();
        assert!(matches!(error, ConfigError::Validation { .. }));
        assert!(!error.to_string().contains("private-secret-sentinel"));
        assert!(!format!("{error:?}").contains("private-secret-sentinel"));
    }
}

#[test]
fn fake_ip_rule_dns_active_resource_collection_uses_rule_payloads_and_keeps_raw_selectors() {
    let mut config = options(
        "fake-ip",
        &[
            "MATCH,real-ip",
            "GEOSITE,!分类@ads,real-ip,ignored",
            "GEOSITE,fixture:literal,fake-ip",
            "RULE-SET,provider:literal,real-ip",
            "GEOSITE,!分类@ads,fake-ip",
        ],
    );
    config.nameserver_policy =
        NameserverPolicy(vec![("geosite:policy".into(), vec!["127.0.0.1:9".into()])]);
    config.fallback = vec!["127.0.0.1:10".into()];
    config.fallback_filter.geoip = false;
    config.fallback_filter.geosite = vec!["fallback".into()];
    config.validate().unwrap();
    assert_eq!(
        config.geosite_selectors().unwrap(),
        ["policy", "fallback", "!分类@ads", "fixture:literal"]
    );
    assert_eq!(
        config.resolved_filter_mode().unwrap(),
        FakeIpFilterMode::Rule
    );
    assert_eq!(
        config.resolved_enhanced_mode().unwrap(),
        Some(EnhancedMode::FakeIp)
    );
    config.fake_ip_filter.push("DOMAIN,,real-ip".into());
    assert!(config.geosite_selectors().is_err());
    assert!(config.validate().is_err());

    config.fake_ip_filter = (0..62)
        .map(|index| format!("GEOSITE,category{index},real-ip"))
        .collect();
    assert_eq!(config.geosite_selectors().unwrap().len(), 64);
    config.fake_ip_filter.push("GEOSITE,policy,fake-ip".into());
    config.validate().unwrap();
    config.fake_ip_filter.push("GEOSITE,extra,fake-ip".into());
    assert!(config.validate().is_err());
}

#[test]
fn fake_ip_rule_dns_inactive_modes_keep_syntax_without_active_reference_binding_limits() {
    let providers = (0..65)
        .map(|index| format!("RULE-SET,missing{index},real-ip"))
        .collect::<Vec<_>>();
    let geosites = (0..65)
        .map(|index| format!("GEOSITE,missing{index},real-ip"))
        .collect::<Vec<_>>();
    for mode in ["normal", "redir-host"] {
        for filters in [&providers, &geosites] {
            let mut config = options(mode, &[]);
            config.fake_ip_filter = filters.clone();
            config.validate().unwrap();
            assert!(config.geosite_selectors().unwrap().is_empty());
            config.fake_ip_filter.push("MATCH,unknown".into());
            assert!(config.validate().is_err());
        }
    }
    let mut active = options("fake-ip", &[]);
    active.fake_ip_filter = providers;
    assert!(active.validate().is_err());
    active.fake_ip_filter = geosites;
    assert!(active.validate().is_err());
    let mut disabled = options("fake-ip", &["MATCH,unknown"]);
    disabled.enable = false;
    disabled.fake_ip_filter = vec!["MATCH,unknown".into(); 1025];
    disabled.validate().unwrap();
    assert!(disabled.geosite_selectors().unwrap().is_empty());
}

#[test]
fn fake_ip_rule_dns_mode_keeps_default_filter_rejection_and_untrimmed_mode_names() {
    for mode in ["fake-ip", "normal", "redir-host"] {
        options(mode, &[]).validate().unwrap();
        options(mode, &["MATCH"]).validate().unwrap_err();
        let mut config = options(mode, &["MATCH,fake-ip"]);
        config.fake_ip_filter_mode = "RuLe".into();
        config.validate().unwrap();
        config.fake_ip_filter_mode = " rule ".into();
        assert!(config.validate().is_err());
    }
    let mut defaults = Dns {
        enable: true,
        nameserver: vec!["127.0.0.1:9".into()],
        fake_ip_filter_mode: "rule".into(),
        ..Dns::default()
    };
    assert!(defaults.validate().is_err());
    defaults.fake_ip_filter.clear();
    defaults.validate().unwrap();
}
