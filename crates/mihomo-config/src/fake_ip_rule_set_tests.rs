use crate::{Config, ConfigError, Dns};

fn configuration(filters: &[&str]) -> Config {
    Config {
        dns: Dns {
            enable: true,
            enhanced_mode: Some("fake-ip".into()),
            nameserver: vec!["127.0.0.1".into()],
            fake_ip_filter: filters.iter().map(|filter| (*filter).into()).collect(),
            ..Dns::default()
        },
        ..Config::default()
    }
}

#[test]
fn fake_ip_rule_set_syntax_accepts_prefix_comma_first_colon_and_literal_names() {
    for filter in [
        "rule-set:Case",
        "RuLe-SeT:Case,case",
        "rule-set:!literal@tag,分类:ignored,not-referenced",
        "rule-set:Case:ignored:also-ignored",
        "rule-set: space-prefixed-name",
    ] {
        configuration(&[filter]).validate().unwrap();
    }
}

#[test]
fn fake_ip_rule_set_source_length_count_and_distinct_name_bounds_are_preserved() {
    let mut config = configuration(&[]);
    let exact = format!("rule-set:{}", "n".repeat(244));
    assert_eq!(exact.len(), 253);
    config.dns.fake_ip_filter = vec![exact.clone()];
    config.validate().unwrap();
    config.dns.fake_ip_filter[0].push('n');
    assert!(config.validate().is_err());

    config.dns.fake_ip_filter = vec!["rule-set:Case".into(); 1024];
    config.validate().unwrap();
    config.dns.fake_ip_filter.push("rule-set:Case".into());
    assert!(config.validate().is_err());

    config.dns.fake_ip_filter = (0..63).map(|index| format!("rule-set:n{index}")).collect();
    config.dns.fake_ip_filter.push("rule-set:Case".into());
    config
        .dns
        .fake_ip_filter
        .push("RULE-SET:Case:ignored".into());
    config.validate().unwrap();
    config.dns.fake_ip_filter.push("rule-set:case".into());
    assert!(
        config.validate().is_err(),
        "provider case must not be folded for deduplication"
    );
    config.dns.enhanced_mode = Some("normal".into());
    config.validate().unwrap();
}

#[test]
fn fake_ip_rule_set_malformed_filters_are_strict_in_every_enabled_dns_mode() {
    for mode in [None, Some("normal"), Some("redir-host"), Some("fake-ip")] {
        for filter in [
            "rule-set:",
            "RULE-SET:,Case",
            "rule-set:Case,",
            "rule-set:Case,,other",
            "rule-set::ignored",
            " rule-set:Case",
            "rule-set:Case ",
            "rule-set:Case:ignored\nvalue",
            "rule-set:Case:ignored\0value",
        ] {
            let mut config = configuration(&[filter]);
            config.dns.enhanced_mode = mode.map(str::to_owned);
            let error = config.validate().unwrap_err();
            assert!(matches!(error, ConfigError::Validation { .. }));
        }
    }
}

#[test]
fn fake_ip_rule_set_inactive_references_are_lazy_and_disabled_syntax_stays_inert() {
    for mode in [None, Some("normal"), Some("redir-host")] {
        let mut config = configuration(&["rule-set:missing"]);
        config.dns.enhanced_mode = mode.map(str::to_owned);
        config.validate().unwrap();
    }
    let mut config = configuration(&[]);
    config.dns.enable = false;
    config.dns.fake_ip_filter = vec!["rule-set:".into(); 1025];
    config.validate().unwrap();
}

#[test]
fn fake_ip_rule_set_errors_are_sanitized_and_malformed_rule_filters_remain_rejected() {
    for filter in [
        "rule-set:private-name-sentinel,",
        "rule-set:private-name-sentinel\nvalue",
    ] {
        let error = configuration(&[filter]).validate().unwrap_err();
        assert!(!error.to_string().contains("private-name-sentinel"));
        assert!(!format!("{error:?}").contains("private-name-sentinel"));
    }
    for mode in ["fake-ip", "normal", "redir-host"] {
        let mut config = configuration(&[]);
        config.dns.enhanced_mode = Some(mode.into());
        config.dns.fake_ip_filter_mode = "rule".into();
        for rule in ["MATCH", "DOMAIN,,real-ip"] {
            config.dns.fake_ip_filter = vec![rule.into()];
            assert!(matches!(
                config.validate(),
                Err(ConfigError::Validation { .. })
            ));
        }
    }
}

#[test]
fn fake_ip_rule_set_public_helpers_preserve_raw_names_and_ignore_other_classifiers() {
    use crate::{fake_ip_rule_set_names, fake_ip_rule_set_payload};

    for (pattern, expected) in [
        (
            "RuLe-SeT:Case,!literal@tag,分类:ignored,not-referenced",
            Some("Case,!literal@tag,分类"),
        ),
        ("rule-set:", Some("")),
        ("rule-set::ignored", Some("")),
        ("rule-set", None),
        (" rule-set:Case", None),
        ("规则规则规则", None),
    ] {
        assert_eq!(fake_ip_rule_set_payload(pattern), expected);
    }
    let source = [
        "RuLe-SeT:Case,case,!literal@tag,分类:ignored,not-referenced",
        "rule-set:Case",
        "rule-set: space-prefixed-name",
        "geosite:",
        "invalid/ordinary-pattern",
    ]
    .map(str::to_owned);
    assert_eq!(
        fake_ip_rule_set_names(&source).unwrap(),
        [
            "Case",
            "case",
            "!literal@tag",
            "分类",
            " space-prefixed-name"
        ]
    );
}

#[test]
fn fake_ip_rule_set_public_collector_checks_source_and_distinct_bounds_itself() {
    use crate::fake_ip_rule_set_names;

    let exact = format!("rule-set:{}", "n".repeat(244));
    assert_eq!(
        fake_ip_rule_set_names(std::slice::from_ref(&exact)).unwrap()[0].len(),
        244
    );
    for source in [
        vec![format!("{exact}n")],
        vec![format!("rule-set:Case:{}", "x".repeat(1024 * 1024))],
        vec!["ordinary.test".to_owned(); 1025],
        vec!["rule-set:private-name-sentinel,".to_owned()],
        vec!["rule-set:private-name-sentinel:ignored\nvalue".to_owned()],
        vec!["rule-set:private-name-sentinel ".to_owned()],
    ] {
        let error = fake_ip_rule_set_names(&source).unwrap_err();
        assert!(matches!(error, ConfigError::Validation { .. }));
        assert!(!error.to_string().contains("private-name-sentinel"));
        assert!(!format!("{error:?}").contains("private-name-sentinel"));
    }
    assert_eq!(
        fake_ip_rule_set_names(&vec!["rule-set:Case".to_owned(); 1024]).unwrap(),
        ["Case"]
    );
    let mut names = (0..64)
        .map(|index| format!("rule-set:set{index}"))
        .collect::<Vec<_>>();
    names.push("RULE-SET:set0:ignored".into());
    assert_eq!(fake_ip_rule_set_names(&names).unwrap().len(), 64);
    names.push("rule-set:extra".into());
    assert!(fake_ip_rule_set_names(&names).is_err());
}
