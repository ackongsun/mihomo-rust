use crate::{fake_ip_geosite_payload, parse_config_str, ConfigError, Dns, NameserverPolicy};

#[test]
fn active_geosite_selectors_are_collected_once_across_roles_and_fallback() {
    let config = parse_config_str("dns: {enable: true, nameserver: [127.0.0.1], proxy-server-nameserver: [127.0.0.2], nameserver-policy: {'geosite:cn,private@ads': 127.0.0.3}, proxy-server-nameserver-policy: {'GEOSITE:cn': 127.0.0.4}, direct-nameserver-follow-policy: true, fallback: [127.0.0.5], fallback-filter: {geoip: false, geosite: [private@ads, '!cn']}}").unwrap();
    assert_eq!(
        config.dns.geosite_selectors().unwrap(),
        ["cn", "private@ads", "!cn"]
    );
}

#[test]
fn disabled_dns_and_inactive_fallback_ignore_geosite_semantics() {
    for yaml in [
        "dns: {nameserver-policy: {'geosite:': 127.0.0.1}, fallback: [invalid], fallback-filter: {geosite: ['']}}",
        "dns: {enable: true, nameserver: [127.0.0.1], fallback-filter: {geosite: ['']}}",
    ] {
        let config = parse_config_str(yaml).unwrap();
        assert!(config.dns.geosite_selectors().unwrap().is_empty());
    }
}

#[test]
fn active_invalid_geosite_syntax_and_aggregate_selector_limit_are_rejected() {
    for value in ["geosite:", "geosite:cn,", "geosite:!", "geosite:@ads"] {
        let error = parse_config_str(&format!("dns: {{enable: true, nameserver: [127.0.0.1], nameserver-policy: {{'{value}': 127.0.0.2}}}}")).unwrap_err();
        assert!(matches!(error, ConfigError::Validation { .. }));
    }
    let mut dns = Dns {
        enable: true,
        nameserver: vec!["127.0.0.1".into()],
        ..Dns::default()
    };
    dns.nameserver_policy = NameserverPolicy(
        (0..64)
            .map(|index| (format!("geosite:site{index}"), vec!["127.0.0.1".into()]))
            .collect(),
    );
    dns.validate().unwrap();
    dns.fallback = vec!["127.0.0.2".into()];
    dns.fallback_filter.geoip = false;
    dns.fallback_filter.geosite.push("extra".into());
    assert!(dns.validate().is_err());
}

#[test]
fn geosite_matcher_accepts_only_succinct_default_and_redacts_wrong_types() {
    for yaml in [
        "{}",
        "geosite-matcher: ''",
        "geosite-matcher: succinct",
        "geosite-matcher: null",
    ] {
        parse_config_str(yaml).unwrap();
    }
    for value in ["mph", "private-matcher"] {
        let error = parse_config_str(&format!("geosite-matcher: {value}")).unwrap_err();
        assert!(matches!(error, ConfigError::Unsupported(_)));
        assert!(!error.to_string().contains(value));
    }
    for value in ["true", "17", "[private-secret]", "{private-secret: value}"] {
        let error = parse_config_str(&format!("geosite-matcher: {value}")).unwrap_err();
        assert!(matches!(error, ConfigError::Yaml(_)));
        assert!(!error.to_string().contains("private-secret"));
    }
}

#[test]
fn fake_ip_geosite_filters_are_accepted_without_inactive_resource_requirements() {
    for mode in [None, Some("normal"), Some("redir-host")] {
        let mut dns = active_fake_ip_dns(&["geosite:cn"]);
        dns.enhanced_mode = mode.map(str::to_owned);
        dns.validate().unwrap();
        assert!(dns.geosite_selectors().unwrap().is_empty());
    }
}

fn active_fake_ip_dns(filters: &[&str]) -> Dns {
    Dns {
        enable: true,
        nameserver: vec!["127.0.0.1".into()],
        enhanced_mode: Some("fake-ip".into()),
        fake_ip_filter: filters.iter().map(|filter| (*filter).to_owned()).collect(),
        ..Dns::default()
    }
}

#[test]
fn fake_ip_geosite_selectors_follow_go_prefix_comma_and_extra_colon_semantics() {
    let dns = active_fake_ip_dns(&[
        "GeOsItE:CN,private@ads,!cn:ignored,not-selected",
        "geosite:private@ads@region",
        "geosite:cn",
        "geosite:CN",
        "plain.test",
    ]);
    dns.validate().unwrap();
    assert_eq!(
        dns.geosite_selectors().unwrap(),
        ["CN", "private@ads", "!cn", "private@ads@region", "cn"]
    );
}

#[test]
fn fake_ip_geosite_resources_follow_policies_and_fallback_with_raw_deduplication() {
    let mut dns = active_fake_ip_dns(&["geosite:cn,private@ads,CN,!cn"]);
    dns.nameserver_policy = NameserverPolicy(vec![("geosite:cn".into(), vec!["127.0.0.1".into()])]);
    dns.proxy_server_nameserver = vec!["127.0.0.2".into()];
    dns.proxy_server_nameserver_policy = NameserverPolicy(vec![(
        "geosite:private@ads".into(),
        vec!["127.0.0.2".into()],
    )]);
    dns.fallback = vec!["127.0.0.3".into()];
    dns.fallback_filter.geoip = false;
    dns.fallback_filter.geosite = vec!["!cn".into()];
    dns.validate().unwrap();
    assert_eq!(
        dns.geosite_selectors().unwrap(),
        ["cn", "private@ads", "!cn", "CN"]
    );
}

#[test]
fn fake_ip_geosite_invalid_selectors_are_rejected_in_all_enabled_dns_modes() {
    for mode in [None, Some("normal"), Some("redir-host"), Some("fake-ip")] {
        for filter in [
            "geosite:",
            "GEOSITE:!",
            "geosite:@ads",
            "geosite:cn,",
            "geosite:,cn",
            "geosite:cn,,private",
            "geosite::cn",
        ] {
            let mut dns = active_fake_ip_dns(&[filter]);
            dns.enhanced_mode = mode.map(str::to_owned);
            assert!(dns.validate().is_err(), "mode {mode:?}, filter {filter:?}");
        }
    }
}

#[test]
fn fake_ip_geosite_filters_preserve_length_count_and_text_boundaries() {
    let mut dns = active_fake_ip_dns(&["geosite:cn"]);
    dns.fake_ip_filter = vec!["geosite:cn".into(); 1024];
    dns.validate().unwrap();
    dns.fake_ip_filter.push("geosite:cn".into());
    assert!(dns.validate().is_err());

    let bounded = format!("geosite:cn:{}", "x".repeat(242));
    assert_eq!(bounded.len(), 253);
    dns.fake_ip_filter = vec![bounded.clone()];
    dns.validate().unwrap();
    dns.fake_ip_filter[0].push('x');
    assert!(dns.validate().is_err());

    for filter in [
        " geosite:cn",
        "geosite:cn ",
        "geosite:cn:ignored\nvalue",
        "geosite:cn:ignored\0value",
        "geosite:cn:ignored\tvalue",
    ] {
        let dns = active_fake_ip_dns(&[filter]);
        assert!(dns.validate().is_err(), "filter {filter:?}");
    }
}

#[test]
fn fake_ip_geosite_selector_budget_is_shared_and_inactive_filters_are_inert() {
    let mut dns = active_fake_ip_dns(&["geosite:site0"]);
    dns.nameserver_policy = NameserverPolicy(
        (0..64)
            .map(|index| (format!("geosite:site{index}"), vec!["127.0.0.1".into()]))
            .collect(),
    );
    dns.validate().unwrap();
    assert_eq!(dns.geosite_selectors().unwrap().len(), 64);
    dns.fake_ip_filter.push("geosite:extra".into());
    assert!(dns.validate().is_err());
    assert!(dns.geosite_selectors().is_err());
    dns.enhanced_mode = Some("normal".into());
    dns.validate().unwrap();
    assert_eq!(dns.geosite_selectors().unwrap().len(), 64);

    dns.enable = false;
    dns.fake_ip_filter = vec!["geosite:".into(); 1025];
    dns.validate().unwrap();
    assert!(dns.geosite_selectors().unwrap().is_empty());
}

#[test]
fn fake_ip_geosite_errors_do_not_expose_selector_contents() {
    for mode in ["normal", "fake-ip"] {
        let mut dns = active_fake_ip_dns(&["geosite:private-secret,"]);
        dns.enhanced_mode = Some(mode.into());
        let error = dns.validate().unwrap_err();
        assert!(matches!(error, ConfigError::Validation { .. }));
        assert!(!error.to_string().contains("private-secret"));
        assert!(!format!("{error:?}").contains("private-secret"));
    }
}

#[test]
fn fake_ip_geosite_payload_is_utf8_safe_and_preserves_raw_selectors() {
    for (pattern, expected) in [
        ("geosite:cn", Some("cn")),
        (
            "GeOsItE:CN,!private@ads:ignored,tail",
            Some("CN,!private@ads"),
        ),
        ("geosite:", Some("")),
        ("geosite::ignored", Some("")),
        ("geosite:分类@广告:ignored", Some("分类@广告")),
        ("geosite", None),
        ("xgeosite:cn", None),
        (" geosite:cn", None),
        ("GEOSİTE:cn", None),
        ("分类分类分类", None),
        ("plain.test", None),
        ("rule-set:cn", None),
    ] {
        assert_eq!(fake_ip_geosite_payload(pattern), expected, "{pattern:?}");
    }
}
