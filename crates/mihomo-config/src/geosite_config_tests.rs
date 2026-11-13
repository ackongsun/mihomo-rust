use crate::{parse_config_str, ConfigError, Dns, NameserverPolicy};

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
fn fake_ip_geosite_filters_remain_rejected() {
    assert!(parse_config_str(
        "dns: {enable: true, nameserver: [127.0.0.1], fake-ip-filter: ['geosite:cn']}"
    )
    .is_err());
}
