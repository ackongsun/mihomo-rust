use crate::parse_config_str;

#[test]
fn controller_defaults_and_secret_remain_redacted() {
    let defaults = parse_config_str("{}").unwrap();
    assert!(defaults.controller.address.is_none());
    assert!(defaults.controller.secret.is_empty());
    assert_eq!(defaults.controller.cors.allow_origins, ["*"]);
    assert!(defaults.controller.cors.allow_private_network);
    assert!(defaults.profile.store_selected);
    let config = parse_config_str("external-controller: '127.0.0.1:0'\nsecret: private-secret\nexternal-controller-cors: {allow-origins: ['https://dashboard.example'], allow-private-network: false}").unwrap();
    assert_eq!(config.controller.address.unwrap().port(), 0);
    assert_eq!(config.controller.secret.as_bytes(), b"private-secret");
    assert!(!format!("{config:?}").contains("private-secret"));
    assert!(!config.controller.cors.allow_private_network);
    for yaml in [
        "external-controller: private-secret",
        "secret: [private-secret]",
        "secret: 123",
        "external-controller-cors: {allow-origins: ['private-secret']}",
    ] {
        let error = parse_config_str(yaml).unwrap_err();
        assert!(!format!("{error:?}").contains("private-secret"));
    }
}

#[test]
fn controller_binds_literal_endpoints_with_bounded_cors_and_authentication() {
    for address in ["127.0.0.1:9090", "[::1]:9090", ":9090", ""] {
        assert!(parse_config_str(&format!("external-controller: '{address}'")).is_ok());
    }
    for address in [
        "localhost:9090",
        "127.0.0.1",
        "127.0.0.1:65536",
        "unix:///tmp/test",
    ] {
        assert!(parse_config_str(&format!("external-controller: '{address}'")).is_err());
    }
    assert!(parse_config_str(&format!("secret: '{}'", "a".repeat(1025))).is_err());
    assert!(parse_config_str("secret: \"a\\nb\"").is_err());
    assert!(parse_config_str(
        "external-controller-cors: {allow-origins: ['https://example.test/path']}"
    )
    .is_err());
    assert!(parse_config_str(
        "external-controller-cors: {allow-origins: ['*', 'https://example.test']}"
    )
    .is_err());
}

#[test]
fn absent_providers_remain_inert() {
    assert!(parse_config_str("proxy-providers: {}\nrule-providers: {}\nexternal-ui: ''").is_ok());
    assert!(parse_config_str("rule-providers: []").is_err());
}

#[test]
fn proxy_providers_and_unimplemented_controller_resources_remain_rejected() {
    for yaml in [
        "proxy-providers: {p: {type: http, url: 'https://example.test'}}",
        "external-controller-tls: '127.0.0.1:9091'",
        "external-controller-unix: /tmp/fixture",
        "external-controller-pipe: fixture",
    ] {
        assert!(parse_config_str(yaml).is_err(), "{yaml}");
    }
}

#[test]
fn rule_provider_configuration_is_pure_before_runtime_resource_loading() {
    let result =
        parse_config_str("rule-providers: {r: {type: file, behavior: domain, path: fixture}}");
    assert!(result.is_ok());
}

#[test]
fn external_ui_configuration_gate_is_pure_and_independent_of_controller() {
    for controller in ["", "external-controller: '127.0.0.1:0'\n"] {
        for options in [
            "external-ui: synthetic-ui-does-not-exist/assets",
            "external-ui-name: nested/dashboard",
            "external-ui-url: 'not a parsed URL,private-ui-query?token=ui-sentinel'",
            "external-ui: synthetic-ui-does-not-exist\nexternal-ui-name: nested/dashboard\nexternal-ui-url: 'invalid,unused-url'",
        ] {
            let config = parse_config_str(&format!("{controller}{options}"))
                .expect("pure UI configuration must not require installed resources");
            config.validate().unwrap();
        }
    }
}

#[test]
fn external_ui_lazy_urls_are_not_network_protocol_validation() {
    for url in [
        "invalid,unused-url".to_owned(),
        "private-ui-url\n\t\0?token=ui-sentinel".to_owned(),
        format!("private-ui-url{}", "x".repeat(8192)),
    ] {
        let yaml_url = serde_yaml::to_string(&url).unwrap();
        for prefix in ["", "external-ui: synthetic-ui-does-not-exist\n"] {
            let config = parse_config_str(&format!("{prefix}external-ui-url: {yaml_url}"))
                .expect("an unused UI URL must remain an unparsed string");
            let debug = format!("{config:?}");
            assert!(!debug.contains("private-ui-url"));
            assert!(!debug.contains("ui-sentinel"));
            assert!(!debug.contains("synthetic-ui-does-not-exist"));
        }
    }
}

#[test]
fn external_ui_malformed_types_never_echo_field_contents() {
    for key in ["external-ui", "external-ui-name", "external-ui-url"] {
        for value in ["[private-ui-sentinel]", "{private-ui-sentinel: true}"] {
            let error = parse_config_str(&format!("{key}: {value}")).unwrap_err();
            assert!(!error.to_string().contains("private-ui-sentinel"));
            assert!(!format!("{error:?}").contains("private-ui-sentinel"));
        }
    }
}

#[test]
fn routing_modes_are_case_insensitive_and_canonical() {
    for (value, expected) in [("Rule", "rule"), ("GLOBAL", "global"), ("Direct", "direct")] {
        assert_eq!(
            parse_config_str(&format!("mode: {value}"))
                .unwrap()
                .general
                .mode,
            expected
        );
    }
    assert!(parse_config_str("mode: invalid").is_err());
}

#[test]
fn inactive_fallback_filters_do_not_enable_fallback_or_require_its_resources() {
    for fallback in ["", ", fallback: []"] {
        assert!(parse_config_str(&format!("dns: {{enable: true, nameserver: [127.0.0.1]{fallback}, fallback-filter: {{geoip: true, ipcidr: ['192.0.2.0/24'], geosite: [fixture]}}}}")).is_ok());
    }
    assert!(parse_config_str("dns: {enable: true, nameserver: [127.0.0.1], fallback: [127.0.0.2], fallback-filter: {ipcidr: ['192.0.2.0/24']}}").is_ok());
    assert!(parse_config_str(
        "dns: {enable: true, nameserver: [127.0.0.1], fallback-filter: [invalid]}"
    )
    .is_err());
    assert!(parse_config_str(
        "dns: {enable: true, nameserver: [127.0.0.1], fallback-filter: {geoip: [invalid]}}"
    )
    .is_err());
    assert!(parse_config_str(
        "dns: {enable: true, nameserver: [127.0.0.1], fallback-filter: {ipcidr: [false]}}"
    )
    .is_err());
}
