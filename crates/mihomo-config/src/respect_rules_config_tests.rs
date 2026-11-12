use crate::{parse_config_str, ConfigError};

#[test]
fn respect_rules_defaults_false_and_true_requires_bootstrap_even_when_disabled() {
    assert!(!parse_config_str("{}").unwrap().dns.respect_rules);
    for enable in [false, true] {
        let options = format!(
            "dns: {{enable: {enable}, nameserver: ['127.0.0.1:1053'], respect-rules: false}}"
        );
        assert!(!parse_config_str(&options).unwrap().dns.respect_rules);
        let options = options.replace("respect-rules: false", "respect-rules: true");
        let error = parse_config_str(&options).unwrap_err();
        assert!(matches!(error, ConfigError::Validation { path, .. }
            if path == "dns.proxy-server-nameserver"));
        let options = format!(
            "dns: {{enable: {enable}, nameserver: ['127.0.0.1:1053'], respect-rules: true, proxy-server-nameserver: ['127.0.0.1:2053']}}"
        );
        let config = parse_config_str(&options).unwrap();
        assert!(config.dns.respect_rules);
        assert!(!config.dns.extra.contains_key("respect-rules"));
        assert!(format!("{:?}", config.dns).contains("respect_rules: true"));
    }
}

#[test]
fn respect_rules_requires_a_boolean_without_echoing_bad_input() {
    for value in [
        "'private-sentinel'",
        "123",
        "null",
        "[private-sentinel]",
        "{private-sentinel: true}",
    ] {
        let error = parse_config_str(&format!("dns: {{respect-rules: {value}}}")).unwrap_err();
        assert!(matches!(error, ConfigError::Yaml(_)));
        assert!(!error.to_string().contains("private-sentinel"));
    }
}

#[test]
fn rules_routed_dns_keeps_literal_endpoint_and_role_capacity_limits() {
    for bootstrap in [
        "'tcp://bootstrap.test:53'",
        "'127.0.0.1#DIRECT'",
        "'127.0.0.1:0'",
    ] {
        assert!(parse_config_str(&format!("dns: {{enable: true, nameserver: ['127.0.0.1:1053'], respect-rules: true, proxy-server-nameserver: [{bootstrap}]}}")).is_err());
    }
    assert!(parse_config_str("dns: {enable: true, nameserver: ['127.0.0.1:1053'], respect-rules: true, proxy-server-nameserver: ['https://127.0.0.1/dns-query']}").is_ok());
    let servers = ["'127.0.0.1:2053'"; 9].join(", ");
    assert!(parse_config_str(&format!("dns: {{enable: true, nameserver: ['127.0.0.1:1053'], respect-rules: true, proxy-server-nameserver: [{servers}]}}")).is_err());
}

#[test]
fn unsupported_options_identify_only_fixed_recognized_keys() {
    let config =
        |extra: &str| format!("dns: {{enable: true, nameserver: ['127.0.0.1:1053'], {extra}}}");
    let error = parse_config_str(&config(
        "nameserver-policy: {'geosite:private-sentinel': '127.0.0.1'}",
    ))
    .unwrap_err();
    assert!(matches!(&error, ConfigError::Unsupported(message)
        if message.contains("dns.nameserver-policy")));
    assert!(!error.to_string().contains("private-sentinel"));
    let error = parse_config_str(&config(
        "cache-algorithm: private-sentinel, prefer-h3: true",
    ))
    .unwrap_err();
    assert!(error.to_string().contains("dns.cache-algorithm"));
    assert!(error.to_string().contains("dns.prefer-h3"));
    assert!(!error.to_string().contains("private-sentinel"));
    let error = parse_config_str(&config("private-unknown-key: private-sentinel")).unwrap_err();
    assert_eq!(
        error.to_string(),
        "DNS options are unsupported in this batch"
    );
}
