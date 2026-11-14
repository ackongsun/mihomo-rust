use super::*;
use mihomo_config::Dns;

fn config_with_filters(filters: &[&str]) -> Config {
    let mut config = mihomo_config::parse_config_str("rules: ['MATCH,DIRECT']").unwrap();
    config.dns = Dns {
        enable: true,
        enhanced_mode: Some("fake-ip".into()),
        fake_ip_filter_mode: "rule".into(),
        fake_ip_filter: filters.iter().map(|value| (*value).to_owned()).collect(),
        nameserver: vec!["127.0.0.1:9".into()],
        ..Dns::default()
    };
    config
}

fn assert_safe_core_failure(config: &Config, field: &str, code: &str) {
    let error = RuntimeSnapshot::from_config(config).unwrap_err();
    for rendered in [error.to_string(), format!("{error:?}")] {
        assert!(rendered.contains(field), "{rendered}");
        assert!(rendered.contains(code), "{rendered}");
        assert!(!rendered.contains("private-dns-sentinel"));
    }
    // DNS compilation errors own safe metadata, not raw configuration causes.
    assert!(std::error::Error::source(&error).is_none());
}

#[test]
fn dns_compile_diagnostic_regex_profile_reaches_the_core_boundary_without_pattern_text() {
    let config = config_with_filters(&["DOMAIN-REGEX,^私密-private-dns-sentinel$,real-ip"]);
    config.validate().unwrap();
    assert_safe_core_failure(&config, "dns.fake-ip-filter", "unsupported-regex");
}

#[test]
fn dns_compile_diagnostic_invalid_regex_is_distinct_from_unsupported_profile() {
    let config = config_with_filters(&["DOMAIN-REGEX,[private-dns-sentinel,real-ip"]);
    config.validate().unwrap();
    assert_safe_core_failure(&config, "dns.fake-ip-filter", "invalid-regex");
}

#[test]
fn dns_compile_diagnostic_regex_budget_is_distinct_from_invalid_input() {
    let mut config = config_with_filters(&[]);
    config.dns.fake_ip_filter = (0..65)
        .map(|i| format!("DOMAIN-REGEX,^private-dns-sentinel-{i}$,real-ip"))
        .collect();
    config.validate().unwrap();
    assert_safe_core_failure(&config, "dns.fake-ip-filter", "regex-compile-limit");
}

#[test]
fn dns_compile_diagnostic_provider_reference_retains_filter_context_without_provider_name() {
    let config = config_with_filters(&["RULE-SET,private-dns-sentinel,real-ip"]);
    config.validate().unwrap();
    assert_safe_core_failure(&config, "dns.fake-ip-filter", "rule-set-validation-failed");
}

#[test]
fn dns_compile_diagnostic_self_listener_retains_its_upstream_role_without_binding() {
    let mut config = config_with_filters(&[]);
    config.dns.listen = "127.0.0.1:53053".into();
    config.dns.nameserver = vec!["127.0.0.1:53053".into()];
    config.validate().unwrap();
    assert_safe_core_failure(&config, "dns.nameserver", "listener-loop");
}

#[test]
fn dns_binding_diagnostic_survives_cached_initialization_and_runtime_access() {
    let mut config = config_with_filters(&[]);
    config.dns.enhanced_mode = Some("normal".into());
    config.dns.respect_rules = true;
    config.dns.proxy_server_nameserver = vec!["127.0.0.1:9".into()];
    config.dns.use_hosts = false;
    config.dns.use_system_hosts = false;
    let snapshot = RuntimeSnapshot::from_config(&config).unwrap();
    // This initializer intentionally has no router. Its first failure is cached.
    for error in [
        snapshot
            .initialize_dns(std::path::Path::new("."))
            .unwrap_err(),
        snapshot
            .initialize_dns(std::path::Path::new("."))
            .unwrap_err(),
        snapshot.dns_runtime().err().unwrap(),
    ] {
        assert_eq!(error.kind(), std::io::ErrorKind::NotConnected);
        let diagnostic = mihomo_dns::compile_diagnostic(&error).expect("cached typed DNS failure");
        assert_eq!(diagnostic.field(), "dns");
        assert_eq!(diagnostic.code(), "resource-binding-failed");
        assert!(error.get_ref().unwrap().source().is_none());
    }
}
