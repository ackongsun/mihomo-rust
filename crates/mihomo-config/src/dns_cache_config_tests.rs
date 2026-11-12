use super::*;
use crate::parse_config_str;

fn configuration(enable: bool, options: &str) -> Result<crate::Config, ConfigError> {
    parse_config_str(&format!(
        "dns: {{enable: {enable}, nameserver: [127.0.0.1], {options}}}"
    ))
}

#[test]
fn cache_defaults_and_zero_size_choose_a_bounded_capacity_instead_of_disabling_it() {
    let defaults = Dns::default();
    assert_eq!(defaults.cache_algorithm, "lru");
    assert_eq!(defaults.cache_max_size, 0);
    assert_eq!(defaults.cache_capacity(), 4096);
    for enable in [false, true] {
        for size in [0, 1, 4096, 65536] {
            let config = configuration(enable, &format!("cache-max-size: {size}")).unwrap();
            assert_eq!(config.dns.cache_max_size, size);
            assert_eq!(
                config.dns.cache_capacity(),
                if size == 0 { 4096 } else { size }
            );
            assert!(!config.dns.extra.contains_key("cache-max-size"));
        }
    }
}

#[test]
fn cache_algorithm_is_a_bounded_native_string_with_null_as_default() {
    for enable in [false, true] {
        for (raw, expected) in [
            ("null", "lru"),
            ("''", ""),
            ("lru", "lru"),
            ("arc", "arc"),
            ("ARC", "ARC"),
            ("private-sentinel", "private-sentinel"),
            ("'123'", "123"),
            ("'false'", "false"),
        ] {
            let config = configuration(enable, &format!("cache-algorithm: {raw}")).unwrap();
            assert_eq!(config.dns.cache_algorithm, expected);
            assert!(!config.dns.extra.contains_key("cache-algorithm"));
            assert!(!format!("{:?}", config.dns).contains("private-sentinel"));
        }
        for algorithm in ["x".repeat(64), "é".repeat(32)] {
            let config = configuration(enable, &format!("cache-algorithm: '{algorithm}'")).unwrap();
            assert_eq!(config.dns.cache_algorithm, algorithm);
        }
        for algorithm in ["x".repeat(65), "é".repeat(33)] {
            assert!(configuration(enable, &format!("cache-algorithm: '{algorithm}'")).is_err());
        }
    }
}

#[test]
fn cache_shape_and_size_errors_are_strict_and_redacted_even_when_disabled() {
    for enable in [false, true] {
        for option in [
            "cache-algorithm: true",
            "cache-algorithm: 123",
            "cache-algorithm: 1.5",
            "cache-algorithm: [private-sentinel]",
            "cache-algorithm: {private-sentinel: true}",
            "cache-max-size: null",
            "cache-max-size: -1",
            "cache-max-size: 1.0",
            "cache-max-size: 1.5",
            "cache-max-size: true",
            "cache-max-size: '123'",
            "cache-max-size: private-sentinel",
            "cache-max-size: [private-sentinel]",
            "cache-max-size: {private-sentinel: true}",
            "cache-max-size: 65537",
            "cache-max-size: 18446744073709551615",
        ] {
            let error = configuration(enable, option).unwrap_err();
            assert!(matches!(error, ConfigError::Yaml(_)), "{option}");
            assert!(!format!("{error:?}").contains("private-sentinel"));
        }
    }
}

#[test]
fn cache_programmatic_values_cannot_bypass_string_or_capacity_bounds() {
    for enable in [false, true] {
        let mut dns = Dns {
            enable,
            nameserver: vec!["127.0.0.1".into()],
            ..Dns::default()
        };
        dns.cache_max_size = 65536;
        dns.cache_algorithm = "x".repeat(64);
        dns.validate().unwrap();
        dns.cache_max_size = 65537;
        let error = dns.validate().unwrap_err();
        assert!(
            matches!(error, ConfigError::Validation { path, .. } if path == "dns.cache-max-size")
        );
        dns.cache_max_size = 0;
        dns.cache_algorithm = "private-sentinel".repeat(5);
        let error = dns.validate().unwrap_err();
        assert!(
            matches!(&error, ConfigError::Validation { path, .. } if path == "dns.cache-algorithm")
        );
        assert!(!format!("{error:?}").contains("private-sentinel"));
    }
}

#[test]
fn accepting_cache_fields_does_not_accept_unknown_effective_dns_options() {
    let error = configuration(
        true,
        "cache-algorithm: arc, cache-max-size: 1, private-sentinel: secret",
    )
    .unwrap_err();
    assert!(matches!(error, ConfigError::Unsupported(_)));
    assert!(!error.to_string().contains("private-sentinel"));
    assert!(!error.to_string().contains("secret"));
    let disabled = configuration(
        false,
        "cache-algorithm: private-sentinel, cache-max-size: 1, private-sentinel: secret",
    )
    .unwrap();
    assert_eq!(disabled.dns.cache_capacity(), 1);
    assert!(!format!("{:?}", disabled.dns).contains("private-sentinel"));
    assert!(!format!("{:?}", disabled.dns).contains("secret"));
}
