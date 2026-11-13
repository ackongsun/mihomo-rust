use crate::{parse_config_str, ConfigError, Dns, DnsFallbackFilter};

fn enabled(options: &str) -> Result<crate::Config, ConfigError> {
    parse_config_str(&format!(
        "dns: {{enable: true, nameserver: [127.0.0.1]{options}}}"
    ))
}

fn assert_config_redacted(config: &crate::Config) {
    let debug = format!("{config:?}");
    // Check complete synthetic values; controller Debug also contains the
    // fixed public field name allow_private_network.
    for value in [
        "private-code",
        "private.invalid",
        "private.test",
        "private-user",
        "private-password",
        "private-query",
        "private-site",
        "private-value",
        "private-unknown",
    ] {
        assert!(!debug.contains(value), "unredacted synthetic value");
    }
}

#[test]
fn fallback_config_known_fields_are_typed_instead_of_unmodeled_extras() {
    let dns: Dns = serde_yaml::from_str(
        "fallback: ['udp://127.0.0.2:5300', 'tcp://[::1]:5300']\nfallback-filter: {geoip: false, geoip-code: private-code, ipcidr: ['192.0.2.7/24'], domain: ['+.private.test'], geosite: []}\nfallback-lazy-query: true",
    )
    .unwrap();
    for key in ["fallback", "fallback-filter", "fallback-lazy-query"] {
        assert!(!dns.extra.contains_key(key));
    }
    assert!(!format!("{dns:?}").contains("private"));
}

#[test]
fn fallback_config_plain_upstreams_and_lazy_modes_have_a_pure_acceptance_contract() {
    for endpoint in [
        "127.0.0.2",
        "udp://127.0.0.2:5300",
        "tcp://127.0.0.2:5300",
        "::1",
        "udp://[::1]",
        "tcp://[2001:db8::1]:5300",
    ] {
        for lazy in [false, true] {
            let config = enabled(&format!(
                ", fallback: ['{endpoint}'], fallback-filter: {{geoip: true, geoip-code: CN}}, fallback-lazy-query: {lazy}"
            ))
            .expect("valid fallback metadata must compile without contacting an upstream or reading a database");
            config.validate().unwrap();
        }
    }
}

#[test]
fn fallback_config_schema_requires_native_yaml_types_even_when_inert() {
    for enable in [false, true] {
        for option in [
            "fallback: private-sentinel",
            "fallback: [false]",
            "fallback: [123]",
            "fallback: [null]",
            "fallback-filter: [private-sentinel]",
            "fallback-filter: null",
            "fallback-filter: {geoip: 'false'}",
            "fallback-filter: {geoip: 1}",
            "fallback-filter: {geoip-code: 123}",
            "fallback-filter: {geoip-code: false}",
            "fallback-filter: {ipcidr: private-sentinel}",
            "fallback-filter: {ipcidr: [false]}",
            "fallback-filter: {domain: [123]}",
            "fallback-filter: {geosite: [null]}",
            "fallback-lazy-query: 'true'",
            "fallback-lazy-query: 1",
        ] {
            let error = parse_config_str(&format!(
                "dns: {{enable: {enable}, nameserver: [127.0.0.1], {option}}}"
            ))
            .unwrap_err();
            assert!(matches!(error, ConfigError::Yaml(_)));
            assert!(!error.to_string().contains("private-sentinel"));
            assert!(!format!("{error:?}").contains("private-sentinel"));
        }
    }
}

#[test]
fn fallback_config_inert_metadata_is_not_parsed_or_given_active_resource_caps() {
    let invalid_domains = std::iter::repeat_n("'private.invalid.'", 1025)
        .collect::<Vec<_>>()
        .join(",");
    for fallback in ["", ", fallback: []"] {
        for lazy in [false, true] {
            let config = enabled(&format!(
                "{fallback}, fallback-lazy-query: {lazy}, fallback-filter: {{geoip: true, geoip-code: private-code, ipcidr: ['not a CIDR'], domain: [{invalid_domains}], geosite: ['private-site'], ignored: {{arbitrary: ['private-value']}}}}"
            ))
            .unwrap();
            config.validate().unwrap();
            assert_config_redacted(&config);
        }
    }
    let endpoints = std::iter::repeat_n(
        "'https://private-user:private-password@invalid.test/?private-query'",
        9,
    )
    .collect::<Vec<_>>()
    .join(",");
    let config = parse_config_str(&format!(
        "dns: {{enable: false, fallback: [{endpoints}], fallback-filter: {{geoip: true, ipcidr: ['invalid'], domain: ['bad..name'], geosite: [private-site]}}, fallback-lazy-query: true}}"
    ))
    .unwrap();
    config.validate().unwrap();
    assert_config_redacted(&config);
}

#[test]
fn fallback_config_active_endpoint_and_aggregate_filter_budgets_are_exact() {
    for count in [8, 9] {
        let endpoints = std::iter::repeat_n("127.0.0.2", count)
            .collect::<Vec<_>>()
            .join(",");
        let result = enabled(&format!(", fallback: [{endpoints}]"));
        if count == 8 {
            result.unwrap();
        } else {
            assert!(matches!(result, Err(ConfigError::Validation { .. })));
        }
    }
    for domain_count in [512, 513] {
        let cidrs = std::iter::repeat_n("'192.0.2.7/24'", 512)
            .collect::<Vec<_>>()
            .join(",");
        let domains = std::iter::repeat_n("'+.private.test'", domain_count)
            .collect::<Vec<_>>()
            .join(",");
        let result = enabled(&format!(
            ", fallback: [127.0.0.2], fallback-filter: {{ipcidr: [{cidrs}], domain: [{domains}]}}"
        ));
        if domain_count == 512 {
            result.unwrap();
        } else {
            let error = result.unwrap_err();
            assert!(matches!(error, ConfigError::Validation { .. }));
            assert!(!error.to_string().contains("private"));
        }
    }
}

#[test]
fn fallback_config_active_filters_follow_go_domain_syntax_without_fake_ip_caps() {
    for domain in [
        "private.test".to_owned(),
        "*.private.test".to_owned(),
        ".private.test".to_owned(),
        "+.private.test".to_owned(),
        "sub.*.private.test".to_owned(),
        "*".to_owned(),
        "节点.private".to_owned(),
        "inside space.private".to_owned(),
        "a/b:c.private".to_owned(),
        "inside\0label.private".to_owned(),
        format!("{}.private", "a".repeat(300)),
    ] {
        let filter = serde_yaml::to_string(&domain).unwrap();
        let yaml = format!(
            "dns:\n  enable: true\n  nameserver: [127.0.0.1]\n  fallback: [127.0.0.2]\n  fallback-filter:\n    ipcidr: ['192.0.2.7/24', '2001:db8::1/32']\n    domain:\n      - {filter}"
        );
        parse_config_str(&yaml).unwrap();
    }
    for domain in [
        "",
        ".",
        "private..test",
        "private.test.",
        " private.test",
        "private.test\u{2003}",
        "+",
        "a.+.private",
        "private+label.test",
        "*partial.test",
        "a*b.test",
    ] {
        let filter = serde_yaml::to_string(&domain).unwrap();
        let yaml = format!(
            "dns:\n  enable: true\n  nameserver: [127.0.0.1]\n  fallback: [127.0.0.2]\n  fallback-filter:\n    domain:\n      - {filter}"
        );
        let error = parse_config_str(&yaml).unwrap_err();
        assert!(matches!(error, ConfigError::Validation { .. }));
        assert!(!error.to_string().contains("private"));
    }
}

#[test]
fn fallback_config_malformed_values_and_geosite_syntax_stay_distinct_and_redacted() {
    for endpoint in [
        "127.0.0.1:0",
        "127.0.0.1:65536",
        "[::1]:0",
        "udp://127.0.0.2/private",
    ] {
        let error = enabled(&format!(", fallback: ['{endpoint}']")).unwrap_err();
        assert!(matches!(error, ConfigError::Validation { .. }));
        assert!(!error.to_string().contains("private"));
    }
    for cidr in ["private-cidr", "192.0.2.1/33", "2001:db8::/129"] {
        let error = enabled(&format!(
            ", fallback: [127.0.0.2], fallback-filter: {{ipcidr: ['{cidr}']}}"
        ))
        .unwrap_err();
        assert!(matches!(error, ConfigError::Validation { .. }));
        assert!(!error.to_string().contains("private"));
    }
    enabled(", fallback: [127.0.0.2], fallback-filter: {geosite: [private-site]}").unwrap();
    let error = enabled(", fallback: [127.0.0.2], fallback-filter: {geosite: ['@private-site']}")
        .unwrap_err();
    assert!(matches!(error, ConfigError::Validation { .. }));
    assert!(!error.to_string().contains("private"));
}

#[test]
fn fallback_config_unknown_filter_fields_are_ignored_and_debug_stays_redacted() {
    let config = enabled(", fallback: [127.0.0.2], fallback-filter: {geoip: false, geoip-code: private-code, ipcidr: ['192.0.2.1/24'], domain: ['private.test'], private-unknown: {nested: [private-value]}}, fallback-lazy-query: true")
        .unwrap();
    assert_config_redacted(&config);
    config.validate().unwrap();
}

#[test]
fn fallback_config_typed_defaults_and_raw_values_survive_deserialization() {
    let defaults: Dns = serde_yaml::from_str("{}").unwrap();
    assert!(defaults.fallback.is_empty());
    assert!(!defaults.fallback_lazy_query);
    assert!(defaults.fallback_filter.geoip);
    assert_eq!(defaults.fallback_filter.geoip_code, "CN");
    assert!(defaults.fallback_filter.ipcidr.is_empty());
    assert!(defaults.fallback_filter.domain.is_empty());
    assert!(defaults.fallback_filter.geosite.is_empty());
    assert!(defaults.fallback_filter.extra.is_empty());

    let dns: Dns = serde_yaml::from_str(
        "fallback: ['udp://127.0.0.2:5300', 'tcp://[::1]:5300']\nfallback-filter: {geoip: false, geoip-code: private-code, ipcidr: ['192.0.2.7/24'], domain: ['+.private.test'], geosite: [private-site], private-unknown: {nested: private-value}}\nfallback-lazy-query: true",
    )
    .unwrap();
    assert_eq!(dns.fallback, ["udp://127.0.0.2:5300", "tcp://[::1]:5300"]);
    assert!(dns.fallback_lazy_query);
    assert!(!dns.fallback_filter.geoip);
    assert_eq!(dns.fallback_filter.geoip_code, "private-code");
    assert_eq!(dns.fallback_filter.ipcidr, ["192.0.2.7/24"]);
    assert_eq!(dns.fallback_filter.domain, ["+.private.test"]);
    assert_eq!(dns.fallback_filter.geosite, ["private-site"]);
    assert!(dns.fallback_filter.extra.contains_key("private-unknown"));
    assert!(!format!("{:?}", dns.fallback_filter).contains("private"));
    assert!(!format!("{dns:?}").contains("private"));
}

#[test]
fn fallback_config_programmatic_active_validation_matches_yaml_semantics() {
    let mut dns = Dns {
        enable: true,
        nameserver: vec!["127.0.0.1".into()],
        fallback: vec!["tcp://[::1]:5300".into()],
        fallback_filter: DnsFallbackFilter {
            ipcidr: vec!["192.0.2.7/24".into(), "2001:db8::1/32".into()],
            domain: vec!["节点.private".into(), "+.private.test".into()],
            ..DnsFallbackFilter::default()
        },
        ..Dns::default()
    };
    dns.validate_fallback().unwrap();
    dns.fallback = vec!["127.0.0.2".into(); 9];
    assert!(matches!(
        dns.validate_fallback(),
        Err(ConfigError::Validation { .. })
    ));
    dns.fallback.truncate(1);
    dns.fallback_filter.ipcidr.push("private-bad-cidr".into());
    let error = dns.validate_fallback().unwrap_err();
    assert!(matches!(error, ConfigError::Validation { .. }));
    assert!(!error.to_string().contains("private"));
    dns.fallback_filter.ipcidr.pop();
    dns.fallback_filter.domain.push("private..test".into());
    assert!(matches!(
        dns.validate_fallback(),
        Err(ConfigError::Validation { .. })
    ));
    dns.fallback_filter.domain.pop();
    dns.fallback_filter.geosite.push("private-site".into());
    dns.validate_fallback().unwrap();
    dns.fallback_filter.geosite.push("@private-site".into());
    let error = dns.validate_fallback().unwrap_err();
    assert!(matches!(error, ConfigError::Validation { .. }));
    assert!(!error.to_string().contains("private"));
    dns.fallback.clear();
    dns.validate_fallback().unwrap();
    dns.fallback = vec!["https://private-user:private-password@invalid.test".into(); 9];
    dns.enable = false;
    dns.validate_fallback().unwrap();
    dns.validate().unwrap();
}

#[test]
fn fallback_config_geoip_requirement_is_pure_and_honors_rust_disabled_policy() {
    let mut dns = Dns {
        enable: true,
        fallback: vec!["127.0.0.2".into()],
        ..Dns::default()
    };
    assert!(dns.fallback_needs_geoip());
    for code in ["LAN", "lan", "LaN"] {
        dns.fallback_filter.geoip_code = code.into();
        assert!(!dns.fallback_needs_geoip());
    }
    for code in ["", "CN", "private-country", "λan"] {
        dns.fallback_filter.geoip_code = code.into();
        assert!(dns.fallback_needs_geoip());
    }
    dns.fallback_filter.geoip = false;
    assert!(!dns.fallback_needs_geoip());
    dns.fallback_filter.geoip = true;
    dns.fallback.clear();
    assert!(!dns.fallback_needs_geoip());
    dns.fallback.push("127.0.0.2".into());
    dns.enable = false;
    assert!(!dns.fallback_needs_geoip());
}

const DECODED_LIMIT: usize = crate::parse::MAXIMUM_CONFIG_BYTES;
const PRIVATE_DECODED_MARKER: &str = "private-decoded-marker";

fn decoded_piece() -> String {
    let mut value = PRIVATE_DECODED_MARKER.to_owned();
    value.push_str(&"x".repeat(8192 - value.len()));
    value
}

fn aliases(count: usize) -> String {
    std::iter::repeat_n("*piece", count)
        .collect::<Vec<_>>()
        .join(",")
}

fn assert_decoded_error_is_redacted(error: impl std::fmt::Debug + std::fmt::Display) {
    assert!(!error.to_string().contains(PRIVATE_DECODED_MARKER));
    assert!(!format!("{error:?}").contains(PRIVATE_DECODED_MARKER));
}

#[test]
fn fallback_config_decoded_alias_strings_cannot_expand_beyond_the_document_byte_budget() {
    let piece = decoded_piece();
    let yaml = format!("domain: [&piece '{piece}',{}]", aliases(512));
    assert!(yaml.len() < DECODED_LIMIT);
    let error = serde_yaml::from_str::<DnsFallbackFilter>(&yaml).unwrap_err();
    assert_decoded_error_is_redacted(error);
}

#[test]
fn fallback_config_decoded_filter_budget_is_shared_across_known_string_fields() {
    let yaml = format!(
        "geoip-code: &piece '{}'\nipcidr: [{}]\ndomain: [{}]\ngeosite: [{}]",
        decoded_piece(),
        aliases(170),
        aliases(170),
        aliases(172),
    );
    assert!(yaml.len() < DECODED_LIMIT);
    let error = serde_yaml::from_str::<DnsFallbackFilter>(&yaml).unwrap_err();
    assert_decoded_error_is_redacted(error);
}

#[test]
fn fallback_config_decoded_endpoint_aliases_are_bounded_even_when_dns_is_disabled() {
    let yaml = format!(
        "enable: false\nfallback: [&piece '{}',{}]",
        decoded_piece(),
        aliases(512),
    );
    assert!(yaml.len() < DECODED_LIMIT);
    let error = serde_yaml::from_str::<Dns>(&yaml).unwrap_err();
    assert_decoded_error_is_redacted(error);
}

#[test]
fn fallback_config_ignored_unknown_alias_values_are_discarded_and_only_keys_survive() {
    let yaml = format!(
        "geoip: false\nignored-anchor: &piece '{}'\nignored-expansion: [{}]\nignored-map: {{nested: [{}]}}",
        decoded_piece(),
        aliases(512),
        aliases(2),
    );
    assert!(yaml.len() < DECODED_LIMIT);
    let filter: DnsFallbackFilter = serde_yaml::from_str(&yaml).unwrap();
    assert_eq!(filter.extra.len(), 3);
    assert!(filter
        .extra
        .values()
        .all(|value| value == &serde_yaml::Value::Null));
    assert_decoded_error_is_redacted(format!("{filter:?}"));
}

#[test]
fn fallback_config_programmatic_decoded_budget_precedes_inert_semantic_validation() {
    let mut dns = Dns::default();
    dns.fallback_filter.geoip_code.clear();
    dns.fallback_filter.domain = vec!["x".repeat(DECODED_LIMIT)];
    dns.validate_fallback().unwrap();
    dns.validate().unwrap();
    dns.fallback_filter.domain[0].push('x');
    for error in [
        dns.validate_fallback().unwrap_err(),
        dns.validate().unwrap_err(),
    ] {
        assert!(matches!(error, ConfigError::Validation { .. }));
        assert_decoded_error_is_redacted(error);
    }
    dns.fallback_filter.domain.clear();
    dns.fallback = vec!["x".repeat(DECODED_LIMIT)];
    dns.validate_fallback().unwrap();
    dns.validate().unwrap();
    dns.fallback[0].push('x');
    assert!(matches!(
        dns.validate(),
        Err(ConfigError::Validation { .. })
    ));
}

#[test]
fn fallback_config_programmatic_decoded_budget_aggregates_endpoints_and_known_filter_values() {
    let mut dns = Dns::default();
    dns.fallback_filter.geoip_code = "x".repeat(DECODED_LIMIT / 4);
    dns.fallback_filter.ipcidr = vec!["not-a-cidr".into()];
    dns.fallback_filter.domain = vec!["invalid..domain".into(); 1025];
    dns.fallback_filter.geosite = vec!["ignored-inert-geosite".into()];
    let used = dns.fallback_filter.geoip_code.len()
        + dns
            .fallback_filter
            .ipcidr
            .iter()
            .map(String::len)
            .sum::<usize>()
        + dns
            .fallback_filter
            .domain
            .iter()
            .map(String::len)
            .sum::<usize>()
        + dns
            .fallback_filter
            .geosite
            .iter()
            .map(String::len)
            .sum::<usize>();
    dns.fallback = vec!["x".repeat(DECODED_LIMIT - used)];
    dns.validate_fallback().unwrap();
    dns.validate().unwrap();
    dns.fallback_filter.geosite[0].push('x');
    assert!(matches!(
        dns.validate_fallback(),
        Err(ConfigError::Validation { .. })
    ));
    assert!(matches!(
        dns.validate(),
        Err(ConfigError::Validation { .. })
    ));
    dns.fallback.clear();
    dns.fallback_filter.geoip_code.clear();
    dns.enable = true;
    dns.nameserver = vec!["127.0.0.1".into()];
    dns.validate_fallback().unwrap();
    dns.validate().unwrap();
}

#[test]
fn fallback_config_filter_decoded_values_and_defaults_share_the_exact_byte_budget() {
    for excess in [0, 1] {
        let tail = "x".repeat(8192 - "CN".len() + excess);
        let yaml = format!(
            "domain: [&piece '{}',{},'{tail}']",
            decoded_piece(),
            aliases(510),
        );
        assert!(yaml.len() < DECODED_LIMIT);
        let result = serde_yaml::from_str::<DnsFallbackFilter>(&yaml);
        if excess == 0 {
            let filter = result.unwrap();
            assert_eq!(filter.domain.len(), 512);
            assert_eq!(
                filter.domain.iter().map(String::len).sum::<usize>() + filter.geoip_code.len(),
                DECODED_LIMIT
            );
        } else {
            assert_decoded_error_is_redacted(result.unwrap_err());
        }
    }
}

#[test]
fn fallback_config_unknown_decoded_keys_have_the_same_global_byte_bound() {
    let key = "x".repeat(DECODED_LIMIT + 1);
    let error = serde_yaml::from_str::<DnsFallbackFilter>(&format!("'{key}': null")).unwrap_err();
    assert_decoded_error_is_redacted(error);
}

#[test]
fn fallback_config_programmatic_unknown_fields_require_null_placeholders_even_when_inert() {
    for value in [
        serde_yaml::Value::String(PRIVATE_DECODED_MARKER.into()),
        serde_yaml::Value::Sequence(vec![serde_yaml::Value::Null]),
    ] {
        let mut dns = Dns::default();
        dns.fallback_filter.extra.insert("ignored".into(), value);
        for error in [
            dns.fallback_filter.validate().unwrap_err(),
            dns.validate_fallback().unwrap_err(),
            dns.validate().unwrap_err(),
        ] {
            assert!(matches!(error, ConfigError::Validation { .. }));
            assert_decoded_error_is_redacted(error);
        }
    }
    let mut dns = Dns::default();
    dns.fallback_filter
        .extra
        .insert("ignored".into(), serde_yaml::Value::Null);
    dns.validate_fallback().unwrap();
    dns.validate().unwrap();
}

#[test]
fn fallback_config_unknown_placeholder_keys_are_counted_with_defaults_and_endpoints() {
    let mut dns = Dns::default();
    let key = "x".repeat(DECODED_LIMIT - dns.fallback_filter.geoip_code.len());
    dns.fallback_filter
        .extra
        .insert(key, serde_yaml::Value::Null);
    dns.fallback_filter.validate().unwrap();
    dns.validate_fallback().unwrap();
    dns.validate().unwrap();
    // The inert endpoint remains syntactically uninterpreted, but one extra
    // decoded byte must still exceed the shared retained-metadata budget.
    dns.fallback.push("x".into());
    assert!(matches!(
        dns.validate_fallback(),
        Err(ConfigError::Validation { .. })
    ));
    assert!(matches!(
        dns.validate(),
        Err(ConfigError::Validation { .. })
    ));
}
