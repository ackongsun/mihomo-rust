use std::collections::BTreeMap;

use crate::rule_provider::{
    RuleProviderBehavior, RuleProviderConfig, RuleProviderFormat, RuleProviderType,
};
use crate::ConfigError;

fn parse(yaml: &str) -> RuleProviderConfig {
    serde_yaml::from_str(yaml).unwrap()
}

fn valid(yaml: &str) -> RuleProviderConfig {
    let config = parse(yaml);
    config.validate().unwrap();
    config
}

#[test]
fn rule_providers_model_three_vehicles_behaviors_and_default_format_interval() {
    for (behavior, expected) in [
        ("domain", RuleProviderBehavior::Domain),
        ("ipcidr", RuleProviderBehavior::IpCidr),
        ("classical", RuleProviderBehavior::Classical),
    ] {
        for (vehicle, fields, kind) in [
            ("file", "path: rules/example.yaml", RuleProviderType::File),
            (
                "http",
                "url: https://example.test/rules",
                RuleProviderType::Http,
            ),
            ("inline", "payload: []", RuleProviderType::Inline),
        ] {
            let config = valid(&format!("type: {vehicle}\nbehavior: {behavior}\n{fields}"));
            assert_eq!(config.kind, kind);
            assert_eq!(config.behavior, expected);
            assert_eq!(config.format, RuleProviderFormat::Yaml);
            assert_eq!(config.interval, 0);
            assert_eq!(config.size_limit, 0);
        }
    }
}

#[test]
fn rule_provider_payload_is_preserved_for_inline_and_external_fallbacks() {
    for (kind, extra) in [
        ("inline", ""),
        ("file", "path: rules/a.yaml\n"),
        ("http", "url: http://example.test/a\n"),
    ] {
        let config = valid(&format!(
            "type: {kind}\nbehavior: domain\n{extra}payload: [a.test, '+.b.test']"
        ));
        assert_eq!(config.payload, ["a.test", "+.b.test"]);
    }
    for format in ["yaml", "text", "mrs"] {
        let config = valid(&format!(
            "type: inline\nbehavior: classical\nformat: {format}\npayload: ['DOMAIN,a.test']\ninterval: 60"
        ));
        assert_eq!(config.payload, ["DOMAIN,a.test"]);
    }
    for kind in ["file", "http"] {
        let fields = if kind == "file" {
            "path: rules/a.mrs"
        } else {
            "url: http://example.test/a.mrs"
        };
        assert!(parse(&format!(
            "type: {kind}\nbehavior: classical\nformat: mrs\n{fields}"
        ))
        .validate()
        .is_err());
        for behavior in ["domain", "ipcidr"] {
            valid(&format!(
                "type: {kind}\nbehavior: {behavior}\nformat: mrs\n{fields}"
            ));
        }
    }
}

#[test]
fn rule_provider_http_supports_credentials_headers_proxy_path_and_smaller_source_cap() {
    let config = valid("type: http\nbehavior: domain\nformat: text\nurl: https://user:password@example.test/rules?token=secret\npath: rules/cache.txt\nproxy: provider-download\ninterval: 3600\nsize-limit: 4096\nheader:\n  Authorization: ['Bearer secret']\n  X-Example: [one, two]");
    assert_eq!(config.format, RuleProviderFormat::Text);
    assert_eq!(config.path.as_deref(), Some("rules/cache.txt"));
    assert_eq!(config.proxy.as_deref(), Some("provider-download"));
    assert_eq!(config.header["X-Example"], ["one", "two"]);
    assert_eq!(config.interval, 3600);
    assert_eq!(config.size_limit, 4096);
    for kind in ["file", "inline"] {
        let path = if kind == "file" {
            "path: rules/a.yaml\n"
        } else {
            ""
        };
        valid(&format!(
            "type: {kind}\nbehavior: domain\n{path}size-limit: 0\npath-in-bundle: ''"
        ));
        assert!(parse(&format!(
            "type: {kind}\nbehavior: domain\n{path}size-limit: 1"
        ))
        .validate()
        .is_err());
    }
}

#[test]
fn rule_provider_deserialization_rejects_malformed_types_without_echoing_values() {
    for yaml in [
        "private-provider-sentinel",
        "[private-provider-sentinel]",
        "type: {private-provider-sentinel: value}\nbehavior: domain",
        "type: inline\nbehavior: private-provider-sentinel",
        "type: private-provider-sentinel\nbehavior: domain",
        "type: inline\nbehavior: domain\nformat: private-provider-sentinel",
        "type: inline\nbehavior: domain\ninterval: private-provider-sentinel",
        "type: inline\nbehavior: domain\ninterval: -1",
        "type: inline\nbehavior: domain\nsize-limit: -1",
        "type: inline\nbehavior: domain\npayload: private-provider-sentinel",
        "type: inline\nbehavior: domain\npayload: [false]",
        "type: http\nbehavior: domain\nurl: [private-provider-sentinel]",
        "type: http\nbehavior: domain\nheader: {X-Example: private-provider-sentinel}",
        "type: http\nbehavior: domain\nheader: {X-Example: [private-provider-sentinel, false]}",
        "type: inline\nbehavior: domain\ntype: private-provider-sentinel",
        "behavior: domain",
        "type: inline",
    ] {
        let error = serde_yaml::from_str::<RuleProviderConfig>(yaml).unwrap_err();
        assert!(!error.to_string().contains("private-provider-sentinel"));
    }
}

#[test]
fn rule_provider_unknown_and_bundle_fields_are_explicitly_unsupported_without_echo() {
    for field in ["private-provider-sentinel", "use", "filter", "health-check"] {
        let error = serde_yaml::from_str::<RuleProviderConfig>(&format!(
            "type: inline\nbehavior: domain\n{field}: private-provider-sentinel"
        ))
        .unwrap_err();
        assert!(error
            .to_string()
            .contains("unsupported rule-provider option"));
        assert!(!error.to_string().contains("private-provider-sentinel"));
    }
    let config = parse("type: inline\nbehavior: domain\npath-in-bundle: private-provider-sentinel");
    assert!(matches!(
        config.validate(),
        Err(ConfigError::Unsupported(_))
    ));
    valid("type: inline\nbehavior: domain\npath-in-bundle: ''");
}

#[test]
fn rule_provider_visitors_reject_alias_expansion_before_copying_past_budgets() {
    let large = "x".repeat(4096);
    let boundary = format!(
        "type: inline\nbehavior: domain\npayload: [&entry '{large}', {}]",
        vec!["*entry"; 1023].join(",")
    );
    assert_eq!(valid(&boundary).payload.len(), 1024);
    let payload = format!(
        "type: inline\nbehavior: domain\npayload: [&entry '{large}', {}]",
        vec!["*entry"; 1024].join(",")
    );
    assert!(serde_yaml::from_str::<RuleProviderConfig>(&payload).is_err());
    let entries = format!(
        "type: inline\nbehavior: domain\npayload: [&entry '', {}]",
        vec!["*entry"; 262_144].join(",")
    );
    assert!(serde_yaml::from_str::<RuleProviderConfig>(&entries).is_err());
    let header = format!(
        "type: http\nbehavior: domain\nurl: https://example.test\nheader: {{X: [&entry '{}', *entry]}}",
        "x".repeat(8192)
    );
    assert!(serde_yaml::from_str::<RuleProviderConfig>(&header).is_err());
    let header = format!(
        "type: http\nbehavior: domain\nurl: https://example.test\nheader: {{X: ['{}']}}",
        "x".repeat(16 * 1024)
    );
    assert!(serde_yaml::from_str::<RuleProviderConfig>(&header).is_err());
    let headers = format!(
        "type: http\nbehavior: domain\nurl: https://example.test\nheader: {{X: [&entry '', {}]}}",
        vec!["*entry"; 64].join(",")
    );
    assert!(serde_yaml::from_str::<RuleProviderConfig>(&headers).is_err());
    let boundary = format!(
        "type: http\nbehavior: domain\nurl: https://example.test\nheader: {{X: ['{}']}}",
        "x".repeat(16 * 1024 - 1)
    );
    valid(&boundary);
}

#[test]
fn rule_provider_visitors_reject_duplicate_fields_and_headers_without_echo() {
    for yaml in [
        "type: inline\nbehavior: domain\npayload: []\npayload: [private-provider-sentinel]",
        "type: http\nbehavior: domain\nurl: https://example.test\nheader: {X: [one], X: [private-provider-sentinel]}",
        "type: inline\nbehavior: domain\nprivate-provider-sentinel: {deep: [unread]}",
    ] {
        let error = serde_yaml::from_str::<RuleProviderConfig>(yaml).unwrap_err();
        assert!(!error.to_string().contains("private-provider-sentinel"));
    }
    for (field, maximum) in [("path", 1024), ("url", 4096), ("proxy", 256)] {
        let yaml = format!(
            "type: http\nbehavior: domain\n{field}: '{}'",
            "x".repeat(maximum + 1)
        );
        assert!(serde_yaml::from_str::<RuleProviderConfig>(&yaml).is_err());
    }
    let payload = format!(
        "type: inline\nbehavior: domain\npayload: ['{}']",
        "x".repeat(4097)
    );
    assert!(serde_yaml::from_str::<RuleProviderConfig>(&payload).is_err());
}

#[test]
fn rule_provider_external_fields_are_restricted_to_the_right_vehicle() {
    for (kind, extra, fields) in [
        ("file", "path: rules/a.yaml\n", "url: http://example.test"),
        ("file", "path: rules/a.yaml\n", "proxy: DIRECT"),
        ("file", "path: rules/a.yaml\n", "header: {}"),
        ("inline", "", "path: rules/a.yaml"),
        ("inline", "", "url: http://example.test"),
        ("inline", "", "proxy: ''"),
        ("inline", "", "header: {}"),
    ] {
        assert!(
            parse(&format!("type: {kind}\nbehavior: domain\n{extra}{fields}"))
                .validate()
                .is_err()
        );
    }
    assert!(parse("type: file\nbehavior: domain").validate().is_err());
    assert!(parse("type: file\nbehavior: domain\npath: ''")
        .validate()
        .is_err());
    assert!(parse("type: http\nbehavior: domain").validate().is_err());
}

#[test]
fn rule_provider_urls_and_paths_validate_without_revealing_input() {
    for value in [
        "file:///private-provider-sentinel",
        "ftp://private-provider-sentinel.test/rules",
        "https:///",
        "https://example.test/rules#private-provider-sentinel",
        "http://[private-provider-sentinel]",
    ] {
        let mut config = valid("type: http\nbehavior: domain\nurl: https://example.test/rules");
        config.url = Some(value.into());
        let error = config.validate().unwrap_err();
        assert!(!error.to_string().contains("private-provider-sentinel"));
    }
    for path in [
        "/private-provider-sentinel",
        "../private-provider-sentinel",
        "a/../private-provider-sentinel",
        "private-provider-sentinel\0",
        "private-provider-sentinel\n",
    ] {
        let mut config = valid("type: file\nbehavior: domain\npath: rules/a.yaml");
        config.path = Some(path.into());
        let error = config.validate().unwrap_err();
        assert!(!error.to_string().contains("private-provider-sentinel"));
    }
    valid("type: file\nbehavior: domain\npath: rules/./a..yaml");
}

#[test]
fn rule_provider_headers_reject_owned_names_controls_and_invalid_tokens() {
    let original = valid("type: http\nbehavior: domain\nurl: https://example.test/rules");
    for name in [
        "Host",
        "content-LENGTH",
        "Transfer-Encoding",
        "Connection",
        "Upgrade",
        "Proxy-Connection",
        "Keep-Alive",
        "Trailer",
        "TE",
        "Bad Name",
        "Bad:Name",
        "",
        "Bad\nName",
    ] {
        let mut config = original.clone();
        config
            .header
            .insert(name.into(), vec!["private-provider-sentinel".into()]);
        let error = config.validate().unwrap_err();
        assert!(!error.to_string().contains("private-provider-sentinel"));
    }
    for value in [
        "private-provider-sentinel\r\nInjected: true",
        "private-provider-sentinel\t",
        "private-provider-sentinel\u{7f}",
    ] {
        let mut config = original.clone();
        config.header.insert("X-Example".into(), vec![value.into()]);
        assert!(config.validate().is_err());
    }
}

#[test]
fn rule_provider_payload_and_header_capacity_boundaries_are_checked_together() {
    let mut inline = valid("type: inline\nbehavior: domain");
    inline.payload = vec!["x".repeat(4096); 1024];
    inline.validate().unwrap();
    inline.payload.push("x".into());
    assert!(inline.validate().is_err());
    inline.payload = vec!["x".repeat(4097)];
    assert!(inline.validate().is_err());
    inline.payload = vec![String::new(); 262_144];
    inline.validate().unwrap();
    inline.payload.push(String::new());
    assert!(inline.validate().is_err());

    let mut http = valid("type: http\nbehavior: domain\nurl: https://example.test/rules");
    http.header = BTreeMap::from([("X".into(), vec!["x".repeat(16 * 1024 - 1)])]);
    http.validate().unwrap();
    http.header.get_mut("X").unwrap()[0].push('x');
    assert!(http.validate().is_err());
    http.header = BTreeMap::from([("X".into(), vec!["x".into(); 64])]);
    http.validate().unwrap();
    http.header.get_mut("X").unwrap().push("x".into());
    assert!(http.validate().is_err());
}

#[test]
fn rule_provider_scalar_boundaries_and_debug_are_sanitized() {
    let mut config = valid("type: http\nbehavior: domain\nurl: https://private-provider-sentinel:password@example.test/rules?token=private-provider-sentinel\nheader: {Authorization: ['private-provider-sentinel']}\nproxy: private-provider-sentinel\npath: private-provider-sentinel\npayload: [private-provider-sentinel]");
    assert!(!format!("{config:?}").contains("private-provider-sentinel"));
    config.proxy = Some("p".repeat(256));
    config.path = Some("p".repeat(1024));
    config.size_limit = 4 * 1024 * 1024;
    config.validate().unwrap();
    config.proxy.as_mut().unwrap().push('p');
    assert!(config.validate().is_err());
    config.proxy = Some("p\n".into());
    assert!(config.validate().is_err());
    config.proxy = None;
    config.path.as_mut().unwrap().push('p');
    assert!(config.validate().is_err());
    config.path = None;
    config.size_limit += 1;
    assert!(config.validate().is_err());
    config.size_limit = 0;
    config.url = Some(format!("https://example.test/{}", "x".repeat(4096)));
    assert!(config.validate().is_err());
}
