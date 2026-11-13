use crate::{parse_config_str, ConfigError};

#[test]
fn yaml_type_diagnostics_identify_known_schema_fields_without_echoing_values() {
    for (yaml, field) in [
        ("dns: {enable: private-value-sentinel}", "dns.enable"),
        (
            "dns: {fallback-filter: {geoip: private-value-sentinel}}",
            "dns.fallback-filter.geoip",
        ),
        (
            "dns: {cache-max-size: private-value-sentinel}",
            "dns.cache-max-size",
        ),
        (
            "profile: {store-fake-ip: private-value-sentinel}",
            "profile.store-fake-ip",
        ),
        ("tun: {enable: private-value-sentinel}", "tun.enable"),
        (
            "proxies: [{name: private-node-sentinel, type: socks5, port: private-value-sentinel}]",
            "proxies[].port",
        ),
    ] {
        let error = parse_config_str(yaml).unwrap_err();
        assert!(matches!(error, ConfigError::Yaml(_)), "{yaml}");
        assert!(error.to_string().contains(field), "{field}: {error}");
        let debug = format!("{error:?}");
        for secret in ["private-value-sentinel", "private-node-sentinel"] {
            assert!(!error.to_string().contains(secret));
            assert!(!debug.contains(secret));
        }
    }
}

#[test]
fn yaml_diagnostics_stop_at_dynamic_maps_even_when_keys_look_like_schema_fields() {
    for (yaml, field, rejected_path) in [
        (
            "dns: {nameserver-policy: {private-host-sentinel.test: false}}",
            "dns.nameserver-policy",
            "private-host-sentinel",
        ),
        (
            "dns: {nameserver-policy: {enable: false}}",
            "dns.nameserver-policy",
            "dns.nameserver-policy.enable",
        ),
        (
            "rule-providers: {private-provider-sentinel: {type: file, behavior: domain, path: fixture.txt, interval: private-value-sentinel}}",
            "rule-providers",
            "private-provider-sentinel",
        ),
        (
            "proxies: [{name: private-node-sentinel, type: socks5, headers: {private-header-sentinel: [private-value-sentinel]}}]",
            "proxies[].headers",
            "private-header-sentinel",
        ),
    ] {
        let error = parse_config_str(yaml).unwrap_err();
        let display = error.to_string();
        let debug = format!("{error:?}");
        assert!(display.contains(field), "{field}: {display}");
        for secret in [rejected_path, "private-value-sentinel", "private-node-sentinel"] {
            assert!(!display.contains(secret), "{display}");
            assert!(!debug.contains(secret), "{debug}");
        }
    }
}

#[test]
fn yaml_diagnostics_do_not_expand_untrusted_control_or_oversized_keys() {
    for key in [
        "private-key-sentinel\nline".to_owned(),
        format!("private-key-sentinel{}", "x".repeat(8192)),
        "https://private-user-sentinel:private-password-sentinel@private-host-sentinel/?private-query-sentinel".to_owned(),
    ] {
        let yaml = format!(
            "dns: {{nameserver-policy: {{{}: false}}}}",
            serde_yaml::to_string(&key).unwrap().trim()
        );
        let error = parse_config_str(&yaml).unwrap_err();
        for rendered in [error.to_string(), format!("{error:?}")] {
            assert!(rendered.contains("dns.nameserver-policy"), "{rendered}");
            assert!(!rendered.contains("private-"));
            assert!(rendered.len() < 512, "diagnostic exceeded its fixed bound");
            assert!(!rendered.chars().any(char::is_control));
        }
    }
}

#[test]
fn yaml_diagnostics_keep_conservative_scope_for_flatten_and_value_redecoding() {
    for yaml in ["mixed-port: private-value-sentinel", "allow-lan: []"] {
        let error = parse_config_str(yaml).unwrap_err();
        let display = error.to_string();
        assert!(display.contains("invalid configuration option types"));
        assert!(!display.contains("mixed-port"));
        assert!(!display.contains("allow-lan"));
        assert!(!display.contains("private-value-sentinel"));
    }
    for (yaml, scope, unavailable_leaf) in [
        (
            "log: {log-max-size: private-value-sentinel}",
            "log",
            "log.log-max-size",
        ),
        (
            "runtime: {tcp-max-connections: private-value-sentinel}",
            "runtime",
            "runtime.tcp-max-connections",
        ),
    ] {
        let error = parse_config_str(yaml).unwrap_err();
        let display = error.to_string();
        assert!(display.contains(&format!("at {scope}")), "{display}");
        assert!(!display.contains(unavailable_leaf));
        assert!(!display.contains("private-value-sentinel"));
    }
}

#[test]
fn diagnostic_tracking_preserves_fixed_semantic_errors_and_tolerated_metadata() {
    for (yaml, message) in [
        (
            "listeners: [{name: private-listener-sentinel, type: http, port: 7890}]",
            "listeners is not yet supported",
        ),
        (
            "general: {}",
            "general options must be at the YAML top level",
        ),
        (
            "geodata-mode: true",
            "geodata-mode GeoIP.dat is not yet supported",
        ),
    ] {
        let error = parse_config_str(yaml).unwrap_err();
        assert!(matches!(error, ConfigError::Yaml(_)));
        assert!(error.to_string().contains(message), "{error}");
        assert!(!format!("{error:?}").contains("private-listener-sentinel"));
    }
    for yaml in [
        "{}",
        "private-unknown-sentinel: {private-key-sentinel: private-value-sentinel}",
        "dns: {enable: false, nameserver: [private-value-sentinel]}",
        "log: null\nruntime: null",
    ] {
        parse_config_str(yaml).unwrap();
    }
}

#[test]
fn diagnostic_metadata_returns_only_static_schema_fields_and_io_kinds() {
    let yaml = parse_config_str("dns: {enable: private-value-sentinel}").unwrap_err();
    assert_eq!(yaml.safe_field(), Some("dns.enable"));
    assert_eq!(yaml.io_kind(), None);
    let validation = parse_config_str("dns: {enhanced-mode: private-value-sentinel}").unwrap_err();
    assert_eq!(validation.safe_field(), Some("dns.enhanced-mode"));
    assert_eq!(validation.io_kind(), None);
    let arbitrary = ConfigError::validation("dns.private-key-sentinel", "private-value-sentinel");
    assert_eq!(arbitrary.safe_field(), None);
    let io = ConfigError::Io {
        path: "/private-path-sentinel".into(),
        source: std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "private-value-sentinel",
        ),
    };
    assert_eq!(io.safe_field(), None);
    assert_eq!(io.io_kind(), Some(std::io::ErrorKind::PermissionDenied));
    let unsupported = ConfigError::Unsupported("private-value-sentinel".into());
    assert_eq!(unsupported.safe_field(), None);
    assert_eq!(unsupported.io_kind(), None);
}

#[test]
fn yaml_wrapper_preserves_location_and_source_without_rendering_arbitrary_source_text() {
    use std::error::Error as _;
    let source: serde_yaml::Error = serde::de::Error::custom(
        "listeners is not yet supported private-value-sentinel\nprivate-control-sentinel",
    );
    let error = ConfigError::from(source);
    assert_eq!(error.safe_field(), Some("config"));
    for rendered in [error.to_string(), format!("{error:?}")] {
        assert!(rendered.contains("invalid configuration option types"));
        assert!(!rendered.contains("listeners is not yet supported"));
        assert!(!rendered.contains("private-"));
        assert!(!rendered.chars().any(char::is_control));
    }
    let ConfigError::Yaml(inner) = error else {
        panic!("expected YAML diagnostic");
    };
    assert!(inner.source().is_some());

    let semantic = "dns:\n  enable: [private-value-sentinel]\n";
    // Config's pre-existing blanket custom error has already lost its mark.
    let baseline = serde_yaml::from_str::<crate::Config>(semantic).unwrap_err();
    assert!(baseline.location().is_none());
    let ConfigError::Yaml(inner) = parse_config_str(semantic).unwrap_err() else {
        panic!("expected YAML diagnostic");
    };
    assert!(inner.location().is_none());

    let raw = serde_yaml::from_str::<serde_yaml::Value>("private-value-sentinel: [").unwrap_err();
    let original = raw.location().expect("Libyaml syntax error has a mark");
    let ConfigError::Yaml(inner) = ConfigError::from(raw) else {
        panic!("expected YAML diagnostic");
    };
    let location = inner.location().expect("original YAML location retained");
    assert_eq!(location.line(), original.line());
    assert_eq!(location.column(), original.column());
    assert_eq!(location.index(), original.index());
    assert!(!inner.to_string().contains("private-value-sentinel"));
    assert!(!format!("{inner:?}").contains("private-value-sentinel"));
    assert!(inner.to_string().contains(&format!(
        "at line {} column {}",
        location.line(),
        location.column()
    )));
}

fn key_capture_failure<'de, D>(deserializer: D) -> serde_path_to_error::Error<D::Error>
where
    D: serde::Deserializer<'de>,
{
    let result: Result<std::collections::BTreeMap<String, bool>, _> =
        serde_path_to_error::deserialize(deserializer);
    result.unwrap_err()
}

#[test]
fn path_key_capture_caps_str_borrowed_and_owned_keys_at_256_bytes() {
    use serde::de::value::{
        BorrowedStrDeserializer, Error, MapDeserializer, StrDeserializer, StringDeserializer,
    };
    use serde_path_to_error::Segment;

    for raw in [
        "x".repeat(256),
        "x".repeat(257),
        "private-key-sentinel".repeat(512),
        "私".repeat(86),
    ] {
        let failures = [
            key_capture_failure(MapDeserializer::<_, Error>::new(std::iter::once((
                StrDeserializer::<Error>::new(&raw),
                1_u64,
            )))),
            key_capture_failure(MapDeserializer::<_, Error>::new(std::iter::once((
                BorrowedStrDeserializer::<Error>::new(&raw),
                1_u64,
            )))),
            key_capture_failure(MapDeserializer::<_, Error>::new(std::iter::once((
                StringDeserializer::<Error>::new(raw.clone()),
                1_u64,
            )))),
        ];
        for error in failures {
            let segments = error.path().iter().collect::<Vec<_>>();
            let [Segment::Map { key }] = segments.as_slice() else {
                panic!("one mapping key expected in the diagnostic path");
            };
            assert!(key.len() <= 256, "diagnostic key exceeded byte bound");
            if raw.len() == 256 {
                assert_eq!(key.as_str(), raw);
            } else {
                assert_ne!(key.as_str(), raw);
                assert!(!key.contains("private-key-sentinel"));
                assert!(!key.contains('私'));
            }
        }
    }
}

#[test]
fn path_key_capture_preserves_successful_str_borrowed_and_owned_data() {
    use serde::de::value::{
        BorrowedStrDeserializer, Error, MapDeserializer, StrDeserializer, StringDeserializer,
    };
    use std::collections::BTreeMap;

    let raw = "private-valid-key-sentinel".repeat(512);
    let plain: BTreeMap<String, bool> =
        serde_path_to_error::deserialize(MapDeserializer::<_, Error>::new(std::iter::once((
            StrDeserializer::<Error>::new(&raw),
            true,
        ))))
        .unwrap();
    let borrowed: BTreeMap<String, bool> =
        serde_path_to_error::deserialize(MapDeserializer::<_, Error>::new(std::iter::once((
            BorrowedStrDeserializer::<Error>::new(&raw),
            true,
        ))))
        .unwrap();
    let owned: BTreeMap<String, bool> =
        serde_path_to_error::deserialize(MapDeserializer::<_, Error>::new(std::iter::once((
            StringDeserializer::<Error>::new(raw.clone()),
            true,
        ))))
        .unwrap();
    let expected = BTreeMap::from([(raw, true)]);
    assert_eq!(plain, expected);
    assert_eq!(borrowed, expected);
    assert_eq!(owned, expected);
}

#[test]
fn nested_yaml_alias_keys_have_bounded_diagnostic_paths_without_exposing_keys() {
    use serde_path_to_error::Segment;
    use std::collections::BTreeMap;

    type Nested = BTreeMap<String, BTreeMap<String, BTreeMap<String, BTreeMap<String, bool>>>>;
    let raw = "private-alias-key-sentinel".repeat(512);
    // The same long scalar is reused as four simultaneously active map keys.
    let yaml = format!(
        "? &long {raw}\n: \n  ? *long\n  :\n    ? *long\n    :\n      ? *long\n      : private-value-sentinel\n"
    );
    let result: Result<Nested, _> =
        serde_path_to_error::deserialize(serde_yaml::Deserializer::from_str(&yaml));
    let error = result.unwrap_err();
    let keys = error
        .path()
        .iter()
        .map(|segment| match segment {
            Segment::Map { key } => key,
            _ => panic!("alias fixture must reach all four nested mapping values"),
        })
        .collect::<Vec<_>>();
    assert_eq!(keys.len(), 4);
    assert!(keys.iter().all(|key| key.len() <= 256));
    assert!(keys.iter().map(|key| key.len()).sum::<usize>() <= 4 * 256);
    assert!(!error
        .path()
        .to_string()
        .contains("private-alias-key-sentinel"));
    let safe = ConfigError::from(error);
    for rendered in [safe.to_string(), format!("{safe:?}")] {
        assert!(!rendered.contains("private-alias-key-sentinel"));
        assert!(!rendered.contains("private-value-sentinel"));
        assert!(rendered.len() < 512);
    }
}
