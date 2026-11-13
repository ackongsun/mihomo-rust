use super::*;
use crate::parse_config_str;

fn policy(yaml: &str) -> Sniffer {
    parse_config_str(&format!("sniffer:\n{yaml}"))
        .unwrap()
        .sniffer
}
fn plan(policy: &Sniffer, port: u16) -> Option<SniffPlan> {
    policy.plan(None, false, None, Some("192.0.2.1".parse().unwrap()), port)
}

#[test]
fn disabled_defaults_and_empty_protocols_never_enable_implicit_sniffing() {
    let config = parse_config_str("{}").unwrap();
    assert!(!config.sniffer.enable);
    assert!(config.sniffer.override_destination);
    assert!(config.sniffer.parse_pure_ip);
    assert!(config.sniffer.force_dns_mapping);
    assert!(plan(&config.sniffer, 443).is_none());
    assert!(plan(&policy("  enable: true"), 443).is_none());
}

#[test]
fn per_protocol_ports_and_overrides_are_selected_without_cross_protocol_fallback() {
    let p = policy("  enable: true\n  override-destination: false\n  sniff:\n    http: {ports: [80, '8080-8082']}\n    TLS: {ports: ['443'], override-destination: true}");
    assert_eq!(
        plan(&p, 80),
        Some(SniffPlan {
            http: Some(false),
            tls: None
        })
    );
    assert_eq!(plan(&p, 8082).unwrap().http, Some(false));
    assert_eq!(
        plan(&p, 443),
        Some(SniffPlan {
            http: None,
            tls: Some(true)
        })
    );
    assert!(plan(&p, 8083).is_none());
    assert!(plan(&p, 0).is_none());
}

#[test]
fn legacy_protocols_use_global_ports_and_nonempty_new_map_takes_precedence() {
    let p = policy("  enable: true\n  sniffing: [HTTP, TLS]\n  port-whitelist: [80, '443-444']");
    assert_eq!(
        plan(&p, 443),
        Some(SniffPlan {
            http: Some(true),
            tls: Some(true)
        })
    );
    assert!(plan(&p, 81).is_none());
    let p = policy("  enable: true\n  sniffing: [TLS]\n  port-whitelist: [443]\n  sniff: {HTTP: {ports: [80]}}");
    assert_eq!(plan(&p, 80).unwrap().tls, None);
    assert!(plan(&p, 443).is_none());
    assert!(plan(&policy("  enable: true\n  sniff: {HTTP: {}}"), 1234).is_none());
    assert!(plan(&policy("  enable: true\n  sniff: {HTTP: {}}"), 80).is_some());
    assert!(plan(&policy("  enable: true\n  sniff: {TLS: {}}"), 443).is_some());
    assert!(plan(&policy("  enable: true\n  sniff: {TLS: {}}"), 80).is_none());
    assert!(plan(
        &policy("  enable: true\n  sniff: {TLS: {ports: [\"0-65535\"]}}"),
        1234
    )
    .is_some());
}

#[test]
fn eligibility_requires_pure_ip_dns_mapping_or_forced_domain_and_skips_win() {
    let p = policy("  enable: true\n  parse-pure-ip: false\n  force-dns-mapping: false\n  force-domain: ['+.forced.test']\n  skip-domain: ['skip.forced.test']\n  skip-src-address: ['192.0.2.0/24']\n  skip-dst-address: ['2001:db8::1']\n  sniff: {TLS: {}}");
    assert!(plan(&p, 443).is_none());
    assert!(p
        .plan(Some("explicit.test"), true, None, None, 443)
        .is_none());
    for host in ["forced.test", "a.forced.test"] {
        assert!(p.plan(Some(host), false, None, None, 443).is_some());
    }
    // skip-domain applies to the newly recovered host, not the old identity.
    assert!(p
        .plan(Some("skip.forced.test"), false, None, None, 443)
        .is_some());
    assert!(!p.allows_host("skip.forced.test"));
    assert!(p.allows_host("replacement.test"));
    assert!(p
        .plan(
            Some("forced.test"),
            false,
            Some("192.0.2.7".parse().unwrap()),
            None,
            443
        )
        .is_none());
    assert!(p
        .plan(
            Some("forced.test"),
            false,
            None,
            Some("2001:db8::1".parse().unwrap()),
            443
        )
        .is_none());
    let mapped = policy("  enable: true\n  skip-src-address: ['::ffff:192.0.2.0/120']\n  skip-dst-address: ['::ffff:203.0.113.7']\n  sniff: {TLS: {}}");
    assert!(mapped
        .plan(
            None,
            false,
            Some("192.0.2.7".parse().unwrap()),
            Some("192.0.2.9".parse().unwrap()),
            443
        )
        .is_none());
    assert!(mapped
        .plan(None, false, None, Some("203.0.113.7".parse().unwrap()), 443)
        .is_none());
    let p = policy("  enable: true\n  sniff: {TLS: {}}");
    assert!(p
        .plan(
            Some("mapped.test"),
            true,
            None,
            Some("192.0.2.2".parse().unwrap()),
            443
        )
        .is_some());
    assert!(p
        .plan(Some("known-fake.test"), false, None, None, 443)
        .is_none());
}

#[test]
fn host_filters_handle_exact_wildcard_recursive_and_apex_patterns() {
    for (pattern, blocked, allowed) in [
        (
            "exact.test",
            vec!["exact.test", "EXACT.TEST"],
            vec!["a.exact.test"],
        ),
        (
            "*.wild.test",
            vec!["a.wild.test"],
            vec!["wild.test", "b.a.wild.test"],
        ),
        (
            "+.plus.test",
            vec!["plus.test", "a.plus.test", "b.a.plus.test"],
            vec!["other.test"],
        ),
        (
            ".dot.test",
            vec!["a.dot.test", "b.a.dot.test"],
            vec!["dot.test"],
        ),
    ] {
        let p = policy(&format!("  skip-domain: ['{pattern}']"));
        for host in blocked {
            assert!(!p.allows_host(host), "{pattern}/{host}");
        }
        for host in allowed {
            assert!(p.allows_host(host), "{pattern}/{host}");
        }
    }
    for host in [
        "",
        "127.0.0.1",
        "::1",
        "bad host.test",
        "a.test\n",
        "a.test/path",
        "*.test",
        ".test",
        "a..test",
        "a.test.",
    ] {
        assert!(!Sniffer::default().allows_host(host), "{host:?}");
    }
}

#[test]
fn malformed_types_bounds_and_unimplemented_protocols_are_redacted() {
    for body in [
        "enable: 1",
        "sniff: []",
        "sniff: {HTTP: true}",
        "sniff: {HTTP: {ports: [true]}}",
        "sniff: {HTTP: {ports: ['1-65536']}}",
        "sniff: {HTTP: {ports: [-1]}}",
        "sniff: {HTTP: {ports: ['private-secret']}}",
        "skip-domain: ['bad..private-secret']",
        "skip-src-address: ['private-secret']",
        "skip-dst-address: [true]",
        "parse-pure-ip: []",
        "force-domain: private-secret",
        "skip-domain: [true]",
        "force-domain: [123]",
        "sniffing: [123]",
        "unknown-private-secret: true",
    ] {
        let error = parse_config_str(&format!("sniffer: {{{body}}}"))
            .unwrap_err()
            .to_string();
        assert!(!error.contains("private-secret"), "{error}");
    }
    for protocol in ["QUIC", "H2", "private-secret"] {
        let error = parse_config_str(&format!(
            "sniffer: {{enable: true, sniff: {{{protocol}: {{}}}}}}"
        ))
        .unwrap_err();
        assert!(matches!(error, crate::ConfigError::Unsupported(_)));
        assert!(!error.to_string().contains("private-secret"));
    }
    let repeated = std::iter::repeat_n("'a.test'", 257)
        .collect::<Vec<_>>()
        .join(",");
    assert!(parse_config_str(&format!("sniffer: {{skip-domain: [{repeated}]}}")).is_err());
    let ports = std::iter::repeat_n("80", 65).collect::<Vec<_>>().join(",");
    assert!(parse_config_str(&format!(
        "sniffer: {{sniff: {{HTTP: {{ports: [{ports}]}}}}}}"
    ))
    .is_err());
    let long = format!("{}.test", "a".repeat(254));
    assert!(parse_config_str(&format!("sniffer: {{skip-domain: ['{long}']}}")).is_err());
    assert!(parse_config_str("sniffer: {sniff: {HTTP: {}, HTTP: {}}}").is_err());
}
