use super::*;
use crate::parse_config_str;

fn enabled(options: &str) -> Result<crate::Config, ConfigError> {
    parse_config_str(&format!(
        "dns: {{enable: true, nameserver: [127.0.0.1], {options}}}"
    ))
}

#[test]
fn policies_preserve_mapping_order_scalar_lists_and_empty_groups() {
    let config = enabled("default-nameserver: [127.0.0.2], nameserver-policy: {z.test: 127.0.0.3, a.test: [127.0.0.4, 'tcp://[::1]:5353'], empty.test: []}, proxy-server-nameserver: [127.0.0.6], proxy-server-nameserver-policy: {proxy.test: 127.0.0.5}, direct-nameserver-follow-policy: true").unwrap();
    assert_eq!(config.dns.default_nameserver, ["127.0.0.2"]);
    assert_eq!(
        config.dns.nameserver_policy.0,
        vec![
            ("z.test".into(), vec!["127.0.0.3".into()]),
            (
                "a.test".into(),
                vec!["127.0.0.4".into(), "tcp://[::1]:5353".into()]
            ),
            ("empty.test".into(), vec![]),
        ]
    );
    assert_eq!(config.dns.proxy_server_nameserver_policy.0.len(), 1);
    assert!(config.dns.direct_nameserver_follow_policy);
    for key in [
        "default-nameserver",
        "nameserver-policy",
        "proxy-server-nameserver-policy",
        "direct-nameserver-follow-policy",
    ] {
        assert!(!config.dns.extra.contains_key(key));
    }
}

#[test]
fn active_proxy_policy_requires_explicit_proxy_nameservers_without_enabling_disabled_metadata() {
    for policy in ["{private-sentinel: 127.0.0.2}", "{private-sentinel: []}"] {
        for proxy in ["", "proxy-server-nameserver: [], "] {
            let error =
                enabled(&format!("{proxy}proxy-server-nameserver-policy: {policy}")).unwrap_err();
            assert!(
                matches!(&error, ConfigError::Validation { path, .. } if path == "dns.proxy-server-nameserver")
            );
            assert!(!format!("{error:?}").contains("private-sentinel"));
            assert!(parse_config_str(&format!(
                "dns: {{enable: false, {proxy}proxy-server-nameserver-policy: {policy}}}"
            ))
            .is_ok());
        }
        let config = enabled(&format!(
            "proxy-server-nameserver: [127.0.0.3], proxy-server-nameserver-policy: {policy}"
        ))
        .unwrap();
        assert_eq!(config.dns.proxy_server_nameserver_policy.0.len(), 1);
    }
    for policy in ["{}", "null"] {
        assert!(enabled(&format!("proxy-server-nameserver-policy: {policy}")).is_ok());
    }
}

#[test]
fn policy_shapes_and_duplicate_keys_are_strict_even_when_dns_is_disabled() {
    for body in [
        "[]",
        "private-sentinel",
        "{private-sentinel: true}",
        "{private-sentinel: 123}",
        "{private-sentinel: null}",
        "{private-sentinel: [127.0.0.1, false]}",
        "{private-sentinel: [[127.0.0.1]]}",
        "{true: 127.0.0.1}",
        "{same.test: 127.0.0.1, same.test: 127.0.0.2}",
    ] {
        let error = parse_config_str(&format!("dns: {{nameserver-policy: {body}}}")).unwrap_err();
        assert!(!format!("{error:?}").contains("private-sentinel"));
    }
    for placeholder in ["{}", "null"] {
        assert!(serde_yaml::from_str::<NameserverPolicy>(placeholder)
            .unwrap()
            .0
            .is_empty());
    }
    for option in [
        "default-nameserver: private-sentinel",
        "default-nameserver: null",
        "default-nameserver: [123]",
        "direct-nameserver-follow-policy: private-sentinel",
    ] {
        let error = parse_config_str(&format!("dns: {{{option}}}")).unwrap_err();
        assert!(!format!("{error:?}").contains("private-sentinel"));
    }
}

#[test]
fn policy_domain_keys_follow_go_patterns_and_comma_expansion_without_trimming() {
    for key in [
        "exact.test",
        "*.wild.test",
        ".child.test",
        "+.all.test",
        "sub.*.test",
        "*",
        "节点.test",
        "inside space.test",
        "a/b:c.test",
        "keyword:foo",
        "exact.test,+.all.test",
        "RULE-SET:missing,other",
    ] {
        assert!(
            enabled(&format!("nameserver-policy: {{'{key}': 127.0.0.1}}")).is_ok(),
            "{key}"
        );
    }
    for key in [
        "",
        ".",
        "bad..test",
        "bad.test.",
        " bad.test",
        "bad.test\u{2003}",
        "+",
        "a.+.test",
        "*partial.test",
        "bad*label.test",
        "valid.test, bad.test",
        "valid.test,",
        "rule-set:",
        "rule-set:p,",
    ] {
        assert!(
            enabled(&format!("nameserver-policy: {{'{key}': 127.0.0.1}}")).is_err(),
            "{key}"
        );
    }
    for role in ["nameserver-policy", "proxy-server-nameserver-policy"] {
        let config = enabled(&format!(
            "proxy-server-nameserver: [127.0.0.2], {role}: {{'GEOSITE:private-sentinel': 127.0.0.1}}"
        ))
        .unwrap();
        assert_eq!(
            config.dns.geosite_selectors().unwrap(),
            ["private-sentinel"]
        );
        assert!(!format!("{config:?}").contains("private-sentinel"));
    }
}

#[test]
fn policy_count_key_group_and_endpoint_boundaries_are_checked_before_active_semantics() {
    for count in [256, 257] {
        let text = (0..count)
            .map(|index| format!("k{index}: []\n"))
            .collect::<String>();
        assert_eq!(
            serde_yaml::from_str::<NameserverPolicy>(&text).is_ok(),
            count == 256
        );
    }
    for size in [1024, 1025] {
        let text = format!("{}: []", "k".repeat(size));
        assert_eq!(
            serde_yaml::from_str::<NameserverPolicy>(&text).is_ok(),
            size == 1024
        );
    }
    for count in [8, 9] {
        let text = format!("key: [{}]", vec!["127.0.0.1"; count].join(","));
        assert_eq!(
            serde_yaml::from_str::<NameserverPolicy>(&text).is_ok(),
            count == 8
        );
        assert_eq!(
            parse_config_str(&format!(
                "dns: {{default-nameserver: [{}]}}",
                vec!["127.0.0.1"; count].join(",")
            ))
            .is_ok(),
            count == 8
        );
    }
    for size in [4096, 4097] {
        let text = format!("key: {}", "x".repeat(size));
        assert_eq!(
            serde_yaml::from_str::<NameserverPolicy>(&text).is_ok(),
            size == 4096
        );
        assert_eq!(
            parse_config_str(&format!(
                "dns: {{default-nameserver: [{}]}}",
                "x".repeat(size)
            ))
            .is_ok(),
            size == 4096
        );
    }
}

#[test]
fn programmatic_policy_and_default_values_cannot_bypass_decoded_resource_limits() {
    for policy in [
        NameserverPolicy(vec![("same".into(), vec![]), ("same".into(), vec![])]),
        NameserverPolicy(vec![("k".repeat(1025), vec![])]),
        NameserverPolicy(vec![("key".into(), vec!["x".into(); 9])]),
        NameserverPolicy(vec![("key".into(), vec!["x".repeat(4097)])]),
        NameserverPolicy(
            (0..33)
                .map(|index| (format!("k{index}"), vec!["x".repeat(4096); 8]))
                .collect(),
        ),
    ] {
        for proxy in [false, true] {
            let mut dns = Dns::default();
            if proxy {
                dns.proxy_server_nameserver_policy = policy.clone();
            } else {
                dns.nameserver_policy = policy.clone();
            }
            assert!(dns.validate().is_err());
        }
    }
    for endpoints in [vec!["127.0.0.1".into(); 9], vec!["x".repeat(4097)]] {
        let dns = Dns {
            default_nameserver: endpoints,
            ..Dns::default()
        };
        assert!(dns.validate().is_err());
    }
}

#[test]
fn policy_decoded_byte_budget_has_an_exact_boundary_and_counts_alias_expansion() {
    let key_bytes = (0..32)
        .map(|index| format!("k{index}").len())
        .sum::<usize>();
    for extra in [0, 1] {
        let mut text = String::new();
        for index in 0..32 {
            let endpoints = (0..8)
                .map(|slot| {
                    "x".repeat(if index == 0 && slot == 0 {
                        4096 - key_bytes + extra
                    } else {
                        4096
                    })
                })
                .collect::<Vec<_>>();
            text.push_str(&format!("k{index}: [{}]\n", endpoints.join(",")));
        }
        assert_eq!(
            serde_yaml::from_str::<NameserverPolicy>(&text).is_ok(),
            extra == 0
        );
    }
    let group = vec!["x".repeat(4096); 8].join(",");
    for count in [31, 33] {
        let mut text = format!("k0: &group [{group}]\n");
        for index in 1..count {
            text.push_str(&format!("k{index}: *group\n"));
        }
        assert_eq!(
            serde_yaml::from_str::<NameserverPolicy>(&text).is_ok(),
            count == 31
        );
    }
}

#[test]
fn https_endpoints_retain_verified_identity_port_and_normalized_path() {
    for (raw, host, port, path) in [
        ("https://resolver.test", "resolver.test", 443, "/"),
        (
            "https://resolver.test/dns-query",
            "resolver.test",
            443,
            "/dns-query",
        ),
        (
            "https://127.0.0.1:8443/custom",
            "127.0.0.1",
            8443,
            "/custom",
        ),
        ("https://[::1]/dns-query#", "::1", 443, "/dns-query"),
    ] {
        assert_eq!(
            DnsUpstream::parse(raw).unwrap(),
            DnsUpstream::Https {
                host: host.into(),
                port,
                path: path.into(),
            }
        );
    }
    for raw in [
        "https://user:private-sentinel@resolver.test/dns-query",
        "https://@resolver.test/dns-query",
        "https://resolver.test/dns-query?private-sentinel",
        "https://resolver.test/dns-query?",
        "https://resolver.test/dns-query#private-sentinel",
    ] {
        let error = DnsUpstream::parse(raw).unwrap_err();
        assert!(matches!(error, ConfigError::Unsupported(_)));
        assert!(!format!("{error:?}").contains("private-sentinel"));
    }
    for raw in [
        "https://",
        "https://:443",
        "https://resolver.test:0",
        "https://resolver.test:65536",
        "https://resolver.test:private-sentinel",
        "https://[bad]/dns-query",
        "https://resolver.test/\nprivate-sentinel",
        " https://resolver.test",
    ] {
        let error = DnsUpstream::parse(raw).unwrap_err();
        assert!(!format!("{error:?}").contains("private-sentinel"));
    }
}

#[test]
fn https_host_length_is_bounded_after_ascii_idna_normalization() {
    let prefix = vec!["a".repeat(63); 3].join(".");
    for (host, valid) in [
        (format!("{prefix}.{}", "a".repeat(61)), true),
        (format!("{prefix}.{}", "a".repeat(62)), false),
        (vec!["é"; 31].join("."), true),
        (vec!["é"; 32].join("."), false),
    ] {
        let endpoint = format!("https://{host}/dns-query");
        assert_eq!(DnsUpstream::parse(&endpoint).is_ok(), valid);
        assert_eq!(
            enabled(&format!(
                "default-nameserver: [127.0.0.2], direct-nameserver: ['{endpoint}']"
            ))
            .is_ok(),
            valid
        );
        if !valid {
            let error = DnsUpstream::parse(&endpoint).unwrap_err();
            assert!(!format!("{error:?}").contains(&host));
        }
    }
}

#[test]
fn hostname_https_requires_isolated_explicit_plain_bootstrap_for_every_active_role() {
    for role in [
        "nameserver",
        "proxy-server-nameserver",
        "direct-nameserver",
        "fallback",
    ] {
        let extra = if role == "nameserver" {
            "dns: {enable: true, nameserver: ['https://resolver.test/dns-query']}".to_string()
        } else {
            format!("dns: {{enable: true, nameserver: [127.0.0.1], {role}: ['https://resolver.test/dns-query']}}")
        };
        assert!(parse_config_str(&extra).is_err(), "{role}");
        assert!(
            parse_config_str(&extra.replace(
                "enable: true",
                "enable: true, default-nameserver: [127.0.0.2]"
            ))
            .is_ok(),
            "{role}"
        );
    }
    for role in ["nameserver-policy", "proxy-server-nameserver-policy"] {
        assert!(enabled(&format!(
            "proxy-server-nameserver: [127.0.0.3], {role}: {{policy.test: 'https://resolver.test/dns-query'}}"
        ))
        .is_err());
        assert!(enabled(&format!("default-nameserver: [127.0.0.2], proxy-server-nameserver: [127.0.0.3], {role}: {{policy.test: 'https://resolver.test/dns-query'}}")).is_ok());
    }
    assert!(enabled("direct-nameserver: ['https://127.0.0.1/dns-query']").is_ok());
    assert!(enabled("default-nameserver: ['tcp://[::1]:5353']").is_ok());
    for endpoint in [
        "https://127.0.0.1/dns-query",
        "https://resolver.test/dns-query",
        "udp://resolver.test:53",
    ] {
        assert!(enabled(&format!("default-nameserver: ['{endpoint}']")).is_err());
    }
}

#[test]
fn disabled_dns_keeps_new_endpoint_and_matcher_semantics_inert_but_debug_redacted() {
    let config = parse_config_str("dns: {enable: false, default-nameserver: ['https://private-sentinel.test/path?private-sentinel'], nameserver-policy: {'geosite:private-sentinel': 'https://private-sentinel.test/path?private-sentinel'}, proxy-server-nameserver-policy: {'private-sentinel.test': private-sentinel}, direct-nameserver-follow-policy: true}").unwrap();
    assert_eq!(config.dns.nameserver_policy.0.len(), 1);
    assert!(!format!("{:?}", config.dns).contains("private-sentinel"));
    assert!(!format!("{:?}", config.dns.nameserver_policy).contains("private-sentinel"));
    assert!(!format!(
        "{:?}",
        DnsUpstream::parse("https://private-sentinel.test/path").unwrap()
    )
    .contains("private-sentinel"));
}
