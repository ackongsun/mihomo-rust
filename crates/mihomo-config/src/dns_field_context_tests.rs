use crate::{ConfigError, Dns, NameserverPolicy};

fn enabled() -> Dns {
    Dns {
        enable: true,
        nameserver: vec!["127.0.0.1".into()],
        proxy_server_nameserver: vec!["127.0.0.2".into()],
        ..Dns::default()
    }
}

fn set_endpoints(dns: &mut Dns, field: &str, endpoints: Vec<String>) {
    match field {
        "dns.nameserver" => dns.nameserver = endpoints,
        "dns.proxy-server-nameserver" => dns.proxy_server_nameserver = endpoints,
        "dns.direct-nameserver" => dns.direct_nameserver = endpoints,
        "dns.default-nameserver" => dns.default_nameserver = endpoints,
        "dns.fallback" => dns.fallback = endpoints,
        "dns.nameserver-policy" => {
            dns.nameserver_policy =
                NameserverPolicy(vec![("private-policy-key-sentinel.test".into(), endpoints)]);
        }
        "dns.proxy-server-nameserver-policy" => {
            dns.proxy_server_nameserver_policy =
                NameserverPolicy(vec![("private-policy-key-sentinel.test".into(), endpoints)]);
        }
        _ => panic!("unexpected synthetic role"),
    }
}

fn assert_field(error: ConfigError, expected: &str) {
    assert!(matches!(error, ConfigError::Validation { .. }));
    assert_eq!(error.safe_field(), Some(expected));
    for rendered in [error.to_string(), format!("{error:?}")] {
        assert!(!rendered.contains("private-policy-key-sentinel"));
        assert!(!rendered.contains("private-upstream-sentinel"));
        assert!(!rendered.contains("private-password-sentinel"));
    }
}

#[test]
fn each_policy_resource_check_reports_its_own_static_field_even_when_disabled() {
    let too_many_entries = NameserverPolicy(
        (0..257)
            .map(|i| (format!("private-policy-key-sentinel-{i}.test"), Vec::new()))
            .collect(),
    );
    let long_key = NameserverPolicy(vec![("k".repeat(1025), Vec::new())]);
    let duplicate = NameserverPolicy(vec![
        ("private-policy-key-sentinel.test".into(), Vec::new());
        2
    ]);
    let too_many_servers = NameserverPolicy(vec![(
        "private-policy-key-sentinel.test".into(),
        vec!["127.0.0.1".into(); 9],
    )]);
    let long_endpoint = NameserverPolicy(vec![(
        "private-policy-key-sentinel.test".into(),
        vec!["x".repeat(4097)],
    )]);
    let aggregate = NameserverPolicy(
        (0..32)
            .map(|i| {
                (
                    format!("private-policy-key-sentinel-{i}.test"),
                    vec!["x".repeat(4096); 8],
                )
            })
            .collect(),
    );
    for field in [
        "dns.nameserver-policy",
        "dns.proxy-server-nameserver-policy",
    ] {
        for policy in [
            &too_many_entries,
            &long_key,
            &duplicate,
            &too_many_servers,
            &long_endpoint,
            &aggregate,
        ] {
            let mut dns = Dns::default();
            if field == "dns.nameserver-policy" {
                dns.nameserver_policy = policy.clone();
            } else {
                dns.proxy_server_nameserver_policy = policy.clone();
            }
            assert_field(dns.validate().unwrap_err(), field);
        }
        let mut dns = Dns::default();
        set_endpoints(&mut dns, field, vec!["127.0.0.1".into(); 8]);
        dns.validate().unwrap();
    }
}

#[test]
fn malformed_endpoint_errors_keep_the_role_without_echoing_names_or_credentials() {
    for field in [
        "dns.nameserver",
        "dns.proxy-server-nameserver",
        "dns.direct-nameserver",
        "dns.default-nameserver",
        "dns.fallback",
        "dns.nameserver-policy",
        "dns.proxy-server-nameserver-policy",
    ] {
        let mut dns = enabled();
        set_endpoints(
            &mut dns,
            field,
            vec!["udp://private-upstream-sentinel.test:53".into()],
        );
        assert_field(dns.validate().unwrap_err(), field);
    }
}

#[test]
fn nameserver_count_bound_errors_keep_the_role_and_accept_the_inclusive_boundary() {
    for field in [
        "dns.nameserver",
        "dns.proxy-server-nameserver",
        "dns.direct-nameserver",
        "dns.default-nameserver",
        "dns.fallback",
    ] {
        let mut dns = enabled();
        set_endpoints(&mut dns, field, vec!["127.0.0.1".into(); 8]);
        dns.validate().unwrap();
        set_endpoints(&mut dns, field, vec!["127.0.0.1".into(); 9]);
        assert_field(dns.validate().unwrap_err(), field);
    }
}

#[test]
fn missing_encrypted_bootstrap_is_not_relabelled_as_the_current_role() {
    for field in [
        "dns.nameserver",
        "dns.proxy-server-nameserver",
        "dns.direct-nameserver",
        "dns.fallback",
        "dns.nameserver-policy",
        "dns.proxy-server-nameserver-policy",
    ] {
        let mut dns = enabled();
        set_endpoints(
            &mut dns,
            field,
            vec!["https://private-upstream-sentinel.test/dns-query".into()],
        );
        assert_field(dns.validate().unwrap_err(), "dns.default-nameserver");
        dns.default_nameserver = vec!["127.0.0.3".into()];
        dns.validate().unwrap();
    }
}

#[test]
fn unsupported_endpoint_options_keep_the_existing_variant_and_redacted_reason() {
    for field in [
        "dns.nameserver",
        "dns.proxy-server-nameserver",
        "dns.direct-nameserver",
        "dns.default-nameserver",
        "dns.fallback",
        "dns.nameserver-policy",
        "dns.proxy-server-nameserver-policy",
    ] {
        for endpoint in [
            "quic://private-upstream-sentinel.test",
            "tls://user:private-password-sentinel@127.0.0.1",
        ] {
            let mut dns = enabled();
            set_endpoints(&mut dns, field, vec![endpoint.into()]);
            let error = dns.validate().unwrap_err();
            assert!(matches!(error, ConfigError::Unsupported(_)));
            assert_eq!(error.safe_field(), None);
            for rendered in [error.to_string(), format!("{error:?}")] {
                assert!(!rendered.contains("private-upstream-sentinel"));
                assert!(!rendered.contains("private-password-sentinel"));
                assert!(!rendered.contains("private-policy-key-sentinel"));
            }
        }
    }
    let mut dns = enabled();
    dns.extra.insert(
        "private-unknown-key-sentinel".into(),
        serde_yaml::Value::String("private-password-sentinel".into()),
    );
    let error = dns.validate().unwrap_err();
    assert!(matches!(error, ConfigError::Unsupported(_)));
    assert_eq!(error.safe_field(), None);
    assert!(!error.to_string().contains("private-unknown-key-sentinel"));
    assert!(!format!("{error:?}").contains("private-password-sentinel"));
}

#[test]
fn disabled_endpoint_semantics_stay_inert_without_losing_resource_preflight() {
    for field in [
        "dns.nameserver",
        "dns.proxy-server-nameserver",
        "dns.direct-nameserver",
        "dns.default-nameserver",
        "dns.fallback",
        "dns.nameserver-policy",
        "dns.proxy-server-nameserver-policy",
    ] {
        let mut dns = Dns::default();
        set_endpoints(
            &mut dns,
            field,
            vec!["https://private-upstream-sentinel.test/path?private-password-sentinel".into()],
        );
        dns.validate().unwrap();
    }
    for field in [
        "dns.nameserver",
        "dns.proxy-server-nameserver",
        "dns.direct-nameserver",
        "dns.fallback",
    ] {
        let mut dns = Dns::default();
        set_endpoints(&mut dns, field, vec!["private-upstream-sentinel".into(); 9]);
        dns.validate().unwrap();
    }
    let dns = Dns {
        respect_rules: true,
        ..Dns::default()
    };
    assert_field(dns.validate().unwrap_err(), "dns.proxy-server-nameserver");
}

#[test]
fn shared_geosite_selector_limit_stays_at_dns_instead_of_the_last_resource_field() {
    let mut dns = enabled();
    dns.nameserver_policy = NameserverPolicy(
        (0..32)
            .map(|i| (format!("geosite:site{i}"), vec!["127.0.0.1".into()]))
            .collect(),
    );
    dns.proxy_server_nameserver_policy = NameserverPolicy(
        (32..64)
            .map(|i| (format!("geosite:site{i}"), vec!["127.0.0.1".into()]))
            .collect(),
    );
    dns.validate().unwrap();
    dns.fallback = vec!["127.0.0.1".into()];
    dns.fallback_filter.geosite = vec!["extra".into()];
    assert_field(dns.validate().unwrap_err(), "dns");
    dns.fallback_filter.geosite.clear();
    dns.enhanced_mode = Some("fake-ip".into());
    dns.fake_ip_filter = vec!["geosite:extra".into()];
    assert_field(dns.validate().unwrap_err(), "dns");
}
