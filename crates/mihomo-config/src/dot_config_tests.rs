use crate::{parse_config_str, ConfigError, DnsUpstream};

#[test]
fn tls_endpoints_keep_identity_and_default_or_explicit_port() {
    for (text, host, port) in [
        ("tls://resolver.test", "resolver.test", 853),
        ("tls://RESOLVER.test", "resolver.test", 853),
        ("tls://r%C3%A9solver.test", "xn--rsolver-bya.test", 853),
        ("tls://resolver.test/", "resolver.test", 853),
        ("tls://resolver.test:8853/#", "resolver.test", 8853),
        ("tls://127.0.0.1", "127.0.0.1", 853),
        ("tls://127.0.0.1:8853", "127.0.0.1", 8853),
        ("tls://[::1]", "::1", 853),
        ("tls://[2001:db8::1]:8853/", "2001:db8::1", 8853),
    ] {
        let endpoint = DnsUpstream::parse(text).unwrap();
        assert_eq!(
            endpoint,
            DnsUpstream::Tls {
                host: host.into(),
                port
            }
        );
        assert!(!format!("{endpoint:?}").contains(host));
    }
}

#[test]
fn tls_endpoint_options_malformed_urls_and_resource_limits_are_redacted() {
    for text in [
        "tls://user:private-sentinel@resolver.test",
        "tls://@resolver.test",
        "tls://resolver.test?private-sentinel",
        "tls://resolver.test?",
        "tls://resolver.test#private-sentinel",
        "tls://resolver.test/private-sentinel",
        "tls://resolver.test//",
        "tls://resolver.test/./",
        "tls://resolver.test/x/../",
    ] {
        let error = DnsUpstream::parse(text).unwrap_err();
        assert!(matches!(error, ConfigError::Unsupported(_)), "{text}");
        assert!(!format!("{error:?}").contains("private-sentinel"));
    }
    for text in [
        "tls://",
        "tls://:853",
        "tls://resolver.test:0",
        "tls://resolver.test:65536",
        "tls://resolver.test:private-sentinel",
        "tls://[bad]",
        "tls://resolver.test/\nprivate-sentinel",
        " tls://resolver.test",
        "tls://resolver.test ",
        "tls://resolver.test\\private-sentinel",
        "tls://bad..test",
        "tls://-bad.test",
        "tls://bad-.test",
        "tls://%00private-sentinel.test",
    ] {
        let error = DnsUpstream::parse(text).unwrap_err();
        assert!(!format!("{error:?}").contains("private-sentinel"));
    }
    for text in [
        format!("tls://{}", "private-sentinel".repeat(400)),
        format!("tls://{}", "a".repeat(254)),
    ] {
        let error = DnsUpstream::parse(&text).unwrap_err();
        assert!(!format!("{error:?}").contains("private-sentinel"));
    }
}

#[test]
fn hostname_tls_requires_literal_bootstrap_in_every_active_role() {
    for role in [
        "nameserver",
        "proxy-server-nameserver",
        "direct-nameserver",
        "fallback",
        "nameserver-policy",
        "proxy-server-nameserver-policy",
    ] {
        let entry = if role.ends_with("policy") {
            format!("{role}: {{selected.test: 'tls://resolver.test'}}")
        } else {
            format!("{role}: ['tls://resolver.test']")
        };
        let main = if role == "nameserver" {
            ""
        } else {
            "nameserver: [127.0.0.1], "
        };
        let proxy = if role == "proxy-server-nameserver-policy" {
            "proxy-server-nameserver: [127.0.0.3], "
        } else {
            ""
        };
        let text = format!("dns: {{enable: true, {main}{proxy}{entry}}}");
        let error = parse_config_str(&text).unwrap_err();
        assert!(!format!("{error:?}").contains("resolver.test"));
        for bootstrap in ["127.0.0.2", "tcp://[::1]:5353"] {
            assert!(
                parse_config_str(&text.replace(
                    "enable: true",
                    &format!("enable: true, default-nameserver: ['{bootstrap}']")
                ))
                .is_ok(),
                "{role}"
            );
        }
        assert!(
            parse_config_str(&text.replace("resolver.test", "127.0.0.1")).is_ok(),
            "{role}"
        );
    }
    for endpoint in [
        "tls://127.0.0.1",
        "tls://resolver.test",
        "udp://resolver.test",
    ] {
        assert!(parse_config_str(&format!(
            "dns: {{enable: true, nameserver: [127.0.0.1], default-nameserver: ['{endpoint}']}}"
        ))
        .is_err());
    }
}

#[test]
fn disabled_dns_retains_tls_metadata_without_enabling_or_disclosing_it() {
    let config = parse_config_str("dns: {enable: false, nameserver: ['tls://private-sentinel.test?private-sentinel'], default-nameserver: ['tls://private-sentinel.test'], nameserver-policy: {private-sentinel.test: 'tls://private-sentinel.test'}}").unwrap();
    assert!(!format!("{:?}", config.dns).contains("private-sentinel"));
}

#[test]
fn tls_identity_label_and_normalized_idna_length_are_bounded() {
    let prefix = vec!["a".repeat(63); 3].join(".");
    for (host, valid) in [
        (format!("{prefix}.{}", "a".repeat(61)), true),
        (format!("{prefix}.{}", "a".repeat(62)), false),
        (format!("{}.test", "a".repeat(63)), true),
        (format!("{}.test", "a".repeat(64)), false),
        (vec!["é"; 31].join("."), true),
        (vec!["é"; 32].join("."), false),
    ] {
        assert_eq!(DnsUpstream::parse(&format!("tls://{host}")).is_ok(), valid);
    }
}
