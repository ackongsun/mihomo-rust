use crate::{parse_config_str, DnsTransport, DnsUpstream, FakeIpFilterMode};

fn enabled(options: &str) -> Result<crate::Config, crate::ConfigError> {
    parse_config_str(&format!(
        "dns: {{enable: true, nameserver: [127.0.0.1]{options}}}"
    ))
}

#[test]
fn dns_defaults_are_local_explicit_and_do_not_bind_port_53_implicitly() {
    let config = enabled("").unwrap();
    let dns = config.dns;
    assert_eq!(dns.listen, "");
    assert_eq!(dns.listen_address().unwrap(), None);
    assert!(!dns.ipv6);
    assert!(dns.use_hosts);
    assert!(dns.use_system_hosts);
    assert_eq!(dns.fake_ip_ttl, 1);
    assert_eq!(dns.fake_ip_network().unwrap().to_string(), "198.18.0.0/16");
    assert_eq!(
        dns.resolved_filter_mode().unwrap(),
        FakeIpFilterMode::Blacklist
    );
    assert_eq!(dns.fake_ip_filter.len(), 3);
    assert!(!config.profile.store_fake_ip);
    assert!(config.profile.store_selected);
    assert!(parse_config_str("dns: {enable: true, nameserver: []}").is_err());
    assert!(parse_config_str("dns: {enable: true}").is_err());
}

#[test]
fn upstream_literals_have_typed_transport_family_port_and_no_dns_bootstrap() {
    for (value, transport, expected) in [
        ("127.0.0.1", DnsTransport::Udp, "127.0.0.1:53"),
        ("127.0.0.1:5300", DnsTransport::Udp, "127.0.0.1:5300"),
        ("udp://127.0.0.1", DnsTransport::Udp, "127.0.0.1:53"),
        ("tcp://127.0.0.1:5300", DnsTransport::Tcp, "127.0.0.1:5300"),
        ("::1", DnsTransport::Udp, "[::1]:53"),
        ("udp://[::1]", DnsTransport::Udp, "[::1]:53"),
        (
            "tcp://[2001:db8::1]:5300",
            DnsTransport::Tcp,
            "[2001:db8::1]:5300",
        ),
    ] {
        let endpoint = DnsUpstream::parse(value).unwrap();
        assert_eq!(
            endpoint,
            DnsUpstream::Plain {
                transport,
                address: expected.parse().unwrap()
            }
        );
    }
    for value in [
        "",
        "localhost",
        "tcp://resolver.invalid",
        "https://secret.test/path?token=private",
        "quic://127.0.0.1",
        "system",
        "dhcp://system",
        "rcode://success",
        "127.0.0.1#proxy",
        "udp://user:secret@127.0.0.1",
        "127.0.0.1:0",
        "127.0.0.1:65536",
        "udp://127.0.0.1/path",
        "[::1]:0",
        "127.0.0.1?secret",
        " 127.0.0.1",
    ] {
        let error = DnsUpstream::parse(value).unwrap_err();
        assert!(!format!("{error:?}").contains("secret"), "{value}");
    }
}

#[test]
fn each_upstream_role_is_bounded_independently_and_optional_roles_can_fall_back() {
    let config = enabled(
        ", proxy-server-nameserver: ['tcp://[::1]:5300'], direct-nameserver: ['udp://127.0.0.2']",
    )
    .unwrap();
    assert_eq!(config.dns.proxy_server_nameserver.len(), 1);
    assert_eq!(config.dns.direct_nameserver.len(), 1);
    for role in ["nameserver", "proxy-server-nameserver", "direct-nameserver"] {
        for count in [8, 9] {
            let entries = std::iter::repeat_n("127.0.0.1", count)
                .collect::<Vec<_>>()
                .join(",");
            let yaml = if role == "nameserver" {
                format!("dns: {{enable: true, nameserver: [{entries}]}}")
            } else {
                format!("dns: {{enable: true, nameserver: [127.0.0.1], {role}: [{entries}]}}")
            };
            assert_eq!(
                parse_config_str(&yaml).is_ok(),
                count == 8,
                "{role}/{count}"
            );
        }
    }
}

#[test]
fn dns_listen_accepts_literal_bind_addresses_and_disables_empty_or_port_zero() {
    for (raw, expected) in [
        ("", None),
        ("127.0.0.1:0", None),
        ("[::1]:0", None),
        (":0", None),
        (":53", Some("[::]:53")),
        ("127.0.0.1:5300", Some("127.0.0.1:5300")),
        ("[::1]:5300", Some("[::1]:5300")),
    ] {
        let config = enabled(&format!(", listen: '{raw}'")).unwrap();
        assert_eq!(
            config.dns.listen_address().unwrap().map(|a| a.to_string()),
            expected.map(str::to_owned)
        );
    }
    for raw in [
        "localhost:53",
        "127.0.0.1",
        "::1:53",
        "udp://127.0.0.1:53",
        "127.0.0.1:65536",
    ] {
        assert!(enabled(&format!(", listen: '{raw}'")).is_err());
    }
}

#[test]
fn fake_ip_ranges_are_masked_and_small_or_wrong_family_pools_are_rejected() {
    for (raw, expected) in [
        ("198.18.0.1/16", "198.18.0.0/16"),
        ("192.0.2.7/29", "192.0.2.0/29"),
    ] {
        let config = enabled(&format!(", enhanced-mode: fake-ip, fake-ip-range: '{raw}'")).unwrap();
        assert_eq!(config.dns.fake_ip_network().unwrap().to_string(), expected);
    }
    for raw in [
        "",
        "invalid",
        "192.0.2.1/30",
        "192.0.2.1/32",
        "2001:db8::/64",
    ] {
        assert!(enabled(&format!(", enhanced-mode: fake-ip, fake-ip-range: '{raw}'")).is_err());
    }
    for ttl in [-7_i64, 0, 1, 60] {
        let config = enabled(&format!(", fake-ip-ttl: {ttl}")).unwrap();
        assert_eq!(config.dns.fake_ip_ttl, ttl.max(1) as u32);
    }
    assert!(enabled(", fake-ip-ttl: 4294967296").is_err());
}

#[test]
fn fake_ip_filters_accept_go_patterns_and_reject_unimplemented_matchers() {
    let patterns =
        "['exact.test', '*.example.test', '.children.test', '+.root.test', 'sub.*.example.test']";
    for mode in ["blacklist", "whitelist"] {
        assert!(enabled(&format!(
            ", enhanced-mode: fake-ip, fake-ip-filter-mode: {mode}, fake-ip-filter: {patterns}"
        ))
        .is_ok());
    }
    for pattern in [
        "",
        ".",
        "a..test",
        "a.test.",
        "+",
        "a.+.test",
        "*partial.test",
        "a*b.test",
        " trailing.test",
        "geosite:private",
        "rule-set:private",
        "非.test",
        "bad/name.test",
        "bad@name.test",
    ] {
        assert!(
            enabled(&format!(", fake-ip-filter: ['{pattern}']")).is_err(),
            "{pattern}"
        );
    }
    assert!(enabled(", fake-ip-filter-mode: rule").is_err());
}

#[test]
fn unsupported_effective_dns_options_are_fixed_errors_and_defaults_are_harmless() {
    for options in [
        ", default-nameserver: ['https://127.0.0.1/dns-query']",
        ", respect-rules: true",
        ", fake-ip-range6: 'fd00::/64'",
        ", ipv6-timeout: 100",
        ", private-unknown-key: secret",
    ] {
        let error = enabled(options).unwrap_err();
        let message = format!("{error:?}");
        assert!(
            !message.contains("secret") && !message.contains("private"),
            "{message}"
        );
    }
    let error =
        enabled(", proxy-server-nameserver-policy: {'geosite:private': [127.0.0.1]}").unwrap_err();
    assert!(
        matches!(error, crate::ConfigError::Validation { ref path, .. }
        if path == "dns.proxy-server-nameserver")
    );
    assert!(!error.to_string().contains("private"));
    assert!(enabled(", default-nameserver: [], fallback: [], nameserver-policy: {}, proxy-server-nameserver-policy: {}, respect-rules: false, direct-nameserver-follow-policy: false, fake-ip-range6: '', use-hosts: false, use-system-hosts: false, prefer-h3: false, listen-routing-mark: 0, fallback-filter: {geoip: true, geoip-code: CN, ipcidr: [], domain: [], geosite: []}").is_ok());
}

#[test]
fn unsupported_dns_options_name_recognized_keys_and_keep_unknown_ones_silent() {
    let diagnostic = |options: &str| format!("{:?}", enabled(options).unwrap_err());
    for options in [", prefer-h3: true", ", prefer-h3: private-token"] {
        let message = diagnostic(options);
        assert!(message.contains("DNS options are unsupported in this batch"));
        assert!(message.contains("dns.prefer-h3"), "{message}");
        assert!(!message.contains("private-token"), "{message}");
    }
    let message = diagnostic(", ipv6-timeout: private-value, prefer-h3: true");
    assert!(message.contains("dns.ipv6-timeout"), "{message}");
    assert!(message.contains("dns.prefer-h3"), "{message}");
    assert!(!message.contains("private-value"), "{message}");
    for options in [
        ", private-unknown-key: secret",
        ", unknown-key: private-value",
        ", private-unknown-key: secret, prefer-h3: true",
    ] {
        let message = diagnostic(options);
        assert!(message.contains("DNS options are unsupported in this batch"));
        assert!(!message.contains("private"), "{message}");
        assert!(!message.contains("secret"), "{message}");
        assert!(!message.contains("unknown-key"), "{message}");
    }
}

#[test]
fn disabled_dns_retains_legacy_metadata_without_enabling_it() {
    let config = parse_config_str("dns: {enable: false, nameserver: ['https://secret.test/path?token=secret'], default-nameserver: [1.1.1.1], fake-ip-range6: 'fd00::/64', fallback-filter: {private: secret}, private-unknown-key: secret}").unwrap();
    assert!(!config.dns.enable);
    assert!(!format!("{:?}", config.dns).contains("secret"));
}

#[test]
fn dns_and_profile_bad_types_and_debug_never_echo_sensitive_values() {
    for yaml in [
        "dns: {enable: 'secret'}",
        "dns: {listen: [secret]}",
        "dns: {nameserver: secret}",
        "dns: {fake-ip-filter: [false]}",
        "dns: {fake-ip-filter: [123]}",
        "dns: {nameserver: [false]}",
        "dns: {proxy-server-nameserver: [123]}",
        "dns: {direct-nameserver: [false]}",
        "dns: {fake-ip-ttl: secret}",
        "profile: {store-fake-ip: secret}",
    ] {
        let error = parse_config_str(yaml).unwrap_err();
        assert!(!format!("{error:?}").contains("secret"));
    }
    let config = parse_config_str("dns: {nameserver: ['https://secret.test'], fake-ip-filter: [secret.test], private: secret}\nprofile: {store-fake-ip: true}").unwrap();
    assert!(config.profile.store_fake_ip);
    assert!(!format!("{config:?}").contains("secret"));
    assert!(
        parse_config_str("profile: {store-selected: true}")
            .unwrap()
            .profile
            .store_selected
    );
    let error = parse_config_str("profile: {private: secret}").unwrap_err();
    assert!(!format!("{error:?}").contains("secret"));
}
