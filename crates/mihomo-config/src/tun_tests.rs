use std::net::SocketAddr;

use crate::{parse_config_str, Config, ConfigError, Dns, Tun, TunDnsHijack};

fn tun(options: &str) -> Tun {
    serde_yaml::from_str(&format!("enable: true\n{options}")).unwrap()
}

#[test]
fn tun_defaults_are_inert_and_do_not_install_routes() {
    let config = parse_config_str("{}").unwrap();
    assert!(!config.tun.enable);
    assert!(!config.general.ipv6);
    assert_eq!(config.tun.device, "mihomo-tun");
    assert_eq!(config.tun.stack, "mixed");
    assert_eq!(config.tun.mtu, 9000);
    assert!(config.tun.disable_icmp_forwarding);
    assert_eq!(config.tun.dns_hijack, ["0.0.0.0:53"]);
    assert!(!config.tun.auto_route);
    assert!(!config.tun.auto_redirect);
    assert!(!config.tun.auto_detect_interface);
    assert!(!config.tun.strict_route);
    assert!(!config.tun.gso);
}

#[test]
fn nikki_shaped_tun_is_linux_only() {
    let result = parse_config_str(
        "tun: {enable: true, device: test0, stack: mixed, auto-route: false, auto-redirect: false, auto-detect-interface: false, disable-icmp-forwarding: true, dns-hijack: []}",
    );
    if cfg!(target_os = "linux") {
        assert!(result.unwrap().tun.enable);
    } else {
        assert!(
            matches!(result, Err(ConfigError::Unsupported(reason)) if reason == "tun requires Linux")
        );
    }
}

#[test]
fn mtu_zero_uses_default_and_mixed_is_case_insensitive() {
    let config: Config = serde_yaml::from_str("ipv6: true\ntun: {mtu: 0, stack: MiXeD}").unwrap();
    assert_eq!(config.tun.mtu, 9000);
    assert_eq!(config.tun.stack, "mixed");
    assert!(config.general.ipv6);
}

#[test]
fn malformed_tun_scalar_types_are_rejected_without_echoing_values() {
    for value in [
        "device: 123",
        "stack: true",
        "dns-hijack: [53]",
        "dns-hijack: private-secret",
        "mtu: -1",
        "mtu: 65536",
        "enable: private-secret",
        "auto-route: private-secret",
    ] {
        let error = parse_config_str(&format!("tun: {{{value}}}")).unwrap_err();
        assert!(!error.to_string().contains("private-secret"));
    }
}

#[test]
fn invalid_devices_have_fixed_errors() {
    for device in [
        "",
        ".",
        "..",
        "lo",
        "sixteen-bytes-abcd",
        "private/secret",
        "设备",
        "white space",
    ] {
        let options = format!("device: '{device}'");
        assert!(
            matches!(tun(&options).validate(), Err(ConfigError::Validation { path, .. }) if path == "tun.device")
        );
    }
}

#[test]
fn valid_device_names_and_inert_options_reach_the_platform_check() {
    for device in ["test0", "a.b_c-d", "fifteen-bytes-a"] {
        let config = tun(&format!("device: '{device}'"));
        assert_eq!(config.validate().is_ok(), cfg!(target_os = "linux"));
    }
}

#[test]
fn unsupported_stacks_are_never_silently_mapped_to_mixed() {
    for stack in ["system", "gvisor", "private-secret", ""] {
        let error = tun(&format!("stack: '{stack}'")).validate().unwrap_err();
        assert!(matches!(error, ConfigError::Unsupported(_)));
        assert_eq!(error.to_string(), "tun.stack only mixed is supported");
    }
}

#[test]
fn mtu_is_bounded_before_runtime_start() {
    for mtu in [1, 1279, 9001, 65535] {
        assert!(
            matches!(tun(&format!("mtu: {mtu}")).validate(), Err(ConfigError::Validation { path, .. }) if path == "tun.mtu")
        );
    }
    for mtu in [1280, 1500, 9000] {
        let config = tun(&format!("mtu: {mtu}"));
        assert_eq!(config.mtu, mtu);
        assert_eq!(config.validate().is_ok(), cfg!(target_os = "linux"));
    }
}

#[test]
fn unsupported_automation_and_real_icmp_forwarding_are_rejected() {
    for option in [
        "auto-route",
        "auto-redirect",
        "auto-detect-interface",
        "strict-route",
        "gso",
    ] {
        assert!(matches!(
            tun(&format!("{option}: true")).validate(),
            Err(ConfigError::Unsupported(_))
        ));
    }
    assert!(matches!(
        tun("disable-icmp-forwarding: false").validate(),
        Err(ConfigError::Unsupported(_))
    ));
}

#[test]
fn unsupported_extra_fields_fail_closed_and_are_redacted() {
    for option in [
        "inet4-address: [192.0.2.1/30]",
        "inet6-address: ['fd00::1/126']",
        "route-address: [192.0.2.0/24]",
        "include-interface: [private-secret]",
        "file-descriptor: 3",
        "udp-timeout: 60",
        "endpoint-independent-nat: true",
        "private-secret: false",
    ] {
        let config = tun(option);
        let error = config.validate().unwrap_err();
        assert_eq!(error.to_string(), "tun contains unsupported options");
        assert!(!format!("{config:?}").contains("private-secret"));
    }
}

#[test]
fn known_inert_extra_values_are_accepted() {
    let config = tun(
        "inet4-address: []\ninet6-address: []\nroute-address: []\ninclude-interface: []\nfile-descriptor: 0\nudp-timeout: 0\nendpoint-independent-nat: false",
    );
    assert_eq!(config.validate().is_ok(), cfg!(target_os = "linux"));
}

#[test]
fn disabled_tun_preserves_inert_options() {
    assert!(parse_config_str("tun: {enable: false, stack: system, auto-route: true}").is_ok());
}

#[test]
fn addresses_preserve_go_fake_ip_host_and_use_small_link_prefixes() {
    let config = Tun::default();
    let defaults = config.resolved_addresses(&Dns::default(), true).unwrap();
    assert_eq!(
        defaults.iter().map(ToString::to_string).collect::<Vec<_>>(),
        ["198.18.0.1/30", "fdfe:dcba:9876::1/126"]
    );
    let dns = Dns {
        fake_ip_range: Some("198.19.42.1/16".into()),
        ..Dns::default()
    };
    assert_eq!(
        config.resolved_addresses(&dns, false).unwrap()[0].to_string(),
        "198.19.42.1/30"
    );
    for value in [None, Some(String::new())] {
        let dns = Dns {
            fake_ip_range: value,
            ..Dns::default()
        };
        assert_eq!(
            config.resolved_addresses(&dns, false).unwrap()[0].to_string(),
            "198.18.0.1/30"
        );
    }
}

#[test]
fn address_derivation_rejects_invalid_ranges_and_missing_peer_address() {
    for range in ["private-secret", "fd00::1/64", "198.18.0.3/16"] {
        let dns = Dns {
            fake_ip_range: Some(range.into()),
            ..Dns::default()
        };
        let error = Tun::default().resolved_addresses(&dns, false).unwrap_err();
        assert!(!error.to_string().contains("private-secret"));
    }
}

#[test]
fn dns_hijack_parses_explicit_and_wildcard_targets_for_both_transports() {
    let config = tun(
        "dns-hijack: ['any:53', '*:53', 'tcp://192.0.2.1:54', 'udp://[2001:db8::1]:55', '0.0.0.0:53', '[::]:53']",
    );
    let targets = config.resolved_dns_hijack(&Dns::default(), false).unwrap();
    assert_eq!(
        &targets[..6],
        &[
            TunDnsHijack::Any(53),
            TunDnsHijack::Any(53),
            TunDnsHijack::Address("192.0.2.1:54".parse().unwrap()),
            TunDnsHijack::Address("[2001:db8::1]:55".parse().unwrap()),
            TunDnsHijack::Any(53),
            TunDnsHijack::Any(53),
        ]
    );
    assert!(targets[0].matches("[2001:db8::2]:53".parse().unwrap()));
    assert!(!targets[0].matches("192.0.2.1:54".parse().unwrap()));
    assert!(!targets[2].matches("192.0.2.2:54".parse().unwrap()));
}

#[test]
fn empty_dns_hijack_still_includes_link_peer_dns() {
    let targets = tun("dns-hijack: []")
        .resolved_dns_hijack(&Dns::default(), true)
        .unwrap();
    assert_eq!(
        targets,
        [
            TunDnsHijack::Address("198.18.0.2:53".parse::<SocketAddr>().unwrap()),
            TunDnsHijack::Address("[fdfe:dcba:9876::2]:53".parse::<SocketAddr>().unwrap()),
        ]
    );
}

#[test]
fn dns_hijack_targets_are_bounded_strict_and_redacted() {
    for target in [
        "private-secret:53",
        "https://192.0.2.1:53",
        "any:0",
        "192.0.2.1",
        "192.0.2.1:65536",
        "any:5353",
        "[::]:5353",
    ] {
        let config = tun(&format!("dns-hijack: ['{target}']"));
        let error = config.validate().unwrap_err();
        assert!(!error.to_string().contains("private-secret"));
        assert!(!format!("{config:?}").contains("private-secret"));
    }
    let mut config = tun("");
    config.dns_hijack = vec!["any:53".into(); 33];
    assert!(
        matches!(config.validate(), Err(ConfigError::Validation { path, .. }) if path == "tun.dns-hijack")
    );
}
