use crate::{parse_config_str, HostMatch};

#[test]
fn hosts_config_is_typed_and_remains_active_with_dns_service_disabled() {
    let config = parse_config_str("dns: {enable: false, use-hosts: false, use-system-hosts: false}\nhosts:\n  private.example: alias.example\n  alias.example: [127.0.0.2, '::1']\n  '*.wild.example': private.example\n").unwrap();
    assert!(!config.dns.enable);
    assert!(!config.dns.use_hosts);
    assert_eq!(
        config.hosts.first_alias("PRIVATE.example"),
        Some("alias.example")
    );
    assert!(
        matches!(config.hosts.lookup("x.wild.example"), Some(HostMatch::Addresses(ips)) if ips.len() == 2)
    );
    let debug = format!("{config:?}");
    assert!(!debug.contains("private.example"));
    assert!(!debug.contains("alias.example"));
    assert!(!debug.contains("127.0.0.2"));
}

#[test]
fn hosts_default_override_case_collisions_and_alias_cycles_are_validated() {
    for yaml in ["{}", "hosts: {}"] {
        let config = parse_config_str(yaml).unwrap();
        assert!(
            matches!(config.hosts.lookup("localhost"), Some(HostMatch::Addresses(ips)) if ips == ["127.0.0.1".parse::<std::net::IpAddr>().unwrap()])
        );
    }
    let config = parse_config_str("hosts: {localhost: 127.0.0.2}").unwrap();
    assert!(
        matches!(config.hosts.lookup("localhost"), Some(HostMatch::Addresses(ips)) if ips == ["127.0.0.2".parse::<std::net::IpAddr>().unwrap()])
    );
    for yaml in [
        "hosts: {PRIVATE.example: 127.0.0.2, private.example: 127.0.0.3}",
        "hosts: {private.example: private.example}",
        "hosts: {private.example: other.example, other.example: private.example}",
        "hosts: {'*.private.example': inner.private.example}",
    ] {
        let error = parse_config_str(yaml).unwrap_err().to_string();
        assert!(!error.contains("private"));
        assert!(!error.contains("127.0.0."));
    }
}
