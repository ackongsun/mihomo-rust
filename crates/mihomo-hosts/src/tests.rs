use super::*;
use std::collections::BTreeMap;

fn parse(text: &str) -> Hosts {
    serde_yaml::from_str(text).unwrap()
}

fn ips(hosts: &Hosts, name: &str) -> Vec<IpAddr> {
    match hosts.lookup(name) {
        Some(HostMatch::Addresses(ips)) => ips.to_vec(),
        other => panic!("expected address match, got {other:?}"),
    }
}

#[test]
fn empty_defaults_keep_only_ipv4_localhost_and_custom_value_overrides_it() {
    assert_eq!(
        ips(&Hosts::default(), "LOCALHOST"),
        ["127.0.0.1".parse::<IpAddr>().unwrap()]
    );
    assert_eq!(parse("{}"), Hosts::default());
    assert!(Hosts::default().lookup("sub.localhost").is_none());
    assert!(Hosts::default().lookup("localhost.").is_none());
    assert_eq!(
        ips(&parse("localhost: ::1"), "localhost"),
        ["::1".parse::<IpAddr>().unwrap()]
    );
}

#[test]
fn address_shapes_keep_order_duplicates_and_unmap_ipv4_mapped_values() {
    let hosts = parse("one.test: 192.0.2.1\ntwo.test: [192.0.2.2]\nmany.test: [2001:db8::1, '::ffff:192.0.2.3', 192.0.2.3]");
    assert_eq!(
        ips(&hosts, "one.test"),
        ["192.0.2.1".parse::<IpAddr>().unwrap()]
    );
    assert_eq!(
        ips(&hosts, "two.test"),
        ["192.0.2.2".parse::<IpAddr>().unwrap()]
    );
    assert_eq!(
        ips(&hosts, "many.test"),
        ["2001:db8::1", "192.0.2.3", "192.0.2.3"].map(|ip| ip.parse::<IpAddr>().unwrap())
    );
}

#[test]
fn wildcard_matching_uses_static_then_whole_label_then_deep_suffix_precedence() {
    let hosts = parse("'.test': 192.0.2.1\n'*.example.test': 192.0.2.2\n'sub.*.example.test': 192.0.2.3\nexact.example.test: 192.0.2.4\n'+.all.test': 192.0.2.5\nall.test: 192.0.2.6");
    for (name, expected) in [
        ("test", None),
        ("other.test", Some("192.0.2.1")),
        ("deep.other.test", Some("192.0.2.1")),
        ("one.example.test", Some("192.0.2.2")),
        ("sub.one.example.test", Some("192.0.2.3")),
        ("exact.example.test", Some("192.0.2.4")),
        ("all.test", Some("192.0.2.6")),
        ("x.all.test", Some("192.0.2.5")),
        ("x.y.all.test", Some("192.0.2.5")),
    ] {
        if let Some(expected) = expected {
            assert_eq!(
                ips(&hosts, name),
                [expected.parse::<IpAddr>().unwrap()],
                "{name}"
            );
        } else {
            assert!(hosts.lookup(name).is_none());
        }
    }
    let wildcard = parse("'*.example.test': 192.0.2.1");
    assert!(wildcard.lookup("example.test").is_none());
    assert!(wildcard.lookup("deep.one.example.test").is_none());
    assert_eq!(
        ips(&parse("'+.only.test': 192.0.2.9"), "only.test"),
        ["192.0.2.9".parse::<IpAddr>().unwrap()]
    );
}

#[test]
fn aliases_return_first_hop_but_lookup_resolves_ips_or_the_final_unmapped_name() {
    let hosts = parse("A.test: B.test\nb.test: [C.test]\nc.test: [192.0.2.1, '2001:db8::1']\n'*.wild.test': a.test\nstart.test: middle.test\nmiddle.test: '.FINAL.test.'");
    assert_eq!(hosts.first_alias("a.TEST"), Some("b.test"));
    assert_eq!(hosts.first_alias("x.wild.test"), Some("a.test"));
    assert_eq!(hosts.first_alias("c.test"), None);
    assert_eq!(ips(&hosts, "a.test"), ips(&hosts, "c.test"));
    assert_eq!(ips(&hosts, "x.wild.test"), ips(&hosts, "c.test"));
    assert!(matches!(
        hosts.lookup("start.test"),
        Some(HostMatch::Alias("final.test"))
    ));
    assert_eq!(hosts.first_alias("start.test"), Some("middle.test"));
    assert!(hosts.lookup("absent.test").is_none());
}

#[test]
fn deserialization_is_order_independent_and_normalized_key_collisions_are_rejected() {
    assert_eq!(
        parse("a.test: b.test\nb.test: 192.0.2.1"),
        parse("b.test: 192.0.2.1\na.test: b.test")
    );
    assert_eq!(
        parse("'+.all.test': 192.0.2.1\nall.test: 192.0.2.2"),
        parse("all.test: 192.0.2.2\n'+.all.test': 192.0.2.1")
    );
    for text in [
        "a.test: 192.0.2.1\na.test: 192.0.2.2",
        "A.test: 192.0.2.1\na.TEST: 192.0.2.2",
    ] {
        assert!(serde_yaml::from_str::<Hosts>(text).is_err());
    }
}

#[test]
fn malformed_shapes_patterns_and_values_fail_closed_without_echoing_user_text() {
    for text in [
        "null",
        "[]",
        "true",
        "private.test: []",
        "private.test: null",
        "private.test: true",
        "private.test: 123",
        "private.test: {}",
        "private.test: [192.0.2.1, other.test]",
        "private.test: [false]",
        "private.test: lan",
        "private.test: 192.0.2.1/24",
        "private.test: 'fe80::1%private-interface'",
        "private.test: 'https://private-secret.test/'",
        "private..test: 192.0.2.1",
        "private.test.: 192.0.2.1",
        "' private.test': 192.0.2.1",
        "'x*private.test': 192.0.2.1",
        "'a.+.private.test': 192.0.2.1",
        "'+': 192.0.2.1",
        "private.test: '*.target.test'",
    ] {
        let error = serde_yaml::from_str::<Hosts>(text).unwrap_err().to_string();
        assert!(error.contains("invalid hosts configuration"), "{error}");
        for private in ["private", "192.0.2.", "target.test"] {
            assert!(!error.contains(private), "{error}");
        }
    }
    let hosts = parse("private-name.test: private-target.test\nprivate-ip.test: 192.0.2.9");
    let debug = format!("{hosts:?}");
    assert!(debug.contains("entries"));
    assert!(!debug.contains("private"));
    assert!(!debug.contains("192.0.2."));
}

#[test]
fn direct_indirect_and_wildcard_alias_cycles_are_rejected_before_lookup() {
    for text in [
        "a.test: a.test",
        "a.test: B.test\nb.test: A.test",
        "a.test: b.test\nb.test: c.test\nc.test: a.test",
        "'*.cycle.test': inside.cycle.test",
        "'+.cycle.test': cycle.test",
        "a.test: one.cycle.test\n'*.cycle.test': a.test",
    ] {
        assert!(serde_yaml::from_str::<Hosts>(text).is_err(), "{text}");
    }
}

fn chain(count: usize) -> String {
    let mut entries = BTreeMap::new();
    for index in 0..count {
        entries.insert(format!("n{index}.test"), format!("n{}.test", index + 1));
    }
    entries.insert(format!("n{count}.test"), "192.0.2.1".to_owned());
    serde_json::to_string(&entries).unwrap()
}

#[test]
fn thirty_two_alias_hops_are_valid_and_thirty_three_are_rejected() {
    assert_eq!(
        ips(&parse(&chain(32)), "n0.test"),
        ["192.0.2.1".parse::<IpAddr>().unwrap()]
    );
    assert!(serde_yaml::from_str::<Hosts>(&chain(33)).is_err());
}

#[test]
fn entry_per_value_and_total_ip_limits_are_checked_at_their_boundaries() {
    let map = |count| {
        (0..count)
            .map(|i| (format!("n{i}.test"), "192.0.2.1"))
            .collect::<BTreeMap<_, _>>()
    };
    assert!(serde_json::from_value::<Hosts>(serde_json::json!(map(1024))).is_ok());
    assert!(serde_json::from_value::<Hosts>(serde_json::json!(map(1025))).is_err());
    assert!(serde_json::from_value::<Hosts>(
        serde_json::json!({"one.test": vec!["192.0.2.1"; 64]})
    )
    .is_ok());
    assert!(serde_json::from_value::<Hosts>(
        serde_json::json!({"one.test": vec!["192.0.2.1"; 65]})
    )
    .is_err());
    let mut total = (0..64)
        .map(|i| (format!("n{i}.test"), vec!["192.0.2.1"; 64]))
        .collect::<BTreeMap<_, _>>();
    assert!(serde_json::from_value::<Hosts>(serde_json::json!(total)).is_ok());
    total.insert("excess.test".into(), vec!["192.0.2.1"]);
    assert!(serde_json::from_value::<Hosts>(serde_json::json!(total)).is_err());
}

#[test]
fn key_and_alias_byte_limits_are_bounded_before_normalization() {
    let maximum = format!("{}.test", "x".repeat(248));
    let excess = format!("x{maximum}");
    assert_eq!(maximum.len(), 253);
    assert!(
        serde_json::from_value::<Hosts>(serde_json::json!({(maximum.clone()): "192.0.2.1"}))
            .is_ok()
    );
    assert!(
        serde_json::from_value::<Hosts>(serde_json::json!({(excess.clone()): "192.0.2.1"}))
            .is_err()
    );
    assert!(serde_json::from_value::<Hosts>(serde_json::json!({"alias.test": maximum})).is_ok());
    assert!(serde_json::from_value::<Hosts>(serde_json::json!({"alias.test": excess})).is_err());
}

#[test]
fn shared_clone_keeps_borrowed_matches_and_safe_debug_after_original_drop() {
    let original = parse("private.test: [192.0.2.1, '2001:db8::1']");
    let cloned = original.clone();
    assert!(std::sync::Arc::ptr_eq(&original.0, &cloned.0));
    drop(original);
    assert_eq!(ips(&cloned, "PRIVATE.test").len(), 2);
}

#[test]
fn trie_node_budget_accepts_exact_capacity_and_rejects_the_next_node_privately() {
    let mut entries = BTreeMap::new();
    // Each distinct two-byte suffix owns 126 otherwise unshared trie nodes.
    for index in 0..130 {
        let suffix = format!(
            "{}{}",
            char::from(b'a' + (index / 26) as u8),
            char::from(b'a' + (index % 26) as u8)
        );
        entries.insert(format!("{}{suffix}", "x.".repeat(125)), "192.0.2.1");
    }
    // 130 * 126 + root + builtin localhost + these two labels = 16384.
    entries.insert("private.extra".to_owned(), "192.0.2.2");
    let hosts: Hosts = serde_json::from_value(serde_json::json!(entries)).unwrap();
    assert_eq!(hosts.0.nodes.len(), MAX_TRIE_NODES);
    assert_eq!(
        ips(&hosts, "private.extra"),
        ["192.0.2.2".parse::<IpAddr>().unwrap()]
    );
    entries.insert("private-overflow".to_owned(), "192.0.2.3");
    let error = serde_json::from_value::<Hosts>(serde_json::json!(entries))
        .unwrap_err()
        .to_string();
    assert!(error.contains(INVALID));
    assert!(!error.contains("private"));
    assert!(!error.contains("192.0.2."));
}

#[test]
fn many_aliases_can_share_a_maximum_depth_tail_without_changing_first_hops() {
    let mut entries: BTreeMap<String, String> = serde_json::from_str(&chain(31)).unwrap();
    for index in 0..128 {
        entries.insert(format!("alias{index}.test"), "n0.test".into());
    }
    entries.insert("*.wild.test".into(), "n0.test".into());
    let hosts = parse(&serde_json::to_string(&entries).unwrap());
    for name in ["alias0.test", "alias127.test", "one.wild.test"] {
        assert_eq!(hosts.first_alias(name), Some("n0.test"));
        assert_eq!(ips(&hosts, name), ["192.0.2.1".parse::<IpAddr>().unwrap()]);
    }
    entries.insert("excess.test".into(), "alias0.test".into());
    assert!(serde_json::from_value::<Hosts>(serde_json::json!(entries)).is_err());
}
