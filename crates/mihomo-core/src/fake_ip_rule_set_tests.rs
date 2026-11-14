use super::*;
use mihomo_config::{parse_config_str, Dns};
use serde_yaml::{Mapping, Value};

fn configuration(filters: &[&str], providers: &[(&str, &str)]) -> Config {
    let mut definitions = Mapping::new();
    for (index, (name, behavior)) in providers.iter().enumerate() {
        let plan: Value = serde_yaml::from_str(&format!(
            "type: file\nbehavior: {behavior}\nformat: text\npath: synthetic-files-not-present/{index}.txt"
        ))
        .unwrap();
        definitions.insert(Value::String((*name).into()), plan);
    }
    let mut root = Mapping::new();
    root.insert(
        Value::String("rule-providers".into()),
        Value::Mapping(definitions),
    );
    let mut config =
        parse_config_str(&serde_yaml::to_string(&Value::Mapping(root)).unwrap()).unwrap();
    config.dns = Dns {
        enable: true,
        enhanced_mode: Some("fake-ip".into()),
        nameserver: vec!["127.0.0.1".into()],
        fake_ip_filter: filters.iter().map(|filter| (*filter).into()).collect(),
        ..Dns::default()
    };
    config.rules = vec!["MATCH,DIRECT".into()];
    config
}

#[test]
fn fake_ip_rule_set_only_domain_and_classical_references_compile_without_resource_io() {
    let config = configuration(
        &["RuLe-SeT:Case,!literal@tag,分类:ignored,not-referenced"],
        &[
            ("Case", "domain"),
            ("!literal@tag", "classical"),
            ("分类", "domain"),
        ],
    );
    let snapshot = RuntimeSnapshot::from_config(&config).unwrap();
    assert_eq!(snapshot.rule_provider_plans().len(), 3);
    assert!(snapshot.dns.get().is_none());
    assert!(snapshot.geosite.get().is_none());
    assert!(snapshot.resolver.get().is_none());
    assert!(snapshot.tls.get().is_none());
}

#[test]
fn fake_ip_rule_set_missing_wrong_case_literal_modifiers_and_ipcidr_are_rejected_safely() {
    for (filter, providers) in [
        ("rule-set:private-name-sentinel", vec![]),
        (
            "rule-set:private-name-sentinel",
            vec![("private-name-sentinel", "ipcidr")],
        ),
        (
            "rule-set:private-name-sentinel",
            vec![("PRIVATE-NAME-SENTINEL", "domain")],
        ),
        (
            "rule-set:!private-name-sentinel",
            vec![("private-name-sentinel", "domain")],
        ),
        (
            "rule-set:private-name-sentinel@tag",
            vec![("private-name-sentinel", "domain")],
        ),
        (
            "rule-set:Case,private-name-sentinel",
            vec![("Case", "domain")],
        ),
    ] {
        let config = configuration(&[filter], &providers);
        let error = RuntimeSnapshot::from_config(&config).unwrap_err();
        let CoreError::DnsCompile(diagnostic) = &error else {
            panic!("expected typed DNS compile failure: {error:?}");
        };
        assert_eq!(diagnostic.field(), "dns.fake-ip-filter");
        assert_eq!(diagnostic.code(), "rule-set-validation-failed");
        for rendered in [error.to_string(), format!("{error:?}")] {
            assert!(rendered.to_ascii_lowercase().contains("fake-ip"));
            assert!(!rendered.contains("private-name-sentinel"));
            assert!(!rendered.contains("PRIVATE-NAME-SENTINEL"));
        }
    }
}

#[test]
fn fake_ip_rule_set_normal_redir_and_disabled_dns_do_not_bind_filter_resources() {
    for (enabled, mode) in [(false, "fake-ip"), (true, "normal"), (true, "redir-host")] {
        let mut config = configuration(&["rule-set:missing,ip-only"], &[("ip-only", "ipcidr")]);
        config.dns.enable = enabled;
        config.dns.enhanced_mode = Some(mode.into());
        RuntimeSnapshot::from_config(&config).unwrap();
    }
}

#[test]
fn fake_ip_rule_set_sixty_four_raw_names_compile_without_top_level_rule_references() {
    let names = (0..64)
        .map(|index| format!("set{index}"))
        .collect::<Vec<_>>();
    let definitions = names
        .iter()
        .map(|name| (name.as_str(), "domain"))
        .collect::<Vec<_>>();
    let filters = names
        .iter()
        .map(|name| format!("rule-set:{name}"))
        .collect::<Vec<_>>();
    let refs = filters.iter().map(String::as_str).collect::<Vec<_>>();
    let mut config = configuration(&refs, &definitions);
    RuntimeSnapshot::from_config(&config).unwrap();
    config
        .dns
        .fake_ip_filter
        .push("RULE-SET:set0:ignored".into());
    RuntimeSnapshot::from_config(&config).unwrap();
    config.dns.fake_ip_filter.push("rule-set:extra".into());
    assert!(RuntimeSnapshot::from_config(&config).is_err());
}
