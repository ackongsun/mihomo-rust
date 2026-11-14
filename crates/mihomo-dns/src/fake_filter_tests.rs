use std::io;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use hickory_resolver::proto::rr::Name;
use mihomo_config::Dns;

use crate::fake_filter::{FakeIpFilter, FakeIpFilterPlan};
use crate::policy::{PinnedPolicyRuleSets, PolicyRuleSets};

fn options(lines: &[&str]) -> Dns {
    Dns {
        enable: true,
        enhanced_mode: Some("fake-ip".into()),
        nameserver: vec!["127.0.0.1:9".into()],
        fake_ip_filter_mode: "rule".into(),
        fake_ip_filter: lines.iter().map(|line| (*line).into()).collect(),
        use_hosts: false,
        use_system_hosts: false,
        ..Default::default()
    }
}

fn filter(lines: &[&str]) -> FakeIpFilter {
    FakeIpFilterPlan::compile(&options(lines))
        .unwrap()
        .bind(None, None)
        .unwrap()
}

#[test]
fn ordered_actions_default_and_plain_wire_case_follow_the_fixed_go_probe() {
    let first = filter(&[
        "DOMAIN-SUFFIX,private.test,fake-ip",
        "DOMAIN,a.private.test,real-ip",
        "MATCH,real-ip",
    ]);
    assert!(first.should_fake("a.private.test").unwrap());
    assert!(!first.should_fake("outside.test").unwrap());
    let reversed = filter(&[
        "DOMAIN,a.private.test,real-ip",
        "DOMAIN-SUFFIX,private.test,fake-ip",
    ]);
    assert!(!reversed.should_fake("a.private.test").unwrap());
    assert!(reversed.should_fake("b.private.test").unwrap());
    assert!(reversed.should_fake("outside.test").unwrap());
    assert!(filter(&[]).should_fake("anything.test").unwrap());
    for (line, hit, miss) in [
        ("DOMAIN,Word.test,real-ip", "word.test", "WORD.test"),
        (
            "DOMAIN-SUFFIX,Word.test,real-ip",
            "a.word.test",
            "a.WORD.test",
        ),
        ("DOMAIN-KEYWORD,Word,real-ip", "a-word.test", "a-WORD.test"),
        (
            "DOMAIN-WILDCARD,*Word.test,real-ip",
            "a.word.test",
            "a.WORD.test",
        ),
    ] {
        let filter = filter(&[line]);
        assert!(!filter.should_fake(hit).unwrap(), "{line}");
        assert!(filter.should_fake(miss).unwrap(), "{line}");
    }
}

#[test]
fn wildcard_is_a_byte_glob_with_literal_brackets_and_no_plus_prefix() {
    for (pattern, key, matched) in [
        ("*.test", "a.b.test", true),
        ("*.test", ".test", true),
        ("a?b.test", "a.b.test", true),
        ("a?b.test", "ab.test", false),
        ("a?b.test", "a..b.test", false),
        ("[ab].test", "a.test", false),
        ("[ab].test", "[ab].test", true),
        ("+.test", "test", false),
        ("+.test", "+.test", true),
    ] {
        let line = format!("DOMAIN-WILDCARD,{pattern},real-ip");
        assert_eq!(
            filter(&[&line]).should_fake(key).unwrap(),
            !matched,
            "{pattern}/{key}"
        );
    }
}

#[test]
fn advanced_regex_actions_use_the_same_ordered_pipeline() {
    let ordered = filter(&[
        r"DOMAIN-REGEX,^(a)\1\.test$,fake-ip",
        r"DOMAIN-REGEX,^(?=ok\.)ok\.test$,real-ip",
        "MATCH,real-ip,ignored",
    ]);
    assert!(ordered.should_fake("aA.test").unwrap());
    assert!(!ordered.should_fake("ok.test").unwrap());
    assert!(!ordered.should_fake("no.test").unwrap());
    let comma = filter(&[r"DOMAIN-REGEX,^a{1,2}\.test$,real-ip"]);
    assert!(!comma.should_fake("aa.test").unwrap());
    assert!(comma.should_fake("aaa.test").unwrap());
}

struct Backend {
    pins: AtomicUsize,
    live: Arc<AtomicUsize>,
}
struct Pinned {
    version: usize,
    live: Arc<AtomicUsize>,
}
impl Drop for Pinned {
    fn drop(&mut self) {
        self.live.fetch_sub(1, Ordering::Relaxed);
    }
}
impl PolicyRuleSets for Backend {
    fn validate(&self, names: &[String]) -> io::Result<()> {
        if names
            .iter()
            .all(|name| matches!(name.as_str(), "first:literal" | "second"))
        {
            Ok(())
        } else {
            Err(io::Error::new(
                io::ErrorKind::NotFound,
                "synthetic provider missing",
            ))
        }
    }
    fn pin(&self, _domain: &str, initial: bool) -> io::Result<Box<dyn PinnedPolicyRuleSets>> {
        assert!(!initial);
        self.live.fetch_add(1, Ordering::Relaxed);
        Ok(Box::new(Pinned {
            version: self.pins.fetch_add(1, Ordering::Relaxed),
            live: self.live.clone(),
        }))
    }
}
impl PinnedPolicyRuleSets for Pinned {
    fn matches(&self, names: &[String]) -> bool {
        self.version == 0 && names.iter().any(|name| name == "second")
    }
}

#[test]
fn rule_sets_pin_once_lazily_and_release_before_returning() {
    let backend = Arc::new(Backend {
        pins: AtomicUsize::new(0),
        live: Arc::new(AtomicUsize::new(0)),
    });
    let plan = FakeIpFilterPlan::compile(&options(&[
        "DOMAIN,short.test,real-ip",
        "RULE-SET,first:literal,fake-ip,src,no-resolve",
        "RULE-SET,second,real-ip",
    ]))
    .unwrap();
    plan.validate_rule_sets(Some(backend.as_ref())).unwrap();
    assert_eq!(backend.pins.load(Ordering::Relaxed), 0);
    let filter = plan.bind(None, Some(backend.clone())).unwrap();
    assert!(!filter.should_fake("short.test").unwrap());
    assert_eq!(backend.pins.load(Ordering::Relaxed), 0);
    assert!(!filter.should_fake("catalog.test").unwrap());
    assert_eq!(backend.pins.load(Ordering::Relaxed), 1);
    assert_eq!(backend.live.load(Ordering::Relaxed), 0);
    assert!(filter.should_fake("catalog.test").unwrap());
    assert_eq!(backend.pins.load(Ordering::Relaxed), 2);
    assert_eq!(backend.live.load(Ordering::Relaxed), 0);
}

#[test]
fn all_later_rules_and_resources_are_prevalidated_even_after_match() {
    for lines in [
        vec!["MATCH,fake-ip", "DOMAIN-REGEX,[,real-ip"],
        vec!["MATCH,fake-ip", "DOMAIN,,real-ip"],
    ] {
        assert!(FakeIpFilterPlan::compile(&options(&lines)).is_err());
    }
    let plan = FakeIpFilterPlan::compile(&options(&["MATCH,fake-ip", "RULE-SET,missing,real-ip"]))
        .unwrap();
    assert!(plan.bind(None, None).is_err());
    let plan =
        FakeIpFilterPlan::compile(&options(&["MATCH,fake-ip", "GEOSITE,missing,real-ip"])).unwrap();
    assert_eq!(
        plan.bind(None, None).err().unwrap().kind(),
        io::ErrorKind::NotFound
    );
}

#[test]
fn rule_query_keys_use_decimal_go_presentation_without_changing_legacy_keys() {
    let name = Name::from_labels([&[255u8][..], b"test".as_slice()]).unwrap();
    let rule = filter(&[r"DOMAIN-REGEX,^\\255\.test$,real-ip"]);
    assert!(!rule.should_fake_query(&name, &name.to_ascii()).unwrap());
    let octal = filter(&[r"DOMAIN-REGEX,^\\377\.test$,real-ip"]);
    assert!(octal.should_fake_query(&name, &name.to_ascii()).unwrap());
}

struct CountingBackend {
    pins: AtomicUsize,
    calls: Arc<AtomicUsize>,
    matched: std::sync::atomic::AtomicBool,
}
struct CountingPin {
    calls: Arc<AtomicUsize>,
    matched: bool,
}
impl PolicyRuleSets for CountingBackend {
    fn validate(&self, names: &[String]) -> io::Result<()> {
        assert_eq!(names, ["repeated"]);
        Ok(())
    }
    fn pin(&self, _domain: &str, initial: bool) -> io::Result<Box<dyn PinnedPolicyRuleSets>> {
        assert!(!initial);
        self.pins.fetch_add(1, Ordering::Relaxed);
        Ok(Box::new(CountingPin {
            calls: self.calls.clone(),
            matched: self.matched.load(Ordering::Relaxed),
        }))
    }
}
impl PinnedPolicyRuleSets for CountingPin {
    fn matches(&self, names: &[String]) -> bool {
        assert_eq!(names, ["repeated"]);
        self.calls.fetch_add(1, Ordering::Relaxed);
        self.matched
    }
}

#[test]
fn repeated_provider_checks_are_once_per_query_without_caching_across_publication() {
    let backend = Arc::new(CountingBackend {
        pins: AtomicUsize::new(0),
        calls: Arc::new(AtomicUsize::new(0)),
        matched: std::sync::atomic::AtomicBool::new(false),
    });
    let config = options(&vec!["RULE-SET,repeated,real-ip"; 1024]);
    let filter = FakeIpFilterPlan::compile(&config)
        .unwrap()
        .bind(None, Some(backend.clone()))
        .unwrap();
    assert!(filter.should_fake("repeat.test").unwrap());
    assert_eq!(backend.pins.load(Ordering::Relaxed), 1);
    assert_eq!(backend.calls.load(Ordering::Relaxed), 1);
    backend.matched.store(true, Ordering::Relaxed);
    assert!(!filter.should_fake("repeat.test").unwrap());
    assert_eq!(backend.pins.load(Ordering::Relaxed), 2);
    assert_eq!(backend.calls.load(Ordering::Relaxed), 2);
}
