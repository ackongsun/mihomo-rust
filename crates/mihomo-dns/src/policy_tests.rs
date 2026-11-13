use super::*;
use std::sync::atomic::{AtomicU64, Ordering as AtomicOrdering};
use std::sync::Mutex;

fn policy(entries: &[(&str, &[&str])]) -> NameserverPolicy {
    NameserverPolicy(
        entries
            .iter()
            .map(|(key, servers)| {
                (
                    (*key).to_owned(),
                    servers.iter().map(|server| (*server).to_owned()).collect(),
                )
            })
            .collect(),
    )
}

fn selected(compiled: &CompiledPolicy, domain: &str) -> Option<Arc<[DnsEndpoint]>> {
    compiled.select(domain).unwrap()
}

fn assert_server(compiled: &CompiledPolicy, domain: &str, server: &str) {
    let group = selected(compiled, domain).unwrap();
    assert_eq!(group.as_ref(), &[DnsEndpoint::parse(server).unwrap()]);
}

#[derive(Default)]
struct Backend {
    validated: Mutex<Vec<Vec<String>>>,
    pinned: Arc<Mutex<Vec<(String, bool)>>>,
    checked: Arc<Mutex<Vec<Vec<String>>>>,
    ready: bool,
    generation: AtomicU64,
    publish_on_pin: bool,
}

impl Backend {
    fn ready() -> Arc<Self> {
        Arc::new(Self {
            ready: true,
            ..Self::default()
        })
    }
}

struct Pinned {
    checked: Arc<Mutex<Vec<Vec<String>>>>,
    generation: u64,
}

impl PinnedPolicyRuleSets for Pinned {
    fn generation(&self) -> u64 {
        self.generation
    }
    fn matches(&self, names: &[String]) -> bool {
        self.checked.lock().unwrap().push(names.to_vec());
        names.iter().any(|name| name == "Match" || name == " Match")
    }
}

impl PolicyRuleSets for Backend {
    fn generation(&self) -> u64 {
        self.generation.load(AtomicOrdering::Acquire)
    }
    fn validate(&self, names: &[String]) -> io::Result<()> {
        self.validated.lock().unwrap().push(names.to_vec());
        if names.iter().any(|name| name == "missing") {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                "missing policy set",
            ));
        }
        Ok(())
    }

    fn pin(&self, domain: &str, initial: bool) -> io::Result<Box<dyn PinnedPolicyRuleSets>> {
        self.pinned.lock().unwrap().push((domain.into(), initial));
        if !self.ready && !initial {
            return Err(io::Error::new(
                io::ErrorKind::WouldBlock,
                "policy not ready",
            ));
        }
        let generation = if self.publish_on_pin {
            self.generation.fetch_add(1, AtomicOrdering::AcqRel)
        } else {
            self.generation()
        };
        Ok(Box::new(Pinned {
            checked: Arc::clone(&self.checked),
            generation,
        }))
    }
}

#[test]
fn cache_selection_uses_the_actual_lazy_pin_generation_even_after_a_miss() {
    let backend = Backend::ready();
    backend.generation.store(41, AtomicOrdering::Release);
    let compiled = CompiledPolicy::new(
        &policy(&[
            ("early.test", &["192.0.2.1"]),
            ("rule-set:Miss", &["192.0.2.2"]),
            ("late.test", &["192.0.2.3"]),
            ("rule-set:Match", &["192.0.2.4"]),
        ]),
        Some(backend.clone()),
    )
    .unwrap();
    assert_eq!(compiled.generation(), 41);
    assert_eq!(
        compiled.select_for_cache("early.test").unwrap().generation,
        0
    );
    assert!(backend.pinned.lock().unwrap().is_empty());
    let late = compiled.select_for_cache("late.test").unwrap();
    assert_eq!(late.generation, 41);
    assert_eq!(
        late.endpoints.unwrap()[0],
        DnsEndpoint::parse("192.0.2.3").unwrap()
    );
    assert_eq!(backend.pinned.lock().unwrap().len(), 1);
    backend.generation.store(42, AtomicOrdering::Release);
    let matched = compiled.select_for_cache("dynamic.test").unwrap();
    assert_eq!(matched.generation, 42);
    assert_eq!(
        matched.endpoints.unwrap()[0],
        DnsEndpoint::parse("192.0.2.4").unwrap()
    );
    assert_eq!(
        backend.pinned.lock().unwrap().len(),
        2,
        "all rule-set blocks share one pin per query"
    );
    let unmatched =
        CompiledPolicy::new(&policy(&[("rule-set:Miss", &["192.0.2.1"])]), Some(backend))
            .unwrap()
            .select_for_cache("unmatched.test")
            .unwrap();
    assert_eq!(unmatched.generation, 42);
    assert!(unmatched.endpoints.is_none());

    let advancing = Arc::new(Backend {
        ready: true,
        generation: AtomicU64::new(51),
        publish_on_pin: true,
        ..Backend::default()
    });
    let compiled = CompiledPolicy::new(
        &policy(&[("rule-set:Match", &["192.0.2.1"])]),
        Some(advancing),
    )
    .unwrap();
    assert_eq!(
        compiled
            .select_for_cache("snapshot.test")
            .unwrap()
            .generation,
        51
    );
    assert_eq!(
        compiled.generation(),
        52,
        "selection must not reread the live generation after pinning"
    );
}

#[test]
fn literal_wildcard_and_recursive_priority_is_local_to_one_block() {
    for entries in [
        vec![
            ("+.test", &["192.0.2.1"][..]),
            ("*.test", &["192.0.2.2"][..]),
            ("a.test", &["192.0.2.3"][..]),
        ],
        vec![
            ("a.test", &["192.0.2.3"][..]),
            ("*.test", &["192.0.2.2"][..]),
            ("+.test", &["192.0.2.1"][..]),
        ],
    ] {
        let compiled = CompiledPolicy::new(&policy(&entries), None).unwrap();
        assert_server(&compiled, "a.test", "192.0.2.3");
        assert_server(&compiled, "b.test", "192.0.2.2");
        assert_server(&compiled, "a.b.test", "192.0.2.1");
        assert_server(&compiled, "test", "192.0.2.1");
    }
}

#[test]
fn incomplete_literal_branch_backtracks_to_wildcard_or_dot() {
    let compiled = CompiledPolicy::new(
        &policy(&[
            ("*.test", &["192.0.2.1"]),
            ("a.foo.test", &["192.0.2.2"]),
            (".other", &["192.0.2.3"]),
            ("a.foo.other", &["192.0.2.4"]),
        ]),
        None,
    )
    .unwrap();
    assert_server(&compiled, "foo.test", "192.0.2.1");
    assert_server(&compiled, "foo.other", "192.0.2.3");
    assert_server(&compiled, "b.foo.other", "192.0.2.3");
    assert!(selected(&compiled, "other").is_none());
}

#[test]
fn same_node_overrides_and_plus_alias_updates_each_terminal_independently() {
    let compiled = CompiledPolicy::new(
        &policy(&[
            ("+.test", &["192.0.2.1"]),
            ("TEST", &["192.0.2.2"]),
            (".test", &["192.0.2.3"]),
            ("+.last", &["192.0.2.4"]),
            ("last,.last", &["192.0.2.5"]),
            ("+.LAST", &["192.0.2.6"]),
        ]),
        None,
    )
    .unwrap();
    assert_server(&compiled, "test", "192.0.2.2");
    assert_server(&compiled, "x.test", "192.0.2.3");
    assert_server(&compiled, "last", "192.0.2.6");
    assert_server(&compiled, "x.last", "192.0.2.6");
}

#[test]
fn matcher_blocks_preserve_order_and_empty_terminal_hides_broader_rule() {
    let backend = Backend::ready();
    let compiled = CompiledPolicy::new(
        &policy(&[
            ("+.test", &["192.0.2.1"]),
            ("empty.test", &[]),
            ("rule-set:Match", &["192.0.2.2"]),
            ("a.test", &["192.0.2.3"]),
        ]),
        Some(backend.clone()),
    )
    .unwrap();
    assert_server(&compiled, "a.test", "192.0.2.1");
    assert!(backend.pinned.lock().unwrap().is_empty());
    assert_server(&compiled, "empty.test", "192.0.2.2");
    assert_eq!(backend.pinned.lock().unwrap().len(), 1);

    let empty = CompiledPolicy::new(
        &policy(&[("+.test", &["192.0.2.1"]), ("empty.test", &[])]),
        None,
    )
    .unwrap();
    assert!(selected(&empty, "empty.test").is_none());
}

#[test]
fn rule_sets_validate_names_and_pin_only_once_per_query() {
    let backend = Backend::ready();
    let compiled = CompiledPolicy::new(
        &policy(&[
            ("RuLe-SeT:Miss", &["192.0.2.1"]),
            (
                "rule-set:Other, Match",
                &["192.0.2.2", "tcp://[2001:db8::1]:5353"],
            ),
        ]),
        Some(backend.clone()),
    )
    .unwrap();
    assert!(compiled.has_rule_sets());
    assert_eq!(
        *backend.validated.lock().unwrap(),
        vec![
            vec!["Miss".to_owned()],
            vec!["Other".to_owned(), " Match".to_owned()]
        ]
    );
    let group = selected(&compiled, "MiXeD.test").unwrap();
    assert_eq!(group.len(), 2);
    assert_eq!(group[0], DnsEndpoint::parse("192.0.2.2").unwrap());
    assert_eq!(
        *backend.pinned.lock().unwrap(),
        vec![("MiXeD.test".into(), false)]
    );
    assert_eq!(backend.checked.lock().unwrap().len(), 2);
}

#[test]
fn comma_rule_set_names_preserve_colons_and_empty_groups_continue() {
    let backend = Backend::ready();
    let compiled = CompiledPolicy::new(
        &policy(&[
            ("rule-set:Other,Match:Suffix", &["192.0.2.1"]),
            ("rule-set:Match", &[]),
            ("test", &["192.0.2.2"]),
        ]),
        Some(backend.clone()),
    )
    .unwrap();
    assert_server(&compiled, "test", "192.0.2.2");
    assert_eq!(
        backend.validated.lock().unwrap()[0],
        vec!["Other".to_owned(), "Match:Suffix".to_owned()]
    );
    assert_eq!(backend.pinned.lock().unwrap().len(), 1);
}

#[test]
fn initial_policy_shares_compilation_and_only_changes_backend_initial_flag() {
    let backend = Arc::new(Backend::default());
    let compiled = CompiledPolicy::new(
        &policy(&[
            ("static.test", &["https://dns.test/dns-query"]),
            ("rule-set:Match", &["192.0.2.2"]),
        ]),
        Some(backend.clone()),
    )
    .unwrap();
    let initial = compiled.for_initial();
    let first = selected(&compiled, "static.test").unwrap();
    let second = selected(&initial, "STATIC.test").unwrap();
    assert!(Arc::ptr_eq(&first, &second));
    assert_eq!(
        compiled.select("dynamic.test").unwrap_err().kind(),
        io::ErrorKind::WouldBlock
    );
    assert_server(&initial, "dynamic.test", "192.0.2.2");
    assert_eq!(
        *backend.pinned.lock().unwrap(),
        vec![
            ("dynamic.test".into(), false),
            ("dynamic.test".into(), true)
        ]
    );
}

#[test]
fn simple_unicode_lowercase_and_literal_grammar_match_go() {
    let compiled = CompiledPolicy::new(
        &policy(&[
            ("İ.Σ.中文", &["192.0.2.1"]),
            ("keyword:needle", &["192.0.2.2"]),
            ("a/b:c.test", &["192.0.2.3"]),
        ]),
        None,
    )
    .unwrap();
    assert_server(&compiled, "i.σ.中文", "192.0.2.1");
    assert!(selected(&compiled, "i\u{307}.σ.中文").is_none());
    assert!(selected(&compiled, "i.ς.中文").is_none());
    assert_server(&compiled, "KEYWORD:needle", "192.0.2.2");
    assert!(selected(&compiled, "has-needle.test").is_none());
    assert_server(&compiled, "a/b:c.test", "192.0.2.3");
}

#[test]
fn invalid_plain_query_can_still_reach_rule_sets_with_unchanged_domain() {
    let plain = CompiledPolicy::new(&policy(&[("+.test", &["192.0.2.1"])]), None).unwrap();
    for domain in [
        "",
        ".test",
        "a..test",
        "a.test.",
        " a.test",
        "a.test\u{2003}",
        "a*b.test",
    ] {
        assert!(selected(&plain, domain).is_none(), "{domain:?}");
    }
    let backend = Backend::ready();
    let dynamic = CompiledPolicy::new(
        &policy(&[
            ("+.test", &["192.0.2.1"]),
            ("rule-set:Match", &["192.0.2.2"]),
        ]),
        Some(backend.clone()),
    )
    .unwrap();
    assert_server(&dynamic, "a..test", "192.0.2.2");
    assert_eq!(backend.pinned.lock().unwrap()[0].0, "a..test");
}

#[test]
fn invalid_selectors_and_endpoints_fail_without_echoing_input() {
    for key in [
        "",
        "+",
        "a..test",
        "a.test.",
        "a+b.test",
        "a*b.test",
        "a.test, b.test",
        "rule-set:",
        "rule-set:a,",
    ] {
        assert!(
            CompiledPolicy::new(&policy(&[(key, &["192.0.2.1"])]), Some(Backend::ready())).is_err(),
            "{key:?}"
        );
    }
    let geo = CompiledPolicy::new(&policy(&[("GeOsItE:private", &[])]), None).unwrap();
    assert_eq!(
        geo.select("private.test").unwrap_err().kind(),
        io::ErrorKind::NotFound
    );
    let secret = "https://private-user:secret@dns.test/dns-query";
    let error = CompiledPolicy::new(&policy(&[("test", &[secret])]), None)
        .err()
        .unwrap();
    assert!(!error.to_string().contains("secret"));
    assert!(!error.to_string().contains("private-user"));
    assert!(CompiledPolicy::new(&policy(&[("rule-set:Match", &[])]), None).is_err());
    assert_eq!(
        CompiledPolicy::new(
            &policy(&[("rule-set:missing", &[])]),
            Some(Backend::ready())
        )
        .err()
        .unwrap()
        .kind(),
        io::ErrorKind::NotFound
    );
}

#[test]
fn https_storage_shares_the_compiled_budget_with_alias_terminals() {
    fn input(path: &str) -> NameserverPolicy {
        NameserverPolicy(
            (0..100)
                .map(|index| {
                    let mut aliases = vec!["a".to_owned(); 400];
                    aliases[0] = index.to_string();
                    (
                        aliases.join(","),
                        vec![format!("https://dns.test/{path}"); 8],
                    )
                })
                .collect(),
        )
    }

    let small = input("dns-query");
    let compiled = CompiledPolicy::new(&small, None).unwrap();
    assert_eq!(selected(&compiled, "a").unwrap().len(), 8);

    // URL parsing percent-encodes the Unicode path, so the retained strings
    // exceed their source size on both 32-bit and 64-bit targets.
    let large = input(&"é".repeat(550));
    // The source respects every raw bound; only retained compilation storage
    // distinguishes this input from the smaller, accepted policy above.
    assert_eq!(large.0.len(), 100);
    assert!(large.0.iter().all(|(key, servers)| key.len() <= 1024
        && key.split(',').all(|alias| alias.split('.').count() <= 512)
        && servers.len() == 8
        && servers.iter().all(|server| server.len() <= 4096)));
    let source_bytes: usize = large
        .0
        .iter()
        .map(|(key, servers)| key.len() + servers.iter().map(String::len).sum::<usize>())
        .sum();
    assert!(source_bytes <= 1024 * 1024);
    let error = CompiledPolicy::new(&large, None).err().unwrap();
    assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
    assert!(!error.to_string().contains("dns.test"));
    assert!(!error.to_string().contains("é"));
}

#[test]
fn raw_and_compiled_resource_bounds_fail_closed() {
    let mut cases = vec![
        NameserverPolicy(vec![("x".repeat(1025), vec![])]),
        NameserverPolicy(vec![("test".into(), vec!["192.0.2.1".into(); 9])]),
        NameserverPolicy(vec![("test".into(), vec!["x".repeat(4097)])]),
        NameserverPolicy((0..257).map(|i| (format!("{i}.test"), vec![])).collect()),
        NameserverPolicy(vec![("test".into(), vec![]), ("test".into(), vec![])]),
    ];
    // Including the leading recursive dot, 513 labels fit in 1024 bytes.
    cases.push(NameserverPolicy(vec![(
        format!(".{}", vec!["a"; 512].join(".")),
        vec![],
    )]));
    cases.push(NameserverPolicy(
        (0..33)
            .map(|i| {
                (
                    format!("{i}.test"),
                    vec![format!("https://dns.test/{}", "x".repeat(4000)); 8],
                )
            })
            .collect(),
    ));
    // The serialized source stays below 1 MiB; expanded alias terminal storage
    // exceeds the independent 4 MiB compilation budget.
    cases.push(NameserverPolicy(
        (0..256)
            .map(|i| (format!("{i},{}", vec!["a"; 500].join(",")), vec![]))
            .collect(),
    ));
    for input in cases {
        assert_eq!(
            CompiledPolicy::new(&input, None).err().unwrap().kind(),
            io::ErrorKind::InvalidInput
        );
    }
    let at_depth = vec!["a"; 512].join(".");
    let compiled = CompiledPolicy::new(&policy(&[(&at_depth, &["192.0.2.1"])]), None).unwrap();
    assert_server(&compiled, &at_depth, "192.0.2.1");
    assert_eq!(
        compiled.select(&"a".repeat(1025)).unwrap_err().kind(),
        io::ErrorKind::InvalidInput
    );
    assert!(CompiledPolicy::new(&NameserverPolicy::default(), None)
        .unwrap()
        .is_empty());
}
