use super::*;

// Source: Go DNS probe at pinned revision ac017cdd246ce8bd547653d927e7bf77d7ee73d5.
// The fixture rules were YAML-escaped; backslashes here are the engine payload.
#[test]
fn pinned_go_dns_probe_truth() {
    let cases: &[(&str, &str, &str, bool)] = &[
        (
            r###"domain-regex-lower-wire"###,
            r###"^mixed\.regex\.test$"###,
            r###"mixed.regex.test"###,
            true,
        ),
        (
            r###"domain-regex-upper-wire"###,
            r###"^mixed\.regex\.test$"###,
            r###"MIXED.regex.test"###,
            true,
        ),
        (
            r###"regex-backref-hit"###,
            r###"^(a)\1\.backref\.test$"###,
            r###"aa.backref.test"###,
            true,
        ),
        (
            r###"regex-backref-miss"###,
            r###"^(a)\1\.backref\.test$"###,
            r###"ab.backref.test"###,
            false,
        ),
        (
            r###"regex-backref-ignorecase"###,
            r###"^(a)\1\.backref\.test$"###,
            r###"aA.backref.test"###,
            true,
        ),
        (
            r###"regex-lookahead-hit"###,
            r###"^(?=ok\.)ok\.look\.test$"###,
            r###"ok.look.test"###,
            true,
        ),
        (
            r###"regex-lookahead-miss"###,
            r###"^(?=ok\.)ok\.look\.test$"###,
            r###"no.look.test"###,
            false,
        ),
        (
            r###"regex-lookbehind-hit"###,
            r###"(?<=^ok\.)look\.test$"###,
            r###"ok.look.test"###,
            true,
        ),
        (
            r###"regex-lookbehind-miss"###,
            r###"(?<=^ok\.)look\.test$"###,
            r###"bad.look.test"###,
            false,
        ),
        (
            r###"regex-negative-lookahead-hit"###,
            r###"^(?!bad\.)[a-z]+\.look\.test$"###,
            r###"good.look.test"###,
            true,
        ),
        (
            r###"regex-negative-lookahead-miss"###,
            r###"^(?!bad\.)[a-z]+\.look\.test$"###,
            r###"bad.look.test"###,
            false,
        ),
        (
            r###"regex-ascii-sensitive-lower"###,
            r###"(?-i)^word\.sensitive\.test$"###,
            r###"word.sensitive.test"###,
            true,
        ),
        (
            r###"regex-ascii-sensitive-upper"###,
            r###"(?-i)^word\.sensitive\.test$"###,
            r###"WORD.sensitive.test"###,
            false,
        ),
        (
            r###"regex-word-class-underscore"###,
            r###"^\w+\.word\.test$"###,
            r###"a_7.word.test"###,
            true,
        ),
        (
            r###"regex-word-class-hyphen"###,
            r###"^\w+\.word\.test$"###,
            r###"a-7.word.test"###,
            false,
        ),
        (
            r###"regex-word-boundary-dot"###,
            r###"\bword\b"###,
            r###"word.boundary.test"###,
            true,
        ),
        (
            r###"regex-word-boundary-hyphen"###,
            r###"\bword\b"###,
            r###"word-boundary.test"###,
            true,
        ),
        (
            r###"regex-word-boundary-underscore"###,
            r###"\bword\b"###,
            r###"word_boundary.test"###,
            false,
        ),
        (
            r###"regex-word-boundary-prefix"###,
            r###"\bword\b"###,
            r###"sword.boundary.test"###,
            false,
        ),
        (
            r###"regex-dollar-normal"###,
            r###"^line\.dollar\.test$"###,
            r###"line.dollar.test"###,
            true,
        ),
        (
            r###"regex-comma-quantifier-one"###,
            r###"^a{1,2}\.comma\.test$"###,
            r###"a.comma.test"###,
            true,
        ),
        (
            r###"regex-comma-quantifier-two"###,
            r###"^a{1,2}\.comma\.test$"###,
            r###"aa.comma.test"###,
            true,
        ),
        (
            r###"regex-comma-quantifier-three-miss"###,
            r###"^a{1,2}\.comma\.test$"###,
            r###"aaa.comma.test"###,
            false,
        ),
        (
            r###"regex-comma-class"###,
            r###"^[a,b]+\.comma-class\.test$"###,
            r###"ab.comma-class.test"###,
            true,
        ),
    ];
    for &(case, pattern, input, expected) in cases {
        let compiled = CompiledRegexSet::compile(&[pattern]).unwrap();
        let runtime = compiled.bind().unwrap();
        assert_eq!(
            runtime.is_match(0, input, &mut QueryBudget::default()),
            Ok(expected),
            "{case}"
        );
    }
}

#[test]
fn advanced_captures_are_not_blanket_rejected() {
    for (pattern, input, expected) in [
        (r"^([a-z]+)\.\1$", "Ab.aB", true),
        (r"^(a)+\1$", "aaa", true),
        (r"^(?=(a+))\1$", "aaa", true),
        (r"^(a|b)+\1$", "abb", true),
        (r"^(?!(a))b$", "b", true),
        (r"(?<name>foo)\k<name>", "fooFOO", true),
        (r"(?-i:foo)(?i:bar)", "fooBAR", true),
        (r"(?-i:foo)(?i:bar)", "FOObar", false),
    ] {
        let runtime = CompiledRegexSet::compile(&[pattern])
            .unwrap()
            .bind()
            .unwrap();
        assert_eq!(
            runtime.is_match(0, input, &mut QueryBudget::default()),
            Ok(expected)
        );
    }
}

#[test]
fn explicit_profile_boundaries_and_redacted_errors() {
    for pattern in [
        r"ſ",
        r"\u017f",
        r"\p{L}",
        r"(?<=a+)b",
        r"(?P<n>a)",
        r"[a&&b]",
        r"[a-z-[b]]",
        r"(?<n>a)(?<n>b)",
        r"(?<n>a)(b)\1",
        r"(?iU)a",
        r"\K",
        r"\_",
        r"a*+",
        r"(?(1)a|b)",
    ] {
        assert!(CompiledRegexSet::compile(&[pattern]).is_err());
    }
    let too_long = "x".repeat(4097);
    assert!(matches!(
        CompiledRegexSet::compile(&[&too_long]),
        Err(Error::CompileLimit)
    ));
    assert!(CompiledRegexSet::compile(&vec!["a"; 65]).is_err());
    let set = CompiledRegexSet::compile(&["a"]).unwrap().bind().unwrap();
    for input in ["é", "a\n", "a\r"] {
        assert!(matches!(
            set.is_match(0, input, &mut QueryBudget::default()),
            Err(Error::InvalidInput)
        ));
    }
    assert!(matches!(
        set.is_match(1, "a", &mut QueryBudget::default()),
        Err(Error::InvalidIndex)
    ));
    assert!(matches!(
        set.is_match(0, &"a".repeat(1025), &mut QueryBudget::default()),
        Err(Error::InvalidInput)
    ));
    assert!(!Error::InvalidPattern.to_string().contains("secret"));
}

#[test]
fn query_budget_is_shared_and_exhaustion_is_an_error() {
    let set = CompiledRegexSet::compile(&[r"^(a+)\1$"])
        .unwrap()
        .bind()
        .unwrap();
    let mut budget = QueryBudget::default();
    budget.spend(4_000_000).unwrap();
    assert_eq!(set.is_match(0, "aaaa", &mut budget), Err(Error::MatchLimit));
    assert_eq!(budget.spend(1), Err(Error::MatchLimit));
}

#[test]
fn binding_is_independent_and_failed_search_reuses_scratch() {
    let compiled = CompiledRegexSet::compile(&[r"^(a+)\1$", r"(?<=foo)bar"]).unwrap();
    assert!(compiled.retained_bytes() > 0);
    let first = compiled.bind().unwrap();
    let second = compiled.bind().unwrap();
    assert_eq!(
        first.is_match(0, "aa", &mut QueryBudget::default()),
        Ok(true)
    );
    let mut exhausted = QueryBudget::default();
    exhausted.spend(4_000_000).unwrap();
    assert_eq!(
        first.is_match(0, "aa", &mut exhausted),
        Err(Error::MatchLimit)
    );
    assert_eq!(
        first.is_match(0, "aa", &mut QueryBudget::default()),
        Ok(true)
    );
    assert_eq!(
        second.is_match(1, "foobar", &mut QueryBudget::default()),
        Ok(true)
    );
}

#[test]
fn static_budgets_precede_upstream_parsing_and_nfa_expansion() {
    for pattern in [r"\999999999999999999999", "a{999999999}", "a{1,999999999}"] {
        assert!(matches!(
            CompiledRegexSet::compile(&[pattern]),
            Err(Error::CompileLimit)
        ));
    }
    let depth = format!("{}a{}", "(".repeat(33), ")".repeat(33));
    assert!(matches!(
        CompiledRegexSet::compile(&[&depth]),
        Err(Error::CompileLimit)
    ));
    assert!(matches!(
        CompiledRegexSet::compile(&["(a{100}){100}"]),
        Err(Error::CompileLimit)
    ));
}

#[test]
fn empty_catalog_does_not_bind_scratch_or_cache() {
    let empty = CompiledRegexSet::compile(&[]).unwrap();
    let bound = empty.bind().unwrap();
    assert!(bound.runtime.is_none());
    assert_eq!(
        bound.is_match(0, "name.test", &mut QueryBudget::default()),
        Err(Error::InvalidIndex)
    );
}

#[test]
fn adversarial_backtracking_stops_with_typed_limit_and_recovers() {
    let runtime = CompiledRegexSet::compile(&[r"^(a|aa)+\1b$", r"^ok$"])
        .unwrap()
        .bind()
        .unwrap();
    assert_eq!(
        runtime.is_match(0, &"a".repeat(128), &mut QueryBudget::default()),
        Err(Error::MatchLimit)
    );
    assert_eq!(
        runtime.is_match(1, "ok", &mut QueryBudget::default()),
        Ok(true)
    );
}

#[test]
fn hard_expression_delegates_receive_compile_options() {
    let tree = Expr::parse_tree(r"(?=\w)a").unwrap();
    let info = analyze::analyze(&tree, false).unwrap();
    let options = RegexOptions {
        delegate_size_limit: Some(1),
        ..RegexOptions::default()
    };
    assert!(compile::compile_options(&info, false, options).is_err());
}

#[test]
fn independent_bindings_and_concurrent_calls_keep_budgets_local() {
    let compiled = CompiledRegexSet::compile(&[r"^(a+)\1$", r"(?=(foo))\1"]).unwrap();
    let runtime = std::sync::Arc::new(compiled.bind().unwrap());
    std::thread::scope(|scope| {
        for _ in 0..4 {
            let runtime = std::sync::Arc::clone(&runtime);
            scope.spawn(move || {
                for _ in 0..16 {
                    assert_eq!(
                        runtime.is_match(0, "aaaa", &mut QueryBudget::default()),
                        Ok(true)
                    );
                    assert_eq!(
                        runtime.is_match(1, "foo", &mut QueryBudget::default()),
                        Ok(true)
                    );
                }
            });
        }
    });
}

#[test]
fn rust_only_counted_repeat_forms_are_rejected_before_backend_parse() {
    for pattern in ["a{1,2}+", "a{2}+", "a{1,}+", "a{,3}", "a{1,2}?+"] {
        assert!(matches!(
            CompiledRegexSet::compile(&[pattern]),
            Err(Error::Unsupported)
        ));
    }
}

#[test]
fn numeric_k_references_are_bounded_before_backend_bitset_allocation() {
    for pattern in [
        r"\k<17>",
        r"\k'17'",
        r"\k<1000000000>",
        r"\k'1000000000'",
        r"\k<18446744073709551615>",
        r"\k'18446744073709551615'",
        r"\k<184467440737095516160000000000000000>",
        r"\k'184467440737095516160000000000000000'",
    ] {
        assert_eq!(audit_source(pattern), Err(Error::CompileLimit));
        assert!(matches!(
            CompiledRegexSet::compile(&[pattern]),
            Err(Error::CompileLimit)
        ));
    }
    for pattern in [r"(?<named>a)\k<1>", r"(?<named>a)\k'1'"] {
        assert_eq!(audit_source(pattern), Err(Error::Unsupported));
    }
    for pattern in [r"(a)\k<1>", r"(a)\k'1'"] {
        let bound = CompiledRegexSet::compile(&[pattern])
            .unwrap()
            .bind()
            .unwrap();
        assert_eq!(
            bound.is_match(0, "aA", &mut QueryBudget::default()),
            Ok(true)
        );
    }
}

fn repeated_backreference_width(levels: usize) -> String {
    let mut pattern = String::from("(a{255})");
    for group in 1..levels {
        pattern.push_str(&format!(r"(\{group}{{255}})"));
    }
    pattern
}

#[test]
fn backreference_width_overflow_is_a_compile_limit_without_panicking() {
    let repeated = repeated_backreference_width(9);
    let concatenated = format!(r"{}\8\8", repeated_backreference_width(8));
    for pattern in [
        repeated.clone(),
        format!("(?:{repeated}|ok)"),
        format!("(?={repeated})ok"),
        concatenated,
    ] {
        // Source/capture/repetition budgets admit these small inputs; width
        // propagation must independently fail before backend code allocation.
        assert_eq!(audit_source(&pattern), Ok(()));
        let outcome = std::panic::catch_unwind(|| CompiledRegexSet::compile(&[&pattern]));
        assert!(matches!(outcome, Ok(Err(Error::CompileLimit))));
    }
}

#[test]
fn forward_and_open_capture_references_are_rejected_before_activation() {
    for pattern in [
        r"^\1(a)\.discovery\.test$",
        r"^(a\1)$",
        r"^((a)\1)$",
        r"^(?=\1)(a)$",
        r"^\k<1>(a)$",
        r"^(a\k'1')$",
        r"^(?:(a)|\2(b))$",
        r"^(?<self>a\k<self>)$",
        r"^(?'self'a\k'self')$",
        r"^(?<outer>(?<inner>a)\k<outer>)$",
    ] {
        assert!(matches!(
            CompiledRegexSet::compile(&[pattern]),
            Err(Error::Unsupported)
        ));
        assert!(matches!(
            CompiledRegexSet::compile(&[r"^valid$", pattern]),
            Err(Error::Unsupported)
        ));
    }
    // The upstream parser rejects unknown forward names before adaptation.
    for pattern in [r"^\k<later>(?<later>a)$", r"^\k'later'(?'later'a)$"] {
        assert!(CompiledRegexSet::compile(&[pattern]).is_err());
    }
}

#[test]
fn closed_capture_tracking_preserves_repeats_assertions_and_branch_history() {
    for (pattern, input, expected) in [
        (r"^([a-z]+)\.\1$", "Ab.aB", true),
        (r"^(a)+\1$", "aaa", true),
        (r"^(?=(a+))\1$", "aaa", true),
        (r"^(?:(a)|b)+\1$", "aba", true),
        (r"^(?:(a)|b)+\1$", "bba", false),
        (r"^(?:(a)|b\1)$", "a", true),
        (r"^(?:(a)|b\1)$", "ba", false),
        (r"^((a)\2)\1$", "aaaa", true),
        (r"^(?<closed>a)\k<closed>$", "aA", true),
        (r"^(?'closed'a)\k'closed'$", "aA", true),
    ] {
        let bound = CompiledRegexSet::compile(&[pattern])
            .unwrap()
            .bind()
            .unwrap();
        assert_eq!(
            bound.is_match(0, input, &mut QueryBudget::default()),
            Ok(expected)
        );
    }
}
