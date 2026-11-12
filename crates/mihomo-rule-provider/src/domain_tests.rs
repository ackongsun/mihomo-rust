use crate::domain::DomainSet;
use crate::{BinaryReader, Limits};

fn patterns(values: &[&str]) -> DomainSet {
    DomainSet::from_patterns(
        &values
            .iter()
            .map(|value| (*value).into())
            .collect::<Vec<_>>(),
        &Limits::default(),
    )
    .unwrap()
}

fn binary(leaves: &[u64], bitmap: &[u64], labels: &[u8]) -> Vec<u8> {
    let mut data = vec![1];
    for words in [leaves, bitmap] {
        data.extend_from_slice(&(words.len() as i64).to_be_bytes());
        for word in words {
            data.extend_from_slice(&word.to_be_bytes());
        }
    }
    data.extend_from_slice(&(labels.len() as i64).to_be_bytes());
    data.extend_from_slice(labels);
    data
}

fn parse(data: &[u8]) -> crate::Result<DomainSet> {
    DomainSet::from_mrs(&mut BinaryReader::new(data), &Limits::default())
}

#[test]
fn domains_preserve_exact_apex_recursive_and_single_label_wildcards() {
    for (pattern, yes, no) in [
        (
            "exact.test",
            vec!["EXACT.test"],
            vec!["a.exact.test", "exact.test."],
        ),
        (".test", vec!["a.test", "a.b.test"], vec!["test", ".test"]),
        (
            "+.test",
            vec!["test", "a.test", "a.b.test"],
            vec!["nottest", ".test"],
        ),
        ("*.test", vec!["a.test"], vec!["test", "a.b.test"]),
        (
            "a.*.test",
            vec!["a.b.test", "a..test"],
            vec!["b.a.test", "a.b.c.test"],
        ),
        ("*", vec!["a"], vec!["", "a.b"]),
    ] {
        let set = patterns(&[pattern]);
        for key in yes {
            assert!(set.contains(key), "{pattern}/{key}");
        }
        for key in no {
            assert!(!set.contains(key), "{pattern}/{key}");
        }
    }
    assert!(!patterns(&[]).contains("a.test"));
}

#[test]
fn domain_wildcard_backtracking_and_deep_layers_are_not_stack_limited() {
    let set = patterns(&["a.*.test", "b.foo.test", "*.other.test", "c.*.*.test"]);
    for key in ["a.foo.test", "b.foo.test", "a.bar.test", "c.x.foo.test"] {
        assert!(set.contains(key), "{key}");
    }
    assert!(!set.contains("d.foo.test"));
    let pattern = format!("{}test", "*.".repeat(300));
    let key = format!("{}test", "a.".repeat(300));
    assert!(patterns(&[&pattern]).contains(&key));
    assert!(!patterns(&[&pattern]).contains(&format!("a.{key}")));
}

#[test]
fn domain_complete_wildcard_backtracking_survives_mrs_roundtrip() {
    let set = patterns(&["*.test", "a.foo.test"]);
    let decoded = parse(&set.test_binary()).unwrap();
    // The pinned Go DomainSet stops at the nonterminal literal `foo` when
    // input ends, dropping its pending wildcard alternative. Keep complete
    // backtracking here, including when the same tree is loaded from MRS.
    for name in ["foo.test", "a.foo.test", "b.test"] {
        assert!(set.contains(name), "text/{name}");
        assert!(decoded.contains(name), "MRS/{name}");
    }
    for name in ["a.bar.test", "z.foo.test"] {
        assert!(!set.contains(name), "text/{name}");
        assert!(!decoded.contains(name), "MRS/{name}");
    }
}

#[test]
fn domain_unicode_uses_rune_reversal_and_simple_lowercase() {
    let set = patterns(&["中文.Example", "+.测试.cn", "İ.test", "ΟΣ.test"]);
    for key in [
        "中文.EXAMPLE",
        "测试.CN",
        "www.测试.cn",
        "i.test",
        "οσ.test",
        "ΟΣ.test",
    ] {
        assert!(set.contains(key), "{key}");
    }
    for key in [
        "日本語.example",
        "i\u{307}.test",
        "ος.test",
        "xn--fiq228c.test",
    ] {
        assert!(!set.contains(key), "{key}");
    }
}

#[test]
fn domain_invalid_patterns_and_limits_are_rejected_as_a_batch() {
    for raw in [
        "", "a..b", "a.", "+", "a.+.b", "a*b.test", "*a.test", " a.test", "a.test ", "a/b.test",
    ] {
        assert!(
            DomainSet::from_patterns(&[raw.into()], &Limits::default()).is_err(),
            "{raw}"
        );
    }
    let limits = Limits {
        rules: 1,
        ..Limits::default()
    };
    assert!(DomainSet::from_patterns(&["a".into(), "b".into()], &limits).is_err());
    let limits = Limits {
        compiled_bytes: 1,
        ..Limits::default()
    };
    assert!(DomainSet::from_patterns(&["a".into()], &limits).is_err());
    let limits = Limits {
        compiled_bytes: 128,
        ..Limits::default()
    };
    assert!(DomainSet::from_patterns(&["a".repeat(1024)], &limits).is_err());
}

#[test]
fn domain_mrs_minimal_and_word_boundaries_roundtrip() {
    let set = parse(&binary(&[2], &[6], b"a")).unwrap();
    assert!(set.contains("A"));
    assert!(!set.contains("b"));
    for count in [31, 32, 63, 64, 65, 127, 128] {
        let raw = (0..count)
            .map(|index| format!("x{index}.test"))
            .collect::<Vec<_>>();
        let set = DomainSet::from_patterns(&raw, &Limits::default()).unwrap();
        let data = set.test_binary();
        let decoded = parse(&data).unwrap();
        assert!(decoded.memory_bytes() <= set.memory_bytes());
        for key in raw {
            assert!(decoded.contains(&key), "{count}/{key}");
        }
        assert!(!decoded.contains("missing.test"));
    }
}

#[test]
fn domain_mrs_preserves_stored_recursive_marker_without_inventing_apex() {
    let source = patterns(&[".example"]);
    let decoded = parse(&source.test_binary()).unwrap();
    assert!(decoded.contains("a.example"));
    assert!(!decoded.contains("example"));
    assert!(patterns(&["+.example"]).contains("example"));
}

#[test]
fn domain_mrs_checks_every_truncation_and_untrusted_lengths_before_copying() {
    let valid = binary(&[2], &[6], b"a");
    for end in 0..valid.len() {
        assert!(parse(&valid[..end]).is_err(), "truncated at {end}");
    }
    for length in [-1_i64, i64::MAX, 0] {
        for offset in [1, 17, 33] {
            let mut invalid = valid.clone();
            invalid[offset..offset + 8].copy_from_slice(&length.to_be_bytes());
            assert!(parse(&invalid).is_err(), "offset={offset}, length={length}");
        }
    }
}

#[test]
fn domain_mrs_rejects_invalid_louds_graph_padding_and_duplicate_labels() {
    for data in [
        binary(&[2], &[7], b"a"),
        binary(&[2], &[2], b"a"),
        binary(&[2], &[0x106], b"a"),
        binary(&[0x102], &[6], b"a"),
        binary(&[6], &[28], b"aa"),
        binary(&[6], &[28], b"ba"),
        binary(&[6], &[25], b"ab"),
        binary(&[0], &[6], b"a"),
        binary(&[2], &[6], b"+"),
    ] {
        assert!(parse(&data).is_err(), "{data:?}");
    }
    let mut invalid = binary(&[2], &[6], b"a");
    invalid[0] = 2;
    assert!(parse(&invalid).is_err());
}
