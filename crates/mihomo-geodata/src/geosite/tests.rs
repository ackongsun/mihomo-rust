use super::*;

fn field(tag: u32, data: &[u8], out: &mut Vec<u8>) {
    prost::encoding::encode_key(tag, WireType::LengthDelimited, out);
    prost::encoding::encode_varint(data.len() as u64, out);
    out.extend_from_slice(data);
}
fn domain(kind: i32, value: &str, attrs: &[(&str, bool)]) -> Vec<u8> {
    Domain {
        kind,
        value: value.into(),
        attributes: attrs
            .iter()
            .map(|(key, value)| Attribute {
                key: (*key).into(),
                value: Some(attribute::Value::Bool(*value)),
            })
            .collect(),
    }
    .encode_to_vec()
}
fn database(categories: &[(&str, Vec<Vec<u8>>)]) -> Vec<u8> {
    let mut out = Vec::new();
    for (name, records) in categories {
        let mut site = Vec::new();
        // Deliberately place the country code after domains.
        for record in records {
            field(2, record, &mut site);
        }
        field(1, name.as_bytes(), &mut site);
        field(1, &site, &mut out);
    }
    out
}
fn catalog(records: Vec<Vec<u8>>, selectors: &[&str]) -> GeoSiteCatalog {
    GeoSiteCatalog::from_bytes(
        &database(&[("TEST", records)]),
        &selectors.iter().map(|s| (*s).into()).collect::<Vec<_>>(),
    )
    .unwrap()
}

#[test]
fn four_types_case_apex_and_labels() {
    let cat = catalog(
        vec![
            domain(0, "Needle", &[]),
            domain(1, r"^re[0-9]+\.test$", &[]),
            domain(2, "Example.COM", &[]),
            domain(3, "EXACT.test", &[]),
        ],
        &["test"],
    );
    for host in [
        "aNeedleb",
        "re12.test",
        "EXAMPLE.com",
        "a.example.com",
        "EXACT.TEST",
    ] {
        assert!(cat.matches("test", host).unwrap(), "{host}");
    }
    for host in [
        "needle",
        "RE12.test",
        "badexample.com",
        "a.exact.test",
        "example.com.",
    ] {
        assert!(!cat.matches("test", host).unwrap(), "{host}");
    }
}
#[test]
fn attributes_are_key_presence_and_empty_parts_are_ignored() {
    let cat = catalog(
        vec![
            domain(3, "one.test", &[("A", false), ("b", true)]),
            domain(3, "two.test", &[("a", true)]),
        ],
        &[" TeSt @ a @B@@ ", "!test@missing"],
    );
    assert!(cat.matches(" TeSt @ a @B@@ ", "ONE.test").unwrap());
    assert!(!cat.matches(" TeSt @ a @B@@ ", "two.test").unwrap());
    assert!(cat.matches("!test@missing", "one.test").unwrap());
    assert!(!cat.matches("!test@missing", "").unwrap());
}
#[test]
fn unicode_domains_and_attributes() {
    let cat = catalog(
        vec![
            domain(2, "例子.测试", &[("Σ", false)]),
            domain(3, "İ.test", &[]),
        ],
        &["test@ς", "test"],
    );
    assert!(cat.matches("test@ς", "子.例子.测试").unwrap());
    assert!(cat.matches("test", "i.TEST").unwrap());
}
#[test]
fn wildcard_and_dot_patterns_follow_domain_set() {
    let cat = catalog(
        vec![
            domain(3, "*.example.test", &[]),
            domain(3, ".suffix.test", &[]),
            domain(3, "+.both.test", &[]),
        ],
        &["test"],
    );
    for host in [
        "a.example.test",
        "a.suffix.test",
        "both.test",
        "a.both.test",
    ] {
        assert!(cat.matches("test", host).unwrap(), "{host}");
    }
    for host in [
        "example.test",
        "a.b.example.test",
        "suffix.test",
        ".example.test",
        ".suffix.test",
    ] {
        assert!(!cat.matches("test", host).unwrap(), "{host}");
    }
}
#[test]
fn empty_category_is_valid_but_missing_is_error() {
    let cat = catalog(vec![], &["test", "!test"]);
    assert!(!cat.matches("test", "x").unwrap());
    assert!(cat.matches("!test", "x").unwrap());
    assert!(cat.matches("other", "x").is_err());
    assert!(GeoSiteCatalog::from_bytes(&[], &["missing".into()]).is_err());
}
#[test]
fn no_selectors_do_not_open_file() {
    assert_eq!(
        GeoSiteCatalog::load("/nonexistent/private-geosite-file", &[])
            .unwrap()
            .memory_bytes(),
        0
    );
    assert!(GeoSiteCatalog::from_bytes(&[0xff], &[]).is_ok());
}
#[test]
fn unknown_fields_and_default_plain() {
    let mut record = Vec::new();
    field(2, b"raw", &mut record);
    field(77, b"ignored", &mut record);
    let mut bytes = database(&[("TEST", vec![record])]);
    field(81, b"ignored", &mut bytes);
    let cat = GeoSiteCatalog::from_bytes(&bytes, &["test".into()]).unwrap();
    assert!(cat.matches("test", "xrawx").unwrap());
}
#[test]
fn malformed_wire_and_unselected_domains() {
    for bytes in [
        vec![0],
        vec![10, 5, 1],
        vec![10, 0x80],
        vec![0xff; 11],
        vec![12],
    ] {
        assert!(GeoSiteCatalog::from_bytes(&bytes, &["test".into()]).is_err());
    }
    let bytes = database(&[("unused", vec![vec![0xff]]), ("TEST", vec![])]);
    assert!(GeoSiteCatalog::from_bytes(&bytes, &["test".into()]).is_ok());
}
#[test]
fn selected_invalid_types_and_patterns_fail() {
    for record in [
        domain(99, "bad", &[]),
        domain(1, "(?=bad)", &[]),
        domain(1, r"(a)\1", &[]),
        domain(1, "(?x)a", &[]),
        domain(1, "[a&&b]", &[]),
        domain(3, "bad..test", &[]),
        domain(2, ".test", &[]),
    ] {
        assert!(
            GeoSiteCatalog::from_bytes(&database(&[("TEST", vec![record])]), &["test".into()])
                .is_err()
        );
    }
}
#[test]
fn regex_ascii_classes_and_word_boundaries() {
    let cat = catalog(vec![domain(1, r"^\w+\d\s$", &[])], &["test"]);
    assert!(cat.matches("test", "abc1 ").unwrap());
    assert!(!cat.matches("test", "é1 ").unwrap());
    assert!(!cat.matches("test", "abc١ ").unwrap());
}
#[test]
fn selectors_and_record_limits() {
    for selector in ["", "!", " @x", "! @x"] {
        assert!(validate_selector(selector).is_err());
    }
    assert!(validate_selector(&"x".repeat(MAX_SELECTOR_BYTES + 1)).is_err());
    assert!(GeoSiteCatalog::from_bytes(&[], &vec!["test".into(); MAX_SELECTORS + 1]).is_err());
    let records = vec![domain(0, "x", &[]); MAX_PLAIN_PER_SELECTOR + 1];
    assert!(GeoSiteCatalog::from_bytes(&database(&[("TEST", records)]), &["test".into()]).is_err());
    let record = domain(3, &"x".repeat(MAX_LABEL_BYTES + 1), &[]);
    assert!(
        GeoSiteCatalog::from_bytes(&database(&[("TEST", vec![record])]), &["test".into()]).is_err()
    );
    let attrs = vec![("x", true); MAX_ATTRIBUTES + 1];
    assert!(GeoSiteCatalog::from_bytes(
        &database(&[("TEST", vec![domain(3, "x", &attrs)])]),
        &["test".into()]
    )
    .is_err());
}
#[test]
fn errors_and_debug_do_not_echo_resource_inputs() {
    let err = GeoSiteCatalog::load("/nonexistent/private-secret", &["test".into()]).unwrap_err();
    assert!(!err.to_string().contains("secret"));
    let cat = catalog(vec![domain(0, "private-secret", &[])], &["test"]);
    assert!(!format!("{cat:?}").contains("secret"));
    assert!(!cat
        .matches("private-secret", "x")
        .unwrap_err()
        .to_string()
        .contains("secret"));
}

#[test]
fn integer_and_unicode_simple_fold_attributes() {
    let integer = Domain {
        kind: 3,
        value: "integer.test".into(),
        attributes: vec![Attribute {
            key: "number".into(),
            value: Some(attribute::Value::Int(0)),
        }],
    }
    .encode_to_vec();
    let cat = catalog(
        vec![
            integer,
            domain(3, "micro.test", &[("µ", false)]),
            domain(3, "iota.test", &[("\u{0345}", false)]),
            domain(3, "dotted.test", &[("İ", true)]),
        ],
        &["test@number", "test@Μ", "test@Ι", "test@i"],
    );
    assert!(cat.matches("test@number", "integer.test").unwrap());
    assert!(cat.matches("test@Μ", "micro.test").unwrap());
    assert!(cat.matches("test@Ι", "iota.test").unwrap());
    assert!(!cat.matches("test@i", "dotted.test").unwrap());
}
#[test]
fn regex_unicode_dot_ascii_boundaries_and_vertical_tab() {
    let cat = catalog(vec![domain(1, r"^.$", &[])], &["test"]);
    assert!(cat.matches("test", "雪").unwrap());
    assert!(!cat.matches("test", "\n").unwrap());
    let cat = catalog(vec![domain(1, r"^\s$", &[])], &["test"]);
    for host in [" ", "\t", "\r", "\n", "\u{000c}"] {
        assert!(cat.matches("test", host).unwrap());
    }
    for host in ["\u{000b}", "\u{00a0}"] {
        assert!(!cat.matches("test", host).unwrap());
    }
    let cat = catalog(vec![domain(1, r"\bé\b", &[])], &["test"]);
    assert!(cat.matches("test", "aéa").unwrap());
    assert!(!cat.matches("test", "é").unwrap());
    let cat = catalog(vec![domain(1, r"^[\w\D]+$", &[])], &["test"]);
    assert!(cat.matches("test", "é").unwrap());
}
#[test]
fn rejects_rust_extensions_and_go_invalid_repetition() {
    for pattern in [
        r"\u0061",
        r"\p{Script_Extensions=Latin}",
        r"\p{Letter}",
        r"\b{start}",
        "(?u)a",
        "(?R)a",
        "[a--b]",
        "[a~~b]",
        "[a[b]]",
        "a{1001}",
        "(a{100}){100}",
    ] {
        assert!(regexp::compile(pattern).is_err(), "{pattern}");
    }
    for pattern in [
        r"^a{2,4}$",
        r"(?im:^é.$)",
        r"(?:a|b)+?",
        r"(?P<name>[a-z]+)",
        r"\x{96ea}",
    ] {
        assert!(regexp::compile(pattern).is_ok(), "{pattern}");
    }
}
#[test]
fn unknown_wire_types_groups_and_truncation() {
    let mut bytes = database(&[("TEST", vec![])]);
    for (tag, wire, body) in [
        (7, WireType::Varint, vec![1]),
        (8, WireType::SixtyFourBit, vec![0; 8]),
        (9, WireType::ThirtyTwoBit, vec![0; 4]),
    ] {
        prost::encoding::encode_key(tag, wire, &mut bytes);
        bytes.extend(body);
    }
    prost::encoding::encode_key(10, WireType::StartGroup, &mut bytes);
    field(11, b"ignored", &mut bytes);
    prost::encoding::encode_key(10, WireType::EndGroup, &mut bytes);
    assert!(GeoSiteCatalog::from_bytes(&bytes, &["test".into()]).is_ok());
    bytes.pop();
    assert!(GeoSiteCatalog::from_bytes(&bytes, &["test".into()]).is_err());
    for bytes in [
        vec![10, 255, 255, 255, 255, 255, 255, 255, 255, 255, 2],
        vec![10, 2, 10, 128],
    ] {
        assert!(GeoSiteCatalog::from_bytes(&bytes, &["test".into()]).is_err());
    }
}
#[test]
fn record_pattern_and_regex_count_budgets() {
    let oversized_wire = vec![0; MAX_DOMAIN_BYTES + 1];
    assert!(GeoSiteCatalog::from_bytes(
        &database(&[("TEST", vec![oversized_wire])]),
        &["test".into()]
    )
    .is_err());
    let oversized_pattern = domain(1, &"a".repeat(MAX_PATTERN_BYTES + 1), &[]);
    assert!(GeoSiteCatalog::from_bytes(
        &database(&[("TEST", vec![oversized_pattern])]),
        &["test".into()]
    )
    .is_err());
    let records = vec![domain(1, "[a-z]", &[]); MAX_REGEXES + 1];
    assert!(GeoSiteCatalog::from_bytes(&database(&[("TEST", records)]), &["test".into()]).is_err());
    // Inspect independent counters at their exact bounds without constructing
    // hundreds of thousands of irrelevant records in the test fixture.
    let mut budget = Budget {
        memory: MAX_RETAINED_BYTES,
        ..Budget::default()
    };
    assert!(budget.retain(1, 0).is_err());
    let mut budget = Budget {
        strings: MAX_STRING_BYTES,
        ..Budget::default()
    };
    assert!(budget.retain(0, 1).is_err());
    let mut budget = Budget {
        records: MAX_RECORDS,
        ..Budget::default()
    };
    assert!(Matcher::default()
        .add(
            &Domain {
                kind: 0,
                value: "x".into(),
                attributes: vec![]
            },
            &mut budget
        )
        .is_err());
}
#[test]
fn raw_selector_keys_and_memory_accounting() {
    let cat = catalog(
        vec![domain(3, "x.test", &[]), domain(1, "x|y", &[])],
        &["TEST", "!test"],
    );
    assert!(cat.matches("test", "").is_err());
    assert!(!cat.matches("TEST", "").unwrap());
    assert!(cat.memory_bytes() >= REGEX_RETAINED_BYTES * 2);
    assert!(cat.memory_bytes() <= MAX_RETAINED_BYTES);
    let before = cat.memory_bytes();
    for host in ["x.test", "miss", "yxxy", "雪雪雪"] {
        let _ = cat.matches("TEST", host).unwrap();
    }
    assert_eq!(cat.memory_bytes(), before);
}

#[test]
fn unicode_category_equal_fold_keeps_first_matching_entry() {
    for (first, second, selector) in [("Σ", "ς", "ς"), ("µ", "μ", "Μ")] {
        let bytes = database(&[
            (first, vec![domain(3, "first.test", &[])]),
            (second, vec![domain(3, "second.test", &[])]),
        ]);
        let cat = GeoSiteCatalog::from_bytes(&bytes, &[selector.into()]).unwrap();
        assert!(cat.matches(selector, "first.test").unwrap(), "{selector}");
        assert!(!cat.matches(selector, "second.test").unwrap(), "{selector}");
    }
}

#[test]
fn unicode_domain_comparison_uses_simple_lower_and_label_boundaries() {
    let cat = catalog(
        vec![
            domain(3, "İ.FULL", &[]),
            domain(3, "Σ.full", &[]),
            domain(3, "é.full", &[]),
            domain(2, "µ.suffix", &[]),
            domain(3, "*.İ.WILD", &[]),
        ],
        &["test"],
    );
    for host in ["i.full", "Σ.FULL", "É.full", "x.µ.SUFFIX", "a.i.WILD"] {
        assert!(cat.matches("test", host).unwrap(), "{host}");
    }
    // DomainSet lowercasing does not equate all Unicode simple-fold cycles;
    // category/attribute EqualFold has a different contract.
    for host in ["ς.full", "μ.suffix", "xμ.suffix", "µ.suffix.", "a.b.i.wild"] {
        assert!(!cat.matches("test", host).unwrap(), "{host}");
    }
}

#[test]
fn suffix_and_wildcard_require_input_before_the_terminal_marker() {
    for (kind, value, apex) in [
        (2, "domain.test", true),
        (3, ".domain.test", false),
        (3, "+.domain.test", true),
    ] {
        let cat = catalog(vec![domain(kind, value, &[])], &["test"]);
        assert_eq!(cat.matches("test", "domain.test").unwrap(), apex);
        for host in [
            "a.domain.test",
            "..domain.test",
            "a..domain.test",
            ".a.domain.test",
        ] {
            assert!(cat.matches("test", host).unwrap(), "{kind} {value} {host}");
        }
        for host in [
            ".domain.test",
            "domain.test.",
            "a.domain.test.",
            "baddomain.test",
        ] {
            assert!(!cat.matches("test", host).unwrap(), "{kind} {value} {host}");
        }
    }
    let cat = catalog(vec![domain(3, "*.domain.test", &[])], &["test"]);
    assert!(cat.matches("test", "a.domain.test").unwrap());
    for host in [
        ".domain.test",
        "..domain.test",
        "a..domain.test",
        "a.domain.test.",
    ] {
        assert!(!cat.matches("test", host).unwrap(), "{host}");
    }
    // DomainSet may consume an empty interior wildcard label once a further
    // label exists to the left; it does not validate lookup host labels.
    let cat = catalog(vec![domain(3, "left.*.domain.test", &[])], &["test"]);
    assert!(cat.matches("test", "left..domain.test").unwrap());
}
