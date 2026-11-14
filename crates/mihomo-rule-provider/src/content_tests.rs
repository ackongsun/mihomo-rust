use std::net::{IpAddr, Ipv6Addr};

use mihomo_common::{Destination, FlowMetadata, Network};

use crate::ip::IpSet;
use crate::text::{compile_classical, parse_payload};
use crate::{compile, compile_inline, Behavior, BinaryReader, Error, Format, Limits};

fn patterns(values: &[&str]) -> Vec<String> {
    values.iter().map(|value| (*value).to_string()).collect()
}

fn ip_body(ranges: &[(&str, &str)]) -> Vec<u8> {
    let mut body = vec![1];
    body.extend_from_slice(&(ranges.len() as i64).to_be_bytes());
    for (start, end) in ranges {
        for endpoint in [start, end] {
            let endpoint: IpAddr = endpoint.parse().unwrap();
            let octets = match endpoint {
                IpAddr::V4(ip) => ip.to_ipv6_mapped().octets(),
                IpAddr::V6(ip) => ip.octets(),
            };
            body.extend_from_slice(&octets);
        }
    }
    body
}

fn read_ip(body: &[u8], limits: &Limits) -> crate::Result<IpSet> {
    IpSet::from_mrs(&mut BinaryReader::new(body), limits)
}

fn valid_inline_cases() -> [(Behavior, Vec<String>); 3] {
    [
        (Behavior::Domain, patterns(&["例.test", "b.test"])),
        (
            Behavior::IpCidr,
            patterns(&["192.0.2.0/24", "2001:db8::/126"]),
        ),
        (
            Behavior::Classical,
            patterns(&["DOMAIN,例.test", "NETWORK,udp"]),
        ),
    ]
}

#[test]
fn public_inline_compilation_enforces_the_same_entry_byte_limit_for_every_behavior() {
    let oversized = vec!["a".repeat(4097)];
    for behavior in [Behavior::Domain, Behavior::IpCidr, Behavior::Classical] {
        assert!(
            matches!(
                compile_inline(behavior, &oversized, &Limits::default()),
                Err(Error::Limit(_))
            ),
            "{behavior:?}"
        );
    }
    // The limit is bytes, including UTF-8, and precedes behavior parsing.
    let oversized_unicode = vec!["例".repeat(1366)];
    for behavior in [Behavior::Domain, Behavior::IpCidr, Behavior::Classical] {
        assert!(
            matches!(
                compile_inline(behavior, &oversized_unicode, &Limits::default()),
                Err(Error::Limit(_))
            ),
            "{behavior:?}"
        );
    }
    assert!(compile_inline(Behavior::Domain, &["a".repeat(4096)], &Limits::default()).is_ok());
    let classical = format!("DOMAIN,{}", "a".repeat(4096 - "DOMAIN,".len()));
    assert!(compile_inline(Behavior::Classical, &[classical], &Limits::default()).is_ok());
    assert!(matches!(
        compile_inline(Behavior::IpCidr, &["a".repeat(4096)], &Limits::default()),
        Err(Error::Invalid(_))
    ));
}

#[test]
fn public_inline_source_and_decoded_totals_have_independent_inclusive_byte_limits() {
    for (behavior, payload) in valid_inline_cases() {
        let bytes = payload.iter().map(String::len).sum::<usize>();
        let source_too_small = Limits {
            source_bytes: bytes - 1,
            ..Limits::default()
        };
        assert!(
            matches!(
                compile_inline(behavior, &payload, &source_too_small),
                Err(Error::Limit(_))
            ),
            "{behavior:?}"
        );
        let source_exact = Limits {
            source_bytes: bytes,
            ..Limits::default()
        };
        assert!(
            compile_inline(behavior, &payload, &source_exact).is_ok(),
            "{behavior:?}"
        );
        let decoded_too_small = Limits {
            decoded_bytes: bytes - 1,
            ..Limits::default()
        };
        assert!(
            matches!(
                compile_inline(behavior, &payload, &decoded_too_small),
                Err(Error::Limit(_))
            ),
            "{behavior:?}"
        );
        let decoded_exact = Limits {
            decoded_bytes: bytes,
            ..Limits::default()
        };
        assert!(
            compile_inline(behavior, &payload, &decoded_exact).is_ok(),
            "{behavior:?}"
        );
    }
}

#[test]
fn public_inline_entry_count_and_compiled_storage_limits_apply_to_every_behavior() {
    for (behavior, payload) in valid_inline_cases() {
        let count_too_small = Limits {
            rules: 1,
            ..Limits::default()
        };
        assert!(
            matches!(
                compile_inline(behavior, &payload, &count_too_small),
                Err(Error::Limit(_))
            ),
            "{behavior:?}"
        );
        let count_exact = Limits {
            rules: 2,
            ..Limits::default()
        };
        assert_eq!(
            compile_inline(behavior, &payload, &count_exact)
                .unwrap()
                .rule_count(),
            2
        );
        let storage_too_small = Limits {
            compiled_bytes: 1,
            ..Limits::default()
        };
        assert!(
            matches!(
                compile_inline(behavior, &payload, &storage_too_small),
                Err(Error::Limit(_))
            ),
            "{behavior:?}"
        );
    }
}

#[test]
fn public_inline_empty_payload_is_valid_only_with_valid_decoder_limits() {
    let defaults = Limits::default();
    let invalid_limits = [
        Limits {
            source_bytes: 0,
            ..defaults
        },
        Limits {
            source_bytes: defaults.source_bytes + 1,
            ..defaults
        },
        Limits {
            decoded_bytes: 0,
            ..defaults
        },
        Limits {
            decoded_bytes: defaults.decoded_bytes + 1,
            ..defaults
        },
        Limits {
            compiled_bytes: 0,
            ..defaults
        },
        Limits {
            compiled_bytes: defaults.compiled_bytes + 1,
            ..defaults
        },
        Limits {
            rules: 0,
            ..defaults
        },
        Limits {
            rules: defaults.rules + 1,
            ..defaults
        },
        Limits {
            window_log: 9,
            ..defaults
        },
        Limits {
            window_log: defaults.window_log + 1,
            ..defaults
        },
    ];
    for behavior in [Behavior::Domain, Behavior::IpCidr, Behavior::Classical] {
        let empty = compile_inline(behavior, &[], &defaults).unwrap();
        assert_eq!(empty.rule_count(), 0);
        assert!(!empty.needs_process());
        assert!(!empty.needs_geoip());
        for limits in invalid_limits {
            assert!(
                matches!(compile_inline(behavior, &[], &limits), Err(Error::Limit(_))),
                "{behavior:?} {limits:?}"
            );
        }
    }
}

#[test]
fn public_inline_malformed_entries_and_classical_errors_are_not_silently_skipped() {
    for behavior in [Behavior::Domain, Behavior::IpCidr, Behavior::Classical] {
        for value in ["", " "] {
            assert!(
                matches!(
                    compile_inline(behavior, &patterns(&[value]), &Limits::default()),
                    Err(Error::Invalid(_))
                ),
                "{behavior:?} {value:?}"
            );
        }
    }
    for behavior in [Behavior::Domain, Behavior::IpCidr] {
        let error = compile_inline(
            behavior,
            &patterns(&["private-sentinel/invalid"]),
            &Limits::default(),
        )
        .unwrap_err();
        assert!(!format!("{error:?}").contains("private-sentinel"));
    }
    assert!(matches!(
        compile_inline(
            Behavior::Classical,
            &patterns(&["DOMAIN,valid.test", "GEOSITE,unsupported"]),
            &Limits::default()
        ),
        Err(Error::Unsupported(_))
    ));
}

#[test]
fn text_and_yaml_payloads_decode_comments_quotes_rules_alias_and_precedence() {
    let limits = Limits::default();
    assert_eq!(
        parse_payload(
            Format::Text,
            b" # comment\r\n// premium\n a.test \n\n+.b.test",
            &limits
        )
        .unwrap(),
        patterns(&["a.test", "+.b.test"])
    );
    assert_eq!(
        parse_payload(
            Format::Yaml,
            b"payload:\n - 'a.test'\n - \"+.b.test\"\n",
            &limits
        )
        .unwrap(),
        patterns(&["a.test", "+.b.test"])
    );
    assert_eq!(
        parse_payload(
            Format::Yaml,
            b"rules: [DOMAIN,a.test]\npayload: ['preferred.test']\n",
            &limits
        )
        .unwrap(),
        patterns(&["preferred.test"])
    );
    assert_eq!(
        parse_payload(
            Format::Yaml,
            b"rules: ['DOMAIN,a.test', 'DST-PORT,443']\n",
            &limits
        )
        .unwrap(),
        patterns(&["DOMAIN,a.test", "DST-PORT,443"])
    );
    assert!(parse_payload(Format::Text, b"# empty\n", &limits)
        .unwrap()
        .is_empty());
    assert!(parse_payload(Format::Yaml, b"payload: []\n", &limits)
        .unwrap()
        .is_empty());
}

#[test]
fn malformed_payloads_fail_without_echoing_input_and_expansion_is_bounded() {
    let limits = Limits::default();
    for input in [
        &b"payload: [unterminated"[..],
        b"payload: not-a-sequence",
        b"payload: [17]",
        b"payload: [true]",
        b"payload: [null]",
        b"unrelated: []",
        b"payload: []\npayload: []",
        b"- a.test",
        b"payload: [\"private-sentinel\", {}]",
        b"payload: []\nother: &recursive [*recursive]",
        b"payload: []\n---\npayload: []",
    ] {
        let error = parse_payload(Format::Yaml, input, &limits).unwrap_err();
        assert!(!format!("{error:?}").contains("private-sentinel"));
    }
    assert!(parse_payload(Format::Text, b"\xff", &limits).is_err());
    assert!(parse_payload(Format::Mrs, b"", &limits).is_err());
    let small = Limits {
        source_bytes: 3,
        ..Limits::default()
    };
    assert!(matches!(
        parse_payload(Format::Text, b"four", &small),
        Err(Error::Limit(_))
    ));
    let small = Limits {
        rules: 2,
        ..Limits::default()
    };
    assert!(matches!(
        parse_payload(
            Format::Yaml,
            b"payload: [&entry a.test, *entry, *entry]\n",
            &small
        ),
        Err(Error::Limit(_))
    ));
    assert!(matches!(
        parse_payload(Format::Text, b"a\nb\nc", &small),
        Err(Error::Limit(_))
    ));
    let small = Limits {
        decoded_bytes: 8,
        ..Limits::default()
    };
    assert!(matches!(
        parse_payload(Format::Yaml, b"payload: [&entry abcdef, *entry]\n", &small),
        Err(Error::Limit(_))
    ));
    let small = Limits {
        compiled_bytes: 1,
        ..Limits::default()
    };
    assert!(matches!(
        parse_payload(Format::Text, b"a", &small),
        Err(Error::Limit(_))
    ));
    let large = format!("payload: ['{}']", "a".repeat(4097));
    assert!(matches!(
        parse_payload(Format::Yaml, large.as_bytes(), &limits),
        Err(Error::Limit(_))
    ));
}

#[test]
fn ip_patterns_merge_ranges_mask_host_bits_and_keep_address_families() {
    let limits = Limits::default();
    let set = IpSet::from_patterns(
        &patterns(&[
            "192.0.2.129/25",
            "192.0.2.0/25",
            "192.0.2.0/24",
            "2001:db8::7/126",
        ]),
        &limits,
    )
    .unwrap();
    for address in ["192.0.2.0", "192.0.2.255", "2001:db8::4", "2001:db8::7"] {
        assert!(set.contains(address.parse().unwrap()), "{address}");
    }
    for address in [
        "192.0.1.255",
        "192.0.3.0",
        "2001:db8::3",
        "2001:db8::8",
        "::ffff:192.0.2.1",
    ] {
        assert!(!set.contains(address.parse().unwrap()), "{address}");
    }
    let all = IpSet::from_patterns(&patterns(&["0.0.0.0/0", "::/0"]), &limits).unwrap();
    assert!(all.contains("255.255.255.255".parse().unwrap()));
    assert!(all.contains(IpAddr::V6(Ipv6Addr::from(u128::MAX))));
    let mapped = IpSet::from_patterns(&patterns(&["::ffff:192.0.2.0/120"]), &limits).unwrap();
    assert!(!mapped.contains("192.0.2.1".parse().unwrap()));
    assert!(mapped.contains("::ffff:192.0.2.1".parse().unwrap()));
    assert!(set.memory_bytes() <= limits.compiled_bytes);
    assert!(IpSet::from_patterns(&[], &limits).unwrap().memory_bytes() <= limits.compiled_bytes);
}

#[test]
fn ip_pattern_and_compiled_budgets_reject_invalid_inputs() {
    for value in [
        "",
        "192.0.2.1",
        "192.0.2.0/33",
        "::/129",
        "example.test/24",
        " 192.0.2.0/24",
        "192.0.2.0/24 ",
    ] {
        assert!(
            IpSet::from_patterns(&patterns(&[value]), &Limits::default()).is_err(),
            "{value:?}"
        );
    }
    let limits = Limits {
        rules: 1,
        ..Limits::default()
    };
    assert!(matches!(
        IpSet::from_patterns(&patterns(&["192.0.2.0/24", "::/0"]), &limits),
        Err(Error::Limit(_))
    ));
    let limits = Limits {
        compiled_bytes: 1,
        ..Limits::default()
    };
    assert!(matches!(
        IpSet::from_patterns(&patterns(&["::/0"]), &limits),
        Err(Error::Limit(_))
    ));
}

#[test]
fn mrs_ip_ranges_unmap_endpoints_and_match_inclusive_bounds() {
    let body = ip_body(&[("192.0.2.1", "192.0.2.3"), ("2001:db8::1", "2001:db8::3")]);
    let set = read_ip(&body, &Limits::default()).unwrap();
    for address in ["192.0.2.1", "192.0.2.3", "2001:db8::1", "2001:db8::3"] {
        assert!(set.contains(address.parse().unwrap()));
    }
    for address in ["192.0.2.0", "192.0.2.4", "2001:db8::", "2001:db8::4"] {
        assert!(!set.contains(address.parse().unwrap()));
    }
    assert!(!set.contains("::ffff:192.0.2.1".parse().unwrap()));
}

#[test]
fn pinned_go_ip_mrs_fixture_matches_merged_ranges_and_original_count() {
    let hex = include_str!("../fixtures/ipcidr.mrs.hex").trim();
    assert_eq!(hex.len() % 2, 0);
    let encoded = hex
        .as_bytes()
        .as_chunks::<2>()
        .0
        .iter()
        .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
        .collect::<Vec<_>>();
    let data = compile(Behavior::IpCidr, Format::Mrs, &encoded, &Limits::default()).unwrap();
    assert_eq!(data.rule_count(), 5);
    for address in [
        "10.0.0.0",
        "10.0.1.255",
        "127.0.0.0",
        "127.255.255.255",
        "192.0.2.0",
        "192.0.2.255",
        "2001:db8::",
        "2001:db8::3",
    ] {
        let flow = FlowMetadata::new(Network::Udp, Destination::Ip(address.parse().unwrap()), 53);
        assert!(data.matches(&flow, None), "{address}");
    }
    for address in [
        "10.0.2.0",
        "126.255.255.255",
        "128.0.0.0",
        "192.0.1.255",
        "192.0.3.0",
        "2001:db8::4",
    ] {
        let flow = FlowMetadata::new(Network::Tcp, Destination::Ip(address.parse().unwrap()), 443);
        assert!(!data.matches(&flow, None), "{address}");
    }
    let domain = FlowMetadata::new(Network::Tcp, Destination::Domain("a.test".into()), 443);
    assert!(data.matches(&domain, Some("192.0.2.1".parse().unwrap())));
    assert!(!data.matches(&domain, None));
}

#[test]
fn mrs_ip_rejects_invalid_versions_counts_ranges_order_and_truncation() {
    let limits = Limits::default();
    let valid = ip_body(&[("192.0.2.1", "192.0.2.3")]);
    for length in 0..valid.len() {
        assert!(
            read_ip(&valid[..length], &limits).is_err(),
            "length={length}"
        );
    }
    let mut invalid = valid.clone();
    invalid[0] = 2;
    assert!(read_ip(&invalid, &limits).is_err());
    for count in [-1_i64, 0, i64::MAX] {
        let mut body = vec![1];
        body.extend_from_slice(&count.to_be_bytes());
        assert!(read_ip(&body, &limits).is_err());
    }
    for ranges in [
        vec![("192.0.2.3", "192.0.2.1")],
        vec![("192.0.2.1", "2001:db8::1")],
        vec![("192.0.2.3", "192.0.2.4"), ("192.0.2.1", "192.0.2.2")],
        vec![("192.0.2.1", "192.0.2.3"), ("192.0.2.3", "192.0.2.4")],
        vec![("2001:db8::1", "2001:db8::2"), ("192.0.2.1", "192.0.2.2")],
    ] {
        assert!(read_ip(&ip_body(&ranges), &limits).is_err());
    }
    let small = Limits {
        rules: 0,
        ..Limits::default()
    };
    assert!(matches!(read_ip(&valid, &small), Err(Error::Limit(_))));
    let small = Limits {
        compiled_bytes: 1,
        ..Limits::default()
    };
    assert!(matches!(read_ip(&valid, &small), Err(Error::Limit(_))));
}

#[test]
fn classical_rules_have_outer_target_only_preserve_order_and_modifiers() {
    let rules = compile_classical(
        &patterns(&[
            "DOMAIN,a.test",
            "IP-CIDR,192.0.2.0/24,no-resolve",
            "NETWORK,udp",
            "SRC-PORT,12345",
            "DST-PORT,443/8443",
            "IN-PORT,7890",
        ]),
        &Limits::default(),
    )
    .unwrap();
    assert_eq!(rules.len(), 6);
    let mut flow = FlowMetadata::new(Network::Tcp, Destination::Domain("a.test".into()), 443);
    assert!(rules[0].matches(&flow, None));
    assert!(!rules[1].needs_resolution());
    assert!(!rules[2].matches(&flow, None));
    flow.network = Network::Udp;
    flow.source_port = Some(12345);
    flow.inbound_port = Some(7890);
    assert!(rules[2..].iter().all(|rule| rule.matches(&flow, None)));
    assert!(rules.iter().all(|rule| rule.target() == "RULE-PROVIDER"));
    assert!(compile_classical(&[], &Limits::default())
        .unwrap()
        .is_empty());
}

#[test]
fn classical_rejects_unsupported_invalid_targets_and_budget_overflow() {
    for value in [
        "MATCH",
        "MATCH,DIRECT",
        "RULE-SET,nested",
        "SUB-RULE,nested",
        "GEOSITE,cn",
        "DOMAIN-REGEX,.*",
    ] {
        assert!(
            matches!(
                compile_classical(&patterns(&[value]), &Limits::default()),
                Err(Error::Unsupported(_))
            ),
            "{value}"
        );
    }
    for value in [
        "",
        "DOMAIN",
        "DOMAIN,",
        "DOMAIN,a.test,DIRECT",
        "NETWORK,udp,no-resolve",
        "DST-PORT,-1",
        "IP-CIDR,192.0.2.0/24,extra",
    ] {
        assert!(
            compile_classical(&patterns(&[value]), &Limits::default()).is_err(),
            "{value}"
        );
    }
    let limits = Limits {
        rules: 0,
        ..Limits::default()
    };
    assert!(matches!(
        compile_classical(&patterns(&["NETWORK,tcp"]), &limits),
        Err(Error::Limit(_))
    ));
    let limits = Limits {
        compiled_bytes: 1,
        ..Limits::default()
    };
    assert!(matches!(
        compile_classical(&patterns(&["DOMAIN,a.test"]), &limits),
        Err(Error::Limit(_))
    ));
}
#[test]
fn classical_geosite_requires_resource_aware_updates_before_it_can_be_accepted() {
    let error = crate::compile_inline(
        crate::Behavior::Classical,
        &["GEOSITE,test".to_string()],
        &crate::Limits::default(),
    )
    .unwrap_err();
    assert!(matches!(error, crate::Error::Unsupported(_)));
}

#[test]
fn classical_ip_suffixes_share_the_existing_parser_and_resolution_flags() {
    for (source, needs_resolution) in [
        ("IP-SUFFIX,203.0.112.7/9", true),
        ("IP-SUFFIX,203.0.112.7/9,no-resolve", false),
        ("IP-SUFFIX,203.0.112.7/9,src", false),
        ("SRC-IP-SUFFIX,203.0.112.7/9", false),
    ] {
        let compiled = compile_inline(
            Behavior::Classical,
            &patterns(&[source]),
            &Limits::default(),
        )
        .unwrap();
        assert_eq!(compiled.needs_resolution(), needs_resolution, "{source}");
        assert!(!compiled.needs_geoip());
        assert!(!compiled.needs_process());
        let flow = FlowMetadata::new(
            Network::Tcp,
            Destination::Ip("192.0.2.7".parse().unwrap()),
            443,
        )
        .with_source_addr("192.0.2.7:12345".parse().unwrap());
        assert!(compiled.matches(&flow, None), "{source}");
    }
}

#[test]
fn classical_ip_suffix_payload_storage_is_charged_before_publication() {
    let payload = patterns(&["IP-SUFFIX,2001:0DB8:0:0:0:0:0:ABCD/65"]);
    let compiled = compile_inline(Behavior::Classical, &payload, &Limits::default()).unwrap();
    let rules = compiled.classical_rules().unwrap();
    let mihomo_rules::Rule::IpSuffix {
        payload: text,
        target,
        ..
    } = &rules[0]
    else {
        panic!("expected suffix rule")
    };
    assert_eq!(
        compiled.memory_bytes(),
        std::mem::size_of::<mihomo_rules::Rule>() + text.capacity() + target.capacity()
    );
    let exact = Limits {
        compiled_bytes: compiled.memory_bytes(),
        ..Limits::default()
    };
    assert!(compile_inline(Behavior::Classical, &payload, &exact).is_ok());
    let insufficient = Limits {
        compiled_bytes: exact.compiled_bytes - 1,
        ..exact
    };
    assert!(matches!(
        compile_inline(Behavior::Classical, &payload, &insufficient),
        Err(Error::Limit(_))
    ));
    for invalid in [
        "IP-SUFFIX,192.0.2.7/33",
        "SRC-IP-SUFFIX,::/129",
        "IP-SUFFIX,192.0.2.7/9,unknown",
    ] {
        assert!(matches!(
            compile_inline(
                Behavior::Classical,
                &patterns(&[invalid]),
                &Limits::default()
            ),
            Err(Error::Invalid(_))
        ));
    }
}
