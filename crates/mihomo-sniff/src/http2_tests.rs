//! Synthetic prior-knowledge HTTP/2 inputs. No HTTP/2 peer or encoder is needed.
use crate::{Inspector, Probe, Sniff, SniffProtocol};

const PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";

fn header(kind: u8, flags: u8, stream: u32, length: usize) -> Vec<u8> {
    let mut bytes = vec![
        (length >> 16) as u8,
        (length >> 8) as u8,
        length as u8,
        kind,
        flags,
    ];
    bytes.extend_from_slice(&stream.to_be_bytes());
    bytes
}

fn frame(kind: u8, flags: u8, stream: u32, payload: &[u8]) -> Vec<u8> {
    let mut bytes = header(kind, flags, stream, payload.len());
    bytes.extend_from_slice(payload);
    bytes
}

fn connection(frames: &[Vec<u8>]) -> Vec<u8> {
    let mut bytes = PREFACE.to_vec();
    bytes.extend(frame(4, 0, 0, &[]));
    for frame in frames {
        bytes.extend(frame);
    }
    bytes
}

fn integer(mut value: usize, bits: u8, prefix: u8) -> Vec<u8> {
    let mask = (1_usize << bits) - 1;
    if value < mask {
        return vec![prefix | value as u8];
    }
    let mut bytes = vec![prefix | mask as u8];
    value -= mask;
    while value >= 128 {
        bytes.push((value as u8 & 127) | 128);
        value >>= 7;
    }
    bytes.push(value as u8);
    bytes
}

fn string(value: &[u8]) -> Vec<u8> {
    let mut bytes = integer(value.len(), 7, 0);
    bytes.extend_from_slice(value);
    bytes
}

fn literal(name: &[u8], value: &[u8]) -> Vec<u8> {
    let mut bytes = vec![0];
    bytes.extend(string(name));
    bytes.extend(string(value));
    bytes
}

fn named(index: usize, value: &[u8]) -> Vec<u8> {
    let mut bytes = integer(index, 4, 0);
    bytes.extend(string(value));
    bytes
}

fn authority(host: &str) -> Vec<u8> {
    named(1, host.as_bytes())
}

fn found(host: &str) -> Probe {
    Probe::Found(Sniff {
        protocol: SniffProtocol::Http,
        host: host.into(),
    })
}

fn inspect(block: &[u8]) -> Probe {
    Inspector::new(true, false).inspect(&connection(&[frame(1, 4, 1, block)]))
}

#[test]
fn h2_preface_and_authority_are_incremental_including_repeated_prefixes() {
    let wire = connection(&[frame(1, 4, 1, &authority("Example.COM.:8080"))]);
    let mut inspector = Inspector::new(true, true);
    for cut in 0..wire.len() {
        assert_eq!(
            inspector.inspect(&wire[..cut]),
            Probe::NeedMore,
            "cut={cut}"
        );
        assert_eq!(
            inspector.inspect(&wire[..cut]),
            Probe::NeedMore,
            "repeat={cut}"
        );
    }
    assert_eq!(inspector.inspect(&wire), found("example.com"));
    assert_eq!(inspector.inspect(&wire), found("example.com"));
    assert_eq!(Inspector::new(false, true).inspect(&wire), Probe::Miss);
    assert_eq!(
        Inspector::new(true, false).inspect(PREFACE),
        Probe::NeedMore
    );
    for cut in 0..PREFACE.len() {
        let mut invalid = PREFACE[..=cut].to_vec();
        invalid[cut] ^= 0x80;
        assert_eq!(Inspector::new(true, false).inspect(&invalid), Probe::Miss);
    }
    // Sharing the leading P with the H2 preface must not break ordinary HTTP/1.
    assert_eq!(
        Inspector::new(true, false).inspect(b"POST / HTTP/1.1\r\nHost: h1.example\r\n\r\n"),
        found("h1.example")
    );
}

#[test]
fn h2_hpack_static_literal_huffman_and_dynamic_names_recover_authority() {
    let mut plain = vec![0x82, 0x86, 0x84]; // :method GET, :scheme http, :path /
    plain.extend(authority("plain.example"));
    assert_eq!(inspect(&plain), found("plain.example"));
    assert_eq!(
        inspect(&literal(b":authority", b"new-name.example")),
        found("new-name.example")
    );

    // RFC 7541 C.4.1: Huffman encoding of "www.example.com".
    let huffman = [
        0x01, 0x8c, 0xf1, 0xe3, 0xc2, 0xe5, 0xf2, 0x3a, 0x6b, 0xa0, 0xab, 0x90, 0xf4, 0xff,
    ];
    assert_eq!(inspect(&huffman), found("www.example.com"));

    // Insert an empty host, then use its dynamic-table name (index 62).
    // The empty first value provides no routing candidate.
    let mut dynamic = vec![0x40];
    dynamic.extend(string(b"host"));
    dynamic.extend(string(b""));
    dynamic.extend(named(62, b"dynamic.example"));
    assert_eq!(inspect(&dynamic), found("dynamic.example"));

    let mut resized = integer(4096, 5, 0x20);
    resized.extend(dynamic);
    assert_eq!(inspect(&resized), found("dynamic.example"));
}

#[test]
fn h2_authority_and_host_selection_uses_available_nonempty_fields() {
    let mut both = literal(b"host", b"fallback.example");
    both.extend(authority("Authority.Example.:443"));
    assert_eq!(inspect(&both), found("authority.example"));
    let mut host_only = authority("");
    host_only.extend(literal(b"host", b"fallback.example"));
    assert_eq!(inspect(&host_only), found("fallback.example"));

    let mut duplicate = authority("first.example");
    duplicate.extend(authority("second.example"));
    assert_eq!(inspect(&duplicate), found("second.example"));
    let mut duplicate_host = literal(b"host", b"first.example");
    duplicate_host.extend(literal(b"host", b"second.example"));
    assert_eq!(inspect(&duplicate_host), found("second.example"));
    let mut cleared = literal(b"host", b"fallback.example");
    cleared.extend(authority("first.example"));
    cleared.extend(authority(""));
    assert_eq!(inspect(&cleared), found("fallback.example"));
    for name in [b":Authority".as_slice(), b"Host"] {
        assert_eq!(inspect(&literal(name, b"uppercase.example")), Probe::Miss);
    }

    // A later authority that has not arrived cannot delay the complete Host.
    let first = literal(b"host", b"fallback.example");
    let mut partial = frame(1, 4, 1, &both);
    partial.truncate(9 + first.len() + 2);
    assert_eq!(
        Inspector::new(true, false).inspect(&connection(&[partial])),
        found("fallback.example")
    );
}

#[test]
fn h2_domain_policy_rejects_invalid_authorities_without_using_host_as_escape() {
    for host in [
        "",
        "127.0.0.1",
        "127.0.0.1:80",
        "[::1]:443",
        "a..example",
        "-a.example",
        "under_score.example",
        "user@example.com",
        "a/example",
        "example.com:wrong",
        "example.com:65536",
        "例.example",
    ] {
        let mut block = authority(host);
        if !host.is_empty() {
            block.extend(literal(b"host", b"fallback.example"));
        }
        assert_eq!(inspect(&block), Probe::Miss, "authority={host:?}");
    }
}

#[test]
fn h2_continuations_preserve_hpack_across_every_split_and_strip_priority_padding() {
    let block = authority("continued.example");
    for split in 0..=block.len() {
        let wire = connection(&[
            frame(1, 0, 1, &block[..split]),
            frame(9, 4, 1, &block[split..]),
        ]);
        assert_eq!(
            Inspector::new(true, false).inspect(&wire),
            found("continued.example"),
            "split={split}"
        );
        let mut inspector = Inspector::new(true, false);
        for cut in 0..=wire.len() {
            let result = inspector.inspect(&wire[..cut]);
            assert!(
                matches!(result, Probe::NeedMore | Probe::Found(_)),
                "split={split} cut={cut} result={result:?}"
            );
        }
        assert_eq!(inspector.inspect(&wire), found("continued.example"));
    }
    let mut payload = vec![3, 0, 0, 0, 0, 16]; // pad length, dependency, weight
    payload.extend(&block);
    payload.extend([0; 3]);
    let wire = connection(&[frame(1, 4 | 8 | 32, 1, &payload)]);
    assert_eq!(
        Inspector::new(true, false).inspect(&wire),
        found("continued.example")
    );
    // PADDED and PRIORITY are undefined for CONTINUATION, so they do not
    // remove any bytes from its HPACK fragment.
    let wire = connection(&[
        frame(1, 0, 1, &block[..2]),
        frame(9, 4 | 8 | 32, 1, &block[2..]),
    ]);
    assert_eq!(
        Inspector::new(true, false).inspect(&wire),
        found("continued.example")
    );
}

#[test]
fn h2_recovers_complete_authority_before_missing_payload_padding_and_bad_hpack_tail() {
    let block = authority("early.example");
    let mut incomplete = header(1, 4, 1, block.len() + 1024);
    incomplete.extend(&block);
    assert_eq!(
        Inspector::new(true, false).inspect(&connection(&[incomplete])),
        found("early.example")
    );
    let mut bad_tail = block.clone();
    bad_tail.extend([0x80, 0xff, 0xff]);
    assert_eq!(inspect(&bad_tail), found("early.example"));
    let mut before_padding = header(1, 4 | 8, 1, 1 + block.len() + 128);
    before_padding.push(128);
    before_padding.extend(&block);
    assert_eq!(
        Inspector::new(true, false).inspect(&connection(&[before_padding])),
        found("early.example")
    );
    let mut absent_before_padding = header(1, 4 | 8, 1, 130);
    absent_before_padding.extend([128, 0x82]);
    assert_eq!(
        Inspector::new(true, false).inspect(&connection(&[absent_before_padding])),
        Probe::Miss
    );
}

#[test]
fn h2_invalid_frame_headers_reject_without_waiting_for_declared_payload() {
    for first in [
        header(0, 0, 1, 1024),
        header(4, 1, 0, 0),
        header(4, 0, 1, 0),
        header(4, 0, 0, 1),
    ] {
        let mut wire = PREFACE.to_vec();
        wire.extend(first);
        assert_eq!(Inspector::new(true, false).inspect(&wire), Probe::Miss);
    }
    for bad in [
        header(1, 0, 1, 16_385),
        header(9, 0, 1, 1024),
        header(1, 0, 0, 1024),
        header(4, 1, 0, 6),
        header(4, 0, 1, 0),
    ] {
        assert_eq!(
            Inspector::new(true, false).inspect(&connection(&[bad])),
            Probe::Miss
        );
    }
    let block = authority("continued.example");
    for bad in [
        header(9, 4, 3, 1024),
        header(4, 0, 0, 0),
        header(0, 0, 1, 1024),
        header(1, 0, 3, 1024),
    ] {
        assert_eq!(
            Inspector::new(true, false).inspect(&connection(&[frame(1, 0, 1, &block[..2]), bad])),
            Probe::Miss
        );
    }
}

#[test]
fn h2_padding_priority_and_incomplete_hpack_distinguish_miss_from_need_more() {
    for payload in [vec![], vec![3], vec![2, 0], vec![0, 0, 0, 0]] {
        let flags = if payload.len() == 4 { 32 } else { 8 };
        assert_eq!(
            Inspector::new(true, false).inspect(&connection(&[frame(1, flags, 1, &payload)])),
            Probe::Miss
        );
    }
    assert_eq!(inspect(&[0x82, 0x86]), Probe::Miss);
    assert_eq!(inspect(&[0x01, 5, b'a']), Probe::Miss);
    let wire = connection(&[frame(1, 0, 1, &[0x01, 5, b'a'])]);
    assert_eq!(Inspector::new(true, false).inspect(&wire), Probe::NeedMore);
    let complete = connection(&[frame(1, 4, 1, &authority("complete.example"))]);
    assert_eq!(
        Inspector::new(true, false).inspect(&complete[..complete.len() - 1]),
        Probe::NeedMore
    );
}

#[test]
fn h2_invalid_indices_huffman_integers_and_table_updates_are_terminal() {
    let mut too_large_table = integer(4097, 5, 0x20);
    too_large_table.extend(authority("blocked.example"));
    let mut late_resize = vec![0x82, 0x20];
    late_resize.extend(authority("blocked.example"));
    let mut cleared = vec![0x40];
    cleared.extend(string(b"x"));
    cleared.extend(string(b"y"));
    cleared.push(0x20);
    cleared.push(0xbe);
    for block in [
        vec![0x80],
        vec![0xbe],
        vec![0xff; 16],
        vec![0x01, 0x81, 0xff],
        vec![0x01, 0x84, 0xff, 0xff, 0xff, 0xfc],
        too_large_table,
        late_resize,
        cleared,
    ] {
        assert_eq!(inspect(&block), Probe::Miss, "block={block:?}");
    }
    // A legal initial resize to zero still permits non-indexed authority.
    let mut zero = vec![0x20];
    zero.extend(authority("zero.example"));
    assert_eq!(inspect(&zero), found("zero.example"));
    let mut evicted = Vec::new();
    for _ in 0..40 {
        evicted.push(0x40); // incremental indexing, new name
        evicted.extend(string(b"x"));
        evicted.extend(string(&[b'y'; 100]));
    }
    // Forty 133-byte entries cannot coexist in the 4096-byte table.
    // Index 101 would address the first insertion if nothing were evicted.
    evicted.extend(integer(101, 7, 0x80));
    assert_eq!(inspect(&evicted), Probe::Miss);
}

#[test]
fn h2_rust_resource_policy_limits_strings_fields_and_total_decoded_bytes() {
    // These are Rust resource-policy boundaries, not Go-equivalence claims.
    let mut at_string_limit = literal(b"x", &vec![b'a'; 8192]);
    at_string_limit.extend(authority("limit.example"));
    assert_eq!(inspect(&at_string_limit), found("limit.example"));
    // One maximal name+value representation crosses the frame boundary.
    // Its incremental buffer may hold both bounded strings, without using
    // the peer's declared length as an allocation request.
    let mut maximal_representation = literal(&vec![b'x'; 8192], &vec![b'a'; 8192]);
    maximal_representation.extend(authority("limit.example"));
    let wire = connection(&[
        frame(1, 0, 1, &maximal_representation[..16_384]),
        frame(9, 4, 1, &maximal_representation[16_384..]),
    ]);
    let split = PREFACE.len() + 9 + 9 + 16_384;
    let mut inspector = Inspector::new(true, false);
    assert_eq!(inspector.inspect(&wire[..split]), Probe::NeedMore);
    assert_eq!(inspector.inspect(&wire), found("limit.example"));
    let mut over_string_limit = vec![0];
    over_string_limit.extend(string(b"x"));
    over_string_limit.extend(integer(8193, 7, 0));
    // Reject from the representation length, without receiving that string.
    assert_eq!(
        Inspector::new(true, false).inspect(&connection(&[frame(1, 0, 1, &over_string_limit)])),
        Probe::Miss
    );
    let mut over_name_limit = vec![0];
    over_name_limit.extend(integer(8193, 7, 0));
    assert_eq!(
        Inspector::new(true, false).inspect(&connection(&[frame(1, 0, 1, &over_name_limit)])),
        Probe::Miss
    );
    for count in [64, 65] {
        let mut block = vec![0x82; count - 1];
        block.extend(authority("limit.example"));
        assert_eq!(
            inspect(&block),
            if count == 64 {
                found("limit.example")
            } else {
                Probe::Miss
            },
            "count={count}"
        );
    }
    let final_authority = authority("limit.example");
    let authority_bytes = b":authority".len() + b"limit.example".len();
    for over in [0, 1] {
        let mut block = Vec::new();
        for _ in 0..3 {
            block.extend(literal(b"x", &vec![b'a'; 8192]));
        }
        let last_value = 32768 + over - 3 * (1 + 8192) - 1 - authority_bytes;
        block.extend(literal(b"x", &vec![b'a'; last_value]));
        block.extend(&final_authority);
        let parts: Vec<_> = block.chunks(12_000).collect();
        let frames: Vec<_> = parts
            .iter()
            .enumerate()
            .map(|(index, part)| {
                frame(
                    if index == 0 { 1 } else { 9 },
                    if index + 1 == parts.len() { 4 } else { 0 },
                    1,
                    part,
                )
            })
            .collect();
        let wire = connection(&frames);
        assert_eq!(
            Inspector::new(true, false).inspect(&wire),
            if over == 0 {
                found("limit.example")
            } else {
                Probe::Miss
            },
            "decoded_over={over}"
        );
    }
}

#[test]
fn h2_wire_limit_counts_skipped_frames_and_keeps_maximum_frame_size() {
    let block = authority("wire.example");
    let mut wire = connection(&[]);
    // Unknown extension frames can precede HEADERS and count against wire cap.
    for _ in 0..3 {
        wire.extend(frame(0xee, 0, 0, &vec![0; 16_384]));
    }
    let final_length = 65_536 - wire.len() - 9;
    let mut last_payload = vec![0; final_length];
    last_payload[..block.len()].copy_from_slice(&block);
    wire.extend(frame(1, 4, 1, &last_payload));
    assert_eq!(wire.len(), 65_536);
    assert_eq!(
        Inspector::new(true, false).inspect(&wire),
        found("wire.example")
    );
    wire.push(0);
    assert_eq!(Inspector::new(true, false).inspect(&wire), Probe::Miss);
    let mut no_host = connection(&[]);
    while no_host.len() + 9 <= 65_536 {
        no_host.extend(frame(0xee, 0, 0, &[]));
    }
    no_host.resize(65_536, 0);
    assert_eq!(Inspector::new(true, false).inspect(&no_host), Probe::Miss);
}
