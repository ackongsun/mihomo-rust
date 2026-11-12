use crate::{compile, Behavior, Format, Limits};
use mihomo_common::{Destination, FlowMetadata, Network};

fn fixture_hex(text: &str) -> Vec<u8> {
    let hex = text.trim();
    assert_eq!(hex.len() % 2, 0);
    (0..hex.len())
        .step_by(2)
        .map(|offset| u8::from_str_radix(&hex[offset..offset + 2], 16).unwrap())
        .collect()
}

#[test]
fn mrs_reads_the_pinned_go_domain_converter_fixture_without_losing_apex_semantics() {
    let data = fixture_hex(include_str!("../fixtures/domain.mrs.hex"));
    let set = compile(Behavior::Domain, Format::Mrs, &data, &Limits::default()).unwrap();
    let text = compile(
        Behavior::Domain,
        Format::Text,
        include_bytes!("../fixtures/domain.txt"),
        &Limits::default(),
    )
    .unwrap();
    assert_eq!(set.rule_count(), 8);
    for (name, expected) in [
        ("example.test", true),
        ("EXAMPLE.TEST", true),
        ("a.example.test", false),
        ("include.test", true),
        ("a.include.test", true),
        ("a.b.include.test", true),
        ("only.test", false),
        ("a.only.test", true),
        ("a.b.only.test", true),
        ("wild.test", false),
        ("a.wild.test", true),
        ("a.b.wild.test", false),
        ("a.x.multi.test", true),
        ("a..multi.test", true),
        ("a.x.y.multi.test", false),
        ("BÜCHER.TEST", true),
        ("例子.测试", true),
        ("a.例子.测试", false),
    ] {
        let flow = FlowMetadata::new(Network::Tcp, Destination::Domain(name.into()), 443);
        assert_eq!(set.matches(&flow, None), expected, "MRS/{name}");
        assert_eq!(text.matches(&flow, None), expected, "text/{name}");
    }
}

#[test]
fn mrs_reads_the_pinned_go_ip_converter_fixture_with_merged_and_unmapped_ranges() {
    let data = fixture_hex(include_str!("../fixtures/ipcidr.mrs.hex"));
    let set = compile(Behavior::IpCidr, Format::Mrs, &data, &Limits::default()).unwrap();
    assert_eq!(set.rule_count(), 5);
    for (address, expected) in [
        ("127.0.0.0", true),
        ("127.255.255.255", true),
        ("128.0.0.0", false),
        ("10.0.0.0", true),
        ("10.0.1.255", true),
        ("10.0.2.0", false),
        ("2001:db8::", true),
        ("2001:db8::3", true),
        ("2001:db8::4", false),
        ("192.0.2.0", true),
        ("192.0.2.255", true),
        ("192.0.3.0", false),
    ] {
        let flow = FlowMetadata::new(Network::Tcp, Destination::Ip(address.parse().unwrap()), 443);
        assert_eq!(set.matches(&flow, None), expected, "{address}");
    }
}

// A real RFC 8878 frame containing one final raw block. Keeping the fixture
// encoder here exercises the production decoder without another codec crate.
fn raw_frame(payload: &[u8]) -> Vec<u8> {
    assert!(payload.len() < 256);
    let mut frame = vec![0x28, 0xb5, 0x2f, 0xfd, 0x20, payload.len() as u8];
    let block = ((payload.len() as u32) << 3) | 1;
    frame.extend_from_slice(&block.to_le_bytes()[..3]);
    frame.extend_from_slice(payload);
    frame
}

fn domain_payload() -> Vec<u8> {
    let mut payload = b"MRS\x01\x00".to_vec();
    payload.extend_from_slice(&1_i64.to_be_bytes());
    payload.extend_from_slice(&0_i64.to_be_bytes());
    payload.push(1);
    for value in [1_i64, 2, 1, 6, 1] {
        payload.extend_from_slice(&value.to_be_bytes());
    }
    payload.push(b'a');
    payload
}

#[test]
fn mrs_accepts_real_zstd_domain_and_rejects_every_truncation() {
    let frame = raw_frame(&domain_payload());
    assert!(compile(Behavior::Domain, Format::Mrs, &frame, &Limits::default()).is_ok());
    for end in 0..frame.len() {
        assert!(
            compile(
                Behavior::Domain,
                Format::Mrs,
                &frame[..end],
                &Limits::default()
            )
            .is_err(),
            "{end}"
        );
    }
}

#[test]
fn mrs_accepts_reserved_header_bytes_and_complete_concatenated_zstd_frames() {
    let mut payload = domain_payload();
    payload[13..21].copy_from_slice(&3_i64.to_be_bytes());
    payload.splice(21..21, [1, 2, 3]);
    assert!(compile(
        Behavior::Domain,
        Format::Mrs,
        &raw_frame(&payload),
        &Limits::default()
    )
    .is_ok());

    let payload = domain_payload();
    let mut frames = raw_frame(&payload[..21]);
    frames.extend_from_slice(&raw_frame(&payload[21..]));
    assert!(compile(Behavior::Domain, Format::Mrs, &frames, &Limits::default()).is_ok());
    frames.extend_from_slice(&raw_frame(&[1]));
    assert!(compile(Behavior::Domain, Format::Mrs, &frames, &Limits::default()).is_err());
}

#[test]
fn mrs_checks_header_behavior_signed_counts_and_reserved_lengths() {
    for (offset, value) in [(0, b'X'), (3, 2), (4, 1)] {
        let mut payload = domain_payload();
        payload[offset] = value;
        assert!(compile(
            Behavior::Domain,
            Format::Mrs,
            &raw_frame(&payload),
            &Limits::default()
        )
        .is_err());
    }
    for offset in [5, 13] {
        for value in [-1_i64, i64::MAX] {
            let mut payload = domain_payload();
            payload[offset..offset + 8].copy_from_slice(&value.to_be_bytes());
            assert!(compile(
                Behavior::Domain,
                Format::Mrs,
                &raw_frame(&payload),
                &Limits::default()
            )
            .is_err());
        }
    }
    assert!(compile(
        Behavior::Classical,
        Format::Mrs,
        &raw_frame(&domain_payload()),
        &Limits::default()
    )
    .is_err());
}

#[test]
fn mrs_requires_actual_zstd_end_and_rejects_decoded_trailing_bytes() {
    let payload = domain_payload();
    let mut extra = payload.clone();
    extra.push(0);
    assert!(compile(
        Behavior::Domain,
        Format::Mrs,
        &raw_frame(&extra),
        &Limits::default()
    )
    .is_err());
    let mut frame = raw_frame(&payload);
    frame.push(0);
    assert!(compile(Behavior::Domain, Format::Mrs, &frame, &Limits::default()).is_err());
    // The content checksum flag requires four additional checksum bytes even
    // when the complete MRS structure was already emitted by the raw block.
    let mut missing_checksum = raw_frame(&payload);
    missing_checksum[4] |= 4;
    assert!(compile(
        Behavior::Domain,
        Format::Mrs,
        &missing_checksum,
        &Limits::default()
    )
    .is_err());
    missing_checksum.extend_from_slice(&[0, 0, 0, 0]);
    assert!(compile(
        Behavior::Domain,
        Format::Mrs,
        &missing_checksum,
        &Limits::default()
    )
    .is_err());
}

#[test]
fn mrs_bounds_compressed_decoded_and_compiled_bytes_at_edges() {
    let payload = domain_payload();
    let frame = raw_frame(&payload);
    let limits = Limits {
        source_bytes: frame.len(),
        decoded_bytes: payload.len(),
        ..Limits::default()
    };
    assert!(compile(Behavior::Domain, Format::Mrs, &frame, &limits).is_ok());
    let limits = Limits {
        source_bytes: frame.len() - 1,
        ..Limits::default()
    };
    assert!(compile(Behavior::Domain, Format::Mrs, &frame, &limits).is_err());
    let limits = Limits {
        decoded_bytes: payload.len() - 1,
        ..Limits::default()
    };
    assert!(compile(Behavior::Domain, Format::Mrs, &frame, &limits).is_err());
    let limits = Limits {
        compiled_bytes: 1,
        ..Limits::default()
    };
    assert!(compile(Behavior::Domain, Format::Mrs, &frame, &limits).is_err());
}

#[test]
fn mrs_rejects_a_tiny_frame_declaring_an_excessive_window() {
    // Non-single-segment header; descriptor 0xa8 declares a 2 GiB window.
    let frame = [0x28, 0xb5, 0x2f, 0xfd, 0, 0xa8, 1, 0, 0];
    assert!(compile(Behavior::Domain, Format::Mrs, &frame, &Limits::default()).is_err());
}
