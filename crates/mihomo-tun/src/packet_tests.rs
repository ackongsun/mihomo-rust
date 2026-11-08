use super::*;
use crate::tests::udp;
use std::net::SocketAddr;

fn endpoints(v6: bool) -> (SocketAddr, SocketAddr) {
    if v6 {
        (
            "[fd00::2]:41000".parse().unwrap(),
            "[2001:db8::8]:53".parse().unwrap(),
        )
    } else {
        (
            "192.0.2.2:41000".parse().unwrap(),
            "198.18.0.8:53".parse().unwrap(),
        )
    }
}

fn split(packet: Vec<u8>, mtu: usize, id: u32) -> Vec<Vec<u8>> {
    let length = packet.len();
    let mut fragments = Fragments::new(packet, length, mtu, id);
    let mut buffer = vec![0; MAX_PACKET];
    let mut output = Vec::new();
    while let Some((length, _)) = fragments.next(&mut buffer) {
        output.push(buffer[..length].to_vec());
    }
    output
}

#[test]
fn ipv4_and_ipv6_datagrams_round_trip_every_mtu_boundary_without_truncation() {
    for v6 in [false, true] {
        let (source, destination) = endpoints(v6);
        let maximum = if v6 { 65527 } else { 65507 };
        for length in [0, 1, 1232, 1233, 1472, 1473, 4097, maximum] {
            let payload: Vec<_> = (0..length).map(|index| (index % 251) as u8).collect();
            for mtu in [1280, 1500, 9000] {
                let packet = udp(source, destination, &payload);
                let fragments = split(packet, mtu, 1);
                assert!(fragments.iter().all(|fragment| fragment.len() <= mtu));
                for reverse in [false, true] {
                    let mut decoder = Packets::new();
                    let mut output = vec![0; MAX_PACKET];
                    let mut received = Vec::new();
                    let mut ordered = fragments.clone();
                    if reverse {
                        ordered.reverse();
                    }
                    for fragment in ordered {
                        if let Some(metadata) =
                            decoder.process(&fragment, &mut output, Instant::now())
                        {
                            received.push(output[metadata.header + 8..metadata.length].to_vec());
                            assert_eq!(metadata.source, source.ip());
                            assert_eq!(metadata.destination, destination.ip());
                        }
                    }
                    assert_eq!(
                        received,
                        std::slice::from_ref(&payload),
                        "v6={v6}, length={length}, mtu={mtu}, reverse={reverse}"
                    );
                }
            }
        }
    }
}

#[test]
fn reassembly_admission_rejects_large_offsets_and_caps_active_buffers() {
    let (source, destination) = endpoints(false);
    let packet = udp(source, destination, &vec![1; 4096]);
    let mut decoder = Packets::new();
    let mut output = vec![0; MAX_PACKET];
    let now = Instant::now();
    for id in 0..10 {
        let fragments = split(packet.clone(), 1280, id);
        assert!(decoder.process(&fragments[0], &mut output, now).is_none());
        assert!(decoder.fragments.len() <= MAX_FRAGMENTS);
    }
    assert_eq!(decoder.fragments.len(), 4);
    let mut invalid = split(packet, 1280, 30).remove(0);
    let mut header = Ipv4Packet::new_unchecked(&mut invalid[..]);
    header.set_frag_offset(65528);
    header.fill_checksum();
    assert!(decoder.process(&invalid, &mut output, now).is_none());
    assert_eq!(decoder.fragments.len(), 4);
    for fragment in decoder.fragments.values() {
        assert_eq!(fragment.buffer.data().capacity(), 65536);
        assert!(fragment.pieces.len() <= MAX_PIECES);
    }
    decoder.expire(now + FRAGMENT_TIMEOUT);
    assert!(decoder.fragments.is_empty());
    assert_eq!(decoder.recycled.len(), 4);
}

#[test]
fn duplicate_fragments_do_not_extend_absolute_expiry_or_create_another_buffer() {
    for v6 in [false, true] {
        let (source, destination) = endpoints(v6);
        let fragments = split(udp(source, destination, &vec![4; 4096]), 1280, 1);
        let now = Instant::now();
        let mut decoder = Packets::new();
        let mut output = vec![0; MAX_PACKET];
        decoder.process(&fragments[0], &mut output, now);
        decoder.process(&fragments[0], &mut output, now + Duration::from_secs(29));
        assert_eq!(decoder.fragments.len(), 1);
        assert_eq!(decoder.fragments.values().next().unwrap().pieces.len(), 1);
        decoder.expire(now + Duration::from_secs(30));
        assert!(decoder.fragments.is_empty());
    }
}

#[test]
fn conflicting_overlaps_invalidate_the_whole_datagram() {
    for v6 in [false, true] {
        let (source, destination) = endpoints(v6);
        let fragments = split(udp(source, destination, &vec![4; 4096]), 1280, 1);
        let mut overlap = fragments[0].clone();
        *overlap.last_mut().unwrap() ^= 1;
        let mut decoder = Packets::new();
        let mut output = vec![0; MAX_PACKET];
        decoder.process(&fragments[0], &mut output, Instant::now());
        assert!(decoder
            .process(&overlap, &mut output, Instant::now())
            .is_none());
        assert!(decoder.fragments.is_empty());
    }
}

#[test]
fn ipv6_destination_options_are_supported_before_and_after_fragment_headers() {
    let (source, destination) = endpoints(true);
    let payload = vec![0xa5; 4097];
    let original = udp(source, destination, &payload);
    let mut after = original.clone();
    after.splice(40..40, [17, 0, 0, 0, 0, 0, 0, 0]);
    after[6] = 60;
    let length = (after.len() - 40) as u16;
    after[4..6].copy_from_slice(&length.to_be_bytes());
    let mut sets = vec![vec![after.clone()], split(after, 1280, 1)];
    let before: Vec<_> = split(original, 1280, 2)
        .into_iter()
        .map(|mut fragment| {
            fragment.splice(40..40, [44, 0, 0, 0, 0, 0, 0, 0]);
            fragment[6] = 60;
            let length = (fragment.len() - 40) as u16;
            fragment[4..6].copy_from_slice(&length.to_be_bytes());
            fragment
        })
        .collect();
    sets.push(before);
    for fragments in sets {
        let mut decoder = Packets::new();
        let mut output = vec![0; MAX_PACKET];
        let mut received = None;
        for fragment in fragments {
            if let Some(metadata) = decoder.process(&fragment, &mut output, Instant::now()) {
                received = Some(output[metadata.header + 8..metadata.length].to_vec());
            }
        }
        assert_eq!(received, Some(payload.clone()));
    }
}

#[test]
fn declared_lengths_checksums_jumbograms_and_discard_options_are_strict() {
    let now = Instant::now();
    let mut decoder = Packets::new();
    let mut output = vec![0; MAX_PACKET];
    for v6 in [false, true] {
        let (source, destination) = endpoints(v6);
        let good = udp(source, destination, b"body");
        assert!(decoder.process(&good, &mut output, now).is_some());
        for length in 0..good.len() {
            assert!(decoder.process(&good[..length], &mut output, now).is_none());
        }
        let mut corrupt = good.clone();
        *corrupt.last_mut().unwrap() ^= 1;
        assert!(decoder.process(&corrupt, &mut output, now).is_none());
        let mut extra = good.clone();
        extra.push(0);
        assert!(decoder.process(&extra, &mut output, now).is_none());
        if v6 {
            let mut jumbo = good.clone();
            jumbo[4] = 0;
            jumbo[5] = 0;
            assert!(decoder.process(&jumbo, &mut output, now).is_none());
            let mut option = good.clone();
            option.splice(40..40, [17, 0, 0x80, 4, 0, 0, 0, 0]);
            option[6] = 60;
            let length = (option.len() - 40) as u16;
            option[4..6].copy_from_slice(&length.to_be_bytes());
            assert!(decoder.process(&option, &mut output, now).is_none());
        } else {
            let mut header = good.clone();
            header[8] ^= 1;
            assert!(decoder.process(&header, &mut output, now).is_none());
        }
    }
}

#[test]
fn omitted_udp_checksum_is_allowed_only_for_ipv4() {
    let mut output = vec![0; MAX_PACKET];
    for v6 in [false, true] {
        let (source, destination) = endpoints(v6);
        let mut packet = udp(source, destination, b"body");
        let header = if v6 { 40 } else { 20 };
        packet[header + 6..header + 8].fill(0);
        assert_eq!(
            Packets::new()
                .process(&packet, &mut output, Instant::now())
                .is_some(),
            !v6
        );
    }
}

#[test]
fn fragment_piece_count_is_bounded_even_when_each_piece_is_tiny() {
    let mut decoder = Packets::new();
    let mut normalized = vec![0; MAX_PACKET];
    let mut packet = vec![0; 28];
    emit_header(
        "192.0.2.1".parse().unwrap(),
        "198.18.0.8".parse().unwrap(),
        IpProtocol::Udp,
        64,
        8,
        &mut packet,
    )
    .unwrap();
    for index in 0..65 {
        let mut header = Ipv4Packet::new_unchecked(&mut packet[..]);
        header.set_ident(42);
        header.set_more_frags(true);
        header.set_dont_frag(false);
        header.set_frag_offset(index * 16);
        header.fill_checksum();
        assert!(decoder
            .process(&packet, &mut normalized, Instant::now())
            .is_none());
        assert!(decoder
            .fragments
            .values()
            .all(|fragment| fragment.pieces.len() <= 64));
    }
    assert!(decoder.fragments.is_empty());
}

fn set_more_fragments(packet: &mut [u8], more: bool) {
    if packet[0] >> 4 == 4 {
        let mut header = Ipv4Packet::new_unchecked(packet);
        header.set_more_frags(more);
        header.fill_checksum();
    } else if more {
        packet[43] |= 1;
    } else {
        packet[43] &= !1;
    }
}

#[test]
fn terminal_end_below_existing_fragment_cannot_shrink_storage_then_panic_on_duplicate() {
    for v6 in [false, true] {
        let (source, destination) = endpoints(v6);
        let payload: Vec<_> = (0..40).collect();
        let original = split(
            udp(source, destination, &payload),
            if v6 { 56 } else { 28 },
            7,
        );
        let mut terminal = original[1].clone();
        set_more_fragments(&mut terminal, false); // offset8+len8=end16
        let now = Instant::now();
        let mut decoder = Packets::new();
        let mut output = vec![0; MAX_PACKET];
        assert!(decoder.process(&original[2], &mut output, now).is_none()); // offset16..24
        assert!(decoder.process(&terminal, &mut output, now).is_none());
        let invalidated = decoder.fragments.is_empty();
        // Before the fix this repeated 16..24 fragment indexed a Vec that
        // IpDefragBuf had truncated to 16 bytes, panicking in duplicate detection.
        assert!(decoder.process(&original[2], &mut output, now).is_none());
        assert!(
            invalidated,
            "conflicting terminal must discard all existing pieces"
        );
        decoder.expire(now + FRAGMENT_TIMEOUT);
        assert!(decoder.fragments.is_empty());
        // A legitimate same-ID datagram may reuse the released quota and slab.
        let mut received = Vec::new();
        for fragment in &original {
            if let Some(metadata) = decoder.process(fragment, &mut output, now + FRAGMENT_TIMEOUT) {
                received.push(output[metadata.header + 8..metadata.length].to_vec());
            }
        }
        assert_eq!(received, [payload]);
        assert!(decoder.fragments.is_empty());
        assert_eq!(decoder.recycled.len(), 1);
    }
}

#[test]
fn conflicting_terminal_lengths_release_a_slot_and_a_valid_id_can_reuse_it_immediately() {
    for v6 in [false, true] {
        let (source, destination) = endpoints(v6);
        let payload = vec![0xa5; 40];
        let mtu = if v6 { 56 } else { 28 };
        let original = split(udp(source, destination, &payload), mtu, 1);
        let now = Instant::now();
        let mut decoder = Packets::new();
        let mut output = vec![0; MAX_PACKET];
        for id in 1..=4 {
            let fragments = split(udp(source, destination, &payload), mtu, id);
            assert!(decoder
                .process(fragments.last().unwrap(), &mut output, now)
                .is_none());
        }
        assert_eq!(decoder.fragments.len(), 4);
        let mut shorter_terminal = original[original.len() - 2].clone();
        set_more_fragments(&mut shorter_terminal, false);
        assert!(decoder
            .process(&shorter_terminal, &mut output, now)
            .is_none());
        assert_eq!(decoder.fragments.len(), 3);
        let mut received = Vec::new();
        for fragment in &original {
            if let Some(metadata) = decoder.process(fragment, &mut output, now) {
                received.push(output[metadata.header + 8..metadata.length].to_vec());
            }
        }
        assert_eq!(received, [payload]);
        assert_eq!(decoder.fragments.len(), 3);
        decoder.expire(now + FRAGMENT_TIMEOUT);
        assert!(decoder.fragments.is_empty());
        assert_eq!(decoder.recycled.len(), 4);
    }
}

#[test]
fn exact_duplicate_terminal_is_idempotent_but_a_changed_terminal_invalidates_the_datagram() {
    for v6 in [false, true] {
        let (source, destination) = endpoints(v6);
        let payload = vec![0x5a; 40];
        let original = split(
            udp(source, destination, &payload),
            if v6 { 56 } else { 28 },
            3,
        );
        let terminal = original.last().unwrap();
        let now = Instant::now();
        let mut decoder = Packets::new();
        let mut output = vec![0; MAX_PACKET];
        assert!(decoder.process(terminal, &mut output, now).is_none());
        assert!(decoder
            .process(terminal, &mut output, now + Duration::from_secs(29))
            .is_none());
        assert_eq!(decoder.fragments.values().next().unwrap().pieces.len(), 1);
        let mut received = None;
        for fragment in &original[..original.len() - 1] {
            if let Some(metadata) =
                decoder.process(fragment, &mut output, now + Duration::from_secs(29))
            {
                received = Some(output[metadata.header + 8..metadata.length].to_vec());
            }
        }
        assert_eq!(received, Some(payload));
        assert!(decoder.fragments.is_empty());
        assert!(decoder
            .process(terminal, &mut output, now + Duration::from_secs(30))
            .is_none());
        let mut changed = terminal.clone();
        *changed.last_mut().unwrap() ^= 1;
        assert!(decoder
            .process(&changed, &mut output, now + Duration::from_secs(30))
            .is_none());
        assert!(decoder.fragments.is_empty());
    }
}
