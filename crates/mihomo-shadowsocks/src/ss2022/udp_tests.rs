use super::*;

const NOW: u64 = 1_800_000_000;
const CLIENT: u64 = 0x123456789abcdef0;

fn keys(method: CipherKind, count: usize) -> Arc<Keys> {
    Arc::new(Keys {
        method,
        keys: (0..count)
            .map(|n| vec![n as u8 + 1; method.key_len()])
            .collect(),
    })
}

fn methods() -> [CipherKind; 3] {
    [
        CipherKind::AEAD2022_BLAKE3_AES_128_GCM,
        CipherKind::AEAD2022_BLAKE3_AES_256_GCM,
        CipherKind::AEAD2022_BLAKE3_CHACHA20_POLY1305,
    ]
}

// Independent wire producer: only the public ecosystem primitive is shared.
fn reply(keys: &Keys, sid: u64, pid: u64, body: &[u8]) -> Vec<u8> {
    let chacha = is_chacha(keys.method);
    let start = if chacha { 24 } else { 0 };
    let mut packet = vec![0u8; start + 16 + body.len() + 16];
    packet[..start].fill(0x5a);
    packet[start..start + 8].copy_from_slice(&sid.to_be_bytes());
    packet[start + 8..start + 16].copy_from_slice(&pid.to_be_bytes());
    packet[start + 16..start + 16 + body.len()].copy_from_slice(body);
    let key = keys.keys.last().unwrap();
    let cipher = UdpCipher::new(keys.method, key, sid);
    if chacha {
        let (nonce, data) = packet.split_at_mut(24);
        cipher.encrypt_packet(nonce, data);
    } else {
        let (header, data) = packet.split_at_mut(16);
        cipher.encrypt_packet(&header[4..], data);
        block_encrypt(key, header);
    }
    packet
}

fn body(timestamp: u64) -> Vec<u8> {
    let mut out = vec![1];
    out.extend_from_slice(&timestamp.to_be_bytes());
    out.extend_from_slice(&CLIENT.to_be_bytes());
    out.extend_from_slice(&[0, 2, 0, 0]); // initialized padding
    out.extend_from_slice(&[1, 127, 0, 0, 1, 0, 53]);
    out.extend_from_slice(b"answer");
    out
}

#[test]
fn udp_request_wire_all_methods_and_identity_chains() {
    for method in methods() {
        for count in if is_chacha(method) {
            vec![1]
        } else {
            vec![1, 2, 8]
        } {
            let keys = keys(method, count);
            let mut state = Session::new(keys.clone(), CLIENT);
            let mut packet = vec![0xcc; 512];
            packet[0..5].copy_from_slice(b"hello");
            let length = state
                .encode_at("[::1]:53".parse().unwrap(), &mut packet, 0, 5, NOW)
                .unwrap();
            packet.truncate(length);
            let offset;
            if is_chacha(method) {
                let (nonce, data) = packet.split_at_mut(24);
                assert!(UdpCipher::new(method, &keys.keys[0], CLIENT).decrypt_packet(nonce, data));
                assert_eq!(&data[..8], &CLIENT.to_be_bytes());
                assert_eq!(&data[8..16], &0u64.to_be_bytes());
                offset = 40;
            } else {
                block_decrypt(&keys.keys[0], &mut packet[..16]);
                assert_eq!(&packet[..8], &CLIENT.to_be_bytes());
                assert_eq!(&packet[8..16], &0u64.to_be_bytes());
                for index in 0..count - 1 {
                    let begin = 16 + index * 16;
                    block_decrypt(&keys.keys[index], &mut packet[begin..begin + 16]);
                    let hash = blake3::hash(&keys.keys[index + 1]);
                    for n in 0..16 {
                        assert_eq!(packet[begin + n] ^ packet[n], hash.as_bytes()[n]);
                    }
                }
                offset = 16 * count;
                let mut nonce = [0; 12];
                nonce.copy_from_slice(&packet[4..16]);
                assert!(UdpCipher::new(method, keys.keys.last().unwrap(), CLIENT)
                    .decrypt_packet(&nonce, &mut packet[offset..]));
            }
            assert_eq!(packet[offset], 0);
            assert_eq!(&packet[offset + 1..offset + 9], &NOW.to_be_bytes());
            assert_eq!(&packet[offset + 9..offset + 11], &[0, 0]);
            assert_eq!(packet[offset + 11], 4);
            assert_eq!(&packet[packet.len() - 21..packet.len() - 16], b"hello");
        }
    }
}

#[test]
fn udp_replies_authenticate_then_commit_all_methods() {
    for method in methods() {
        let keys = keys(method, 1);
        let mut state = Session::new(keys.clone(), CLIENT);
        let good = body(NOW);
        let mut cases = Vec::new();
        let mut bad = good.clone();
        bad[0] = 0;
        cases.push(bad);
        cases.push(body(NOW - 31));
        cases.push(body(NOW + 31));
        let mut bad = good.clone();
        bad[9] ^= 1;
        cases.push(bad);
        let mut bad = good.clone();
        bad[17..19].copy_from_slice(&65535u16.to_be_bytes());
        cases.push(bad);
        let mut bad = good.clone();
        bad[21] = 3;
        cases.push(bad);
        let mut bad = good.clone();
        bad[26..28].fill(0);
        cases.push(bad);
        for bad in cases {
            assert!(state
                .decode_at(&mut reply(&keys, 7, 0, &bad), NOW, monotonic(NOW))
                .is_err());
            assert!(state.current.is_none());
            assert!(state.previous.is_none());
        }
        let mut bad_tag = reply(&keys, 7, 0, &good);
        *bad_tag.last_mut().unwrap() ^= 1;
        assert!(state.decode_at(&mut bad_tag, NOW, monotonic(NOW)).is_err());
        assert!(state.current.is_none());
        for timestamp in [NOW - 30, NOW + 30] {
            let mut packet = reply(&keys, 7, timestamp, &body(timestamp));
            let (source, range) = state.decode_at(&mut packet, NOW, monotonic(NOW)).unwrap();
            assert_eq!(source, "127.0.0.1:53".parse().unwrap());
            assert_eq!(&packet[range], b"answer");
        }
    }
}

#[test]
fn udp_replay_window_exact_go_boundaries() {
    let mut window = ReplayWindow::new();
    assert!(window.check(0));
    window.add(0);
    assert!(!window.check(0));
    window.add(9000);
    assert!(window.check(9000 - 8128));
    assert!(!window.check(9000 - 8129));
    assert!(window.check(8999));
    window.add(8999);
    assert!(!window.check(8999));
    window.add(u64::MAX);
    assert!(!window.check(u64::MAX));
    assert!(window.check(u64::MAX - 8128));
    assert!(!window.check(u64::MAX - 8129));
}

#[test]
fn udp_two_server_sessions_retain_replay_and_quiet_period() {
    for method in methods() {
        let keys = keys(method, 1);
        let mut state = Session::new(keys.clone(), CLIENT);
        for (sid, pid, now, accepted) in [
            (1, 5, NOW, true),
            (1, 3, NOW, true),
            (1, 5, NOW, false),
            (2, 0, NOW, true),
            (1, 5, NOW, false),
            (3, 0, NOW + 59, false),
            (1, 6, NOW + 59, true),
            (3, 0, NOW + 60, false),
            (3, 0, NOW + 119, true),
            (2, 0, NOW + 119, false),
            (2, 1, NOW + 119, true),
        ] {
            let mut packet = reply(&keys, sid, pid, &body(now));
            assert_eq!(
                state.decode_at(&mut packet, now, monotonic(now)).is_ok(),
                accepted,
                "sid={sid} pid={pid} now={now}"
            );
        }
    }
}

#[test]
fn udp_capacity_overlap_empty_and_packet_counter_exhaustion() {
    for method in methods() {
        let keys = keys(method, 1);
        let mut state = Session::new(keys, CLIENT);
        let target = "127.0.0.1:1".parse().unwrap();
        let mut packet = vec![0x7a; MAX_UDP_BUFFER];
        let overhead = if is_chacha(method) { 24 } else { 0 } + 16 + 11 + 7 + 16;
        let payload = MAX_UDP_WIRE - overhead;
        assert_eq!(
            state
                .encode_at(target, &mut packet, 0, payload, NOW)
                .unwrap(),
            MAX_UDP_WIRE
        );
        let before = packet.clone();
        assert!(state
            .encode_at(target, &mut packet, 0, payload + 1, NOW)
            .is_err());
        assert_eq!(packet, before);
        assert!(state.encode_at(target, &mut packet, 9, 8, NOW).is_err());
        assert!(state
            .encode_at("127.0.0.1:0".parse().unwrap(), &mut packet, 0, 0, NOW)
            .is_err());
        assert!(state
            .encode_at(target, &mut packet, 65536, 65536, NOW)
            .is_ok());
        state.next_packet = Some(u64::MAX);
        assert!(state.encode_at(target, &mut packet, 0, 0, NOW).is_ok());
        assert!(state.encode_at(target, &mut packet, 0, 0, NOW).is_err());
        for length in 0..64 {
            let mut short = vec![0; length];
            let _ = state.decode_at(&mut short, NOW, monotonic(NOW));
        }
    }
}

#[test]
fn udp_public_server_codec_interoperability() {
    use bytes::BytesMut;
    use shadowsocks::config::{ServerType, ServerUser, ServerUserManager};
    use shadowsocks::context::Context;
    use shadowsocks::relay::socks5::Address;
    use shadowsocks::relay::udprelay::crypto_io::{decrypt_client_payload, encrypt_server_payload};
    use shadowsocks::relay::udprelay::options::UdpSocketControlData;

    let context = Context::new(ServerType::Local);
    let now = crate::ss2022::now().unwrap();
    // The public codec caches by key address and session ID. Its server
    // contract requires stable key storage; keep every key/user alive until
    // this thread's whole fixture finishes, including across identity cases.
    let mut retained_keys = Vec::new();
    let mut retained_users = Vec::new();
    for method in methods() {
        for count in if is_chacha(method) {
            vec![1]
        } else {
            vec![1, 2, 8]
        } {
            let keys = keys(method, count);
            retained_keys.push(keys.clone());
            let mut state = Session::new(keys.clone(), CLIENT);
            let target: SocketAddr = "[2001:db8::1]:53".parse().unwrap();
            let mut wire = vec![0; 512];
            wire[100..107].copy_from_slice(b"request");
            let length = state.encode_at(target, &mut wire, 100, 107, now).unwrap();
            wire.truncate(length);
            // Model each intermediate identity relay independently: peel its
            // EIH and re-encrypt the separate header for the next identity.
            for index in 0..count.saturating_sub(2) {
                let block = Block::from_mut_slice(&mut wire[..16]);
                match method {
                    CipherKind::AEAD2022_BLAKE3_AES_128_GCM => {
                        Aes128::new_from_slice(&keys.keys[index])
                            .unwrap()
                            .decrypt_block(block)
                    }
                    _ => Aes256::new_from_slice(&keys.keys[index])
                        .unwrap()
                        .decrypt_block(block),
                }
                wire.drain(16..32);
                let block = Block::from_mut_slice(&mut wire[..16]);
                match method {
                    CipherKind::AEAD2022_BLAKE3_AES_128_GCM => {
                        Aes128::new_from_slice(&keys.keys[index + 1])
                            .unwrap()
                            .encrypt_block(block)
                    }
                    _ => Aes256::new_from_slice(&keys.keys[index + 1])
                        .unwrap()
                        .encrypt_block(block),
                }
            }
            let mut manager = ServerUserManager::new();
            manager.add_user(ServerUser::new(
                "synthetic",
                keys.keys.last().unwrap().clone(),
            ));
            retained_users.push(manager);
            let manager = retained_users.last().unwrap();
            let identity = if count == 1 {
                &keys.keys[0]
            } else {
                &keys.keys[count - 2]
            };
            let (length, address, control) = decrypt_client_payload(
                &context,
                method,
                identity,
                &mut wire,
                (count > 1).then_some(manager),
            )
            .unwrap();
            assert_eq!(address, Address::SocketAddress(target));
            assert_eq!(&wire[..length], b"request");
            let control = control.unwrap();
            assert_eq!(control.client_session_id, CLIENT);
            assert_eq!(control.packet_id, 0);

            let mut response = BytesMut::new();
            let mut control = UdpSocketControlData::default();
            control.client_session_id = CLIENT;
            control.server_session_id = 987;
            control.packet_id = 654;
            encrypt_server_payload(
                &context,
                method,
                keys.keys.last().unwrap(),
                &Address::SocketAddress(target),
                &control,
                b"response",
                &mut response,
            );
            let (address, range) = state.decode_at(&mut response, now, monotonic(now)).unwrap();
            assert_eq!(address, target);
            assert_eq!(&response[range], b"response");
        }
    }
}

#[test]
fn udp_invalid_packets_do_not_poison_existing_sessions_or_extend_quiet_period() {
    for method in methods() {
        let keys = keys(method, 1);
        let mut state = Session::new(keys.clone(), CLIENT);
        state
            .decode_at(&mut reply(&keys, 0, 0, &body(NOW)), NOW, monotonic(NOW))
            .unwrap();
        state
            .decode_at(&mut reply(&keys, 1, 0, &body(NOW)), NOW, monotonic(NOW))
            .unwrap();
        // Authenticated malformed or wrongly bound packets do not consume a
        // packet ID, create a server ID, or refresh the previous quiet period.
        let mut malformed = body(NOW + 59);
        malformed[9] ^= 1;
        assert!(state
            .decode_at(
                &mut reply(&keys, 0, 1, &malformed),
                NOW + 59,
                monotonic(NOW + 59)
            )
            .is_err());
        assert!(state
            .decode_at(
                &mut reply(&keys, 1, 1, &malformed),
                NOW + 59,
                monotonic(NOW + 59)
            )
            .is_err());
        assert!(state
            .decode_at(
                &mut reply(&keys, 2, 1, &malformed),
                NOW + 59,
                monotonic(NOW + 59)
            )
            .is_err());
        assert!(state
            .decode_at(
                &mut reply(&keys, 0, 0, &body(NOW + 59)),
                NOW + 59,
                monotonic(NOW + 59)
            )
            .is_err());
        assert!(state
            .decode_at(
                &mut reply(&keys, 1, 1, &body(NOW + 59)),
                NOW + 59,
                monotonic(NOW + 59)
            )
            .is_ok());
        assert!(state
            .decode_at(
                &mut reply(&keys, 2, 1, &body(NOW + 60)),
                NOW + 60,
                monotonic(NOW + 60)
            )
            .is_ok());
        // A SID of zero is ordinary data, never a sentinel for an empty slot.
        assert_eq!(state.previous.as_ref().unwrap().id, 1);
    }
}

#[test]
fn udp_empty_reply_ipv6_and_full_padding_range() {
    for method in methods() {
        let keys = keys(method, 1);
        let mut state = Session::new(keys.clone(), CLIENT);
        let mut header = body(NOW);
        header.truncate(17);
        header.extend_from_slice(&1000u16.to_be_bytes());
        header.resize(19 + 1000, 0);
        header.push(4);
        header.extend_from_slice(&Ipv6Addr::LOCALHOST.octets());
        header.extend_from_slice(&53u16.to_be_bytes());
        let mut wire = reply(&keys, 8, 0, &header);
        let (source, range) = state.decode_at(&mut wire, NOW, monotonic(NOW)).unwrap();
        assert_eq!(source, "[::1]:53".parse().unwrap());
        assert!(range.is_empty());
        // Every possible address type and every truncated IP header rejects.
        for atyp in [0, 1, 2, 3, 4, 255] {
            let mut header = body(NOW);
            header.truncate(19);
            header[17..19].fill(0);
            header.push(atyp);
            let mut wire = reply(&keys, 9, 0, &header);
            assert!(state.decode_at(&mut wire, NOW, monotonic(NOW)).is_err());
        }
    }
}

fn monotonic(seconds: u64) -> std::time::Instant {
    use std::sync::OnceLock;
    use std::time::{Duration, Instant};
    static BASE: OnceLock<Instant> = OnceLock::new();
    *BASE.get_or_init(Instant::now) + Duration::from_secs(seconds.saturating_sub(NOW))
}

#[test]
fn udp_server_session_quiet_period_ignores_wall_clock_jumps() {
    use std::time::Duration;
    for method in methods() {
        let keys = keys(method, 1);
        let mut state = Session::new(keys.clone(), CLIENT);
        let mono = monotonic(NOW);
        for id in [10, 20] {
            state
                .decode_at(&mut reply(&keys, id, 0, &body(NOW)), NOW, mono)
                .unwrap();
        }
        // Even an authenticated packet with a currently valid wire timestamp
        // cannot make a wall-clock jump expire the previous replay window.
        for wall in [NOW + 1_000_000, NOW - 1_000_000, NOW] {
            assert!(state
                .decode_at(
                    &mut reply(&keys, 30, 0, &body(wall)),
                    wall,
                    mono + Duration::from_secs(59)
                )
                .is_err());
            assert_eq!(state.previous.as_ref().unwrap().id, 10);
        }
        let wall = NOW - 1_000_000;
        assert!(state
            .decode_at(
                &mut reply(&keys, 30, 0, &body(wall)),
                wall,
                mono + Duration::from_secs(60)
            )
            .is_ok());
        assert_eq!(state.previous.as_ref().unwrap().id, 20);
    }
}

#[test]
fn udp_previous_valid_traffic_refreshes_only_monotonic_quiet_period() {
    use std::time::Duration;
    for method in methods() {
        let keys = keys(method, 1);
        let mut state = Session::new(keys.clone(), CLIENT);
        let mono = monotonic(NOW);
        for id in [10, 20] {
            state
                .decode_at(&mut reply(&keys, id, 0, &body(NOW)), NOW, mono)
                .unwrap();
        }
        let forward = NOW + 1_000_000;
        state
            .decode_at(
                &mut reply(&keys, 10, 1, &body(forward)),
                forward,
                mono + Duration::from_secs(59),
            )
            .unwrap();
        let backward = NOW - 1_000_000;
        for elapsed in [60, 118] {
            assert!(state
                .decode_at(
                    &mut reply(&keys, 30, 0, &body(backward)),
                    backward,
                    mono + Duration::from_secs(elapsed)
                )
                .is_err());
        }
        let after = mono + Duration::from_secs(118);
        let mut invalid_tag = reply(&keys, 10, 2, &body(backward));
        *invalid_tag.last_mut().unwrap() ^= 1;
        assert!(state.decode_at(&mut invalid_tag, backward, after).is_err());
        assert!(state
            .decode_at(&mut reply(&keys, 10, 2, &body(forward)), backward, after)
            .is_err());
        let mut wrong_binding = body(backward);
        wrong_binding[9] ^= 1;
        assert!(state
            .decode_at(&mut reply(&keys, 10, 2, &wrong_binding), backward, after)
            .is_err());
        let mut wrong_address = body(backward);
        wrong_address[21] = 3;
        assert!(state
            .decode_at(&mut reply(&keys, 10, 2, &wrong_address), backward, after)
            .is_err());
        assert!(state
            .decode_at(&mut reply(&keys, 10, 1, &body(backward)), backward, after)
            .is_err());
        // Rejected packets above did not extend the last valid t=59 receipt.
        assert!(state
            .decode_at(
                &mut reply(&keys, 30, 0, &body(backward)),
                backward,
                mono + Duration::from_secs(119)
            )
            .is_ok());
    }
}
