use super::*;

const METHODS: [(&str, usize); 3] = [
    ("2022-blake3-aes-128-gcm", 16),
    ("2022-blake3-aes-256-gcm", 32),
    ("2022-blake3-chacha20-poly1305", 32),
];

#[test]
fn exact_keys_and_aes_identity_order() {
    for (method, len) in METHODS {
        let password = base64::engine::general_purpose::STANDARD.encode(vec![0x42; len]);
        let keys = Keys::parse(method, &password).unwrap().unwrap();
        assert_eq!(keys.keys, [vec![0x42; len]]);
        let with_lines = format!("{}\r\n{}", &password[..4], &password[4..]);
        assert!(Keys::parse(method, &with_lines).unwrap().is_some());
        for bad_len in [0, len - 1, len + 1, 64] {
            let bad = base64::engine::general_purpose::STANDARD.encode(vec![1; bad_len]);
            assert!(Keys::parse(method, &bad).is_err());
        }
        if method.contains("aes") {
            let identity = base64::engine::general_purpose::STANDARD.encode(vec![7; len]);
            let keys = Keys::parse(method, &format!("{identity}:{password}"))
                .unwrap()
                .unwrap();
            assert_eq!(keys.keys, [vec![7; len], vec![0x42; len]]);
            let eight = vec![password.clone(); 8].join(":");
            assert_eq!(Keys::parse(method, &eight).unwrap().unwrap().keys.len(), 8);
            assert!(Keys::parse(method, &vec![password.clone(); 9].join(":")).is_err());
        } else {
            assert!(Keys::parse(method, &format!("{password}:{password}")).is_err());
        }
        assert!(Keys::parse(method, password.trim_end_matches('=')).is_err());
        assert!(Keys::parse(method, &format!(":{password}")).is_err());
        assert!(Keys::parse(method, &"A".repeat(4097)).is_err());
    }
}

#[test]
fn go_base64_accepts_noncanonical_padding_bits_but_not_spaces_or_raw() {
    let canonical = base64::engine::general_purpose::STANDARD.encode([0u8; 16]);
    let mut noncanonical = canonical.into_bytes();
    noncanonical[21] = b'B';
    let noncanonical = String::from_utf8(noncanonical).unwrap();
    assert_eq!(
        Keys::parse(METHODS[0].0, &noncanonical)
            .unwrap()
            .unwrap()
            .keys[0],
        [0; 16]
    );
    assert!(Keys::parse(METHODS[0].0, "AAAAAAAAAAAAAAAAAAAAAA== ").is_err());
    assert!(Keys::parse("aes-128-gcm", "classic").unwrap().is_none());
}

#[test]
fn public_configuration_redacts_keys_and_classic_udp_rejects_2022() {
    use crate::{SsConfig, SsContext};
    use mihomo_common::Destination;
    for (method, len) in METHODS {
        let password = base64::engine::general_purpose::STANDARD.encode(vec![0x42; len]);
        let config = SsConfig::new(
            &Destination::Domain("synthetic.invalid".into()),
            8388,
            method,
            &password,
        )
        .unwrap();
        let debug = format!("{config:?}");
        assert!(debug.contains(method));
        assert!(!debug.contains(&password));
        assert!(!debug.contains("synthetic.invalid"));
        let context = SsContext::new();
        let mut buffer = vec![0; 65536];
        assert!(context
            .encode_udp(&config, "192.0.2.1:53".parse().unwrap(), &mut buffer, 0, 0)
            .is_err());
        assert!(context.decode_udp(&config, &mut buffer[..100]).is_err());
    }
}
