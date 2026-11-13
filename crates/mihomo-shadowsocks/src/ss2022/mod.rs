//! Bounded SS2022 framing over the ecosystem AEAD primitives.
use std::io;
use std::time::{SystemTime, UNIX_EPOCH};

use base64::{alphabet, engine, Engine as _};
use shadowsocks::crypto::CipherKind;

pub(crate) mod tcp;
pub(crate) mod udp;

pub(crate) struct Keys {
    pub(crate) method: CipherKind,
    pub(crate) keys: Vec<Vec<u8>>,
}

impl Keys {
    pub(crate) fn parse(method: &str, password: &str) -> io::Result<Option<Self>> {
        let method = match method {
            "2022-blake3-aes-128-gcm" => CipherKind::AEAD2022_BLAKE3_AES_128_GCM,
            "2022-blake3-aes-256-gcm" => CipherKind::AEAD2022_BLAKE3_AES_256_GCM,
            "2022-blake3-chacha20-poly1305" => CipherKind::AEAD2022_BLAKE3_CHACHA20_POLY1305,
            _ => return Ok(None),
        };
        if password.len() > 4096 {
            return Err(super::invalid_input(
                "Shadowsocks 2022 password exceeds its limit",
            ));
        }
        // Go StdEncoding requires padding but accepts nonzero trailing bits.
        let decoder = engine::GeneralPurpose::new(
            &alphabet::STANDARD,
            engine::GeneralPurposeConfig::new().with_decode_allow_trailing_bits(true),
        );
        let mut keys = Vec::new();
        for part in password.split(':') {
            if keys.len() == 8 {
                return Err(super::invalid_input(
                    "Shadowsocks 2022 identity chain exceeds its limit",
                ));
            }
            let clean: Vec<u8> = part
                .bytes()
                .filter(|byte| !matches!(byte, b'\r' | b'\n'))
                .collect();
            let key = decoder
                .decode(clean)
                .map_err(|_| super::invalid_input("Shadowsocks 2022 key encoding is invalid"))?;
            if key.len() != method.key_len() {
                return Err(super::invalid_input(
                    "Shadowsocks 2022 key length is invalid",
                ));
            }
            keys.push(key);
        }
        if method == CipherKind::AEAD2022_BLAKE3_CHACHA20_POLY1305 && keys.len() != 1 {
            return Err(super::invalid_input(
                "Shadowsocks 2022 ChaCha does not support identity chains",
            ));
        }
        Ok(Some(Self { method, keys }))
    }

    pub(crate) fn user_key(&self) -> &[u8] {
        self.keys.last().expect("validated nonempty SS2022 keys")
    }

    pub(crate) fn password(&self) -> String {
        self.keys
            .iter()
            .map(|key| engine::general_purpose::STANDARD.encode(key))
            .collect::<Vec<_>>()
            .join(":")
    }
}

pub(crate) fn now() -> io::Result<u64> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|time| time.as_secs())
        .map_err(|_| super::invalid_data("Shadowsocks 2022 system time is invalid"))
}

#[cfg(test)]
mod config_tests;
