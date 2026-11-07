// AEAD wire layout adapted from shoes 0.3.2 vmess_handler.rs (MIT).
// Copyright (c) 2021-2023 Alex Lau. See LICENSE-shoes.
use super::*;
use aes::cipher::{BlockEncrypt, KeyInit};
use md5::{Digest, Md5};
use ring::{
    aead, digest,
    rand::{SecureRandom, SystemRandom},
};
use std::time::{SystemTime, UNIX_EPOCH};

pub(crate) struct Session {
    pub(crate) request_key: [u8; 16],
    pub(crate) request_iv: [u8; 16],
    pub(crate) response_key: [u8; 16],
    pub(crate) response_iv: [u8; 16],
    pub(crate) response_v: u8,
}
impl Session {
    pub(crate) fn from_request(
        request_key: [u8; 16],
        request_iv: [u8; 16],
        response_v: u8,
    ) -> Self {
        let response_key = digest::digest(&digest::SHA256, &request_key).as_ref()[..16]
            .try_into()
            .unwrap();
        let response_iv = digest::digest(&digest::SHA256, &request_iv).as_ref()[..16]
            .try_into()
            .unwrap();
        Self {
            request_key,
            request_iv,
            response_key,
            response_iv,
            response_v,
        }
    }
    pub(crate) fn response_length(&self, data: &mut [u8]) -> io::Result<usize> {
        let key = kdf::kdf(&self.response_key, &[b"AEAD Resp Header Len Key"]);
        let iv = kdf::kdf(&self.response_iv, &[b"AEAD Resp Header Len IV"]);
        open(&key[..16], &iv[..12], &[], data)?;
        let length = u16::from_be_bytes([data[0], data[1]]) as usize;
        if !(4..=259).contains(&length) {
            return Err(invalid("invalid VMess response header length"));
        }
        Ok(length)
    }
    pub(crate) fn response_header(&self, data: &mut [u8]) -> io::Result<()> {
        let key = kdf::kdf(&self.response_key, &[b"AEAD Resp Header Key"]);
        let iv = kdf::kdf(&self.response_iv, &[b"AEAD Resp Header IV"]);
        let length = data.len() - 16;
        open(&key[..16], &iv[..12], &[], data)?;
        if data[0] != self.response_v || length != 4 + usize::from(data[3]) {
            return Err(invalid(
                "invalid VMess response authentication or command length",
            ));
        }
        Ok(())
    }
}

fn random(data: &mut [u8]) -> io::Result<()> {
    SystemRandom::new()
        .fill(data)
        .map_err(|_| io::Error::other("cannot initialize VMess session randomness"))
}
pub(crate) fn fnv(data: &[u8]) -> u32 {
    data.iter().fold(0x811c9dc5u32, |hash, byte| {
        (hash ^ u32::from(*byte)).wrapping_mul(0x01000193)
    })
}
pub(crate) fn cmd_key(uuid: &[u8; 16]) -> [u8; 16] {
    let mut hash = Md5::new();
    hash.update(uuid);
    hash.update(b"c48619fe-8f02-49e0-b9e9-edf763e17e21");
    hash.finalize().into()
}

pub(crate) fn request(
    config: &VmessConfig,
    target: &Destination,
    port: u16,
    command: Command,
) -> io::Result<(Vec<u8>, Session)> {
    if port == 0 || mihomo_protocol::encode_socks5_connect_request(target, port).is_none() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid VMess destination",
        ));
    }
    let mut entropy = [0; 42];
    random(&mut entropy)?;
    let session = Session::from_request(
        entropy[..16].try_into().unwrap(),
        entropy[16..32].try_into().unwrap(),
        entropy[32],
    );
    let margin = usize::from(entropy[33] & 15);
    let connection_nonce = &entropy[34..42];
    let mut auth = [0; 16];
    let time = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| io::Error::other("VMess clock precedes Unix epoch"))?
        .as_secs();
    auth[..8].copy_from_slice(&time.to_be_bytes());
    random(&mut auth[8..12])?;
    let checksum = crc32fast::hash(&auth[..12]);
    auth[12..].copy_from_slice(&checksum.to_be_bytes());
    let key = kdf::kdf(&config.key, &[b"AES Auth ID Encryption"]);
    let cipher =
        aes::Aes128::new_from_slice(&key[..16]).map_err(|_| invalid("invalid VMess AuthID key"))?;
    let mut block = aes::Block::default();
    block.copy_from_slice(&auth);
    cipher.encrypt_block(&mut block);
    auth.copy_from_slice(&block);
    let masked = config.security != Security::None;
    let option = if masked {
        5 | if config.padding { 8 } else { 0 }
    } else if command == Command::Udp {
        1
    } else {
        0
    };
    let mut plain = Vec::with_capacity(316);
    plain.push(1);
    plain.extend_from_slice(&session.request_iv);
    plain.extend_from_slice(&session.request_key);
    plain.extend_from_slice(&[
        session.response_v,
        option,
        ((margin as u8) << 4) | config.security.wire(),
        0,
        command as u8,
    ]);
    plain.extend_from_slice(&port.to_be_bytes());
    match target {
        Destination::Ip(IpAddr::V4(ip)) => {
            plain.push(1);
            plain.extend_from_slice(&ip.octets());
        }
        Destination::Ip(IpAddr::V6(ip)) => {
            plain.push(3);
            plain.extend_from_slice(&ip.octets());
        }
        Destination::Domain(host) => {
            plain.extend_from_slice(&[2, host.len() as u8]);
            plain.extend_from_slice(host.as_bytes());
        }
    }
    let offset = plain.len();
    plain.resize(offset + margin, 0);
    random(&mut plain[offset..])?;
    let checksum = fnv(&plain);
    plain.extend_from_slice(&checksum.to_be_bytes());
    let mut length = (plain.len() as u16).to_be_bytes().to_vec();
    let key = kdf::kdf(
        &config.key,
        &[b"VMess Header AEAD Key_Length", &auth, connection_nonce],
    );
    let iv = kdf::kdf(
        &config.key,
        &[b"VMess Header AEAD Nonce_Length", &auth, connection_nonce],
    );
    seal(&key[..16], &iv[..12], &auth, &mut length)?;
    let key = kdf::kdf(
        &config.key,
        &[b"VMess Header AEAD Key", &auth, connection_nonce],
    );
    let iv = kdf::kdf(
        &config.key,
        &[b"VMess Header AEAD Nonce", &auth, connection_nonce],
    );
    seal(&key[..16], &iv[..12], &auth, &mut plain)?;
    let mut result = Vec::with_capacity(42 + plain.len());
    result.extend_from_slice(&auth);
    result.extend_from_slice(&length);
    result.extend_from_slice(connection_nonce);
    result.extend_from_slice(&plain);
    Ok((result, session))
}

pub(crate) fn open(key: &[u8], iv: &[u8], aad: &[u8], data: &mut [u8]) -> io::Result<()> {
    let key = aead::UnboundKey::new(&aead::AES_128_GCM, key)
        .map_err(|_| invalid("invalid VMess header key"))?;
    let nonce = aead::Nonce::try_assume_unique_for_key(iv)
        .map_err(|_| invalid("invalid VMess header nonce"))?;
    aead::LessSafeKey::new(key)
        .open_in_place(nonce, aead::Aad::from(aad), data)
        .map_err(|_| invalid("VMess header authentication failed"))?;
    Ok(())
}
fn seal(key: &[u8], iv: &[u8], aad: &[u8], data: &mut Vec<u8>) -> io::Result<()> {
    let key = aead::UnboundKey::new(&aead::AES_128_GCM, key)
        .map_err(|_| invalid("invalid VMess header key"))?;
    let nonce = aead::Nonce::try_assume_unique_for_key(iv)
        .map_err(|_| invalid("invalid VMess header nonce"))?;
    aead::LessSafeKey::new(key)
        .seal_in_place_append_tag(nonce, aead::Aad::from(aad), data)
        .map_err(|_| invalid("cannot seal VMess header"))
}

#[cfg(test)]
pub(crate) fn response_for_test(session: &Session) -> Vec<u8> {
    let mut length = 4u16.to_be_bytes().to_vec();
    let mut header = vec![session.response_v, 0, 0, 0];
    let key = kdf::kdf(&session.response_key, &[b"AEAD Resp Header Len Key"]);
    let iv = kdf::kdf(&session.response_iv, &[b"AEAD Resp Header Len IV"]);
    seal(&key[..16], &iv[..12], &[], &mut length).unwrap();
    let key = kdf::kdf(&session.response_key, &[b"AEAD Resp Header Key"]);
    let iv = kdf::kdf(&session.response_iv, &[b"AEAD Resp Header IV"]);
    seal(&key[..16], &iv[..12], &[], &mut header).unwrap();
    length.extend_from_slice(&header);
    length
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn authenticated_response_lengths_are_bounded_before_allocation() {
        let session = Session::from_request([0x31; 16], [0x62; 16], 7);
        let key = kdf::kdf(&session.response_key, &[b"AEAD Resp Header Len Key"]);
        let iv = kdf::kdf(&session.response_iv, &[b"AEAD Resp Header Len IV"]);
        for length in [0u16, 3, 4, 259, 260, 65535] {
            let mut data = length.to_be_bytes().to_vec();
            seal(&key[..16], &iv[..12], &[], &mut data).unwrap();
            let result = session.response_length(&mut data);
            assert_eq!(result.is_ok(), (4..=259).contains(&length));
        }
        let mut response = response_for_test(&session);
        response[0] ^= 1;
        assert!(session.response_length(&mut response[..18]).is_err());
        let other = Session::from_request([0x31; 16], [0x62; 16], 8);
        let mut wrong_v = response_for_test(&other);
        assert!(session.response_header(&mut wrong_v[18..]).is_err());
        let wrong_key = Session::from_request([0x32; 16], [0x62; 16], 7);
        let mut response = response_for_test(&session);
        assert!(wrong_key.response_length(&mut response[..18]).is_err());
    }
}
