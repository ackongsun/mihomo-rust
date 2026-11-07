// Framing/masking order adapted from shoes 0.3.2 vmess_stream.rs (MIT).
// Copyright (c) 2021-2023 Alex Lau. See LICENSE-shoes.
// Cipher primitives and SHAKE are supplied by ring and RustCrypto.
use super::*;
use md5::{Digest, Md5};
use ring::{
    aead,
    rand::{SecureRandom, SystemRandom},
};
use sha3::digest::{ExtendableOutput, Update, XofReader};

pub(crate) struct Direction {
    key: Option<aead::LessSafeKey>,
    iv: [u8; 16],
    mask: Option<sha3::Shake128Reader>,
    padding: bool,
    pub(crate) counter: u32,
}

impl Direction {
    pub(crate) fn new(
        security: Security,
        key: [u8; 16],
        iv: [u8; 16],
        masked: bool,
        padding: bool,
    ) -> io::Result<Self> {
        let key = match security {
            Security::None => None,
            Security::Aes => Some(aead::UnboundKey::new(&aead::AES_128_GCM, &key)),
            Security::ChaCha => {
                let first = Md5::digest(key);
                let second = Md5::digest(first);
                let mut chacha = [0; 32];
                chacha[..16].copy_from_slice(&first);
                chacha[16..].copy_from_slice(&second);
                Some(aead::UnboundKey::new(&aead::CHACHA20_POLY1305, &chacha))
            }
        }
        .transpose()
        .map_err(|_| invalid("invalid VMess body key"))?
        .map(aead::LessSafeKey::new);
        let mask = if masked {
            let mut shake = sha3::Shake128::default();
            Update::update(&mut shake, &iv);
            Some(shake.finalize_xof())
        } else {
            None
        };
        Ok(Self {
            key,
            iv,
            mask,
            padding: padding && masked,
            counter: 0,
        })
    }
    pub(crate) fn tag_len(&self) -> usize {
        if self.key.is_some() {
            16
        } else {
            0
        }
    }
    fn nonce(&mut self) -> io::Result<aead::Nonce> {
        if self.counter >= 65536 {
            return Err(invalid("VMess body nonce budget exhausted"));
        }
        let mut nonce = [0; 12];
        nonce[..2].copy_from_slice(&(self.counter as u16).to_be_bytes());
        nonce[2..].copy_from_slice(&self.iv[2..12]);
        self.counter += 1;
        Ok(aead::Nonce::assume_unique_for_key(nonce))
    }
    fn next_mask(&mut self) -> (usize, u16) {
        let Some(mask) = &mut self.mask else {
            return (0, 0);
        };
        let mut bytes = [0; 2];
        let padding = if self.padding {
            XofReader::read(mask, &mut bytes);
            usize::from(u16::from_be_bytes(bytes) % 64)
        } else {
            0
        };
        XofReader::read(mask, &mut bytes);
        (padding, u16::from_be_bytes(bytes))
    }
    pub(crate) fn maximum_payload(&self) -> usize {
        65535 - self.tag_len() - if self.padding { 63 } else { 0 }
    }
    pub(crate) fn encode(&mut self, payload: &[u8], wire: &mut Vec<u8>) -> io::Result<()> {
        if payload.len() > self.maximum_payload() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "VMess packet exceeds its wire limit",
            ));
        }
        if self.key.is_some() && self.counter >= 65536 {
            return Err(invalid("VMess body nonce budget exhausted"));
        }
        let (padding, mask) = self.next_mask();
        let mut padding_bytes = [0; 63];
        SystemRandom::new()
            .fill(&mut padding_bytes[..padding])
            .map_err(|_| io::Error::other("cannot generate VMess padding"))?;
        let length = payload.len() + self.tag_len() + padding;
        wire.clear();
        // Avoid Vec's geometric growth exceeding the fixed wire budget.
        wire.reserve_exact(2 + length);
        wire.extend_from_slice(&((length as u16) ^ mask).to_be_bytes());
        wire.extend_from_slice(payload);
        if self.key.is_some() {
            let nonce = self.nonce()?;
            let tag = self
                .key
                .as_ref()
                .unwrap()
                .seal_in_place_separate_tag(nonce, aead::Aad::empty(), &mut wire[2..])
                .map_err(|_| invalid("cannot seal VMess body"))?;
            wire.extend_from_slice(tag.as_ref());
        }
        wire.extend_from_slice(&padding_bytes[..padding]);
        Ok(())
    }
    pub(crate) fn decode_length(&mut self, prefix: [u8; 2]) -> io::Result<(usize, usize)> {
        let (padding, mask) = self.next_mask();
        let length = usize::from(u16::from_be_bytes(prefix) ^ mask);
        if length < padding + self.tag_len() {
            return Err(invalid(
                "VMess record is shorter than padding or authentication tag",
            ));
        }
        Ok((length, padding))
    }
    pub(crate) fn open(&mut self, wire: &mut [u8], padding: usize) -> io::Result<usize> {
        if wire.len() < padding + self.tag_len() {
            return Err(invalid(
                "VMess record is shorter than padding or authentication tag",
            ));
        }
        let length = wire.len() - padding;
        let size = length - self.tag_len();
        if self.key.is_some() {
            let nonce = self.nonce()?;
            self.key
                .as_ref()
                .unwrap()
                .open_in_place(nonce, aead::Aad::empty(), &mut wire[..length])
                .map_err(|_| invalid("VMess body authentication failed"))?;
        }
        Ok(size)
    }
}
