// Adapted from shoes 0.3.2 src/vmess/sha2.rs (MIT).
// Copyright (c) 2021-2023 Alex Lau. See LICENSE-shoes.
use ring::digest::{Context, SHA256};

trait Hash {
    fn copy(&self) -> Box<dyn Hash>;
    fn update(&mut self, data: &[u8]);
    fn finish(&mut self) -> [u8; 32];
}

struct Sha(Context);
impl Hash for Sha {
    fn copy(&self) -> Box<dyn Hash> {
        Box::new(Self(self.0.clone()))
    }
    fn update(&mut self, data: &[u8]) {
        self.0.update(data);
    }
    fn finish(&mut self) -> [u8; 32] {
        self.0.clone().finish().as_ref().try_into().unwrap()
    }
}

struct Recursive {
    inner: Box<dyn Hash>,
    outer: Box<dyn Hash>,
    opad: [u8; 64],
}

impl Recursive {
    fn new(key: &[u8], outer: Box<dyn Hash>) -> Self {
        // All paths are fixed protocol constants, a 16-byte AuthID or an
        // 8-byte connection nonce, bounded below SHA256's block length.
        assert!(key.len() <= 64);
        let mut ipad = [0x36; 64];
        let mut opad = [0x5c; 64];
        for (index, byte) in key.iter().enumerate() {
            ipad[index] ^= byte;
            opad[index] ^= byte;
        }
        let mut inner = outer.copy();
        inner.update(&ipad);
        Self { inner, outer, opad }
    }
}
impl Hash for Recursive {
    fn copy(&self) -> Box<dyn Hash> {
        Box::new(Self {
            inner: self.inner.copy(),
            outer: self.outer.copy(),
            opad: self.opad,
        })
    }
    fn update(&mut self, data: &[u8]) {
        self.inner.update(data);
    }
    fn finish(&mut self) -> [u8; 32] {
        self.outer.update(&self.opad);
        self.outer.update(&self.inner.finish());
        self.outer.finish()
    }
}

/// VMess's nested HMAC construction, not ordinary chained HKDF.
pub(crate) fn kdf(key: &[u8], path: &[&[u8]]) -> [u8; 32] {
    let mut current = Recursive::new(b"VMess AEAD KDF", Box::new(Sha(Context::new(&SHA256))));
    for item in path {
        current = Recursive::new(item, Box::new(current));
    }
    current.update(key);
    current.finish()
}
