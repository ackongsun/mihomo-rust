use ring::rand::SecureRandom;
use rustls::client::{ClientHelloCallback, ClientHelloProfile};

use crate::auth::RealityConfigError;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Fingerprint {
    Chrome120,
    Firefox120,
}

impl Fingerprint {
    pub(crate) fn parse(value: &str) -> Result<Self, RealityConfigError> {
        match value {
            "chrome" | "chrome120" => Ok(Self::Chrome120),
            "firefox" | "firefox120" => Ok(Self::Firefox120),
            _ => Err(RealityConfigError::Fingerprint),
        }
    }

    pub(crate) fn fallback_name(requested: Option<&str>) -> &'static str {
        match requested
            .and_then(|value| Self::parse(value).ok())
            .unwrap_or(Self::Chrome120)
        {
            Self::Chrome120 => "chrome120",
            Self::Firefox120 => "firefox120",
        }
    }
}

pub(crate) struct Hello {
    pub(crate) ciphers: Vec<u16>,
    extensions: Vec<(u16, Vec<u8>)>,
}

impl Hello {
    pub(crate) fn parse(raw: &[u8]) -> Result<Self, rustls::Error> {
        if raw.len() < 39
            || raw.len() > 16_384
            || raw[0] != 1
            || ((raw[1] as usize) << 16 | (raw[2] as usize) << 8 | raw[3] as usize) != raw.len() - 4
        {
            return Err(error("ClientHello encoding is invalid"));
        }
        let mut cursor = 39 + raw[38] as usize;
        let cipher_bytes = vector(raw, &mut cursor)?;
        if !cipher_bytes.len().is_multiple_of(2) {
            return Err(error("ClientHello cipher vector is invalid"));
        }
        let ciphers = cipher_bytes
            .as_chunks::<2>()
            .0
            .iter()
            .map(|n| u16::from_be_bytes([n[0], n[1]]))
            .collect();
        let compression_length =
            *raw.get(cursor)
                .ok_or_else(|| error("ClientHello compression is missing"))? as usize;
        cursor += 1 + compression_length;
        let encoded = vector(raw, &mut cursor)?;
        if cursor != raw.len() {
            return Err(error("ClientHello has trailing data"));
        }
        let mut position = 0;
        let mut extensions = Vec::new();
        while position < encoded.len() {
            let kind = read_u16(encoded, &mut position)?;
            let payload = vector(encoded, &mut position)?.to_vec();
            if extensions.iter().any(|(existing, _)| *existing == kind) {
                return Err(error("ClientHello has duplicate extensions"));
            }
            extensions.push((kind, payload));
        }
        Ok(Self {
            ciphers,
            extensions,
        })
    }

    pub(crate) fn extension(&self, kind: u16) -> Option<&[u8]> {
        self.extensions
            .iter()
            .find(|(n, _)| *n == kind)
            .map(|(_, data)| data.as_slice())
    }
}

fn read_u16(input: &[u8], cursor: &mut usize) -> Result<u16, rustls::Error> {
    let end = cursor
        .checked_add(2)
        .ok_or_else(|| error("ClientHello length overflow"))?;
    let bytes = input
        .get(*cursor..end)
        .ok_or_else(|| error("ClientHello is truncated"))?;
    *cursor = end;
    Ok(u16::from_be_bytes([bytes[0], bytes[1]]))
}

fn vector<'a>(input: &'a [u8], cursor: &mut usize) -> Result<&'a [u8], rustls::Error> {
    let length = read_u16(input, cursor)? as usize;
    let end = cursor
        .checked_add(length)
        .ok_or_else(|| error("ClientHello length overflow"))?;
    let data = input
        .get(*cursor..end)
        .ok_or_else(|| error("ClientHello vector is truncated"))?;
    *cursor = end;
    Ok(data)
}

fn words(values: &[u16]) -> Vec<u8> {
    values.iter().flat_map(|n| n.to_be_bytes()).collect()
}

fn vector_words(values: &[u16]) -> Vec<u8> {
    let mut result = ((values.len() * 2) as u16).to_be_bytes().to_vec();
    result.extend(words(values));
    result
}

fn ech(fingerprint: Fingerprint, random: &[u8]) -> Vec<u8> {
    let length = if fingerprint == Fingerprint::Firefox120 {
        239
    } else {
        [144, 176, 208, 240][random[0] as usize % 4]
    };
    // ECHClientHelloOuter: type, HKDF-SHA256/AEAD, config ID, enc, payload.
    let mut payload = vec![
        0,
        0,
        1,
        0,
        if fingerprint == Fingerprint::Firefox120 && random[1] & 1 == 1 {
            3
        } else {
            1
        },
        random[2],
        0,
        32,
    ];
    payload.extend_from_slice(&random[3..35]);
    payload.extend_from_slice(&(length as u16).to_be_bytes());
    payload.extend_from_slice(&random[35..35 + length]);
    payload
}

impl ClientHelloCallback for Fingerprint {
    fn customize(&self, raw: &[u8]) -> Result<ClientHelloProfile, rustls::Error> {
        let hello = Hello::parse(raw)?;
        if hello.ciphers.is_empty() {
            return Err(error("ClientHello cipher vector is empty"));
        }
        let mut random = [0; 320];
        ring::rand::SystemRandom::new()
            .fill(&mut random)
            .map_err(|_| error("ClientHello random generation failed"))?;
        let sni = hello
            .extension(0)
            .ok_or_else(|| error("ClientHello SNI is missing"))?
            .to_vec();
        let shares = hello
            .extension(51)
            .ok_or_else(|| error("ClientHello key shares are missing"))?;
        let alpn = hello
            .extension(16)
            .ok_or_else(|| error("ClientHello ALPN is missing"))?
            .to_vec();
        let grease = |byte: u8| (u16::from(byte & 15) * 0x1010) + 0x0a0a;
        let grease_cipher = grease(random[280]);
        let grease_group = grease(random[281]);
        let grease_ext1 = grease(random[282]);
        let mut grease_ext2 = grease(random[283]);
        if grease_ext1 == grease_ext2 {
            grease_ext2 = grease(random[283].wrapping_add(1) & 15);
        }
        let signatures: &[u16] = match self {
            Self::Chrome120 => &[
                0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601,
            ],
            Self::Firefox120 => &[
                0x0403, 0x0503, 0x0603, 0x0804, 0x0805, 0x0806, 0x0401, 0x0501, 0x0601, 0x0203,
                0x0201,
            ],
        };
        let chrome_groups = [grease_group, 29, 23, 24];
        let mut extensions = vec![
            (0, sni),
            (23, vec![]),
            (65281, vec![0]),
            (
                10,
                vector_words(if *self == Self::Chrome120 {
                    &chrome_groups
                } else {
                    &[29, 23, 24, 25, 256, 257]
                }),
            ),
            (11, vec![1, 0]),
            (35, vec![]),
            (16, alpn),
            (5, vec![1, 0, 0, 0, 0]),
        ];
        if *self == Self::Firefox120 {
            if shares.len() != 107
                || shares[2..6] != [0, 29, 0, 32]
                || shares[38..42] != [0, 23, 0, 65]
            {
                return Err(error(
                    "Firefox120 requires actual X25519 and P256 key shares",
                ));
            }
            extensions.extend([
                (34, vector_words(&[0x0403, 0x0503, 0x0603, 0x0203])),
                (51, shares.to_vec()),
                (43, vec![4, 3, 4, 3, 3]),
                (13, vector_words(signatures)),
                (45, vec![1, 1]),
                (28, vec![0x40, 1]),
                (0xfe0d, ech(*self, &random)),
            ]);
        } else {
            if shares.len() != 38 || shares[2..6] != [0, 29, 0, 32] {
                return Err(error("Chrome120 requires an actual X25519 key share"));
            }
            let mut key_shares = vec![0, 41];
            key_shares.extend_from_slice(&grease_group.to_be_bytes());
            key_shares.extend_from_slice(&[0, 1, 0]);
            key_shares.extend_from_slice(&shares[2..]);
            let mut versions = vec![6];
            versions.extend_from_slice(&grease(random[284]).to_be_bytes());
            versions.extend_from_slice(&[3, 4, 3, 3]);
            extensions.extend([
                (13, vector_words(signatures)),
                (18, vec![]),
                (51, key_shares),
                (45, vec![1, 1]),
                (43, versions),
                (27, vec![2, 0, 2]), // Brotli certificate decompression is enabled.
                (17513, vec![0, 3, 2, b'h', b'2']),
                (0xfe0d, ech(*self, &random)),
            ]);
            // Chrome randomizes ordinary extension positions, retaining GREASE
            // endpoints and any length-dependent padding at the end.
            for i in (1..extensions.len()).rev() {
                let j = random[285 + i] as usize % (i + 1);
                extensions.swap(i, j);
            }
            extensions.insert(0, (grease_ext1, vec![]));
            extensions.push((grease_ext2, vec![0]));
        }
        let cipher_suites = match self {
            Self::Chrome120 => vec![
                grease_cipher,
                0x1301,
                0x1302,
                0x1303,
                0xc02b,
                0xc02f,
                0xc02c,
                0xc030,
                0xcca9,
                0xcca8,
                0xc013,
                0xc014,
                0x009c,
                0x009d,
                0x002f,
                0x0035,
            ],
            Self::Firefox120 => vec![
                0x1301, 0x1303, 0x1302, 0xc02b, 0xc02f, 0xcca9, 0xcca8, 0xc02c, 0xc030, 0xc00a,
                0xc009, 0xc013, 0xc014, 0x009c, 0x009d, 0x002f, 0x0035,
            ],
        };
        if *self == Self::Chrome120 {
            let unpadded_length = 4
                + 2
                + 32
                + 1
                + 32
                + 2
                + cipher_suites.len() * 2
                + 2
                + 2
                + extensions
                    .iter()
                    .map(|(_, bytes)| bytes.len() + 4)
                    .sum::<usize>();
            if (256..512).contains(&unpadded_length) {
                let padding_length = (512 - unpadded_length).saturating_sub(4).max(1);
                extensions.push((21, vec![0; padding_length]));
            }
        }
        let mut encoded = vec![0, 0];
        for (kind, bytes) in extensions {
            encoded.extend_from_slice(&kind.to_be_bytes());
            encoded.extend_from_slice(&(bytes.len() as u16).to_be_bytes());
            encoded.extend_from_slice(&bytes);
        }
        let length = (encoded.len() - 2) as u16;
        encoded[..2].copy_from_slice(&length.to_be_bytes());
        Ok(ClientHelloProfile {
            cipher_suites,
            extensions: encoded,
        })
    }
}

fn error(message: &'static str) -> rustls::Error {
    rustls::Error::General(message.into())
}
