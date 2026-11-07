//! Bounded structural TLS inspection. Read buffer fragmentation does not consume
//! an observation budget, and unsupported/malformed streams never enable raw IO.

const MAX_HELLO: usize = 16384;
const MAX_RECORDS: usize = 8;

pub(super) struct Inspector {
    client_prefix: [u8; 6],
    client_have: usize,
    tls: bool,
    direct: bool,
    server: ServerHello,
}

impl Inspector {
    pub(super) fn new() -> Self {
        Self {
            client_prefix: [0; 6],
            client_have: 0,
            tls: false,
            direct: false,
            server: ServerHello::new(),
        }
    }

    pub(super) fn observe_client(&mut self, bytes: &[u8]) {
        let take = (6 - self.client_have).min(bytes.len());
        self.client_prefix[self.client_have..self.client_have + take]
            .copy_from_slice(&bytes[..take]);
        self.client_have += take;
        if self.client_have == 6 {
            self.tls |= self.client_prefix[0] == 22
                && self.client_prefix[1] == 3
                && (1..=3).contains(&self.client_prefix[2])
                && self.client_prefix[5] == 1;
        }
    }

    pub(super) fn observe_server(&mut self, bytes: &[u8]) {
        for &byte in bytes {
            if let Some(tls13) = self.server.feed(byte) {
                self.tls = true;
                self.direct = tls13;
            }
            if self.server.done {
                break;
            }
        }
    }

    pub(super) fn is_tls(&self) -> bool {
        self.tls
    }

    pub(super) fn direct_allowed(&self) -> bool {
        self.direct
    }
}

struct ServerHello {
    record: [u8; 5],
    record_have: usize,
    record_left: usize,
    records: usize,
    handshake: [u8; 4],
    handshake_have: usize,
    body: Vec<u8>,
    body_have: usize,
    body_length: usize,
    done: bool,
}

impl ServerHello {
    fn new() -> Self {
        Self {
            record: [0; 5],
            record_have: 0,
            record_left: 0,
            records: 0,
            handshake: [0; 4],
            handshake_have: 0,
            body: vec![0; MAX_HELLO],
            body_have: 0,
            body_length: 0,
            done: false,
        }
    }

    fn feed(&mut self, byte: u8) -> Option<bool> {
        if self.done {
            return None;
        }
        if self.record_left == 0 {
            self.record[self.record_have] = byte;
            self.record_have += 1;
            if self.record_have == 5 {
                self.record_have = 0;
                self.records += 1;
                self.record_left =
                    usize::from(u16::from_be_bytes([self.record[3], self.record[4]]));
                if self.records > MAX_RECORDS
                    || self.record[1] != 3
                    || !(1..=3).contains(&self.record[2])
                    || self.record_left == 0
                    || self.record_left > MAX_HELLO
                    || !matches!(self.record[0], 20 | 22)
                    || (self.record[0] == 20 && (self.record_left != 1 || self.handshake_have != 0))
                {
                    self.done = true;
                }
            }
            return None;
        }
        self.record_left -= 1;
        if self.record[0] == 20 {
            self.done = byte != 1;
            return None;
        }
        if self.handshake_have < 4 {
            self.handshake[self.handshake_have] = byte;
            self.handshake_have += 1;
            if self.handshake_have == 4 {
                self.body_length = (usize::from(self.handshake[1]) << 16)
                    | (usize::from(self.handshake[2]) << 8)
                    | usize::from(self.handshake[3]);
                if self.handshake[0] != 2 || !(38..=MAX_HELLO).contains(&self.body_length) {
                    self.done = true;
                }
            }
            return None;
        }
        self.body[self.body_have] = byte;
        self.body_have += 1;
        if self.body_have == self.body_length {
            self.done = true;
            return parse_hello(&self.body[..self.body_length]);
        }
        None
    }
}

fn parse_hello(body: &[u8]) -> Option<bool> {
    if body.len() < 38 || body[..2] != [3, 3] || body[34] > 32 {
        return None;
    }
    let cipher_offset = 35 + usize::from(body[34]);
    let cipher = u16::from_be_bytes([*body.get(cipher_offset)?, *body.get(cipher_offset + 1)?]);
    if *body.get(cipher_offset + 2)? != 0 {
        return None;
    }
    let mut offset = cipher_offset + 3;
    // TLS1.2 permits an empty extension list or omitted extensions.
    if offset == body.len() {
        return Some(false);
    }
    let length = usize::from(u16::from_be_bytes([
        *body.get(offset)?,
        *body.get(offset + 1)?,
    ]));
    offset += 2;
    if offset + length != body.len() {
        return None;
    }
    let mut version = None;
    while offset < body.len() {
        let kind = u16::from_be_bytes([*body.get(offset)?, *body.get(offset + 1)?]);
        let length = usize::from(u16::from_be_bytes([
            *body.get(offset + 2)?,
            *body.get(offset + 3)?,
        ]));
        offset += 4;
        let extension = body.get(offset..offset.checked_add(length)?)?;
        if kind == 43 {
            if version.is_some() || extension.len() != 2 {
                return None;
            }
            version = Some(u16::from_be_bytes([extension[0], extension[1]]));
        }
        offset += length;
    }
    match version {
        Some(0x0304) if (0x1301..=0x1304).contains(&cipher) => Some(true),
        Some(_) => None,
        None => Some(false),
    }
}
