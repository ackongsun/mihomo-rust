//! Bounded, caller-buffer SS2022 UDP framing. The ecosystem supplies AEAD;
//! this module owns only two authenticated server sessions and replay windows.

use std::fmt;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::ops::Range;
use std::sync::Arc;
use std::time::{Duration, Instant};

use aes::cipher::{BlockDecrypt, BlockEncrypt, KeyInit};
use aes::{Aes128, Aes256, Block};
use shadowsocks::crypto::{v2::udp::UdpCipher, CipherKind};

use super::Keys;
use crate::{invalid_data, invalid_input, SsConfig, SsContext, MAX_UDP_BUFFER, MAX_UDP_WIRE};

/// One outbound UDP association. Classic AEAD keeps its shared salt filter;
/// SS2022 keeps its packet counters and bounded receive state here.
pub struct SsUdpSession {
    context: SsContext,
    config: Arc<SsConfig>,
    session: Option<Session>,
}

impl fmt::Debug for SsUdpSession {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        out.debug_struct("SsUdpSession").finish_non_exhaustive()
    }
}

impl SsUdpSession {
    pub fn new(context: SsContext, config: Arc<SsConfig>) -> io::Result<Self> {
        let session = if let Some(keys) = &config.aead2022 {
            let mut bytes = [0; 8];
            getrandom::fill(&mut bytes)
                .map_err(|_| io::Error::other("Shadowsocks UDP session randomness failed"))?;
            Some(Session::new(keys.clone(), u64::from_be_bytes(bytes)))
        } else {
            None
        };
        Ok(Self {
            context,
            config,
            session,
        })
    }

    /// Encode into initialized caller storage. Capacity and wire limits are
    /// checked before moving an overlapping payload or consuming a packet ID.
    pub fn encode_udp(
        &mut self,
        target: SocketAddr,
        buffer: &mut [u8],
        payload_start: usize,
        payload_end: usize,
    ) -> io::Result<usize> {
        match &mut self.session {
            Some(session) => {
                session.encode_at(target, buffer, payload_start, payload_end, super::now()?)
            }
            None => {
                self.context
                    .encode_udp(&self.config, target, buffer, payload_start, payload_end)
            }
        }
    }

    /// Authentication and all semantic checks precede receive-state changes.
    /// As with classic AEAD, discard the supplied buffer after an error.
    pub fn decode_udp(&mut self, buffer: &mut [u8]) -> io::Result<(SocketAddr, Range<usize>)> {
        match &mut self.session {
            Some(session) => session.decode_at(buffer, super::now()?, Instant::now()),
            None => self.context.decode_udp(&self.config, buffer),
        }
    }
}

struct Session {
    keys: Arc<Keys>,
    client_id: u64,
    next_packet: Option<u64>,
    outgoing: UdpCipher,
    current: Option<Remote>,
    previous: Option<Remote>,
}

struct Remote {
    id: u64,
    cipher: UdpCipher,
    window: ReplayWindow,
    last_seen: Instant,
}

impl Session {
    fn new(keys: Arc<Keys>, client_id: u64) -> Self {
        let outgoing = UdpCipher::new(
            keys.method,
            keys.keys.last().expect("validated keys"),
            client_id,
        );
        Self {
            keys,
            client_id,
            next_packet: Some(0),
            outgoing,
            current: None,
            previous: None,
        }
    }

    fn encode_at(
        &mut self,
        target: SocketAddr,
        buffer: &mut [u8],
        payload_start: usize,
        payload_end: usize,
        now: u64,
    ) -> io::Result<usize> {
        if target.port() == 0
            || buffer.len() > MAX_UDP_BUFFER
            || payload_start > payload_end
            || payload_end > buffer.len()
        {
            return Err(invalid_input("Shadowsocks UDP buffer or target is invalid"));
        }
        let chacha = is_chacha(self.keys.method);
        let identity_len = if chacha {
            0
        } else {
            (self.keys.keys.len() - 1) * 16
        };
        let nonce_len = if chacha { 24 } else { 0 };
        let encrypted_start = if chacha { 24 } else { 16 + identity_len };
        let address_len = if target.is_ipv4() { 7 } else { 19 };
        // Padding is optional on requests. Zero padding avoids wasting the
        // caller's bounded capacity and leaves no uninitialized padding bytes.
        let body_start = nonce_len + 16 + identity_len;
        let payload_offset = body_start + 11 + address_len;
        let wire_len = payload_offset + (payload_end - payload_start) + 16;
        if wire_len > MAX_UDP_WIRE || wire_len > buffer.len() {
            return Err(invalid_input(
                "Shadowsocks UDP packet exceeds its buffer or wire limit",
            ));
        }
        let packet_id = self
            .next_packet
            .ok_or_else(|| invalid_input("Shadowsocks UDP packet counter is exhausted"))?;
        let mut nonce = [0; 24];
        if chacha {
            getrandom::fill(&mut nonce)
                .map_err(|_| io::Error::other("Shadowsocks UDP nonce randomness failed"))?;
        }
        buffer.copy_within(payload_start..payload_end, payload_offset);
        buffer[..nonce_len].copy_from_slice(&nonce[..nonce_len]);
        buffer[nonce_len..nonce_len + 8].copy_from_slice(&self.client_id.to_be_bytes());
        buffer[nonce_len + 8..nonce_len + 16].copy_from_slice(&packet_id.to_be_bytes());
        if !chacha {
            for index in 0..self.keys.keys.len() - 1 {
                let hash = blake3::hash(&self.keys.keys[index + 1]);
                let start = 16 + index * 16;
                for n in 0..16 {
                    buffer[start + n] = buffer[n] ^ hash.as_bytes()[n];
                }
                block_encrypt(&self.keys.keys[index], &mut buffer[start..start + 16]);
            }
        }
        buffer[body_start] = 0;
        buffer[body_start + 1..body_start + 9].copy_from_slice(&now.to_be_bytes());
        buffer[body_start + 9..body_start + 11].fill(0);
        write_address(target, &mut buffer[body_start + 11..payload_offset]);
        buffer[wire_len - 16..wire_len].fill(0);
        if chacha {
            self.outgoing
                .encrypt_packet(&nonce, &mut buffer[encrypted_start..wire_len]);
        } else {
            let mut packet_nonce = [0; 12];
            packet_nonce.copy_from_slice(&buffer[4..16]);
            self.outgoing
                .encrypt_packet(&packet_nonce, &mut buffer[encrypted_start..wire_len]);
            block_encrypt(&self.keys.keys[0], &mut buffer[..16]);
        }
        self.next_packet = packet_id.checked_add(1);
        Ok(wire_len)
    }

    fn decode_at(
        &mut self,
        buffer: &mut [u8],
        now: u64,
        mono_now: Instant,
    ) -> io::Result<(SocketAddr, Range<usize>)> {
        let chacha = is_chacha(self.keys.method);
        let nonce_len = if chacha { 24 } else { 0 };
        // server header: SID/PID + direction/time/client SID/padding + IP/port.
        if buffer.len() < nonce_len + 16 + 19 + 7 + 16 || buffer.len() > MAX_UDP_WIRE {
            return Err(invalid_data("Shadowsocks UDP packet length is invalid"));
        }
        let user_key = self.keys.keys.last().expect("validated keys");
        // ChaCha encrypts the session header as well and uses the master PSK.
        // Its existing outgoing cipher is identical to every receive cipher.
        if chacha {
            let (nonce, body) = buffer.split_at_mut(24);
            if !self.outgoing.decrypt_packet(nonce, body) {
                return Err(invalid_data("Shadowsocks UDP authentication failed"));
            }
        } else {
            block_decrypt(user_key, &mut buffer[..16]);
        }
        let id = read_u64(&buffer[nonce_len..nonce_len + 8]);
        let packet_id = read_u64(&buffer[nonce_len + 8..nonce_len + 16]);
        let known = self
            .current
            .as_ref()
            .filter(|remote| remote.id == id)
            .or_else(|| self.previous.as_ref().filter(|remote| remote.id == id));
        // A new cipher remains local until authentication and every header
        // check succeed. No thread-local cipher cache or peer map is involved.
        let candidate = if known.is_none() {
            Some(UdpCipher::new(self.keys.method, user_key, id))
        } else {
            None
        };
        if !chacha {
            let cipher = known
                .map(|remote| &remote.cipher)
                .or(candidate.as_ref())
                .expect("candidate cipher");
            let (header, body) = buffer.split_at_mut(16);
            if !cipher.decrypt_packet(&header[4..16], body) {
                return Err(invalid_data("Shadowsocks UDP authentication failed"));
            }
        }
        let start = nonce_len + 16;
        let plain_end = buffer.len() - 16;
        let body = &buffer[start..plain_end];
        if body[0] != 1 || read_u64(&body[1..9]).abs_diff(now) > 30 {
            return Err(invalid_data(
                "Shadowsocks UDP direction or timestamp is invalid",
            ));
        }
        if read_u64(&body[9..17]) != self.client_id {
            return Err(invalid_data(
                "Shadowsocks UDP client session binding is invalid",
            ));
        }
        let padding = u16::from_be_bytes([body[17], body[18]]) as usize;
        let address_start = start + 19 + padding;
        let address_bytes = buffer
            .get(address_start..plain_end)
            .ok_or_else(|| invalid_data("Shadowsocks UDP padding is invalid"))?;
        let (source, address_len) = read_address(address_bytes)?;
        if let Some(remote) = known {
            if !remote.window.check(packet_id) {
                return Err(invalid_data("Shadowsocks UDP packet was replayed"));
            }
        } else if self.previous.as_ref().is_some_and(|remote| {
            mono_now.saturating_duration_since(remote.last_seen) < Duration::from_secs(60)
        }) {
            return Err(invalid_data(
                "Shadowsocks UDP server session changed too quickly",
            ));
        }
        // Commit only a fully valid packet. Duplicate or malformed traffic
        // cannot pin a previous session or poison its replay window.
        if self.current.as_ref().is_some_and(|remote| remote.id == id) {
            let remote = self.current.as_mut().expect("current session");
            remote.window.add(packet_id);
            remote.last_seen = mono_now;
        } else if self.previous.as_ref().is_some_and(|remote| remote.id == id) {
            let remote = self.previous.as_mut().expect("previous session");
            remote.window.add(packet_id);
            remote.last_seen = mono_now;
        } else {
            let mut window = ReplayWindow::new();
            window.add(packet_id);
            let mut previous = self.current.take();
            if let Some(remote) = &mut previous {
                // Start a full quiet period when a session becomes previous.
                remote.last_seen = mono_now;
            }
            self.previous = previous;
            self.current = Some(Remote {
                id,
                cipher: candidate.expect("new session cipher"),
                window,
                last_seen: mono_now,
            });
        }
        Ok((source, address_start + address_len..plain_end))
    }
}

// Go's 128-word ring accepts distance exactly 8128, including counter zero.
struct ReplayWindow {
    last: u64,
    ring: [u64; 128],
}

impl ReplayWindow {
    fn new() -> Self {
        Self {
            last: 0,
            ring: [0; 128],
        }
    }

    fn check(&self, counter: u64) -> bool {
        if counter > self.last {
            return true;
        }
        if self.last - counter > 8128 {
            return false;
        }
        self.ring[((counter >> 6) & 127) as usize] & (1u64 << (counter & 63)) == 0
    }

    fn add(&mut self, counter: u64) {
        if counter > self.last {
            let last_block = self.last >> 6;
            let count = ((counter >> 6) - last_block).min(128);
            for step in 1..=count {
                self.ring[((last_block + step) & 127) as usize] = 0;
            }
            self.last = counter;
        }
        self.ring[((counter >> 6) & 127) as usize] |= 1u64 << (counter & 63);
    }
}

fn is_chacha(method: CipherKind) -> bool {
    method == CipherKind::AEAD2022_BLAKE3_CHACHA20_POLY1305
}

fn block_encrypt(key: &[u8], bytes: &mut [u8]) {
    let block = Block::from_mut_slice(bytes);
    match key.len() {
        16 => Aes128::new_from_slice(key)
            .expect("validated AES key")
            .encrypt_block(block),
        32 => Aes256::new_from_slice(key)
            .expect("validated AES key")
            .encrypt_block(block),
        _ => unreachable!("validated AES key length"),
    }
}

fn block_decrypt(key: &[u8], bytes: &mut [u8]) {
    let block = Block::from_mut_slice(bytes);
    match key.len() {
        16 => Aes128::new_from_slice(key)
            .expect("validated AES key")
            .decrypt_block(block),
        32 => Aes256::new_from_slice(key)
            .expect("validated AES key")
            .decrypt_block(block),
        _ => unreachable!("validated AES key length"),
    }
}

fn read_u64(bytes: &[u8]) -> u64 {
    u64::from_be_bytes(bytes.try_into().expect("fixed checked header"))
}

fn write_address(address: SocketAddr, bytes: &mut [u8]) {
    match address.ip() {
        IpAddr::V4(ip) => {
            bytes[0] = 1;
            bytes[1..5].copy_from_slice(&ip.octets());
        }
        IpAddr::V6(ip) => {
            bytes[0] = 4;
            bytes[1..17].copy_from_slice(&ip.octets());
        }
    }
    let end = bytes.len();
    bytes[end - 2..].copy_from_slice(&address.port().to_be_bytes());
}

fn read_address(bytes: &[u8]) -> io::Result<(SocketAddr, usize)> {
    let (ip, length) = match bytes.first() {
        Some(1) if bytes.len() >= 7 => (
            IpAddr::V4(Ipv4Addr::new(bytes[1], bytes[2], bytes[3], bytes[4])),
            7,
        ),
        Some(4) if bytes.len() >= 19 => {
            let mut address = [0; 16];
            address.copy_from_slice(&bytes[1..17]);
            (IpAddr::V6(Ipv6Addr::from(address)), 19)
        }
        _ => return Err(invalid_data("Shadowsocks UDP source address is invalid")),
    };
    let port = u16::from_be_bytes([bytes[length - 2], bytes[length - 1]]);
    if port == 0 {
        return Err(invalid_data("Shadowsocks UDP source port is zero"));
    }
    Ok((SocketAddr::new(ip, port), length))
}

#[cfg(test)]
#[path = "udp_tests.rs"]
mod tests;
