//! IP parsing, bounded reassembly and MTU fragmentation. Protocol checksums
//! and transport header semantics are supplied by smoltcp/etherparse.
use std::collections::HashMap;
use std::net::IpAddr;
use std::time::Duration;

use etherparse::defrag::{IpDefragBuf, IpFragRange};
use etherparse::{IpFragOffset, IpNumber, Ipv6FragmentHeaderSlice, Ipv6RawExtHeaderSlice};
use smoltcp::phy::ChecksumCapabilities;
use smoltcp::wire::{
    IpProtocol, Ipv4Packet, Ipv4Repr, Ipv6Packet, Ipv6Repr, TcpPacket, TcpRepr, UdpPacket, UdpRepr,
};
use tokio::time::Instant;

pub(crate) const MAX_PACKET: usize = 65575;
pub(crate) const MAX_FRAGMENTS: usize = 4;
const MAX_PIECES: usize = 64;
const FRAGMENT_TIMEOUT: Duration = Duration::from_secs(30);

#[derive(Clone, Copy, Debug)]
pub(crate) struct Metadata {
    pub source: IpAddr,
    pub destination: IpAddr,
    pub protocol: IpProtocol,
    pub header: usize,
    pub length: usize,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
struct FragmentKey {
    source: IpAddr,
    destination: IpAddr,
    id: u32,
    protocol: u8,
}
struct Fragment {
    buffer: IpDefragBuf,
    pieces: Vec<(u16, u16, bool)>,
    created: Instant,
}

pub(crate) struct Packets {
    fragments: HashMap<FragmentKey, Fragment>,
    recycled: Vec<(Vec<u8>, Vec<IpFragRange>)>,
}
impl Packets {
    pub fn new() -> Self {
        Self {
            fragments: HashMap::with_capacity(MAX_FRAGMENTS),
            recycled: Vec::with_capacity(MAX_FRAGMENTS),
        }
    }

    pub fn expire(&mut self, now: Instant) {
        let expired: Vec<_> = self
            .fragments
            .iter()
            .filter_map(|(key, value)| {
                (now.duration_since(value.created) >= FRAGMENT_TIMEOUT).then_some(*key)
            })
            .collect();
        for key in expired {
            if let Some(fragment) = self.fragments.remove(&key) {
                self.recycle(fragment.buffer);
            }
        }
    }

    pub fn next_expiration(&self) -> Option<Instant> {
        self.fragments
            .values()
            .map(|fragment| fragment.created + FRAGMENT_TIMEOUT)
            .min()
    }

    fn recycle(&mut self, buffer: IpDefragBuf) {
        if self.recycled.len() < MAX_FRAGMENTS {
            self.recycled.push(buffer.take_bufs());
        }
    }

    /// `output` is a caller-owned, reusable MAX_PACKET slab. No allocation is
    /// based on an untrusted length. A malformed or incomplete packet is None.
    pub fn process(&mut self, bytes: &[u8], output: &mut [u8], now: Instant) -> Option<Metadata> {
        self.expire(now);
        if bytes.len() > MAX_PACKET {
            return None;
        }
        match bytes.first()? >> 4 {
            4 => {
                let packet = Ipv4Packet::new_checked(bytes).ok()?;
                if packet.total_len() as usize != bytes.len()
                    || !packet.verify_checksum()
                    || bytes[6] & 0x80 != 0
                {
                    return None;
                }
                let source: IpAddr = packet.src_addr().into();
                let destination: IpAddr = packet.dst_addr().into();
                if !unicast(source) || !unicast(destination) {
                    return None;
                }
                // Source-routing and other IPv4 options cannot be silently
                // rewritten. Only padding options are semantically transparent.
                if !bytes[20..packet.header_len() as usize]
                    .iter()
                    .all(|byte| matches!(byte, 0 | 1))
                {
                    return None;
                }
                let protocol = u8::from(packet.next_header());
                if packet.more_frags() || packet.frag_offset() != 0 {
                    self.fragment(
                        FragmentKey {
                            source,
                            destination,
                            id: u32::from(packet.ident()),
                            protocol,
                        },
                        packet.frag_offset(),
                        packet.more_frags(),
                        packet.hop_limit(),
                        packet.payload(),
                        output,
                        now,
                    )
                } else {
                    normalize(
                        source,
                        destination,
                        packet.hop_limit(),
                        protocol,
                        packet.payload(),
                        output,
                    )
                }
            }
            6 => {
                let packet = Ipv6Packet::new_checked(bytes).ok()?;
                if packet.payload_len() as usize + 40 != bytes.len() || packet.payload_len() == 0 {
                    return None;
                }
                let source: IpAddr = packet.src_addr().into();
                let destination: IpAddr = packet.dst_addr().into();
                if !unicast(source) || !unicast(destination) {
                    return None;
                }
                match extension_payload(u8::from(packet.next_header()), packet.payload(), true)? {
                    Payload::Transport(protocol, data) => normalize(
                        source,
                        destination,
                        packet.hop_limit(),
                        protocol,
                        data,
                        output,
                    ),
                    Payload::Fragment {
                        protocol,
                        id,
                        offset,
                        more,
                        data,
                    } => {
                        if offset == 0 && !more {
                            normalize(
                                source,
                                destination,
                                packet.hop_limit(),
                                protocol,
                                data,
                                output,
                            )
                        } else {
                            self.fragment(
                                FragmentKey {
                                    source,
                                    destination,
                                    id,
                                    protocol,
                                },
                                offset,
                                more,
                                packet.hop_limit(),
                                data,
                                output,
                                now,
                            )
                        }
                    }
                }
            }
            _ => None,
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn fragment(
        &mut self,
        key: FragmentKey,
        offset: u16,
        more: bool,
        hop: u8,
        payload: &[u8],
        output: &mut [u8],
        now: Instant,
    ) -> Option<Metadata> {
        let maximum = if key.source.is_ipv4() { 65515 } else { 65535 };
        let end = usize::from(offset).checked_add(payload.len())?;
        if payload.is_empty()
            || end > maximum
            || (more && !payload.len().is_multiple_of(8))
            || !offset.is_multiple_of(8)
        {
            return None;
        }
        if !self.fragments.contains_key(&key) {
            if self.fragments.len() >= MAX_FRAGMENTS {
                return None;
            }
            let (data, sections) = self
                .recycled
                .pop()
                .unwrap_or_else(|| (vec![0; 65536], Vec::with_capacity(MAX_PIECES)));
            self.fragments.insert(
                key,
                Fragment {
                    buffer: IpDefragBuf::new(IpNumber(key.protocol), data, sections),
                    pieces: Vec::with_capacity(MAX_PIECES),
                    created: now,
                },
            );
        }
        let fragment = self.fragments.get_mut(&key)?;
        let start = usize::from(offset);
        // IpDefragBuf validates against an already known terminal end, but a
        // newly arriving terminal can otherwise truncate data below fragments
        // already stored. Validate the entire history before calling add().
        let conflicting_end = fragment.buffer.end().is_some_and(|known| {
            end > usize::from(known)
                || (!more && end != usize::from(known))
                || (more && end >= usize::from(known))
        }) || (!more
            && fragment
                .pieces
                .iter()
                .any(|&(_, previous_end, previous_more)| {
                    usize::from(previous_end) > end
                        || (previous_more && usize::from(previous_end) == end)
                }));
        if conflicting_end {
            let fragment = self.fragments.remove(&key)?;
            self.recycle(fragment.buffer);
            return None;
        }
        for &(old_start, old_end, old_more) in &fragment.pieces {
            if start < usize::from(old_end) && end > usize::from(old_start) {
                if old_start == offset
                    && usize::from(old_end) == end
                    && old_more == more
                    && fragment
                        .buffer
                        .data()
                        .get(start..end)
                        .is_some_and(|old| old == payload)
                {
                    return None;
                }
                // RFC 5722: overlapping IPv6 fragments invalidate the datagram.
                // The same strict policy avoids ambiguous IPv4 interpretation.
                let fragment = self.fragments.remove(&key)?;
                self.recycle(fragment.buffer);
                return None;
            }
        }
        if fragment.pieces.len() == MAX_PIECES {
            let fragment = self.fragments.remove(&key)?;
            self.recycle(fragment.buffer);
            return None;
        }
        let offset_value = IpFragOffset::try_from(offset / 8).ok()?;
        if fragment.buffer.add(offset_value, more, payload).is_err() {
            let fragment = self.fragments.remove(&key)?;
            self.recycle(fragment.buffer);
            return None;
        }
        fragment.pieces.push((offset, end as u16, more));
        if !fragment.buffer.is_complete() {
            return None;
        }
        let fragment = self.fragments.remove(&key)?;
        let result = normalize(
            key.source,
            key.destination,
            hop,
            key.protocol,
            fragment.buffer.data(),
            output,
        );
        self.recycle(fragment.buffer);
        result
    }
}

pub(crate) fn unicast(ip: IpAddr) -> bool {
    !ip.is_unspecified()
        && !ip.is_multicast()
        && !matches!(ip, IpAddr::V4(v4) if v4.is_broadcast())
        && !matches!(ip, IpAddr::V6(v6) if v6.to_ipv4_mapped().is_some())
}

enum Payload<'a> {
    Transport(u8, &'a [u8]),
    Fragment {
        protocol: u8,
        id: u32,
        offset: u16,
        more: bool,
        data: &'a [u8],
    },
}
fn extension_payload(
    mut protocol: u8,
    mut bytes: &[u8],
    allow_fragment: bool,
) -> Option<Payload<'_>> {
    for _ in 0..8 {
        match protocol {
            0 | 43 | 60 => {
                let header = Ipv6RawExtHeaderSlice::from_slice(bytes).ok()?;
                let length = header.slice().len();
                if protocol == 43 {
                    if bytes[3] != 0 {
                        return None;
                    }
                } else {
                    // Honor IPv6 option discard semantics; padding and Router
                    // Alert are understood. Unknown skippable options are safe.
                    let mut options = &bytes[2..length];
                    while let Some(&kind) = options.first() {
                        if kind == 0 {
                            options = &options[1..];
                            continue;
                        }
                        let size = usize::from(*options.get(1)?) + 2;
                        if size > options.len() || (kind != 1 && kind != 5 && kind & 0xc0 != 0) {
                            return None;
                        }
                        if kind == 5 && size != 4 {
                            return None;
                        }
                        options = &options[size..];
                    }
                }
                protocol = header.next_header().0;
                bytes = &bytes[length..];
            }
            44 if allow_fragment => {
                let fragment = Ipv6FragmentHeaderSlice::from_slice(bytes).ok()?;
                // The reserved byte and reserved offset bits must be zero.
                if bytes[1] != 0 || bytes[3] & 0x06 != 0 {
                    return None;
                }
                return Some(Payload::Fragment {
                    protocol: fragment.next_header().0,
                    id: fragment.identification(),
                    offset: fragment.fragment_offset().byte_offset(),
                    more: fragment.more_fragments(),
                    data: &bytes[8..],
                });
            }
            6 | 17 | 1 | 58 => return Some(Payload::Transport(protocol, bytes)),
            _ => return None,
        }
    }
    None
}

fn normalize(
    source: IpAddr,
    destination: IpAddr,
    hop: u8,
    protocol: u8,
    payload: &[u8],
    output: &mut [u8],
) -> Option<Metadata> {
    let (protocol, payload) = if source.is_ipv6() {
        match extension_payload(protocol, payload, false)? {
            Payload::Transport(protocol, bytes) => (protocol, bytes),
            Payload::Fragment { .. } => return None,
        }
    } else {
        (protocol, payload)
    };
    let protocol = IpProtocol::from(protocol);
    if hop == 0
        || (source.is_ipv4() && protocol == IpProtocol::Icmpv6)
        || (source.is_ipv6() && protocol == IpProtocol::Icmp)
    {
        return None;
    }
    let src = source.into();
    let dst = destination.into();
    match protocol {
        IpProtocol::Tcp => {
            let packet = TcpPacket::new_checked(payload).ok()?;
            if packet.src_port() == 0
                || packet.dst_port() == 0
                || (packet.syn() && (packet.fin() || packet.rst()))
            {
                return None;
            }
            TcpRepr::parse(&packet, &src, &dst, &ChecksumCapabilities::default()).ok()?;
        }
        IpProtocol::Udp => {
            let packet = UdpPacket::new_checked(payload).ok()?;
            // smoltcp 0.12's checksum primitive accepts an omitted checksum
            // for either family; IPv6 requires a nonzero checksum on the wire.
            if usize::from(packet.len()) != payload.len()
                || (source.is_ipv6() && packet.checksum() == 0)
            {
                return None;
            }
            UdpRepr::parse(&packet, &src, &dst, &ChecksumCapabilities::default()).ok()?;
        }
        IpProtocol::Icmp | IpProtocol::Icmpv6 => {}
        _ => return None,
    }
    let header = emit_header(source, destination, protocol, hop, payload.len(), output)?;
    output
        .get_mut(header..header + payload.len())?
        .copy_from_slice(payload);
    Some(Metadata {
        source,
        destination,
        protocol,
        header,
        length: header + payload.len(),
    })
}

pub(crate) fn emit_header(
    source: IpAddr,
    destination: IpAddr,
    protocol: IpProtocol,
    hop: u8,
    payload_len: usize,
    output: &mut [u8],
) -> Option<usize> {
    match (source, destination) {
        (IpAddr::V4(source), IpAddr::V4(destination))
            if payload_len <= 65515 && output.len() >= 20 + payload_len =>
        {
            Ipv4Repr {
                src_addr: source,
                dst_addr: destination,
                next_header: protocol,
                payload_len,
                hop_limit: hop,
            }
            .emit(
                &mut Ipv4Packet::new_unchecked(&mut output[..20]),
                &ChecksumCapabilities::default(),
            );
            Some(20)
        }
        (IpAddr::V6(source), IpAddr::V6(destination))
            if payload_len <= 65535 && output.len() >= 40 + payload_len =>
        {
            Ipv6Repr {
                src_addr: source,
                dst_addr: destination,
                next_header: protocol,
                payload_len,
                hop_limit: hop,
            }
            .emit(&mut Ipv6Packet::new_unchecked(&mut output[..40]));
            Some(40)
        }
        _ => None,
    }
}

/// A complete, checksum-bearing packet fragmented without changing transport
/// bytes. The driver keeps this owner until the last fragment is transmitted.
pub(crate) struct Fragments {
    pub packet: Vec<u8>,
    pub length: usize,
    offset: usize,
    id: u32,
    mtu: usize,
}
impl Fragments {
    pub fn new(packet: Vec<u8>, length: usize, mtu: usize, id: u32) -> Self {
        Self {
            packet,
            length,
            offset: 0,
            id,
            mtu,
        }
    }
    pub fn next(&mut self, output: &mut [u8]) -> Option<(usize, bool)> {
        if self.offset == usize::MAX {
            return None;
        }
        if self.length <= self.mtu {
            output[..self.length].copy_from_slice(&self.packet[..self.length]);
            self.offset = usize::MAX;
            return Some((self.length, true));
        }
        let v4 = self.packet[0] >> 4 == 4;
        let base = if v4 { 20 } else { 40 };
        let overhead = if v4 { 20 } else { 48 };
        let remaining = self.length - base - self.offset;
        let chunk = remaining.min((self.mtu - overhead) / 8 * 8);
        let last = chunk == remaining;
        let payload_offset = self.offset;
        self.offset = if last {
            usize::MAX
        } else {
            self.offset + chunk
        };
        if v4 {
            output[..20].copy_from_slice(&self.packet[..20]);
            let mut header = Ipv4Packet::new_unchecked(&mut output[..20]);
            header.set_total_len((20 + chunk) as u16);
            header.set_ident(self.id as u16);
            header.set_dont_frag(false);
            header.set_more_frags(!last);
            header.set_frag_offset(payload_offset as u16);
            header.fill_checksum();
        } else {
            output[..40].copy_from_slice(&self.packet[..40]);
            let protocol = self.packet[6];
            output[6] = 44;
            output[4..6].copy_from_slice(&((chunk + 8) as u16).to_be_bytes());
            let header = etherparse::Ipv6FragmentHeader {
                next_header: IpNumber(protocol),
                fragment_offset: IpFragOffset::try_from((payload_offset / 8) as u16).ok()?,
                more_fragments: !last,
                identification: self.id,
            };
            output[40..48].copy_from_slice(&header.to_bytes());
        }
        output[overhead..overhead + chunk]
            .copy_from_slice(&self.packet[base + payload_offset..base + payload_offset + chunk]);
        Some((overhead + chunk, last))
    }
}

#[cfg(test)]
#[path = "packet_tests.rs"]
mod tests;
