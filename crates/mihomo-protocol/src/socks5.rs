//! SOCKS5 request/UDP-datagram parsing and reply/UDP-header encoding.
//!
//! Mirrors mihomo-cpp `//src/protocol/socks5`. Parsing is incremental and
//! borrow-based; encoding writes into fixed storage ([`Socks5Header`]) and never
//! allocates, so a UDP relay can frame a datagram header per packet without
//! touching the allocator. BIND is not implemented; only CONNECT and UDP
//! ASSOCIATE are accepted, matching Go mihomo.

use std::net::IpAddr;

use mihomo_common::Destination;

use crate::socks_address::{parse_socks_address, SocksAddress, ATYP_DOMAIN, ATYP_IPV4, ATYP_IPV6};
use crate::Parse;

/// Capacity of the fixed encode buffer: a 3-byte prefix plus the largest legal
/// address (ATYP + 1-byte length + 255-byte domain + 2-byte port).
pub const MAX_SOCKS5_HEADER: usize = 262;

/// SOCKS5 request command. BIND (0x02) is intentionally unsupported.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Socks5Command {
    Connect,
    UdpAssociate,
}

impl Socks5Command {
    /// Wire byte for the command.
    pub fn as_byte(self) -> u8 {
        match self {
            Socks5Command::Connect => 0x01,
            Socks5Command::UdpAssociate => 0x03,
        }
    }
}

/// A parsed SOCKS5 request borrowing the input bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Socks5Request<'a> {
    pub command: Socks5Command,
    pub address: SocksAddress<'a>,
}

/// Parse a SOCKS5 request (`VER CMD RSV ATYP ADDR PORT`).
///
/// Returns [`Parse::NeedMore`] for a valid truncated prefix, [`Parse::Error`] on
/// a wrong version, a nonzero RSV, an unsupported command, a malformed address,
/// or a CONNECT with port zero, otherwise [`Parse::Ready`] with the request and
/// the number of bytes consumed. Never panics regardless of input.
pub fn parse_socks5_request(input: &[u8]) -> Parse<(Socks5Request<'_>, usize)> {
    if input.len() < 4 {
        return Parse::NeedMore;
    }
    if input[0] != 0x05 || input[2] != 0x00 {
        return Parse::Error;
    }
    let command = match input[1] {
        0x01 => Socks5Command::Connect,
        0x03 => Socks5Command::UdpAssociate,
        _ => return Parse::Error,
    };
    match parse_socks_address(&input[3..]) {
        Parse::NeedMore => Parse::NeedMore,
        Parse::Error => Parse::Error,
        Parse::Ready((address, size)) => {
            if command == Socks5Command::Connect && address.port == 0 {
                return Parse::Error;
            }
            Parse::Ready((Socks5Request { command, address }, size + 3))
        }
    }
}

/// A parsed SOCKS5 UDP datagram header plus its borrowed payload.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Socks5Udp<'a> {
    pub address: SocksAddress<'a>,
    pub payload: &'a [u8],
}

/// Parse exactly one SOCKS5 UDP datagram (`RSV FRAG ATYP ADDR PORT DATA`).
///
/// The input is a single datagram, so truncation is an error (`None`), not a
/// request for more bytes. Fragmentation is unsupported like Go: a nonzero RSV
/// or FRAG field is rejected. Returns the address and the payload slice.
pub fn parse_socks5_udp_datagram(input: &[u8]) -> Option<Socks5Udp<'_>> {
    if input.len() < 4 || input[0] != 0x00 || input[1] != 0x00 || input[2] != 0x00 {
        return None;
    }
    match parse_socks_address(&input[3..]) {
        Parse::Ready((address, size)) => {
            let payload = input.get(3 + size..)?;
            Some(Socks5Udp { address, payload })
        }
        Parse::NeedMore | Parse::Error => None,
    }
}

/// Fixed-capacity buffer holding an encoded SOCKS5 reply or UDP header.
///
/// Stack/inline friendly and allocation-free; the caller sends [`as_bytes`] and
/// the payload atomically. Size never exceeds [`MAX_SOCKS5_HEADER`].
#[derive(Clone)]
pub struct Socks5Header {
    bytes: [u8; MAX_SOCKS5_HEADER],
    size: usize,
}

impl Socks5Header {
    /// The encoded bytes.
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes[..self.size]
    }

    /// Number of encoded bytes.
    pub fn len(&self) -> usize {
        self.size
    }

    /// Whether nothing was encoded.
    pub fn is_empty(&self) -> bool {
        self.size == 0
    }

    fn push(&mut self, byte: u8) {
        // Capacity is provably sufficient for any legal address (domain <= 255
        // is validated before pushing), so overflow here would be a bug.
        debug_assert!(self.size < MAX_SOCKS5_HEADER);
        self.bytes[self.size] = byte;
        self.size += 1;
    }
}

fn encode_header(first: u8, second: u8, dest: &Destination, port: u16) -> Option<Socks5Header> {
    let mut header = Socks5Header {
        bytes: [0; MAX_SOCKS5_HEADER],
        size: 0,
    };
    header.push(first);
    header.push(second);
    header.push(0x00); // RSV
    encode_address_into(dest, port, &mut header)?;
    Some(header)
}

fn encode_address_into(dest: &Destination, port: u16, header: &mut Socks5Header) -> Option<()> {
    match dest {
        Destination::Ip(IpAddr::V4(v4)) => {
            header.push(ATYP_IPV4);
            for byte in v4.octets() {
                header.push(byte);
            }
        }
        Destination::Ip(IpAddr::V6(v6)) => {
            header.push(ATYP_IPV6);
            for byte in v6.octets() {
                header.push(byte);
            }
        }
        Destination::Domain(name) => {
            let bytes = name.as_bytes();
            if bytes.is_empty() || bytes.len() > 255 || bytes.contains(&0) {
                return None;
            }
            // Reject IP-literal punctuation in a name: an IPv6/zone string that
            // failed to parse as an IP must not be smuggled through as a domain,
            // matching mihomo-cpp's `find_first_of(":[]%")` guard.
            if bytes
                .iter()
                .any(|&b| matches!(b, b':' | b'[' | b']' | b'%'))
            {
                return None;
            }
            header.push(ATYP_DOMAIN);
            header.push(bytes.len() as u8);
            for &byte in bytes {
                header.push(byte);
            }
        }
    }
    header.push((port >> 8) as u8);
    header.push(port as u8);
    Some(())
}

/// Encode a SOCKS5 reply (`VER REP RSV ATYP BND.ADDR BND.PORT`).
///
/// `bound`/`port` carry the actual listener endpoint (including IPv6 when
/// applicable). Returns `None` if the bound name cannot be encoded.
pub fn encode_socks5_reply(status: u8, bound: &Destination, port: u16) -> Option<Socks5Header> {
    encode_header(0x05, status, bound, port)
}

/// Encode a SOCKS5 CONNECT request (`VER CMD RSV ATYP DST.ADDR DST.PORT`).
///
/// Port zero is rejected, matching the outbound constructor guard in mihomo-cpp
/// (`!destination.port`); returns `None` if the destination cannot be encoded.
pub fn encode_socks5_connect_request(dest: &Destination, port: u16) -> Option<Socks5Header> {
    if port == 0 {
        return None;
    }
    encode_header(0x05, 0x01, dest, port)
}

/// Encode UDP ASSOCIATE with an unspecified client endpoint, as used by Go
/// mihomo. The server returns the actual relay endpoint in its BND reply.
pub fn encode_socks5_udp_associate_request() -> Socks5Header {
    let mut header = Socks5Header {
        bytes: [0; MAX_SOCKS5_HEADER],
        size: 10,
    };
    header.bytes[..4].copy_from_slice(&[0x05, 0x03, 0x00, ATYP_IPV4]);
    header
}

/// Encode a SOCKS5 UDP datagram header (`RSV FRAG ATYP DST.ADDR DST.PORT`).
///
/// RSV and FRAG are both zero (fragmentation is unsupported). Returns `None` if
/// the destination name cannot be encoded.
pub fn encode_socks5_udp_header(dest: &Destination, port: u16) -> Option<Socks5Header> {
    encode_header(0x00, 0x00, dest, port)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};

    #[test]
    fn udp_associate_request_encodes_unspecified_client_endpoint() {
        let request = encode_socks5_udp_associate_request();
        assert_eq!(request.as_bytes(), &[5, 3, 0, 1, 0, 0, 0, 0, 0, 0]);
        let Parse::Ready((parsed, consumed)) = parse_socks5_request(request.as_bytes()) else {
            panic!("UDP ASSOCIATE request must parse");
        };
        assert_eq!(parsed.command, Socks5Command::UdpAssociate);
        assert_eq!(parsed.address.port, 0);
        assert_eq!(parsed.address.address, &[0, 0, 0, 0]);
        assert_eq!(consumed, request.len());
    }

    #[test]
    fn udp_associate_zero_port_does_not_relax_connect_port_validation() {
        let target = Destination::Ip(Ipv4Addr::UNSPECIFIED.into());
        assert!(encode_socks5_connect_request(&target, 0).is_none());
        assert!(encode_socks5_connect_request(&target, 1).is_some());
        assert_eq!(encode_socks5_udp_associate_request().as_bytes()[1], 3);
    }

    fn connect_ipv4(port: u16) -> Vec<u8> {
        // VER=5 CMD=1 RSV=0 ATYP=1 1.2.3.4 PORT
        let mut out = vec![0x05, 0x01, 0x00, ATYP_IPV4, 1, 2, 3, 4];
        out.extend_from_slice(&port.to_be_bytes());
        out
    }

    #[test]
    fn parse_connect_ipv4_request() {
        let input = connect_ipv4(443);
        match parse_socks5_request(&input) {
            Parse::Ready((req, consumed)) => {
                assert_eq!(consumed, input.len());
                assert_eq!(req.command, Socks5Command::Connect);
                assert_eq!(req.address.atyp, ATYP_IPV4);
                assert_eq!(req.address.port, 443);
            }
            other => panic!("expected Ready, got {other:?}"),
        }
    }

    #[test]
    fn parse_udp_associate_allows_port_zero() {
        // VER=5 CMD=3 RSV=0 ATYP=1 0.0.0.0 PORT=0
        let input = [0x05, 0x03, 0x00, ATYP_IPV4, 0, 0, 0, 0, 0x00, 0x00];
        match parse_socks5_request(&input) {
            Parse::Ready((req, consumed)) => {
                assert_eq!(consumed, 10);
                assert_eq!(req.command, Socks5Command::UdpAssociate);
                assert_eq!(req.address.port, 0);
            }
            other => panic!("expected Ready, got {other:?}"),
        }
    }

    #[test]
    fn connect_with_port_zero_is_error() {
        let input = connect_ipv4(0);
        assert_eq!(parse_socks5_request(&input), Parse::Error);
    }

    #[test]
    fn wrong_version_is_error() {
        let mut input = connect_ipv4(443);
        input[0] = 0x04;
        assert_eq!(parse_socks5_request(&input), Parse::Error);
    }

    #[test]
    fn nonzero_rsv_is_error() {
        let mut input = connect_ipv4(443);
        input[2] = 0x01;
        assert_eq!(parse_socks5_request(&input), Parse::Error);
    }

    #[test]
    fn unsupported_command_is_error() {
        // BIND (0x02) and an unknown command are both rejected.
        let mut input = connect_ipv4(443);
        input[1] = 0x02;
        assert_eq!(parse_socks5_request(&input), Parse::Error);
        input[1] = 0x7F;
        assert_eq!(parse_socks5_request(&input), Parse::Error);
    }

    #[test]
    fn short_request_needs_more() {
        assert_eq!(parse_socks5_request(&[0x05, 0x01, 0x00]), Parse::NeedMore);
        assert_eq!(parse_socks5_request(&[]), Parse::NeedMore);
    }

    #[test]
    fn truncated_address_needs_more() {
        // Header present but the IPv4 address is incomplete.
        assert_eq!(
            parse_socks5_request(&[0x05, 0x01, 0x00, ATYP_IPV4, 1, 2]),
            Parse::NeedMore
        );
    }

    #[test]
    fn malformed_address_is_error() {
        // Unknown ATYP inside the request propagates as Error.
        assert_eq!(
            parse_socks5_request(&[0x05, 0x01, 0x00, 0x09, 0, 0, 0, 0, 0, 0]),
            Parse::Error
        );
    }

    #[test]
    fn command_as_byte_round_trips() {
        assert_eq!(Socks5Command::Connect.as_byte(), 0x01);
        assert_eq!(Socks5Command::UdpAssociate.as_byte(), 0x03);
    }

    #[test]
    fn parse_udp_datagram_with_payload() {
        // RSV=0 FRAG=0 ATYP=1 1.2.3.4 PORT=53 then "hello".
        let mut input = vec![0x00, 0x00, 0x00, ATYP_IPV4, 1, 2, 3, 4, 0x00, 0x35];
        input.extend_from_slice(b"hello");
        let datagram = parse_socks5_udp_datagram(&input).expect("valid datagram");
        assert_eq!(datagram.address.atyp, ATYP_IPV4);
        assert_eq!(datagram.address.port, 53);
        assert_eq!(datagram.payload, b"hello");
    }

    #[test]
    fn parse_udp_datagram_empty_payload() {
        let input = [0x00, 0x00, 0x00, ATYP_IPV4, 1, 2, 3, 4, 0x00, 0x35];
        let datagram = parse_socks5_udp_datagram(&input).expect("valid datagram");
        assert!(datagram.payload.is_empty());
    }

    #[test]
    fn udp_datagram_rejects_nonzero_rsv_or_frag() {
        let mut input = [0x00, 0x00, 0x00, ATYP_IPV4, 1, 2, 3, 4, 0x00, 0x35];
        input[0] = 0x01; // RSV high byte
        assert_eq!(parse_socks5_udp_datagram(&input), None);
        input[0] = 0x00;
        input[2] = 0x01; // FRAG nonzero
        assert_eq!(parse_socks5_udp_datagram(&input), None);
    }

    #[test]
    fn udp_datagram_truncation_is_error() {
        // Too short, and a truncated address, are both None (not "need more").
        assert_eq!(parse_socks5_udp_datagram(&[0x00, 0x00, 0x00]), None);
        assert_eq!(
            parse_socks5_udp_datagram(&[0x00, 0x00, 0x00, ATYP_IPV4, 1, 2]),
            None
        );
    }

    #[test]
    fn encode_reply_ipv4() {
        let header = encode_socks5_reply(
            0x00,
            &Destination::Ip(Ipv4Addr::new(1, 2, 3, 4).into()),
            443,
        )
        .expect("encodes");
        assert_eq!(
            header.as_bytes(),
            &[0x05, 0x00, 0x00, ATYP_IPV4, 1, 2, 3, 4, 0x01, 0xBB]
        );
        assert_eq!(header.len(), 10);
        assert!(!header.is_empty());
    }

    #[test]
    fn encode_reply_ipv6() {
        let v6 = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1);
        let header = encode_socks5_reply(0x00, &Destination::Ip(v6.into()), 80).expect("encodes");
        let bytes = header.as_bytes();
        assert_eq!(&bytes[..4], &[0x05, 0x00, 0x00, ATYP_IPV6]);
        assert_eq!(&bytes[4..20], &v6.octets());
        assert_eq!(&bytes[20..], &[0x00, 0x50]);
        assert_eq!(header.len(), 22);
    }

    #[test]
    fn encode_reply_domain() {
        let header = encode_socks5_reply(0x00, &Destination::Domain("example.com".into()), 443)
            .expect("encodes");
        let mut expected = vec![0x05, 0x00, 0x00, ATYP_DOMAIN, 11];
        expected.extend_from_slice(b"example.com");
        expected.extend_from_slice(&[0x01, 0xBB]);
        assert_eq!(header.as_bytes(), expected.as_slice());
    }

    #[test]
    fn encode_udp_header_has_zero_rsv_and_frag() {
        let header =
            encode_socks5_udp_header(&Destination::Ip(Ipv4Addr::new(1, 2, 3, 4).into()), 53)
                .expect("encodes");
        assert_eq!(
            header.as_bytes(),
            &[0x00, 0x00, 0x00, ATYP_IPV4, 1, 2, 3, 4, 0x00, 0x35]
        );
    }

    #[test]
    fn encode_rejects_oversized_domain() {
        let long = "a".repeat(256);
        assert!(encode_socks5_reply(0x00, &Destination::Domain(long), 443).is_none());
        // 255 is the largest legal domain.
        let max = "a".repeat(255);
        assert!(encode_socks5_reply(0x00, &Destination::Domain(max), 443).is_some());
    }

    #[test]
    fn encode_rejects_empty_domain() {
        assert!(encode_socks5_reply(0x00, &Destination::Domain(String::new()), 443).is_none());
    }

    #[test]
    fn encode_rejects_ip_punctuation_in_domain() {
        for bad in ["a:b", "[::1]", "host%zone", "br]acket"] {
            assert!(
                encode_socks5_reply(0x00, &Destination::Domain(bad.into()), 443).is_none(),
                "{bad:?} must be rejected"
            );
        }
    }

    #[test]
    fn encode_rejects_nul_in_domain() {
        let mut name = String::from("example.com");
        name.push('\0');
        assert!(encode_socks5_reply(0x00, &Destination::Domain(name), 443).is_none());
    }

    #[test]
    fn encode_parse_round_trip() {
        let dest = Destination::Domain("round.trip.example".into());
        let header = encode_socks5_reply(0x00, &dest, 8080).expect("encodes");
        let bytes = header.as_bytes();
        // Skip the 3-byte VER/REP/RSV prefix and re-parse the address.
        match parse_socks_address(&bytes[3..]) {
            Parse::Ready((addr, consumed)) => {
                assert_eq!(consumed, bytes.len() - 3);
                assert_eq!(addr.port, 8080);
                assert_eq!(
                    crate::socks_address::socks_address_to_destination(&addr),
                    Some(dest)
                );
            }
            other => panic!("expected Ready, got {other:?}"),
        }
    }
}
