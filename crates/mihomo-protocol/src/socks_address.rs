//! SOCKS5 address (ATYP + ADDR + PORT) parsing and conversion.
//!
//! Mirrors mihomo-cpp `//src/protocol/socks_address`. Parsing borrows the input
//! and never allocates; converting to a [`Destination`] is the routing boundary
//! where the single bounded allocation happens. Port zero is permitted here (UDP
//! ASSOCIATE needs it); the request layer rejects it for CONNECT.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use mihomo_common::Destination;

use crate::Parse;

/// ATYP for a 4-byte IPv4 address.
pub const ATYP_IPV4: u8 = 0x01;
/// ATYP for a length-prefixed domain name.
pub const ATYP_DOMAIN: u8 = 0x03;
/// ATYP for a 16-byte IPv6 address.
pub const ATYP_IPV6: u8 = 0x04;

/// A parsed SOCKS address borrowing the input bytes.
///
/// For [`ATYP_IPV4`]/[`ATYP_IPV6`] `address` holds the network-order octets; for
/// [`ATYP_DOMAIN`] it holds the original name bytes (no length prefix, no NUL).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SocksAddress<'a> {
    pub atyp: u8,
    pub address: &'a [u8],
    pub port: u16,
}

/// Parse a leading SOCKS address from `input`.
///
/// Returns [`Parse::NeedMore`] when `input` is a valid but truncated prefix,
/// [`Parse::Error`] on a structural violation (unknown ATYP, zero-length domain,
/// or a domain containing a NUL), or [`Parse::Ready`] with the address and the
/// number of bytes consumed. Never panics regardless of input.
pub fn parse_socks_address(input: &[u8]) -> Parse<(SocksAddress<'_>, usize)> {
    if input.is_empty() {
        return Parse::NeedMore;
    }
    let atyp = input[0];
    let (begin, len) = match atyp {
        ATYP_IPV4 => (1usize, 4usize),
        ATYP_IPV6 => (1usize, 16usize),
        ATYP_DOMAIN => match input.get(1) {
            None => return Parse::NeedMore,
            Some(&0) => return Parse::Error,
            Some(&len) => (2usize, len as usize),
        },
        _ => return Parse::Error,
    };
    let end = begin + len;
    let (port_hi, port_lo) = match (input.get(end), input.get(end + 1)) {
        (Some(&hi), Some(&lo)) => (hi, lo),
        _ => return Parse::NeedMore,
    };
    // Safe: input.len() >= end + 2 > end >= begin.
    let address = &input[begin..end];
    if atyp == ATYP_DOMAIN && address.contains(&0) {
        return Parse::Error;
    }
    let port = u16::from_be_bytes([port_hi, port_lo]);
    Parse::Ready((
        SocksAddress {
            atyp,
            address,
            port,
        },
        end + 2,
    ))
}

/// Convert a parsed address into a routable [`Destination`], or `None` if the
/// address is malformed.
///
/// Unlike mihomo-cpp, which stores the host as raw bytes, a domain here must be
/// valid UTF-8 (SOCKS names are ASCII in practice); a non-UTF-8 name is rejected
/// rather than passed through, so it never reaches routing as a bogus host.
pub fn socks_address_to_destination(address: &SocksAddress) -> Option<Destination> {
    match address.atyp {
        ATYP_IPV4 if address.address.len() == 4 => {
            let octets: [u8; 4] = address.address.try_into().ok()?;
            Some(Destination::Ip(IpAddr::V4(Ipv4Addr::from(octets))))
        }
        ATYP_IPV6 if address.address.len() == 16 => {
            let octets: [u8; 16] = address.address.try_into().ok()?;
            Some(Destination::Ip(IpAddr::V6(Ipv6Addr::from(octets))))
        }
        ATYP_DOMAIN if !address.address.is_empty() && !address.address.contains(&0) => {
            let host = std::str::from_utf8(address.address).ok()?;
            Some(Destination::Domain(host.to_string()))
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_ipv4_address() {
        // ATYP=1, 1.2.3.4, port 0x01BB (443).
        let input = [0x01, 1, 2, 3, 4, 0x01, 0xBB];
        match parse_socks_address(&input) {
            Parse::Ready((addr, consumed)) => {
                assert_eq!(consumed, 7);
                assert_eq!(addr.atyp, ATYP_IPV4);
                assert_eq!(addr.address, &[1, 2, 3, 4]);
                assert_eq!(addr.port, 443);
                assert_eq!(
                    socks_address_to_destination(&addr),
                    Some(Destination::Ip(Ipv4Addr::new(1, 2, 3, 4).into()))
                );
            }
            other => panic!("expected Ready, got {other:?}"),
        }
    }

    #[test]
    fn parse_ipv6_address() {
        let mut input = vec![ATYP_IPV6];
        input.extend_from_slice(&[0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
        input.extend_from_slice(&[0x00, 0x50]); // port 80
        match parse_socks_address(&input) {
            Parse::Ready((addr, consumed)) => {
                assert_eq!(consumed, 19);
                assert_eq!(addr.atyp, ATYP_IPV6);
                assert_eq!(addr.port, 80);
                assert_eq!(
                    socks_address_to_destination(&addr),
                    Some(Destination::Ip(
                        Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1).into()
                    ))
                );
            }
            other => panic!("expected Ready, got {other:?}"),
        }
    }

    #[test]
    fn parse_domain_address() {
        // ATYP=3, len=11, "example.com", port 443.
        let mut input = vec![ATYP_DOMAIN, 11];
        input.extend_from_slice(b"example.com");
        input.extend_from_slice(&[0x01, 0xBB]);
        match parse_socks_address(&input) {
            Parse::Ready((addr, consumed)) => {
                assert_eq!(consumed, 2 + 11 + 2);
                assert_eq!(addr.atyp, ATYP_DOMAIN);
                assert_eq!(addr.address, b"example.com");
                assert_eq!(addr.port, 443);
                assert_eq!(
                    socks_address_to_destination(&addr),
                    Some(Destination::Domain("example.com".into()))
                );
            }
            other => panic!("expected Ready, got {other:?}"),
        }
    }

    #[test]
    fn empty_input_needs_more() {
        assert_eq!(parse_socks_address(&[]), Parse::NeedMore);
    }

    #[test]
    fn unknown_atyp_is_error() {
        assert_eq!(parse_socks_address(&[0x02, 0, 0, 0, 0, 0, 0]), Parse::Error);
        assert_eq!(parse_socks_address(&[0xFF]), Parse::Error);
    }

    #[test]
    fn zero_length_domain_is_error() {
        assert_eq!(
            parse_socks_address(&[ATYP_DOMAIN, 0x00, 0x01, 0xBB]),
            Parse::Error
        );
    }

    #[test]
    fn domain_length_byte_missing_needs_more() {
        assert_eq!(parse_socks_address(&[ATYP_DOMAIN]), Parse::NeedMore);
    }

    #[test]
    fn truncated_address_needs_more() {
        // IPv4 declared but only 2 octets + no port present.
        assert_eq!(parse_socks_address(&[ATYP_IPV4, 1, 2]), Parse::NeedMore);
        // Full IPv4 octets but missing the 2-byte port.
        assert_eq!(
            parse_socks_address(&[ATYP_IPV4, 1, 2, 3, 4]),
            Parse::NeedMore
        );
        assert_eq!(
            parse_socks_address(&[ATYP_IPV4, 1, 2, 3, 4, 0x01]),
            Parse::NeedMore
        );
    }

    #[test]
    fn truncated_domain_needs_more() {
        // len=11 but only 5 name bytes present.
        let mut input = vec![ATYP_DOMAIN, 11];
        input.extend_from_slice(b"examp");
        assert_eq!(parse_socks_address(&input), Parse::NeedMore);
    }

    #[test]
    fn domain_with_nul_is_error() {
        let mut input = vec![ATYP_DOMAIN, 3];
        input.extend_from_slice(&[b'a', 0, b'c']);
        input.extend_from_slice(&[0x01, 0xBB]);
        assert_eq!(parse_socks_address(&input), Parse::Error);
    }

    #[test]
    fn port_is_big_endian_and_zero_allowed() {
        // Port zero parses fine at the address layer (UDP ASSOCIATE uses it).
        let input = [ATYP_IPV4, 1, 2, 3, 4, 0x00, 0x00];
        match parse_socks_address(&input) {
            Parse::Ready((addr, _)) => assert_eq!(addr.port, 0),
            other => panic!("expected Ready, got {other:?}"),
        }
        let input = [ATYP_IPV4, 1, 2, 3, 4, 0xFF, 0xFF];
        match parse_socks_address(&input) {
            Parse::Ready((addr, _)) => assert_eq!(addr.port, 65535),
            other => panic!("expected Ready, got {other:?}"),
        }
    }

    #[test]
    fn to_destination_rejects_non_utf8_domain() {
        let addr = SocksAddress {
            atyp: ATYP_DOMAIN,
            address: &[0xFF, 0xFE, 0xFD],
            port: 80,
        };
        assert_eq!(socks_address_to_destination(&addr), None);
    }

    #[test]
    fn to_destination_rejects_wrong_length_ip() {
        let addr = SocksAddress {
            atyp: ATYP_IPV4,
            address: &[1, 2, 3], // only 3 octets
            port: 80,
        };
        assert_eq!(socks_address_to_destination(&addr), None);
    }

    #[test]
    fn extra_input_is_not_consumed() {
        // A valid IPv4 address followed by trailing bytes: consumed stops at 7.
        let input = [ATYP_IPV4, 1, 2, 3, 4, 0x01, 0xBB, 0xAA, 0xAA];
        match parse_socks_address(&input) {
            Parse::Ready((_, consumed)) => assert_eq!(consumed, 7),
            other => panic!("expected Ready, got {other:?}"),
        }
    }
}
