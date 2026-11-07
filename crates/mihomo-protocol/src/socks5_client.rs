//! SOCKS5 client-side (outbound) handshake codecs.
//!
//! Mirrors the wire semantics of mihomo-cpp `//src/outbound/socks5_outbound.cc`:
//! the greeting offers either no-auth or username/password (never both), the
//! RFC 1929 auth request caps each field at 255 bytes, and reply parsers reject
//! a wrong version, an unexpected method, or a nonzero RSV as protocol errors.
//! Whether the server-chosen method matches the credentials the client offered
//! is the caller's state-machine concern, exactly like cpp's `ParseReply`.
//!
//! Unlike cpp, which maps rejection replies to errno values (`ReplyError`),
//! this layer reports a semantic [`ReplyCode`]; the transport batch maps it to
//! `std::io::Error` (cpp: 1→EIO, 2→EACCES, 3→ENETUNREACH, 4→EHOSTUNREACH,
//! 5→ECONNREFUSED, 6→ETIMEDOUT, 7→EOPNOTSUPP, 8→EAFNOSUPPORT, other→EPROTO).

use mihomo_common::Destination;

use crate::{parse_socks_address, socks_address_to_destination, Parse};

/// Method byte for no authentication.
pub const SOCKS5_NO_AUTH: u8 = 0x00;
/// Method byte for RFC 1929 username/password authentication.
pub const SOCKS5_PASSWORD: u8 = 0x02;
/// Maximum length of either RFC 1929 credential field.
pub const MAX_AUTH_FIELD_BYTES: usize = 255;

/// Encode the method-negotiation greeting `{5, 1, method}`.
///
/// `has_credentials` selects username/password; otherwise no-auth is offered,
/// matching cpp's `kNoAuthGreeting`/`kPasswordGreeting`.
pub fn encode_greeting(has_credentials: bool) -> [u8; 3] {
    [
        0x05,
        0x01,
        if has_credentials {
            SOCKS5_PASSWORD
        } else {
            SOCKS5_NO_AUTH
        },
    ]
}

/// Encode an RFC 1929 auth request `{1, ulen, user..., plen, pass...}`, or
/// `None` when either field exceeds [`MAX_AUTH_FIELD_BYTES`] (the cpp
/// constructor guard). Empty fields encode as length zero; the caller decides
/// whether a credentialless request is ever sent.
pub fn encode_auth_request(user: &[u8], pass: &[u8]) -> Option<Vec<u8>> {
    if user.len() > MAX_AUTH_FIELD_BYTES || pass.len() > MAX_AUTH_FIELD_BYTES {
        return None;
    }
    let mut request = Vec::with_capacity(2 + user.len() + pass.len());
    request.push(0x01);
    request.push(user.len() as u8);
    request.extend_from_slice(user);
    request.push(pass.len() as u8);
    request.extend_from_slice(pass);
    Some(request)
}

/// The method chosen by the server in its `{5, method}` reply.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MethodReply {
    /// No authentication: proceed directly to the CONNECT request.
    NoAuth,
    /// RFC 1929 username/password: send [`encode_auth_request`].
    Password,
}

impl MethodReply {
    /// The method byte this reply carries.
    pub fn method_byte(self) -> u8 {
        match self {
            MethodReply::NoAuth => SOCKS5_NO_AUTH,
            MethodReply::Password => SOCKS5_PASSWORD,
        }
    }
}

/// Parse the method-negotiation reply `{5, method}`.
///
/// Only the two offered methods are accepted; `0xFF` ("none acceptable") and
/// any other byte are protocol errors, matching cpp's `EPROTO`/`EACCES`
/// failure branch.
pub fn parse_method_reply(input: &[u8]) -> Parse<(MethodReply, usize)> {
    let (ver, method) = match (input.first(), input.get(1)) {
        (Some(&ver), Some(&method)) => (ver, method),
        _ => return Parse::NeedMore,
    };
    if ver != 0x05 {
        return Parse::Error;
    }
    match method {
        SOCKS5_NO_AUTH => Parse::Ready((MethodReply::NoAuth, 2)),
        SOCKS5_PASSWORD => Parse::Ready((MethodReply::Password, 2)),
        _ => Parse::Error,
    }
}

/// Parse the RFC 1929 auth reply `{1, status}`; only `{1, 0}` succeeds.
pub fn parse_auth_reply(input: &[u8]) -> Parse<usize> {
    if input.len() < 2 {
        return Parse::NeedMore;
    }
    if input[0] == 0x01 && input[1] == 0x00 {
        Parse::Ready(2)
    } else {
        Parse::Error
    }
}

/// Outcome of a parsed CONNECT reply.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConnectReply {
    /// REP=0: the tunnel is established; `bound`/`port` echo the server-side
    /// endpoint and `consumed` is reported alongside in the `Parse` tuple.
    Granted { bound: Destination, port: u16 },
    /// REP 1-8: the server refused the connect for the given reason.
    Denied(ReplyCode),
}

/// RFC 1928 REP values 1-8, with the cpp errno mapping documented per variant.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReplyCode {
    /// REP=1, general SOCKS server failure (cpp: EIO).
    GeneralFailure,
    /// REP=2, connection not allowed by ruleset (cpp: EACCES).
    NotAllowed,
    /// REP=3, network unreachable (cpp: ENETUNREACH).
    NetworkUnreachable,
    /// REP=4, host unreachable (cpp: EHOSTUNREACH).
    HostUnreachable,
    /// REP=5, connection refused (cpp: ECONNREFUSED).
    ConnectionRefused,
    /// REP=6, TTL expired (cpp: ETIMEDOUT).
    TtlExpired,
    /// REP=7, command not supported (cpp: EOPNOTSUPP).
    CommandNotSupported,
    /// REP=8, address type not supported (cpp: EAFNOSUPPORT).
    AddressTypeNotSupported,
}

impl ReplyCode {
    /// The REP byte for this code, or `None` for values outside RFC 1928.
    pub fn from_byte(rep: u8) -> Option<Self> {
        match rep {
            0x01 => Some(ReplyCode::GeneralFailure),
            0x02 => Some(ReplyCode::NotAllowed),
            0x03 => Some(ReplyCode::NetworkUnreachable),
            0x04 => Some(ReplyCode::HostUnreachable),
            0x05 => Some(ReplyCode::ConnectionRefused),
            0x06 => Some(ReplyCode::TtlExpired),
            0x07 => Some(ReplyCode::CommandNotSupported),
            0x08 => Some(ReplyCode::AddressTypeNotSupported),
            _ => None,
        }
    }
}

/// Parse the CONNECT reply `{5, REP, RSV, ATYP BND.ADDR BND.PORT}`.
///
/// - REP=0 parses the bound address (three-state, so a truncated address is
///   [`Parse::NeedMore`]) and reports `consumed` bytes; early tunnel payload
///   beyond the reply is not consumed.
/// - REP 1-8 yields [`ConnectReply::Denied`] having consumed the 3-byte head.
/// - A wrong version, nonzero RSV, unknown REP, or malformed bound address is
///   a protocol error (cpp fails these with `EPROTO`).
/// - A non-UTF-8 bound domain is rejected, per the project-wide tightening
///   versus cpp's raw-byte pass-through.
pub fn parse_connect_reply(input: &[u8]) -> Parse<(ConnectReply, usize)> {
    if input.len() < 3 {
        return Parse::NeedMore;
    }
    if input[0] != 0x05 || input[2] != 0x00 {
        return Parse::Error;
    }
    match input[1] {
        0x00 => {
            let (bound, size) = match parse_socks_address(&input[3..]) {
                Parse::Ready(value) => value,
                Parse::NeedMore => return Parse::NeedMore,
                Parse::Error => return Parse::Error,
            };
            let Some(destination) = socks_address_to_destination(&bound) else {
                return Parse::Error;
            };
            Parse::Ready((
                ConnectReply::Granted {
                    bound: destination,
                    port: bound.port,
                },
                3 + size,
            ))
        }
        rep => match ReplyCode::from_byte(rep) {
            Some(code) => Parse::Ready((ConnectReply::Denied(code), 3)),
            None => Parse::Error,
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

    #[test]
    fn greeting_selects_method_by_credentials() {
        assert_eq!(encode_greeting(false), [0x05, 0x01, 0x00]);
        assert_eq!(encode_greeting(true), [0x05, 0x01, 0x02]);
    }

    #[test]
    fn auth_request_encodes_user_and_pass() {
        let request = encode_auth_request(b"alice", b"secret").expect("fits");
        assert_eq!(
            request,
            [0x01, 0x05, b'a', b'l', b'i', b'c', b'e', 0x06, b's', b'e', b'c', b'r', b'e', b't']
        );
    }

    #[test]
    fn auth_request_allows_empty_fields() {
        let request = encode_auth_request(b"", b"").expect("empty fields fit");
        assert_eq!(request, [0x01, 0x00, 0x00]);
    }

    #[test]
    fn auth_request_accepts_255_byte_fields() {
        let field = vec![b'x'; 255];
        let request = encode_auth_request(&field, &field).expect("255 fits");
        assert_eq!(request.len(), 1 + 1 + 255 + 1 + 255);
        assert_eq!(request[1], 255);
        assert_eq!(request[257], 255);
    }

    #[test]
    fn auth_request_rejects_oversized_fields() {
        let too_long = vec![b'x'; 256];
        assert_eq!(encode_auth_request(&too_long, b"p"), None);
        assert_eq!(encode_auth_request(b"u", &too_long), None);
    }

    #[test]
    fn method_reply_accepts_offered_methods() {
        assert_eq!(
            parse_method_reply(&[0x05, 0x00]),
            Parse::Ready((MethodReply::NoAuth, 2))
        );
        assert_eq!(
            parse_method_reply(&[0x05, 0x02]),
            Parse::Ready((MethodReply::Password, 2))
        );
    }

    #[test]
    fn method_reply_rejects_none_acceptable_and_unknown() {
        // 0xFF: the server accepted none of the offered methods (cpp EACCES).
        assert_eq!(parse_method_reply(&[0x05, 0xFF]), Parse::Error);
        // Any other method was never offered (cpp EPROTO).
        assert_eq!(parse_method_reply(&[0x05, 0x01]), Parse::Error);
        assert_eq!(parse_method_reply(&[0x05, 0x03]), Parse::Error);
    }

    #[test]
    fn method_reply_rejects_wrong_version() {
        assert_eq!(parse_method_reply(&[0x04, 0x00]), Parse::Error);
    }

    #[test]
    fn method_reply_is_incremental() {
        assert_eq!(parse_method_reply(&[]), Parse::NeedMore);
        assert_eq!(parse_method_reply(&[0x05]), Parse::NeedMore);
    }

    #[test]
    fn method_reply_reports_only_consumed_bytes() {
        // Trailing bytes (early server data) are not consumed.
        assert_eq!(
            parse_method_reply(&[0x05, 0x00, 0xAA, 0xBB]),
            Parse::Ready((MethodReply::NoAuth, 2))
        );
    }

    #[test]
    fn auth_reply_accepts_success() {
        assert_eq!(parse_auth_reply(&[0x01, 0x00]), Parse::Ready(2));
    }

    #[test]
    fn auth_reply_rejects_denied_and_wrong_version() {
        assert_eq!(parse_auth_reply(&[0x01, 0x01]), Parse::Error);
        assert_eq!(parse_auth_reply(&[0x02, 0x00]), Parse::Error);
    }

    #[test]
    fn auth_reply_is_incremental() {
        assert_eq!(parse_auth_reply(&[]), Parse::NeedMore);
        assert_eq!(parse_auth_reply(&[0x01]), Parse::NeedMore);
    }

    fn granted_ipv4() -> [u8; 10] {
        [0x05, 0x00, 0x00, 0x01, 1, 2, 3, 4, 0x01, 0xBB]
    }

    #[test]
    fn connect_reply_grants_ipv4() {
        let expected = ConnectReply::Granted {
            bound: Destination::Ip(IpAddr::V4(Ipv4Addr::new(1, 2, 3, 4))),
            port: 443,
        };
        assert_eq!(
            parse_connect_reply(&granted_ipv4()),
            Parse::Ready((expected, 10))
        );
    }

    #[test]
    fn connect_reply_grants_ipv6() {
        let mut input = vec![0x05, 0x00, 0x00, 0x04];
        input.extend_from_slice(&[0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
        input.extend_from_slice(&[0x00, 0x50]);
        let expected = ConnectReply::Granted {
            bound: Destination::Ip(IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1))),
            port: 80,
        };
        assert_eq!(parse_connect_reply(&input), Parse::Ready((expected, 22)));
    }

    #[test]
    fn connect_reply_grants_domain() {
        let mut input = vec![0x05, 0x00, 0x00, 0x03, 11];
        input.extend_from_slice(b"example.com");
        input.extend_from_slice(&[0x01, 0xBB]);
        let expected = ConnectReply::Granted {
            bound: Destination::Domain("example.com".into()),
            port: 443,
        };
        assert_eq!(parse_connect_reply(&input), Parse::Ready((expected, 18)));
    }

    #[test]
    fn connect_reply_maps_each_denial_code() {
        for (rep, code) in [
            (0x01, ReplyCode::GeneralFailure),
            (0x02, ReplyCode::NotAllowed),
            (0x03, ReplyCode::NetworkUnreachable),
            (0x04, ReplyCode::HostUnreachable),
            (0x05, ReplyCode::ConnectionRefused),
            (0x06, ReplyCode::TtlExpired),
            (0x07, ReplyCode::CommandNotSupported),
            (0x08, ReplyCode::AddressTypeNotSupported),
        ] {
            assert_eq!(
                parse_connect_reply(&[0x05, rep, 0x00, 0x00, 0x00]),
                Parse::Ready((ConnectReply::Denied(code), 3)),
                "REP {rep:#04x}"
            );
        }
    }

    #[test]
    fn connect_reply_rejects_unknown_rep() {
        assert_eq!(parse_connect_reply(&[0x05, 0x09, 0x00, 0x00]), Parse::Error);
        assert_eq!(parse_connect_reply(&[0x05, 0xFF, 0x00, 0x00]), Parse::Error);
    }

    #[test]
    fn connect_reply_rejects_wrong_version_and_rsv() {
        assert_eq!(parse_connect_reply(&[0x04, 0x00, 0x00, 0x00]), Parse::Error);
        assert_eq!(parse_connect_reply(&[0x05, 0x00, 0x01, 0x00]), Parse::Error);
    }

    #[test]
    fn connect_reply_is_incremental() {
        assert_eq!(parse_connect_reply(&[]), Parse::NeedMore);
        assert_eq!(parse_connect_reply(&[0x05, 0x00]), Parse::NeedMore);
        // Full head but truncated bound address.
        assert_eq!(
            parse_connect_reply(&[0x05, 0x00, 0x00, 0x01, 1, 2]),
            Parse::NeedMore
        );
    }

    #[test]
    fn connect_reply_does_not_consume_early_payload() {
        let mut input = granted_ipv4().to_vec();
        input.extend_from_slice(b"GET / HTTP/1.1\r\n");
        let Parse::Ready((reply, consumed)) = parse_connect_reply(&input) else {
            panic!("expected a granted reply");
        };
        assert_eq!(consumed, 10);
        assert!(matches!(reply, ConnectReply::Granted { .. }));
    }

    #[test]
    fn connect_reply_rejects_malformed_bound_address() {
        // Unknown ATYP after a granted REP.
        assert_eq!(
            parse_connect_reply(&[0x05, 0x00, 0x00, 0x02, 0, 0]),
            Parse::Error
        );
        // Non-UTF-8 domain (project-wide tightening).
        let mut input = vec![0x05, 0x00, 0x00, 0x03, 3];
        input.extend_from_slice(&[0xFF, 0xFE, 0xFD]);
        input.extend_from_slice(&[0x01, 0xBB]);
        assert_eq!(parse_connect_reply(&input), Parse::Error);
    }

    #[test]
    fn reply_code_round_trips_every_byte() {
        for rep in 1..=8u8 {
            assert!(ReplyCode::from_byte(rep).is_some(), "REP {rep}");
        }
        assert_eq!(ReplyCode::from_byte(0x00), None);
        assert_eq!(ReplyCode::from_byte(0x09), None);
    }

    #[test]
    fn method_reply_byte_matches_wire() {
        assert_eq!(MethodReply::NoAuth.method_byte(), SOCKS5_NO_AUTH);
        assert_eq!(MethodReply::Password.method_byte(), SOCKS5_PASSWORD);
    }
}
