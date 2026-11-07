//! SOCKS5 server-side handshake state machine.
//!
//! Mirrors the SOCKS5 branch of mihomo-cpp `//src/transport/inbound_handshake`.
//! The machine is value-oriented and incremental: [`Socks5Handshake::advance`]
//! borrows the connection input only for the duration of the call and returns an
//! owned [`Advance`]; no view survives, so a listener can drive it over one
//! reusable buffer. It covers method negotiation, RFC 1929 username/password
//! authentication (delegated to [`mihomo_auth`]) and CONNECT / UDP ASSOCIATE
//! request parsing (delegated to [`mihomo_protocol`]).
//!
//! Reply-byte ownership is split by concern:
//!
//! * The two fixed negotiation replies (method selection and authentication) are
//!   intrinsic to the handshake and are carried inline in
//!   [`Advance::Continue`] / [`Advance::Close`].
//! * The request replies (CONNECT success/failure, UDP bind address) need the
//!   caller's bound socket address, which the handshake does not know, so the
//!   caller frames them via [`mihomo_protocol::encode_socks5_reply`] after
//!   [`Advance::Connect`], [`Advance::UdpAssociate`] or [`Advance::Reject`].
//!
//! Buffer-full policy is also the caller's: `advance` reports [`Advance::NeedMore`]
//! for any valid truncated prefix and never bounds the input itself.

use mihomo_auth::Authenticator;
use mihomo_common::Destination;
use mihomo_protocol::{parse_socks5_request, socks_address_to_destination, Parse, Socks5Command};

/// SOCKS5 protocol version byte.
const VERSION_SOCKS5: u8 = 0x05;
/// Username/password subnegotiation version byte (RFC 1929).
const VERSION_AUTH: u8 = 0x01;

/// Method: no authentication required.
const METHOD_NO_AUTH: u8 = 0x00;
/// Method: username/password (RFC 1929).
const METHOD_USER_PASS: u8 = 0x02;
/// Method byte in a reply meaning "no acceptable method" (connection rejected).
const METHOD_REJECT: u8 = 0xff;

/// Authentication subnegotiation status: success.
const AUTH_SUCCESS: u8 = 0x00;
/// Authentication subnegotiation status: failure.
const AUTH_FAILURE: u8 = 0x01;

/// Handshake progress. Byte-sized so the whole machine stays `Copy`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Stage {
    /// Awaiting the client greeting (`VER NMETHODS METHODS`).
    Greeting,
    /// Awaiting the RFC 1929 credential frame.
    Auth,
    /// Awaiting the CONNECT / UDP ASSOCIATE request.
    Request,
    /// Terminal: the handshake produced its final outcome.
    Done,
}

/// Outcome of one [`Socks5Handshake::advance`] call.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Advance {
    /// The input is a valid but truncated prefix; feed more bytes and retry.
    NeedMore,
    /// Send `reply` and keep reading; `consumed` leading input bytes are done.
    /// Used for method selection and successful authentication.
    Continue { reply: [u8; 2], consumed: usize },
    /// Send `reply` and close the connection (greeting rejected or auth failed).
    Close { reply: [u8; 2] },
    /// A CONNECT request was accepted. `consumed` input bytes were the request;
    /// any remaining input is early tunnel payload for the caller to forward.
    /// The caller dials the target then frames the SOCKS5 reply.
    Connect {
        destination: Destination,
        port: u16,
        consumed: usize,
    },
    /// A UDP ASSOCIATE request was accepted. `consumed` input bytes were the
    /// request; the caller binds a UDP socket and replies with its address.
    UdpAssociate { consumed: usize },
    /// The request was structurally invalid. The caller frames the SOCKS5 general
    /// failure reply and closes.
    Reject,
}

/// Incremental SOCKS5 server handshake.
///
/// Construct with [`Socks5Handshake::new`], then call [`advance`](Self::advance)
/// with each newly buffered slice until it returns a terminal variant
/// ([`Advance::Connect`], [`Advance::UdpAssociate`], [`Advance::Close`] or
/// [`Advance::Reject`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Socks5Handshake {
    stage: Stage,
}

impl Default for Socks5Handshake {
    fn default() -> Self {
        Self::new()
    }
}

impl Socks5Handshake {
    /// A fresh handshake awaiting the client greeting.
    pub fn new() -> Self {
        Self {
            stage: Stage::Greeting,
        }
    }

    /// `true` once a terminal outcome was produced; further [`advance`](Self::advance)
    /// calls return [`Advance::Reject`].
    pub fn is_done(&self) -> bool {
        self.stage == Stage::Done
    }

    /// Drive the handshake with the currently buffered `input`.
    ///
    /// `auth` supplies the credential policy: an empty authenticator allows
    /// anonymous access, a populated one forces username/password. Returns the
    /// next [`Advance`]; the caller sends any reply bytes and acts on the outcome.
    pub fn advance(&mut self, input: &[u8], auth: &Authenticator) -> Advance {
        match self.stage {
            Stage::Greeting => self.advance_greeting(input, auth),
            Stage::Auth => self.advance_auth(input, auth),
            Stage::Request => self.advance_request(input),
            Stage::Done => Advance::Reject,
        }
    }

    fn advance_greeting(&mut self, input: &[u8], auth: &Authenticator) -> Advance {
        // Select username/password when the server has credentials, or when the
        // client offers *only* that method (matches cpp: it then authenticates
        // against the, possibly empty, authenticator).
        let client_only_user_pass =
            input.len() >= 3 && input[1] == 1 && input[2] == METHOD_USER_PASS;
        let method = if !auth.is_empty() || client_only_user_pass {
            METHOD_USER_PASS
        } else {
            METHOD_NO_AUTH
        };
        match parse_greeting(input, method) {
            Parse::NeedMore => Advance::NeedMore,
            Parse::Error => {
                self.stage = Stage::Done;
                Advance::Close {
                    reply: [VERSION_SOCKS5, METHOD_REJECT],
                }
            }
            Parse::Ready(consumed) => {
                self.stage = if method == METHOD_USER_PASS {
                    Stage::Auth
                } else {
                    Stage::Request
                };
                Advance::Continue {
                    reply: [VERSION_SOCKS5, method],
                    consumed,
                }
            }
        }
    }

    fn advance_auth(&mut self, input: &[u8], auth: &Authenticator) -> Advance {
        let (user, pass, consumed) = match parse_auth(input) {
            Parse::NeedMore => return Advance::NeedMore,
            // A malformed credential frame is treated as not-accepted, exactly
            // like cpp (which only accepts on a Ready parse that verifies).
            Parse::Error => {
                self.stage = Stage::Done;
                return Advance::Close {
                    reply: [VERSION_AUTH, AUTH_FAILURE],
                };
            }
            Parse::Ready(parsed) => parsed,
        };
        if authenticate_bytes(auth, user, pass) {
            self.stage = Stage::Request;
            Advance::Continue {
                reply: [VERSION_AUTH, AUTH_SUCCESS],
                consumed,
            }
        } else {
            self.stage = Stage::Done;
            Advance::Close {
                reply: [VERSION_AUTH, AUTH_FAILURE],
            }
        }
    }

    fn advance_request(&mut self, input: &[u8]) -> Advance {
        match parse_socks5_request(input) {
            Parse::NeedMore => Advance::NeedMore,
            Parse::Error => {
                self.stage = Stage::Done;
                Advance::Reject
            }
            Parse::Ready((request, consumed)) => {
                // UDP ASSOCIATE returns before address conversion: its request
                // address is the client's suggested bind endpoint, not a route
                // target, and per-datagram destinations arrive later.
                if request.command == Socks5Command::UdpAssociate {
                    self.stage = Stage::Done;
                    return Advance::UdpAssociate { consumed };
                }
                let mut destination = match socks_address_to_destination(&request.address) {
                    Some(destination) => destination,
                    None => {
                        self.stage = Stage::Done;
                        return Advance::Reject;
                    }
                };
                normalize(&mut destination);
                self.stage = Stage::Done;
                Advance::Connect {
                    destination,
                    port: request.address.port,
                    consumed,
                }
            }
        }
    }
}

/// Parse a client greeting for a single acceptable `method`.
///
/// `VER NMETHODS METHODS...`. Returns [`Parse::NeedMore`] for a valid truncated
/// prefix, [`Parse::Error`] on a wrong version, zero methods, or when `method` is
/// not among the offered methods, else [`Parse::Ready`] with the consumed length.
fn parse_greeting(input: &[u8], method: u8) -> Parse<usize> {
    if input.len() < 2 {
        return Parse::NeedMore;
    }
    let nmethods = input[1] as usize;
    if input[0] != VERSION_SOCKS5 || nmethods == 0 {
        return Parse::Error;
    }
    if input.len() < 2 + nmethods {
        return Parse::NeedMore;
    }
    if !input[2..2 + nmethods].contains(&method) {
        return Parse::Error;
    }
    Parse::Ready(2 + nmethods)
}

/// Parse an RFC 1929 credential frame.
///
/// `VER ULEN USER PLEN PASS`. Returns [`Parse::NeedMore`] for a valid truncated
/// prefix, [`Parse::Error`] on a wrong version or a zero-length user/password,
/// else [`Parse::Ready`] with the borrowed user, password and consumed length.
fn parse_auth(input: &[u8]) -> Parse<(&[u8], &[u8], usize)> {
    if input.len() < 2 {
        return Parse::NeedMore;
    }
    let ulen = input[1] as usize;
    if input[0] != VERSION_AUTH || ulen == 0 {
        return Parse::Error;
    }
    let pass_offset = 2 + ulen;
    if input.len() <= pass_offset {
        return Parse::NeedMore;
    }
    let plen = input[pass_offset] as usize;
    if plen == 0 {
        return Parse::Error;
    }
    let end = pass_offset + 1 + plen;
    if input.len() < end {
        return Parse::NeedMore;
    }
    let user = &input[2..2 + ulen];
    let pass = &input[pass_offset + 1..end];
    Parse::Ready((user, pass, end))
}

/// Verify borrowed credential bytes.
///
/// Unlike cpp, which compares raw byte views, credentials must be valid UTF-8 to
/// match the `String`-keyed [`Authenticator`]; non-UTF-8 bytes are rejected.
fn authenticate_bytes(auth: &Authenticator, user: &[u8], pass: &[u8]) -> bool {
    match (std::str::from_utf8(user), std::str::from_utf8(pass)) {
        (Ok(user), Ok(pass)) => auth.authenticate(user, pass),
        _ => false,
    }
}

/// Strip trailing dots from a domain destination (matches cpp `Normalize`).
fn normalize(destination: &mut Destination) {
    if let Destination::Domain(host) = destination {
        while host.ends_with('.') {
            host.pop();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{IpAddr, Ipv4Addr};

    fn open() -> Authenticator {
        Authenticator::new()
    }

    fn guarded() -> Authenticator {
        Authenticator::from_credentials(["alice:secret"]).unwrap()
    }

    fn greeting(methods: &[u8]) -> Vec<u8> {
        let mut frame = vec![VERSION_SOCKS5, methods.len() as u8];
        frame.extend_from_slice(methods);
        frame
    }

    fn auth_frame(user: &[u8], pass: &[u8]) -> Vec<u8> {
        let mut frame = vec![VERSION_AUTH, user.len() as u8];
        frame.extend_from_slice(user);
        frame.push(pass.len() as u8);
        frame.extend_from_slice(pass);
        frame
    }

    fn connect_ipv4(octets: [u8; 4], port: u16) -> Vec<u8> {
        let mut frame = vec![VERSION_SOCKS5, 0x01, 0x00, 0x01];
        frame.extend_from_slice(&octets);
        frame.extend_from_slice(&port.to_be_bytes());
        frame
    }

    fn connect_domain(domain: &[u8], port: u16) -> Vec<u8> {
        let mut frame = vec![VERSION_SOCKS5, 0x01, 0x00, 0x03, domain.len() as u8];
        frame.extend_from_slice(domain);
        frame.extend_from_slice(&port.to_be_bytes());
        frame
    }

    fn udp_associate(port: u16) -> Vec<u8> {
        let mut frame = vec![VERSION_SOCKS5, 0x03, 0x00, 0x01, 0, 0, 0, 0];
        frame.extend_from_slice(&port.to_be_bytes());
        frame
    }

    #[test]
    fn new_handshake_is_not_done() {
        let handshake = Socks5Handshake::new();
        assert!(!handshake.is_done());
        assert_eq!(handshake, Socks5Handshake::default());
    }

    #[test]
    fn greeting_selects_no_auth_for_open_inbound() {
        let mut handshake = Socks5Handshake::new();
        let frame = greeting(&[METHOD_NO_AUTH]);
        let advance = handshake.advance(&frame, &open());
        assert_eq!(
            advance,
            Advance::Continue {
                reply: [VERSION_SOCKS5, METHOD_NO_AUTH],
                consumed: 3,
            }
        );
        assert!(!handshake.is_done());
    }

    #[test]
    fn greeting_prefers_no_auth_when_client_offers_both() {
        let mut handshake = Socks5Handshake::new();
        let frame = greeting(&[METHOD_USER_PASS, METHOD_NO_AUTH]);
        assert_eq!(
            handshake.advance(&frame, &open()),
            Advance::Continue {
                reply: [VERSION_SOCKS5, METHOD_NO_AUTH],
                consumed: 4,
            }
        );
    }

    #[test]
    fn greeting_selects_user_pass_when_server_has_credentials() {
        let mut handshake = Socks5Handshake::new();
        let frame = greeting(&[METHOD_NO_AUTH, METHOD_USER_PASS]);
        assert_eq!(
            handshake.advance(&frame, &guarded()),
            Advance::Continue {
                reply: [VERSION_SOCKS5, METHOD_USER_PASS],
                consumed: 4,
            }
        );
    }

    #[test]
    fn greeting_selects_user_pass_when_client_only_offers_it() {
        let mut handshake = Socks5Handshake::new();
        let frame = greeting(&[METHOD_USER_PASS]);
        assert_eq!(
            handshake.advance(&frame, &open()),
            Advance::Continue {
                reply: [VERSION_SOCKS5, METHOD_USER_PASS],
                consumed: 3,
            }
        );
    }

    #[test]
    fn greeting_rejects_when_no_common_method() {
        let mut handshake = Socks5Handshake::new();
        // Client offers only GSSAPI (0x01); server wants no-auth.
        let frame = greeting(&[0x01]);
        assert_eq!(
            handshake.advance(&frame, &open()),
            Advance::Close {
                reply: [VERSION_SOCKS5, METHOD_REJECT],
            }
        );
        assert!(handshake.is_done());
    }

    #[test]
    fn greeting_rejects_bad_version() {
        let mut handshake = Socks5Handshake::new();
        let frame = [0x04, 0x01, METHOD_NO_AUTH];
        assert_eq!(
            handshake.advance(&frame, &open()),
            Advance::Close {
                reply: [VERSION_SOCKS5, METHOD_REJECT],
            }
        );
    }

    #[test]
    fn greeting_rejects_zero_methods() {
        let mut handshake = Socks5Handshake::new();
        let frame = [VERSION_SOCKS5, 0x00];
        assert_eq!(
            handshake.advance(&frame, &open()),
            Advance::Close {
                reply: [VERSION_SOCKS5, METHOD_REJECT],
            }
        );
    }

    #[test]
    fn greeting_needs_more_on_empty_and_truncated() {
        let mut handshake = Socks5Handshake::new();
        assert_eq!(handshake.advance(&[], &open()), Advance::NeedMore);
        assert_eq!(
            handshake.advance(&[VERSION_SOCKS5], &open()),
            Advance::NeedMore
        );
        // Declares 2 methods but supplies only 1.
        let frame = [VERSION_SOCKS5, 0x02, METHOD_NO_AUTH];
        assert_eq!(handshake.advance(&frame, &open()), Advance::NeedMore);
        assert!(!handshake.is_done());
    }

    #[test]
    fn auth_accepts_valid_credentials() {
        let mut handshake = Socks5Handshake::new();
        handshake.advance(&greeting(&[METHOD_USER_PASS]), &guarded());
        let frame = auth_frame(b"alice", b"secret");
        assert_eq!(
            handshake.advance(&frame, &guarded()),
            Advance::Continue {
                reply: [VERSION_AUTH, AUTH_SUCCESS],
                consumed: frame.len(),
            }
        );
        assert!(!handshake.is_done());
    }

    #[test]
    fn auth_rejects_wrong_password() {
        let mut handshake = Socks5Handshake::new();
        handshake.advance(&greeting(&[METHOD_USER_PASS]), &guarded());
        assert_eq!(
            handshake.advance(&auth_frame(b"alice", b"nope"), &guarded()),
            Advance::Close {
                reply: [VERSION_AUTH, AUTH_FAILURE],
            }
        );
        assert!(handshake.is_done());
    }

    #[test]
    fn auth_rejects_unknown_user() {
        let mut handshake = Socks5Handshake::new();
        handshake.advance(&greeting(&[METHOD_USER_PASS]), &guarded());
        assert_eq!(
            handshake.advance(&auth_frame(b"bob", b"secret"), &guarded()),
            Advance::Close {
                reply: [VERSION_AUTH, AUTH_FAILURE],
            }
        );
    }

    #[test]
    fn auth_rejects_non_utf8_credentials() {
        let mut handshake = Socks5Handshake::new();
        handshake.advance(&greeting(&[METHOD_USER_PASS]), &guarded());
        assert_eq!(
            handshake.advance(&auth_frame(&[0xff, 0xfe], b"secret"), &guarded()),
            Advance::Close {
                reply: [VERSION_AUTH, AUTH_FAILURE],
            }
        );
    }

    #[test]
    fn auth_accepts_anything_for_open_inbound() {
        let mut handshake = Socks5Handshake::new();
        handshake.advance(&greeting(&[METHOD_USER_PASS]), &open());
        let frame = auth_frame(b"any", b"thing");
        assert_eq!(
            handshake.advance(&frame, &open()),
            Advance::Continue {
                reply: [VERSION_AUTH, AUTH_SUCCESS],
                consumed: frame.len(),
            }
        );
    }

    #[test]
    fn auth_rejects_malformed_frames() {
        // Wrong version.
        let mut handshake = Socks5Handshake::new();
        handshake.advance(&greeting(&[METHOD_USER_PASS]), &guarded());
        assert_eq!(
            handshake.advance(&[0x02, 0x01, b'a', 0x01, b'b'], &guarded()),
            Advance::Close {
                reply: [VERSION_AUTH, AUTH_FAILURE],
            }
        );

        // Zero-length user.
        let mut handshake = Socks5Handshake::new();
        handshake.advance(&greeting(&[METHOD_USER_PASS]), &guarded());
        assert_eq!(
            handshake.advance(&[VERSION_AUTH, 0x00, 0x01, b'b'], &guarded()),
            Advance::Close {
                reply: [VERSION_AUTH, AUTH_FAILURE],
            }
        );

        // Zero-length password.
        let mut handshake = Socks5Handshake::new();
        handshake.advance(&greeting(&[METHOD_USER_PASS]), &guarded());
        assert_eq!(
            handshake.advance(&[VERSION_AUTH, 0x01, b'a', 0x00], &guarded()),
            Advance::Close {
                reply: [VERSION_AUTH, AUTH_FAILURE],
            }
        );
    }

    #[test]
    fn auth_needs_more_on_truncated_frame() {
        let mut handshake = Socks5Handshake::new();
        handshake.advance(&greeting(&[METHOD_USER_PASS]), &guarded());
        // Declares a 3-byte user but supplies 1, and no password yet.
        assert_eq!(
            handshake.advance(&[VERSION_AUTH, 0x03, b'a'], &guarded()),
            Advance::NeedMore
        );
        assert!(!handshake.is_done());
    }

    #[test]
    fn request_connects_ipv4() {
        let mut handshake = Socks5Handshake::new();
        handshake.advance(&greeting(&[METHOD_NO_AUTH]), &open());
        let frame = connect_ipv4([1, 2, 3, 4], 8080);
        assert_eq!(
            handshake.advance(&frame, &open()),
            Advance::Connect {
                destination: Destination::Ip(IpAddr::V4(Ipv4Addr::new(1, 2, 3, 4))),
                port: 8080,
                consumed: frame.len(),
            }
        );
        assert!(handshake.is_done());
    }

    #[test]
    fn request_connects_domain_and_strips_trailing_dots() {
        let mut handshake = Socks5Handshake::new();
        handshake.advance(&greeting(&[METHOD_NO_AUTH]), &open());
        let frame = connect_domain(b"example.com.", 443);
        assert_eq!(
            handshake.advance(&frame, &open()),
            Advance::Connect {
                destination: Destination::Domain("example.com".to_string()),
                port: 443,
                consumed: frame.len(),
            }
        );
    }

    #[test]
    fn request_reports_early_tunnel_payload_via_consumed() {
        let mut handshake = Socks5Handshake::new();
        handshake.advance(&greeting(&[METHOD_NO_AUTH]), &open());
        let request = connect_domain(b"example.com", 80);
        let request_len = request.len();
        let mut frame = request;
        frame.extend_from_slice(b"GET / HTTP/1.1\r\n\r\n");
        match handshake.advance(&frame, &open()) {
            // Only the request bytes are consumed; the trailing request-line is
            // early tunnel payload the caller forwards after dialing.
            Advance::Connect { consumed, .. } => assert_eq!(consumed, request_len),
            other => panic!("expected Connect, got {other:?}"),
        }
    }

    #[test]
    fn request_accepts_udp_associate() {
        let mut handshake = Socks5Handshake::new();
        handshake.advance(&greeting(&[METHOD_NO_AUTH]), &open());
        let frame = udp_associate(0);
        assert_eq!(
            handshake.advance(&frame, &open()),
            Advance::UdpAssociate {
                consumed: frame.len(),
            }
        );
        assert!(handshake.is_done());
    }

    #[test]
    fn request_rejects_connect_port_zero() {
        let mut handshake = Socks5Handshake::new();
        handshake.advance(&greeting(&[METHOD_NO_AUTH]), &open());
        assert_eq!(
            handshake.advance(&connect_ipv4([1, 2, 3, 4], 0), &open()),
            Advance::Reject
        );
    }

    #[test]
    fn request_rejects_non_utf8_domain() {
        let mut handshake = Socks5Handshake::new();
        handshake.advance(&greeting(&[METHOD_NO_AUTH]), &open());
        assert_eq!(
            handshake.advance(&connect_domain(&[0xff, 0xfe, 0xfd], 80), &open()),
            Advance::Reject
        );
    }

    #[test]
    fn request_rejects_unsupported_command() {
        let mut handshake = Socks5Handshake::new();
        handshake.advance(&greeting(&[METHOD_NO_AUTH]), &open());
        // BIND (0x02) is unsupported.
        let frame = [VERSION_SOCKS5, 0x02, 0x00, 0x01, 1, 2, 3, 4, 0x00, 0x50];
        assert_eq!(handshake.advance(&frame, &open()), Advance::Reject);
    }

    #[test]
    fn request_needs_more_on_truncated_request() {
        let mut handshake = Socks5Handshake::new();
        handshake.advance(&greeting(&[METHOD_NO_AUTH]), &open());
        let frame = connect_ipv4([1, 2, 3, 4], 8080);
        assert_eq!(
            handshake.advance(&frame[..frame.len() - 1], &open()),
            Advance::NeedMore
        );
        assert!(!handshake.is_done());
    }

    #[test]
    fn full_no_auth_flow_reaches_connect() {
        let auth = open();
        let mut handshake = Socks5Handshake::new();
        let mut buffer = greeting(&[METHOD_NO_AUTH]);
        assert!(matches!(
            handshake.advance(&buffer, &auth),
            Advance::Continue { .. }
        ));
        buffer = connect_domain(b"example.com", 443);
        assert!(matches!(
            handshake.advance(&buffer, &auth),
            Advance::Connect { .. }
        ));
        assert!(handshake.is_done());
    }

    #[test]
    fn full_user_pass_flow_reaches_connect() {
        let auth = guarded();
        let mut handshake = Socks5Handshake::new();
        assert!(matches!(
            handshake.advance(&greeting(&[METHOD_USER_PASS]), &auth),
            Advance::Continue {
                reply: [VERSION_SOCKS5, METHOD_USER_PASS],
                ..
            }
        ));
        assert!(matches!(
            handshake.advance(&auth_frame(b"alice", b"secret"), &auth),
            Advance::Continue {
                reply: [VERSION_AUTH, AUTH_SUCCESS],
                ..
            }
        ));
        assert!(matches!(
            handshake.advance(&connect_ipv4([9, 9, 9, 9], 53), &auth),
            Advance::Connect { .. }
        ));
    }

    #[test]
    fn terminal_handshake_rejects_further_input() {
        let mut handshake = Socks5Handshake::new();
        handshake.advance(&greeting(&[METHOD_NO_AUTH]), &open());
        handshake.advance(&connect_ipv4([1, 2, 3, 4], 80), &open());
        assert!(handshake.is_done());
        assert_eq!(
            handshake.advance(&connect_ipv4([5, 6, 7, 8], 80), &open()),
            Advance::Reject
        );
    }

    #[test]
    fn greeting_is_incremental_across_calls() {
        let mut handshake = Socks5Handshake::new();
        assert_eq!(
            handshake.advance(&[VERSION_SOCKS5], &open()),
            Advance::NeedMore
        );
        assert_eq!(
            handshake.advance(&[VERSION_SOCKS5, 0x01], &open()),
            Advance::NeedMore
        );
        assert_eq!(
            handshake.advance(&greeting(&[METHOD_NO_AUTH]), &open()),
            Advance::Continue {
                reply: [VERSION_SOCKS5, METHOD_NO_AUTH],
                consumed: 3,
            }
        );
    }
}
