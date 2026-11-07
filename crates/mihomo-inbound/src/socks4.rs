//! SOCKS4 / SOCKS4a server-side handshake.
//!
//! Mirrors the SOCKS4 branch of mihomo-cpp `//src/transport/inbound_handshake`.
//! SOCKS4 has no method negotiation: a single CONNECT request carries the target
//! and a userid, which is authenticated against [`mihomo_auth`] with an empty
//! password (matching cpp's `Verify(user, "")`). Wire parsing and reply encoding
//! are delegated to [`mihomo_protocol`].
//!
//! Unlike SOCKS5, the SOCKS4 reply echoes the *request's* endpoint rather than a
//! bound socket address, so the handshake produces the full 8-byte reply inline
//! for both the granted and rejected outcomes.

use mihomo_auth::Authenticator;
use mihomo_common::Destination;
use mihomo_protocol::{encode_socks4_reply, parse_socks4_connect, Parse};

/// Handshake progress. Byte-sized so the machine stays `Copy`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Stage {
    /// Awaiting the CONNECT request.
    Request,
    /// Terminal: the handshake produced its final outcome.
    Done,
}

/// Outcome of one [`Socks4Handshake::advance`] call.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Socks4Advance {
    /// The input is a valid but truncated prefix; feed more bytes and retry.
    NeedMore,
    /// The request was malformed; close without sending a reply.
    Close,
    /// Authentication failed; send `reply` (CD 93) and close.
    Reject { reply: [u8; 8] },
    /// Accepted; send `reply` (CD 90) then connect. `consumed` input bytes were
    /// the request; any remaining input is early tunnel payload to forward.
    Connect {
        destination: Destination,
        port: u16,
        consumed: usize,
        reply: [u8; 8],
    },
}

/// Incremental SOCKS4/4a server handshake.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Socks4Handshake {
    stage: Stage,
}

impl Default for Socks4Handshake {
    fn default() -> Self {
        Self::new()
    }
}

impl Socks4Handshake {
    /// A fresh handshake awaiting the CONNECT request.
    pub fn new() -> Self {
        Self {
            stage: Stage::Request,
        }
    }

    /// `true` once a terminal outcome was produced; further [`advance`](Self::advance)
    /// calls return [`Socks4Advance::Close`].
    pub fn is_done(&self) -> bool {
        self.stage == Stage::Done
    }

    /// Drive the handshake with the currently buffered `input`.
    pub fn advance(&mut self, input: &[u8], auth: &Authenticator) -> Socks4Advance {
        if self.stage == Stage::Done {
            return Socks4Advance::Close;
        }
        match parse_socks4_connect(input) {
            Parse::NeedMore => Socks4Advance::NeedMore,
            Parse::Error => {
                self.stage = Stage::Done;
                Socks4Advance::Close
            }
            Parse::Ready((request, consumed)) => {
                let accepted = authenticate_user(auth, request.user);
                let reply = encode_socks4_reply(&request.endpoint, accepted);
                self.stage = Stage::Done;
                if !accepted {
                    return Socks4Advance::Reject { reply };
                }
                let mut destination = request.destination;
                normalize(&mut destination);
                Socks4Advance::Connect {
                    destination,
                    port: request.port,
                    consumed,
                    reply,
                }
            }
        }
    }
}

/// Authenticate the SOCKS4 userid with an empty password.
///
/// A non-UTF-8 userid cannot match the `String`-keyed [`Authenticator`] and is
/// rejected, the same documented tightening applied to SOCKS5 credentials.
fn authenticate_user(auth: &Authenticator, user: &[u8]) -> bool {
    match std::str::from_utf8(user) {
        Ok(user) => auth.authenticate(user, ""),
        Err(_) => false,
    }
}

/// Strip trailing dots from a SOCKS4a domain (matches cpp `Normalize`).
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
    use mihomo_protocol::{SOCKS4_CONNECT, SOCKS4_GRANTED, SOCKS4_REJECTED, SOCKS4_VERSION};
    use std::net::{IpAddr, Ipv4Addr};

    fn open() -> Authenticator {
        Authenticator::new()
    }

    fn guarded() -> Authenticator {
        Authenticator::from_credentials(["alice:"]).unwrap()
    }

    fn frame_v4(port: u16, ip: [u8; 4], user: &[u8]) -> Vec<u8> {
        let mut frame = vec![SOCKS4_VERSION, SOCKS4_CONNECT];
        frame.extend_from_slice(&port.to_be_bytes());
        frame.extend_from_slice(&ip);
        frame.extend_from_slice(user);
        frame.push(0x00);
        frame
    }

    fn frame_v4a(port: u16, marker_last: u8, user: &[u8], domain: &[u8]) -> Vec<u8> {
        let mut frame = vec![SOCKS4_VERSION, SOCKS4_CONNECT];
        frame.extend_from_slice(&port.to_be_bytes());
        frame.extend_from_slice(&[0, 0, 0, marker_last]);
        frame.extend_from_slice(user);
        frame.push(0x00);
        frame.extend_from_slice(domain);
        frame.push(0x00);
        frame
    }

    #[test]
    fn new_handshake_is_not_done() {
        let handshake = Socks4Handshake::new();
        assert!(!handshake.is_done());
        assert_eq!(handshake, Socks4Handshake::default());
    }

    #[test]
    fn connects_ipv4_for_open_inbound() {
        let mut handshake = Socks4Handshake::new();
        let frame = frame_v4(443, [1, 2, 3, 4], b"");
        assert_eq!(
            handshake.advance(&frame, &open()),
            Socks4Advance::Connect {
                destination: Destination::Ip(IpAddr::V4(Ipv4Addr::new(1, 2, 3, 4))),
                port: 443,
                consumed: frame.len(),
                reply: [0x00, SOCKS4_GRANTED, 0x01, 0xBB, 1, 2, 3, 4],
            }
        );
        assert!(handshake.is_done());
    }

    #[test]
    fn connects_socks4a_domain_and_strips_trailing_dots() {
        let mut handshake = Socks4Handshake::new();
        let frame = frame_v4a(80, 0x01, b"", b"example.com.");
        assert_eq!(
            handshake.advance(&frame, &open()),
            Socks4Advance::Connect {
                destination: Destination::Domain("example.com".to_string()),
                port: 80,
                consumed: frame.len(),
                reply: [0x00, SOCKS4_GRANTED, 0x00, 0x50, 0, 0, 0, 0x01],
            }
        );
    }

    #[test]
    fn reports_early_payload_via_consumed() {
        let mut handshake = Socks4Handshake::new();
        let request = frame_v4(80, [1, 1, 1, 1], b"u");
        let request_len = request.len();
        let mut frame = request;
        frame.extend_from_slice(b"GET / HTTP/1.1\r\n\r\n");
        match handshake.advance(&frame, &open()) {
            Socks4Advance::Connect { consumed, .. } => assert_eq!(consumed, request_len),
            other => panic!("expected Connect, got {other:?}"),
        }
    }

    #[test]
    fn accepts_known_userid_for_guarded_inbound() {
        let mut handshake = Socks4Handshake::new();
        let frame = frame_v4(1080, [10, 0, 0, 1], b"alice");
        match handshake.advance(&frame, &guarded()) {
            Socks4Advance::Connect { destination, .. } => {
                assert_eq!(
                    destination,
                    Destination::Ip(Ipv4Addr::new(10, 0, 0, 1).into())
                );
            }
            other => panic!("expected Connect, got {other:?}"),
        }
    }

    #[test]
    fn rejects_unknown_userid_for_guarded_inbound() {
        let mut handshake = Socks4Handshake::new();
        let frame = frame_v4(1080, [10, 0, 0, 1], b"bob");
        assert_eq!(
            handshake.advance(&frame, &guarded()),
            Socks4Advance::Reject {
                reply: [0x00, SOCKS4_REJECTED, 0x04, 0x38, 10, 0, 0, 1],
            }
        );
        assert!(handshake.is_done());
    }

    #[test]
    fn rejects_empty_userid_for_guarded_inbound() {
        let mut handshake = Socks4Handshake::new();
        let frame = frame_v4(1080, [10, 0, 0, 1], b"");
        assert!(matches!(
            handshake.advance(&frame, &guarded()),
            Socks4Advance::Reject { .. }
        ));
    }

    #[test]
    fn closes_on_malformed_request() {
        // Wrong version.
        let mut handshake = Socks4Handshake::new();
        let mut frame = frame_v4(443, [1, 2, 3, 4], b"");
        frame[0] = 0x05;
        assert_eq!(handshake.advance(&frame, &open()), Socks4Advance::Close);
        assert!(handshake.is_done());

        // BIND command.
        let mut handshake = Socks4Handshake::new();
        let mut frame = frame_v4(443, [1, 2, 3, 4], b"");
        frame[1] = 0x02;
        assert_eq!(handshake.advance(&frame, &open()), Socks4Advance::Close);
    }

    #[test]
    fn needs_more_until_request_complete() {
        let mut handshake = Socks4Handshake::new();
        assert_eq!(handshake.advance(&[], &open()), Socks4Advance::NeedMore);
        assert_eq!(
            handshake.advance(&[SOCKS4_VERSION, SOCKS4_CONNECT], &open()),
            Socks4Advance::NeedMore
        );
        // Header without a userid NUL yet.
        let frame = [SOCKS4_VERSION, SOCKS4_CONNECT, 0x00, 0x50, 1, 2, 3, 4, b'u'];
        assert_eq!(handshake.advance(&frame, &open()), Socks4Advance::NeedMore);
        assert!(!handshake.is_done());
    }

    #[test]
    fn incremental_feed_reaches_connect() {
        let mut handshake = Socks4Handshake::new();
        let frame = frame_v4(443, [1, 2, 3, 4], b"");
        for split in 1..frame.len() {
            assert_eq!(
                handshake.advance(&frame[..split], &open()),
                Socks4Advance::NeedMore,
                "split at {split} should be incomplete"
            );
        }
        assert!(matches!(
            handshake.advance(&frame, &open()),
            Socks4Advance::Connect { .. }
        ));
    }

    #[test]
    fn terminal_handshake_closes_further_input() {
        let mut handshake = Socks4Handshake::new();
        handshake.advance(&frame_v4(443, [1, 2, 3, 4], b""), &open());
        assert!(handshake.is_done());
        assert_eq!(
            handshake.advance(&frame_v4(80, [5, 6, 7, 8], b""), &open()),
            Socks4Advance::Close
        );
    }
}
