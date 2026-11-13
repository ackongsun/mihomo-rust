//! Incremental TLS ClientHello parsing with rustls's bounded Acceptor.
//!
//! Unlike Go's early-SNI-prefix parser, this waits for a complete, structurally
//! valid ClientHello, including signature_algorithms. Failure only rejects the
//! sniffing candidate: the caller retains the original stream for forwarding.

use std::io::Cursor;

use rustls::server::Acceptor;

use crate::{domain, Inspector, Probe, Sniff, SniffProtocol};

/// Inspect a complete ClientHello without negotiating TLS or sending an alert.
/// Supports TCP fragments and multiple TLS records through Inspector. IP SNI,
/// missing SNI, malformed input and incomplete prefixes produce None.
pub fn sniff_tls_sni(bytes: &[u8]) -> Option<String> {
    match Inspector::new(false, true).inspect(bytes) {
        Probe::Found(sniff) => Some(sniff.host),
        Probe::NeedMore | Probe::Miss => None,
    }
}

pub(crate) struct TlsInspector {
    acceptor: Acceptor,
    fed: usize,
}
impl TlsInspector {
    pub(crate) fn new() -> Self {
        Self {
            acceptor: Acceptor::default(),
            fed: 0,
        }
    }

    pub(crate) fn inspect(&mut self, prefix: &[u8]) -> Probe {
        if prefix.first().is_some_and(|byte| *byte != 0x16) {
            return Probe::Miss;
        }
        let mut reader = Cursor::new(&prefix[self.fed..]);
        while reader.position() < reader.get_ref().len() as u64 {
            match self.acceptor.read_tls(&mut reader) {
                Ok(0) | Err(_) => return Probe::Miss,
                Ok(count) => self.fed += count,
            }
            match self.acceptor.accept() {
                Ok(Some(accepted)) => {
                    return match accepted.client_hello().server_name().and_then(domain) {
                        Some(host) => Probe::Found(Sniff {
                            protocol: SniffProtocol::Tls,
                            host,
                        }),
                        None => Probe::Miss,
                    };
                }
                Ok(None) => {}
                // Do not write AcceptedAlert: this is inspection, not a TLS server.
                Err(_) => return Probe::Miss,
            }
        }
        Probe::NeedMore
    }
}

#[cfg(test)]
const NAME_TYPE_HOST_NAME: u8 = 0;
#[cfg(test)]
const EXTENSION_SERVER_NAME: u16 = 0;
#[cfg(test)]
const HANDSHAKE_CLIENT_HELLO: u8 = 1;
#[cfg(test)]
const CONTENT_TYPE_HANDSHAKE: u8 = 0x16;

/// Assemble a complete TLS ClientHello with SNI and signature algorithms.
/// The previous fixture omitted signature_algorithms, which rustls correctly
/// rejects before exposing ClientHello. Keep the SNI's existing field offsets.
#[cfg(test)]
pub(crate) fn build_client_hello(sni: &str) -> Vec<u8> {
    // server_name extension data: list_length(2) | name_type(1) | name_len(2) | name
    let mut list = Vec::new();
    list.push(NAME_TYPE_HOST_NAME);
    list.extend_from_slice(&(sni.len() as u16).to_be_bytes());
    list.extend_from_slice(sni.as_bytes());
    let mut ext_data = Vec::new();
    ext_data.extend_from_slice(&(list.len() as u16).to_be_bytes());
    ext_data.extend_from_slice(&list);

    // extensions block: type(2) | length(2) | data
    let mut extensions = Vec::new();
    extensions.extend_from_slice(&EXTENSION_SERVER_NAME.to_be_bytes());
    extensions.extend_from_slice(&(ext_data.len() as u16).to_be_bytes());
    extensions.extend_from_slice(&ext_data);
    extensions.extend_from_slice(&[0, 13, 0, 4, 0, 2, 4, 3]);

    // ClientHello body.
    let mut body = Vec::new();
    body.extend_from_slice(&[0x03, 0x03]); // client_version (TLS 1.2 legacy)
    body.extend_from_slice(&[0x11; 32]); // random
    body.push(0x00); // session_id length
    body.extend_from_slice(&2u16.to_be_bytes()); // cipher_suites length
    body.extend_from_slice(&[0x13, 0x01]); // TLS_AES_128_GCM_SHA256
    body.push(0x01); // compression_methods length
    body.push(0x00); // null compression
    body.extend_from_slice(&(extensions.len() as u16).to_be_bytes());
    body.extend_from_slice(&extensions);

    // Handshake header: msg_type(1) | length(3).
    let mut handshake = vec![HANDSHAKE_CLIENT_HELLO];
    let len = body.len() as u32;
    handshake.push((len >> 16) as u8);
    handshake.push((len >> 8) as u8);
    handshake.push(len as u8);
    handshake.extend_from_slice(&body);

    // Record header.
    let mut record = vec![CONTENT_TYPE_HANDSHAKE, 0x03, 0x01];
    record.extend_from_slice(&(handshake.len() as u16).to_be_bytes());
    record.extend_from_slice(&handshake);
    record
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::SniffProtocol;

    #[test]
    fn test_valid_client_hello_returns_sni() {
        let record = build_client_hello("example.com");
        assert_eq!(sniff_tls_sni(&record), Some("example.com".to_string()));
    }

    #[test]
    fn test_truncation_at_every_offset_returns_none() {
        let record = build_client_hello("example.com");
        for cut in 0..record.len() {
            // Must not panic and must not yield a host from truncated bytes.
            assert_eq!(
                sniff_tls_sni(&record[..cut]),
                None,
                "truncation at offset {cut} should not sniff"
            );
        }
    }

    #[test]
    fn test_trailing_garbage_after_record_is_ignored() {
        let mut record = build_client_hello("example.com");
        record.extend_from_slice(&[0xFF; 32]);
        assert_eq!(sniff_tls_sni(&record), Some("example.com".to_string()));
    }

    #[test]
    fn test_first_byte_not_handshake_returns_none() {
        let mut record = build_client_hello("example.com");
        record[0] = 0x17; // application data
        assert_eq!(sniff_tls_sni(&record), None);
        record[0] = 0x00;
        assert_eq!(sniff_tls_sni(&record), None);
    }

    #[test]
    fn test_not_client_hello_returns_none() {
        let mut record = build_client_hello("example.com");
        record[5] = 0x02; // ServerHello
        assert_eq!(sniff_tls_sni(&record), None);
    }

    #[test]
    fn test_empty_sni_name_returns_none() {
        let record = build_client_hello("");
        assert_eq!(sniff_tls_sni(&record), None);
    }

    #[test]
    fn test_missing_sni_extension_returns_none() {
        // Valid ClientHello whose extensions do not include server_name.
        let mut record = build_client_hello("example.com");
        // Locate the extension type field: record header(5) + hs header(4)
        // + version(2) + random(32) + sid(1) + suites(3) + compression(2)
        // + extensions_len(2) = offset 51.
        record[51] = 0xaa;
        record[52] = 0xaa; // Valid unknown extension instead of server_name.
        assert_eq!(sniff_tls_sni(&record), None);
    }

    #[test]
    fn test_inflated_record_length_returns_none() {
        // Inflated record lengths must not recover SNI from a shorter prefix.
        let mut record = build_client_hello("example.com");
        record[3] = 0xFF;
        record[4] = 0xFF;
        assert_eq!(sniff_tls_sni(&record), None);
    }

    #[test]
    fn test_shrunk_record_length_returns_none() {
        // A record_len that cuts the handshake short must not sniff.
        let mut record = build_client_hello("example.com");
        record[3] = 0x00;
        record[4] = 0x04; // only the handshake header fits
        assert_eq!(sniff_tls_sni(&record), None);
    }

    #[test]
    fn test_garbage_inputs_return_none() {
        assert_eq!(sniff_tls_sni(&[]), None);
        assert_eq!(sniff_tls_sni(&[0x16]), None);
        assert_eq!(sniff_tls_sni(&[0xAB; 64]), None);
        let mut pattern = Vec::new();
        let mut state: u32 = 0xDEAD_BEEF;
        for _ in 0..256 {
            state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            pattern.push((state >> 24) as u8);
        }
        assert_eq!(sniff_tls_sni(&pattern), None);
        pattern[0] = 0x16;
        assert_eq!(sniff_tls_sni(&pattern), None);
    }

    #[test]
    fn test_non_utf8_sni_returns_none() {
        let mut record = build_client_hello("example.com");
        // Signature algorithms follow SNI in the complete fixture.
        let offset = record
            .windows(b"example.com".len())
            .position(|part| part == b"example.com")
            .unwrap();
        record[offset] = 0xFF;
        assert_eq!(sniff_tls_sni(&record), None);
    }

    #[test]
    fn test_sniff_dispatch_prefers_tls() {
        let record = build_client_hello("example.com");
        assert_eq!(
            crate::sniff(&record),
            Some(crate::Sniff {
                protocol: SniffProtocol::Tls,
                host: "example.com".to_string(),
            })
        );
    }
}
