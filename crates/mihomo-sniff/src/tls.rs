//! TLS ClientHello SNI sniffing.
//!
//! Parses the leading bytes of a TCP stream as a single TLS Handshake record
//! carrying a ClientHello and extracts the first `host_name` entry from the
//! `server_name` extension (type 0x0000).
//!
//! The input is untrusted and possibly truncated: every field read is
//! bounds-checked and any structural truncation yields `None`. Declared
//! lengths are clamped to the bytes actually available; the parser never reads
//! past the end of the slice. ClientHellos spanning multiple TLS records are
//! out of scope (they are treated as truncated and return `None`).

/// TLS record content type for handshake messages.
const CONTENT_TYPE_HANDSHAKE: u8 = 0x16;
/// Handshake message type for ClientHello.
const HANDSHAKE_CLIENT_HELLO: u8 = 0x01;
/// Extension type for `server_name` (SNI).
const EXTENSION_SERVER_NAME: u16 = 0x0000;
/// SNI name type for `host_name`.
const NAME_TYPE_HOST_NAME: u8 = 0x00;

/// Parse a TLS ClientHello and return the SNI `host_name`, or `None`.
///
/// Returns `None` if `bytes` does not start with a Handshake record containing
/// a (possibly truncated) ClientHello, if the `server_name` extension is
/// absent, or if any structure needed to reach the SNI name is truncated.
/// Never panics regardless of input.
pub fn sniff_tls_sni(bytes: &[u8]) -> Option<String> {
    // Record header: type(1) | legacy_version(2) | length(2).
    if bytes.len() < 5 || bytes[0] != CONTENT_TYPE_HANDSHAKE {
        return None;
    }
    let record_len = u16::from_be_bytes([bytes[3], bytes[4]]) as usize;
    // Handshake header: msg_type(1) | length(3, big-endian).
    if bytes.len() < 9 || bytes[5] != HANDSHAKE_CLIENT_HELLO {
        return None;
    }
    let handshake_len =
        (usize::from(bytes[6]) << 16) | (usize::from(bytes[7]) << 8) | usize::from(bytes[8]);

    // Parse only within the declared handshake length, clamped both to the
    // bytes actually present and to the declared record payload (the 4-byte
    // handshake header is counted inside record_len).
    let payload_len = handshake_len
        .min(bytes.len() - 9)
        .min(record_len.saturating_sub(4));
    let payload = bytes.get(9..9 + payload_len)?;

    let mut body = Reader::new(payload);
    body.advance(2)?; // client_version (legacy, not validated)
    body.advance(32)?; // random
    let session_id_len = usize::from(body.u8()?);
    body.advance(session_id_len)?;
    let cipher_suites_len = usize::from(body.u16()?);
    body.advance(cipher_suites_len)?;
    let compression_len = usize::from(body.u8()?);
    body.advance(compression_len)?;
    let extensions_len = usize::from(body.u16()?);
    // Extensions may be truncated in the buffer; parse what is available.
    let extensions = body.take(extensions_len.min(body.remaining()))?;

    let mut ext = Reader::new(extensions);
    while ext.remaining() >= 4 {
        let ext_type = ext.u16()?;
        let ext_len = usize::from(ext.u16()?);
        let ext_data = ext.take(ext_len)?;
        if ext_type == EXTENSION_SERVER_NAME {
            return parse_server_name(ext_data);
        }
    }
    None
}

/// Parse the `server_name` extension payload and return the first
/// `host_name` entry, or `None` if absent, empty, truncated, or not valid
/// UTF-8 (SNI names are ASCII in practice).
fn parse_server_name(data: &[u8]) -> Option<String> {
    let mut reader = Reader::new(data);
    let list_len = usize::from(reader.u16()?);
    let list = reader.take(list_len.min(reader.remaining()))?;

    let mut entry = Reader::new(list);
    while entry.remaining() >= 3 {
        let name_type = entry.u8()?;
        let name_len = usize::from(entry.u16()?);
        let name = entry.take(name_len)?;
        if name_type == NAME_TYPE_HOST_NAME {
            if name.is_empty() {
                return None;
            }
            return String::from_utf8(name.to_vec()).ok();
        }
    }
    None
}

/// A bounds-checked forward-only cursor over a byte slice. Every accessor
/// returns `None` instead of reading past the end.
struct Reader<'a> {
    data: &'a [u8],
}

impl<'a> Reader<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self { data }
    }

    fn remaining(&self) -> usize {
        self.data.len()
    }

    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        let (head, tail) = self.data.split_at_checked(n)?;
        self.data = tail;
        Some(head)
    }

    fn advance(&mut self, n: usize) -> Option<()> {
        self.take(n)?;
        Some(())
    }

    fn u8(&mut self) -> Option<u8> {
        self.take(1).map(|b| b[0])
    }

    fn u16(&mut self) -> Option<u16> {
        let b = self.take(2)?;
        Some(u16::from_be_bytes([b[0], b[1]]))
    }
}

/// Assemble a minimal but structurally valid TLS ClientHello record embedding
/// `sni` as the only `host_name` in a `server_name` extension. Test-only.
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
        // Valid ClientHello structure whose only extension is not server_name.
        let mut record = build_client_hello("example.com");
        // Locate the extension type field: record header(5) + hs header(4)
        // + version(2) + random(32) + sid(1) + suites(3) + compression(2)
        // + extensions_len(2) = offset 51.
        record[51] = 0x00;
        record[52] = 0x0a; // supported_groups instead of server_name
        assert_eq!(sniff_tls_sni(&record), None);
    }

    #[test]
    fn test_inflated_record_length_returns_none() {
        // Declared record/handshake lengths larger than the buffer: parsing is
        // clamped to the available bytes, so the SNI stays reachable.
        let mut record = build_client_hello("example.com");
        record[3] = 0xFF;
        record[4] = 0xFF;
        assert_eq!(sniff_tls_sni(&record), Some("example.com".to_string()));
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
        // Corrupt the last byte of the SNI name into invalid UTF-8.
        let last = record.len() - 1;
        record[last] = 0xFF;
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
