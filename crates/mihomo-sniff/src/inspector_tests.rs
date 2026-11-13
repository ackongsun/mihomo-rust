use std::sync::Arc;

use crate::{Inspector, Probe, Sniff, SniffProtocol};

fn found(protocol: SniffProtocol, host: &str) -> Probe {
    Probe::Found(Sniff {
        protocol,
        host: host.into(),
    })
}

fn request(host: &str) -> Vec<u8> {
    format!("GET /resource HTTP/1.1\r\nHost: {host}\r\n\r\n").into_bytes()
}

fn client_hello(sni: bool) -> Vec<u8> {
    let mut config = rustls::ClientConfig::builder()
        .with_root_certificates(rustls::RootCertStore::empty())
        .with_no_client_auth();
    config.enable_sni = sni;
    let mut client = rustls::ClientConnection::new(
        Arc::new(config),
        rustls::pki_types::ServerName::try_from("Complete.Example").unwrap(),
    )
    .unwrap();
    let mut wire = Vec::new();
    while client.wants_write() {
        client.write_tls(&mut wire).unwrap();
    }
    assert_eq!(
        usize::from(u16::from_be_bytes([wire[3], wire[4]])) + 5,
        wire.len()
    );
    wire
}

fn records(hello: &[u8], split: usize) -> Vec<u8> {
    let body = &hello[5..];
    let mut wire = Vec::new();
    for part in [&body[..split], &body[split..]] {
        wire.extend_from_slice(&hello[..3]);
        wire.extend_from_slice(&(part.len() as u16).to_be_bytes());
        wire.extend_from_slice(part);
    }
    wire
}

#[test]
fn http_every_prefix_then_complete_and_repeated_prefix_are_incremental() {
    let wire = request("Example.COM.:8080");
    let mut inspector = Inspector::new(true, true);
    for cut in 0..wire.len() {
        assert_eq!(
            inspector.inspect(&wire[..cut]),
            Probe::NeedMore,
            "cut={cut}"
        );
        assert_eq!(
            inspector.inspect(&wire[..cut]),
            Probe::NeedMore,
            "repeated cut={cut}"
        );
    }
    assert_eq!(
        inspector.inspect(&wire),
        found(SniffProtocol::Http, "example.com")
    );
    assert_eq!(
        inspector.inspect(&wire),
        found(SniffProtocol::Http, "example.com")
    );
}

#[test]
fn http_domain_validation_rejects_ip_literals_and_invalid_labels() {
    for host in [
        "",
        ".",
        "127.0.0.1",
        "127.0.0.1:80",
        "[2001:db8::1]",
        "[::1]:443",
        "example.com:wrong",
        "example.com:65536",
        "user@example.com",
        "a..example",
        "-a.example",
        "a-.example",
        "under_score.example",
        "a/example",
        "a\\example",
        "a%20.example",
        "a\t.example",
        "例.example",
    ] {
        let mut inspector = Inspector::new(true, true);
        assert_eq!(
            inspector.inspect(&request(host)),
            Probe::Miss,
            "host={host:?}"
        );
    }
    let label = "a".repeat(64) + ".example";
    assert_eq!(
        Inspector::new(true, false).inspect(&request(&label)),
        Probe::Miss
    );
    let label = "a".repeat(63);
    let long = [label.as_str(); 4].join(".");
    assert_eq!(
        Inspector::new(true, false).inspect(&request(&long)),
        Probe::Miss
    );
}

#[test]
fn http_normalizes_case_and_trailing_dots_and_preserves_first_host_policy() {
    for host in [
        "EXAMPLE.COM",
        "example.com.",
        "example.com...",
        "example.com:80",
    ] {
        assert_eq!(
            Inspector::new(true, false).inspect(&request(host)),
            found(SniffProtocol::Http, "example.com")
        );
    }
    let wire = b"GET / HTTP/1.1\r\nHost: first.example\r\nHost: second.example\r\n\r\n";
    assert_eq!(
        Inspector::new(true, false).inspect(wire),
        found(SniffProtocol::Http, "first.example")
    );
}

#[test]
fn http_authority_request_targets_precede_host_as_in_go() {
    for line in [
        "GET http://user:password@Target.Example:8080/path?q=x HTTP/1.1",
        "CONNECT Target.Example:443 HTTP/1.1",
    ] {
        let wire = format!("{line}\r\nHost: other.example\r\n\r\n");
        assert_eq!(
            Inspector::new(true, false).inspect(wire.as_bytes()),
            found(SniffProtocol::Http, "target.example")
        );
    }
}

#[test]
fn http_methods_and_versions_are_bounded_and_fully_parsed() {
    for method in [
        "GET", "POST", "HEAD", "PUT", "DELETE", "OPTIONS", "CONNECT", "PATCH", "TRACE", "get",
    ] {
        let wire = format!("{method} / HTTP/1.1\r\nHost: valid.example\r\n\r\n");
        assert_eq!(
            Inspector::new(true, false).inspect(wire.as_bytes()),
            found(SniffProtocol::Http, "valid.example")
        );
    }
    for line in [
        "FETCH / HTTP/1.1",
        "GET / HTTP/no",
        "GET / HTTP/2.0",
        "GET / FTP/1.1",
        "GET / HTTP/1.2",
        "GET / other HTTP/1.1",
    ] {
        let wire = format!("{line}\r\nHost: valid.example\r\n\r\n");
        assert_eq!(
            Inspector::new(true, true).inspect(wire.as_bytes()),
            Probe::Miss,
            "{line}"
        );
    }
    assert_eq!(
        Inspector::new(true, true).inspect(b"SSH-2.0-server\r\n"),
        Probe::Miss
    );
    assert_eq!(
        Inspector::new(true, true).inspect(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"),
        Probe::NeedMore
    );
}

#[test]
fn http_header_byte_and_field_limits_do_not_count_payload_bytes() {
    let mut wire = b"GET / HTTP/1.1\r\nHost: valid.example\r\nX-Pad: ".to_vec();
    wire.extend(std::iter::repeat_n(b'x', 8192 - wire.len() - 4));
    wire.extend_from_slice(b"\r\n\r\n");
    assert_eq!(wire.len(), 8192);
    assert_eq!(
        Inspector::new(true, false).inspect(&wire),
        found(SniffProtocol::Http, "valid.example")
    );
    let mut oversized = wire.clone();
    oversized.insert(oversized.len() - 4, b'x');
    assert_eq!(Inspector::new(true, false).inspect(&oversized), Probe::Miss);
    let mut payload = request("valid.example");
    payload.extend_from_slice(&[0xff; 10_000]);
    assert_eq!(
        Inspector::new(true, false).inspect(&payload),
        found(SniffProtocol::Http, "valid.example")
    );
    for count in [64, 65] {
        let mut wire = b"GET / HTTP/1.1\r\nHost: valid.example\r\n".to_vec();
        for _ in 1..count {
            wire.extend_from_slice(b"X: y\r\n");
        }
        wire.extend_from_slice(b"\r\n");
        let expected = if count == 64 {
            found(SniffProtocol::Http, "valid.example")
        } else {
            Probe::Miss
        };
        assert_eq!(Inspector::new(true, false).inspect(&wire), expected);
    }
}

#[test]
fn complete_real_tls_client_hello_waits_for_every_fragment_and_normalizes_sni() {
    let wire = client_hello(true);
    let mut inspector = Inspector::new(true, true);
    for cut in 0..wire.len() {
        assert_eq!(
            inspector.inspect(&wire[..cut]),
            Probe::NeedMore,
            "cut={cut}"
        );
        assert_eq!(
            inspector.inspect(&wire[..cut]),
            Probe::NeedMore,
            "repeated cut={cut}"
        );
    }
    assert_eq!(
        inspector.inspect(&wire),
        found(SniffProtocol::Tls, "complete.example")
    );
}

#[test]
fn client_hello_handshake_and_sni_can_span_tls_records_and_tcp_fragments() {
    let hello = client_hello(true);
    for split in [1, 2, 3, 4, 5, hello.len() / 2, hello.len() - 6] {
        let wire = records(&hello, split);
        let mut inspector = Inspector::new(false, true);
        for cut in 0..wire.len() {
            assert_eq!(
                inspector.inspect(&wire[..cut]),
                Probe::NeedMore,
                "record split={split} cut={cut}"
            );
        }
        assert_eq!(
            inspector.inspect(&wire),
            found(SniffProtocol::Tls, "complete.example")
        );
        assert_eq!(
            Inspector::new(false, true).inspect(&wire),
            found(SniffProtocol::Tls, "complete.example")
        );
    }
}

#[test]
fn tls_without_sni_or_with_invalid_record_and_handshake_is_a_miss() {
    assert_eq!(
        Inspector::new(true, true).inspect(&client_hello(false)),
        Probe::Miss
    );
    for changes in [
        vec![(0, 0x17)],
        vec![(1, 0x02)],
        vec![(3, 0xff), (4, 0xff)],
        vec![(3, 0), (4, 0)],
        vec![(5, 2)],
        vec![(6, 0xff), (7, 0xff), (8, 0xff)],
    ] {
        let mut wire = client_hello(true);
        for (index, byte) in changes {
            wire[index] = byte;
        }
        assert_eq!(Inspector::new(true, true).inspect(&wire), Probe::Miss);
    }
    for host in [
        "127.0.0.1",
        "::1",
        "trailing.example.",
        "under_score.example",
        "a..example",
        "-a.example",
    ] {
        let wire = crate::tls::build_client_hello(host);
        assert_eq!(
            Inspector::new(false, true).inspect(&wire),
            Probe::Miss,
            "host={host:?}"
        );
    }
}

#[test]
fn tls_following_application_bytes_are_not_reparsed_as_client_hello() {
    let mut wire = client_hello(true);
    wire.extend_from_slice(&[0x17, 0x03, 0x03, 0, 4, 1, 2, 3, 4]);
    assert_eq!(
        Inspector::new(true, true).inspect(&wire),
        found(SniffProtocol::Tls, "complete.example")
    );
}

#[test]
fn disabled_candidates_and_wire_cap_are_explicit_and_do_not_panic() {
    assert_eq!(Inspector::new(false, false).inspect(&[]), Probe::Miss);
    assert_eq!(
        Inspector::new(false, true).inspect(&request("valid.example")),
        Probe::Miss
    );
    assert_eq!(
        Inspector::new(true, false).inspect(&client_hello(true)),
        Probe::Miss
    );
    let mut oversized = client_hello(true);
    oversized.resize(64 * 1024 + 1, 0);
    assert_eq!(Inspector::new(true, true).inspect(&oversized), Probe::Miss);
    let mut inspector = Inspector::new(false, true);
    assert_eq!(inspector.inspect(&[0x16, 0x03]), Probe::NeedMore);
    assert_eq!(inspector.inspect(&[0x16]), Probe::Miss);
}
