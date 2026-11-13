//! The public configuration and transport adapters must accept one DNS grammar.
use mihomo_config::{ConfigError, DnsTransport, DnsUpstream};
use mihomo_transport::dns_exchange::{DnsEndpoint, DnsProtocol};
use std::io;
use std::net::{IpAddr, SocketAddr};

type View = (&'static str, String, u16, String);

fn config_view(endpoint: &DnsUpstream) -> View {
    match endpoint {
        DnsUpstream::Plain { transport, address } => (
            match transport {
                DnsTransport::Udp => "udp",
                DnsTransport::Tcp => "tcp",
            },
            address.ip().to_string(),
            address.port(),
            String::new(),
        ),
        DnsUpstream::Tls { host, port } => ("tls", host.clone(), *port, String::new()),
        DnsUpstream::Https { host, port, path } => ("https", host.clone(), *port, path.clone()),
    }
}

fn transport_view(endpoint: &DnsEndpoint) -> View {
    match endpoint {
        DnsEndpoint::Plain { protocol, address } => (
            match protocol {
                DnsProtocol::Udp => "udp",
                DnsProtocol::Tcp => "tcp",
            },
            address.ip().to_string(),
            address.port(),
            String::new(),
        ),
        DnsEndpoint::Tls(plan) => ("tls", plan.host.clone(), plan.port, String::new()),
        DnsEndpoint::Https(plan) => ("https", plan.host.clone(), plan.port, plan.path.clone()),
    }
}

fn assert_rejected(input: &str, kind: io::ErrorKind) {
    let config = DnsUpstream::parse(input).unwrap_err();
    let transport = DnsEndpoint::parse(input).unwrap_err();
    assert_eq!(transport.kind(), kind, "{input:?}");
    assert_eq!(
        matches!(config, ConfigError::Unsupported(_)),
        kind == io::ErrorKind::Unsupported,
        "{input:?}"
    );
    for rendered in [
        config.to_string(),
        format!("{config:?}"),
        transport.to_string(),
        format!("{transport:?}"),
    ] {
        assert!(!rendered.contains("private-"));
        assert!(!rendered.contains("resolver.invalid"));
        assert!(!rendered.chars().any(char::is_control));
    }
}

#[test]
fn endpoint_adapters_share_normalized_protocol_identity_port_path_and_literal_address() {
    for (input, protocol, host, port, path, authority) in [
        ("127.0.0.1", "udp", "127.0.0.1", 53, "", ""),
        ("udp://127.0.0.1:5300", "udp", "127.0.0.1", 5300, "", ""),
        ("tcp://[::1]:5300", "tcp", "::1", 5300, "", ""),
        ("2001:db8::1", "udp", "2001:db8::1", 53, "", ""),
        ("udp://[::1]", "udp", "::1", 53, "", ""),
        (
            "tls://Resolver.Invalid",
            "tls",
            "resolver.invalid",
            853,
            "",
            "",
        ),
        (
            "tls://r%C3%A9solver.test",
            "tls",
            "xn--rsolver-bya.test",
            853,
            "",
            "",
        ),
        ("tls://127.0.0.1/", "tls", "127.0.0.1", 853, "", ""),
        ("tls://[::1]:8853/#", "tls", "::1", 8853, "", ""),
        (
            "tls://resolver.invalid.",
            "tls",
            "resolver.invalid.",
            853,
            "",
            "",
        ),
        (
            "https://Resolver.Invalid",
            "https",
            "resolver.invalid",
            443,
            "/",
            "resolver.invalid",
        ),
        (
            "https://resolver.invalid:443/#",
            "https",
            "resolver.invalid",
            443,
            "/",
            "resolver.invalid",
        ),
        (
            "https://127.0.0.1:8443/a%20b",
            "https",
            "127.0.0.1",
            8443,
            "/a%20b",
            "127.0.0.1:8443",
        ),
        (
            "https://[::1]/dns-query",
            "https",
            "::1",
            443,
            "/dns-query",
            "[::1]",
        ),
        (
            "https://résolver.test/a%2Fb",
            "https",
            "xn--rsolver-bya.test",
            443,
            "/a%2Fb",
            "xn--rsolver-bya.test",
        ),
    ] {
        let expected = (protocol, host.to_owned(), port, path.to_owned());
        let config = DnsUpstream::parse(input).unwrap();
        let transport = DnsEndpoint::parse(input).unwrap();
        assert_eq!(config_view(&config), expected, "{input}");
        assert_eq!(transport_view(&transport), expected, "{input}");
        let literal = host
            .parse::<IpAddr>()
            .ok()
            .map(|ip| SocketAddr::new(ip, port));
        assert_eq!(transport.literal_address(), literal, "{input}");
        assert_eq!(transport.needs_bootstrap(), literal.is_none(), "{input}");
        if let DnsEndpoint::Https(plan) = &transport {
            assert_eq!(plan.authority, authority, "{input}");
        }
    }
}

#[test]
fn endpoint_adapters_reject_https_outer_whitespace_before_url_normalization() {
    for input in [
        "https://resolver.invalid/dns-query ",
        "https://resolver.invalid/dns-query\u{2003}",
        " https://resolver.invalid/dns-query",
    ] {
        assert_rejected(input, io::ErrorKind::InvalidInput);
    }
}

#[test]
fn endpoint_adapters_reject_raw_empty_userinfo_before_url_normalization() {
    for input in [
        "https://@resolver.invalid/dns-query",
        "https://:@resolver.invalid/dns-query",
    ] {
        assert_rejected(input, io::ErrorKind::Unsupported);
    }
}

#[test]
fn endpoint_adapters_reject_empty_raw_https_authority_before_url_normalization() {
    for input in [
        "https:///resolver.invalid/dns-query",
        "https:////resolver.invalid/dns-query",
    ] {
        assert_rejected(input, io::ErrorKind::InvalidInput);
    }
}

#[test]
fn endpoint_adapter_errors_keep_categories_and_redact_all_input_text() {
    for (input, kind) in [
        ("", io::ErrorKind::InvalidInput),
        ("127.0.0.1:0", io::ErrorKind::InvalidInput),
        ("udp://resolver.invalid", io::ErrorKind::InvalidInput),
        ("tcp://127.0.0.1:65536", io::ErrorKind::InvalidInput),
        ("https://resolver.invalid:0", io::ErrorKind::InvalidInput),
        ("tls://resolver.invalid:0", io::ErrorKind::InvalidInput),
        (
            "https://resolver.invalid/private-\nvalue",
            io::ErrorKind::InvalidInput,
        ),
        (
            "https://resolver.invalid/private-\0value",
            io::ErrorKind::InvalidInput,
        ),
        (
            "https://private-user:private-password@resolver.invalid",
            io::ErrorKind::Unsupported,
        ),
        ("https://resolver.invalid?", io::ErrorKind::Unsupported),
        (
            "https://resolver.invalid?private-query=value",
            io::ErrorKind::Unsupported,
        ),
        (
            "https://resolver.invalid#private-fragment",
            io::ErrorKind::Unsupported,
        ),
        ("tls://@resolver.invalid", io::ErrorKind::Unsupported),
        ("tls://resolver.invalid?", io::ErrorKind::Unsupported),
        (
            "tls://resolver.invalid#private-fragment",
            io::ErrorKind::Unsupported,
        ),
        (
            "tls://resolver.invalid/private-path",
            io::ErrorKind::Unsupported,
        ),
        ("tls://resolver.invalid/./", io::ErrorKind::Unsupported),
        ("tls://resolver.invalid/x/../", io::ErrorKind::Unsupported),
        ("http://resolver.invalid", io::ErrorKind::Unsupported),
        ("HTTPS://resolver.invalid", io::ErrorKind::Unsupported),
    ] {
        assert_rejected(input, kind);
    }
}

#[test]
fn endpoint_adapters_preserve_source_byte_and_normalized_tls_identity_bounds() {
    let prefix = "https://resolver.invalid/";
    let exact = format!("{prefix}{}", "x".repeat(4096 - prefix.len()));
    assert_eq!(exact.len(), 4096);
    assert!(DnsUpstream::parse(&exact).is_ok());
    assert!(DnsEndpoint::parse(&exact).is_ok());
    assert_rejected(&format!("{exact}x"), io::ErrorKind::InvalidInput);

    let labels = vec!["a".repeat(63); 3].join(".");
    for (host, accepted) in [
        (format!("{}.invalid", "a".repeat(63)), true),
        (format!("{}.invalid", "a".repeat(64)), false),
        (format!("{labels}.{}", "a".repeat(61)), true),
        (format!("{labels}.{}", "a".repeat(62)), false),
    ] {
        let input = format!("tls://{host}");
        assert_eq!(DnsUpstream::parse(&input).is_ok(), accepted);
        assert_eq!(DnsEndpoint::parse(&input).is_ok(), accepted);
    }
}
