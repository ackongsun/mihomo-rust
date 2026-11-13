use super::*;

#[test]
fn plain_endpoints_keep_literal_defaults_and_reject_zero_ports() {
    for (text, expected, protocol) in [
        ("127.0.0.1", "127.0.0.1:53", DnsProtocol::Udp),
        ("tcp://[::1]:5353", "[::1]:5353", DnsProtocol::Tcp),
        ("udp://[::1]", "[::1]:53", DnsProtocol::Udp),
    ] {
        let endpoint = DnsEndpoint::parse(text).unwrap();
        assert_eq!(endpoint.literal_address(), Some(expected.parse().unwrap()));
        assert!(!endpoint.needs_bootstrap());
        assert!(
            matches!(endpoint, DnsEndpoint::Plain { protocol: actual, .. } if actual == protocol)
        );
    }
    for text in [
        "127.0.0.1:0",
        "udp://resolver.test:53",
        "tcp://127.0.0.1:65536",
    ] {
        assert!(DnsEndpoint::parse(text).is_err());
    }
}

#[test]
fn https_endpoints_preserve_authority_identity_and_encoded_path() {
    for (text, host, port, authority, path, ip) in [
        (
            "https://Resolver.Test/dns-query",
            "resolver.test",
            443,
            "resolver.test",
            "/dns-query",
            None,
        ),
        (
            "https://127.0.0.1:8443/a%20b",
            "127.0.0.1",
            8443,
            "127.0.0.1:8443",
            "/a%20b",
            Some("127.0.0.1".parse().unwrap()),
        ),
        (
            "https://[::1]/",
            "::1",
            443,
            "[::1]",
            "/",
            Some("::1".parse().unwrap()),
        ),
    ] {
        let endpoint = DnsEndpoint::parse(text).unwrap();
        let DnsEndpoint::Https(plan) = &endpoint else {
            panic!("HTTPS endpoint expected")
        };
        assert_eq!(plan.host, host);
        assert_eq!(plan.port, port);
        assert_eq!(plan.authority, authority);
        assert_eq!(plan.path, path);
        assert_eq!(plan.ip, ip);
        assert_eq!(endpoint.needs_bootstrap(), ip.is_none());
        assert_eq!(
            endpoint.literal_address(),
            ip.map(|ip| SocketAddr::new(ip, port))
        );
        assert_eq!(endpoint.clone(), endpoint);
    }
    let DnsEndpoint::Https(endpoint) = DnsEndpoint::parse("https://resolver.test").unwrap() else {
        unreachable!()
    };
    assert_eq!(endpoint.path, "/");
}

#[test]
fn unsupported_options_and_malformed_urls_fail_without_exposing_input() {
    for text in [
        "https://private-user:private-pass@resolver.test/dns-query",
        "https://resolver.test/dns-query?private-token=value",
        "https://resolver.test/dns-query#private-token",
        "http://resolver.test/dns-query",
        "https://resolver.test:0/dns-query",
        "https://resolver.test:65536/dns-query",
        "https://[invalid]/dns-query",
        "https://resolver.test/\nprivate-token",
    ] {
        let error = DnsEndpoint::parse(text).unwrap_err();
        assert!(!error.to_string().contains("private"));
        assert!(!error.to_string().contains("resolver.test"));
    }
    assert!(DnsEndpoint::parse(&format!("https://resolver.test/{}", "x".repeat(4096))).is_err());
    assert!(DnsEndpoint::parse("https://resolver.test/#").is_ok());
}

#[test]
fn https_debug_and_errors_redact_path_tokens_and_hostnames() {
    let sentinel = "private-path-token-sentinel";
    let endpoint = DnsEndpoint::parse(&format!("https://private-host.test/{sentinel}")).unwrap();
    let debug = format!("{endpoint:?}");
    assert!(!debug.contains(sentinel));
    assert!(!debug.contains("private-host.test"));
    let DnsEndpoint::Https(endpoint) = endpoint else {
        unreachable!()
    };
    assert!(!format!("{endpoint:?}").contains(sentinel));
    let error = DnsEndpoint::parse(&format!("https://private-host.test/{sentinel}?unsupported"))
        .unwrap_err();
    assert!(!format!("{error:?}").contains(sentinel));
    assert!(!error.to_string().contains("private-host.test"));
}

#[test]
fn tls_endpoints_keep_verified_identity_defaults_and_literal_addresses() {
    for (text, host, port, ip) in [
        ("tls://Resolver.Test", "resolver.test", 853, None),
        (
            "tls://r%C3%A9solver.test",
            "xn--rsolver-bya.test",
            853,
            None,
        ),
        (
            "tls://127.0.0.1/",
            "127.0.0.1",
            853,
            Some("127.0.0.1".parse().unwrap()),
        ),
        (
            "tls://[::1]:8853/#",
            "::1",
            8853,
            Some("::1".parse().unwrap()),
        ),
    ] {
        let endpoint = DnsEndpoint::parse(text).unwrap();
        let DnsEndpoint::Tls(plan) = &endpoint else {
            panic!("TLS endpoint expected")
        };
        assert_eq!((&*plan.host, plan.port, plan.ip), (host, port, ip));
        assert_eq!(
            endpoint.literal_address(),
            ip.map(|ip| SocketAddr::new(ip, port))
        );
        assert_eq!(endpoint.needs_bootstrap(), ip.is_none());
        assert_eq!(endpoint.clone(), endpoint);
        assert!(!format!("{endpoint:?}").contains(host));
    }
}

#[test]
fn tls_endpoint_options_and_malformed_identities_fail_with_redacted_errors() {
    for text in [
        "tls://private-user:private-pass@private-host.test",
        "tls://@private-host.test",
        "tls://private-host.test?",
        "tls://private-host.test#private",
        "tls://private-host.test/dns-query",
        "tls://private-host.test:0",
        "tls://private-host.test:65536",
        "tls://",
        "tls://[invalid]",
        "tls://bad%20host",
        "tls://private-host.test/\nprivate",
        "tls://private-host.test:abc",
        "tls://private-host.test ",
        "tls://private-host.test/./",
        "tls://private-host.test/x/../",
    ] {
        let error = DnsEndpoint::parse(text).unwrap_err();
        assert!(!format!("{error:?}").contains("private"), "{text}");
    }
}
