use super::*;

#[test]
fn parse_error_categories_retain_no_submitted_identity_or_options() {
    for (input, expected) in [
        ("https://private-host.invalid:0", ParseError::Invalid),
        ("private-host.invalid", ParseError::InvalidPlain),
        (
            "quic://private-user:private-password@private-host.invalid",
            ParseError::UnsupportedProtocol,
        ),
        (
            "tls://private-user:private-password@private-host.invalid",
            ParseError::UnsupportedTlsOptions,
        ),
        (
            "https://private-host.invalid/?private-query=value",
            ParseError::UnsupportedHttpsOptions,
        ),
    ] {
        let error = parse(input).unwrap_err();
        assert_eq!(error, expected);
        assert!(!error.to_string().contains("private-"));
        assert!(!format!("{error:?}").contains("private-"));
    }
}

#[test]
fn encrypted_endpoint_debug_omits_identity_authority_and_path() {
    for input in [
        "tls://private-host.invalid:8853",
        "https://private-host.invalid:8443/private-path-token",
    ] {
        let endpoint = parse(input).unwrap();
        assert!(!format!("{endpoint:?}").contains("private-"));
        match endpoint {
            Endpoint::Tls(plan) => assert!(!format!("{plan:?}").contains("private-")),
            Endpoint::Https(plan) => assert!(!format!("{plan:?}").contains("private-")),
            Endpoint::Plain { .. } => panic!("expected encrypted endpoint"),
        }
    }
}

#[test]
fn tls_non_special_url_ipv4_forms_are_canonical_literals_without_bootstrap() {
    for input in ["tls://127.0.0.1", "tls://127.1", "tls://2130706433"] {
        let Endpoint::Tls(endpoint) = parse(input).unwrap() else {
            panic!("expected TLS endpoint");
        };
        assert_eq!(endpoint.host, "127.0.0.1");
        assert_eq!(endpoint.ip, Some("127.0.0.1".parse().unwrap()));
    }
}
