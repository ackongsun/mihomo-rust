use super::*;
use axum::body::Body;
use axum::http::{Request, Version};

fn handshake() -> Request<Body> {
    Request::builder()
        .uri("/connections")
        .header("upgrade", "websocket")
        .header("connection", "keep-alive, Upgrade")
        .header("sec-websocket-version", "13")
        .header("sec-websocket-key", "dGhlIHNhbXBsZSBub25jZQ==")
        .body(Body::empty())
        .unwrap()
}

#[test]
fn interval_matches_first_query_value_and_rejects_invalid_tick_ranges() {
    for (uri, millis) in [
        ("/connections", 1000),
        ("/connections?interval=", 1000),
        ("/connections?interval=1", 1),
        ("/connections?interval=25&interval=50", 25),
        ("/connections?interval=&interval=50", 1000),
        ("/connections?interval=%2B25", 25),
    ] {
        assert_eq!(
            parse_interval(&uri.parse().unwrap()).unwrap(),
            Duration::from_millis(millis)
        );
    }
    for value in [
        "0",
        "-1",
        "-0",
        "invalid",
        "1.5",
        "9223372036855",
        "18446744073709551616",
    ] {
        assert!(
            parse_interval(&format!("/connections?interval={value}").parse().unwrap()).is_err(),
            "{value}"
        );
    }
}

#[test]
fn websocket_handshake_uses_validated_rfc_key_and_version() {
    let response = websocket_response(&handshake()).unwrap();
    assert_eq!(response.status(), StatusCode::SWITCHING_PROTOCOLS);
    assert_eq!(
        response.headers()["sec-websocket-accept"],
        "s3pPLMBiTxaQ9kYGzzhZRbK+xOo="
    );
    for (name, value) in [
        ("connection", "keep-alive"),
        ("sec-websocket-version", "12"),
        ("sec-websocket-key", "not-base64"),
        ("sec-websocket-key", "AAAAAAAAAAAAAAAAAAAAAA=A"),
    ] {
        let mut request = handshake();
        request.headers_mut().insert(name, value.parse().unwrap());
        assert!(websocket_response(&request).is_err(), "{name}");
    }
    let mut request = handshake();
    *request.version_mut() = Version::HTTP_10;
    assert!(websocket_response(&request).is_err());
}

#[test]
fn websocket_buffers_and_message_assembly_are_explicitly_bounded() {
    let config = websocket_config(Kind::Connections);
    assert_eq!(config.read_buffer_size, 4096);
    assert_eq!(config.max_message_size, Some(4096));
    assert_eq!(config.max_frame_size, Some(4096));
    assert_eq!(config.write_buffer_size, 0);
    assert!(config.max_write_buffer_size <= RESPONSE_LIMIT + 16 * 1024);
    assert!(websocket_config(Kind::Traffic).max_write_buffer_size <= 4096);
}
