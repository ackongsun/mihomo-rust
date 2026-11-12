use super::*;
use axum::body::{to_bytes, Body};
use axum::http::{Method, Request, StatusCode};
use mihomo_config::parse_config_str;
use serde_json::{json, Value};
use tower::ServiceExt;

const TOKEN: &str = "synthetic-connections-secret";
const AUTH: &[(&str, &str)] = &[("authorization", "Bearer synthetic-connections-secret")];

fn app() -> axum::Router {
    let config = parse_config_str(&format!(
        "external-controller: 127.0.0.1:9090\nsecret: {TOKEN}\nrules: ['MATCH,DIRECT']\n"
    ))
    .unwrap();
    let snapshot = Arc::new(RuntimeSnapshot::from_config(&config).unwrap());
    router::router(ApiState::new(snapshot, &config, PreparedUi::disabled()).unwrap())
}

async fn request(
    app: &axum::Router,
    method: Method,
    uri: &str,
    headers: &[(&str, &str)],
) -> (StatusCode, Vec<u8>) {
    let mut builder = Request::builder().method(method).uri(uri);
    for (name, value) in headers {
        builder = builder.header(*name, *value);
    }
    let response = app
        .clone()
        .oneshot(builder.body(Body::empty()).unwrap())
        .await
        .unwrap();
    let status = response.status();
    let body = to_bytes(response.into_body(), 1024 * 1024)
        .await
        .unwrap()
        .to_vec();
    (status, body)
}

#[tokio::test]
async fn empty_connections_snapshot_matches_go_shape_and_null_collection() {
    let app = app();
    for uri in [
        "/connections",
        "/connections/",
        "/connections?interval=invalid",
    ] {
        let (status, body) = request(&app, Method::GET, uri, AUTH).await;
        assert_eq!(status, StatusCode::OK, "{uri}");
        assert_eq!(
            serde_json::from_slice::<Value>(&body).unwrap(),
            json!({"downloadTotal": 0, "uploadTotal": 0, "connections": null, "memory": 0})
        );
    }
}

#[tokio::test]
async fn closing_empty_or_unknown_connections_is_idempotent_and_bodyless() {
    let app = app();
    for _ in 0..2 {
        for uri in [
            "/connections",
            "/connections/",
            "/connections/not-a-uuid",
            "/connections/00000000-0000-4000-8000-000000000001",
        ] {
            let (status, body) = request(&app, Method::DELETE, uri, AUTH).await;
            assert_eq!(status, StatusCode::NO_CONTENT, "{uri}");
            assert!(body.is_empty(), "{uri}");
        }
    }
}

#[tokio::test]
async fn connection_reads_and_closes_require_bearer_authorization() {
    let app = app();
    for (method, uri) in [
        (Method::GET, "/connections"),
        (Method::DELETE, "/connections"),
        (Method::DELETE, "/connections/not-a-uuid"),
    ] {
        let (status, body) = request(&app, method, uri, &[]).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
        assert!(!String::from_utf8_lossy(&body).contains(TOKEN));
    }
    let uri = format!("/connections?token={TOKEN}");
    assert_eq!(
        request(&app, Method::GET, &uri, &[]).await.0,
        StatusCode::UNAUTHORIZED
    );
}

#[tokio::test]
async fn websocket_connections_remain_explicitly_unsupported_after_authentication() {
    let app = app();
    let uri = format!("/connections?token={TOKEN}");
    let (status, body) = request(
        &app,
        Method::GET,
        &uri,
        &[
            ("upgrade", "websocket"),
            ("authorization", "Bearer incorrect"),
        ],
    )
    .await;
    assert_eq!(status, StatusCode::NOT_IMPLEMENTED);
    let error: Value = serde_json::from_slice(&body).unwrap();
    assert!(error.get("message").is_some());
    assert!(error.get("connections").is_none());

    let headers = [
        ("upgrade", "websocket"),
        ("authorization", "Bearer synthetic-connections-secret"),
    ];
    assert_eq!(
        request(&app, Method::GET, "/connections?token=incorrect", &headers)
            .await
            .0,
        StatusCode::UNAUTHORIZED
    );
}

#[tokio::test]
async fn non_websocket_upgrade_header_still_returns_the_http_snapshot() {
    let app = app();
    for upgrade in ["WebSocket", "h2c"] {
        let headers = [
            ("upgrade", upgrade),
            ("authorization", "Bearer synthetic-connections-secret"),
        ];
        let (status, body) = request(&app, Method::GET, "/connections", &headers).await;
        assert_eq!(status, StatusCode::OK);
        assert!(serde_json::from_slice::<Value>(&body).unwrap()["connections"].is_null());
    }
}

#[tokio::test]
async fn connections_do_not_accept_unimplemented_http_methods() {
    let app = app();
    for (method, uri) in [
        (Method::POST, "/connections"),
        (Method::PUT, "/connections/"),
        (Method::GET, "/connections/not-a-uuid"),
        (Method::PATCH, "/connections/not-a-uuid"),
    ] {
        assert_eq!(
            request(&app, method, uri, AUTH).await.0,
            StatusCode::METHOD_NOT_ALLOWED
        );
    }
}

#[tokio::test]
async fn connection_response_ownership_retains_its_shared_budget_until_dropped() {
    let app = app();
    let query = || {
        Request::builder()
            .uri("/connections")
            .header("authorization", "Bearer synthetic-connections-secret")
            .body(Body::empty())
            .unwrap()
    };
    let mut responses = Vec::new();
    for _ in 0..4 {
        let response = app.clone().oneshot(query()).await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        responses.push(response);
    }
    assert_eq!(
        app.clone().oneshot(query()).await.unwrap().status(),
        StatusCode::SERVICE_UNAVAILABLE
    );
    drop(responses.pop());
    assert_eq!(app.oneshot(query()).await.unwrap().status(), StatusCode::OK);
}
