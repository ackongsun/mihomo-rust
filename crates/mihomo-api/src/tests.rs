use super::*;
use axum::body::{to_bytes, Body};
use axum::http::{Method, Request, StatusCode};
use mihomo_config::parse_config_str;
use mihomo_core::RoutingMode;
use serde_json::{json, Value};
use std::sync::Arc;
use tower::ServiceExt;

fn fixture(extra: &str) -> (Arc<RuntimeSnapshot>, Config) {
    let config = parse_config_str(&format!(
        "external-controller: 127.0.0.1:9090\nsecret: synthetic-controller-only\nproxies: [{{name: local, type: direct}}, {{name: blocked, type: reject}}]\nproxy-groups: [{{name: chosen, type: select, proxies: [local, blocked]}}]\nrules: ['DOMAIN,synthetic.test,chosen', 'MATCH,DIRECT']\n{extra}"
    )).unwrap();
    let snapshot = Arc::new(RuntimeSnapshot::from_config(&config).unwrap());
    (snapshot, config)
}

async fn request(
    app: axum::Router,
    method: Method,
    uri: &str,
    body: Body,
    headers: &[(&str, &str)],
) -> (StatusCode, axum::http::HeaderMap, Vec<u8>) {
    let mut builder = Request::builder().method(method).uri(uri);
    for (key, value) in headers {
        builder = builder.header(*key, *value);
    }
    let response = app.oneshot(builder.body(body).unwrap()).await.unwrap();
    let (parts, body) = response.into_parts();
    let bytes = to_bytes(body, 1024 * 1024 + 1).await.unwrap();
    (parts.status, parts.headers, bytes.to_vec())
}

fn app(snapshot: Arc<RuntimeSnapshot>, config: &Config) -> axum::Router {
    router::router(ApiState::new(snapshot, config, crate::PreparedUi::disabled()).unwrap())
}

const AUTH: &[(&str, &str)] = &[("authorization", "Bearer synthetic-controller-only")];

#[tokio::test]
async fn configs_reports_effective_nested_log_level() {
    let (snapshot, config) = fixture("log-level: debug\nlog: {log-level: warning}\nruntime: {tcp-max-connections: 128, udp-max-connections: 48, health-check-concurrency: 4, health-check-interval: 300}");
    let (status, _, body) = request(
        app(snapshot, &config),
        Method::GET,
        "/configs",
        Body::empty(),
        AUTH,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        serde_json::from_slice::<Value>(&body).unwrap()["log-level"],
        "warning"
    );
    let view: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(view["runtime"]["tcp-max-connections"], 128);
    assert_eq!(view["runtime"]["udp-max-connections"], 48);
    assert_eq!(view["runtime"]["health-check-concurrency"], 4);
    assert_eq!(view["runtime"]["health-check-interval"], 300);
}

#[tokio::test]
async fn authentication_matches_bearer_and_upgrade_query_precedence_without_leaking_tokens() {
    let (snapshot, config) = fixture("");
    let app = app(snapshot, &config);
    for headers in [
        &[][..],
        &[("authorization", "bearer synthetic-controller-only")][..],
        &[("authorization", "Bearer wrong")][..],
    ] {
        let (status, _, body) =
            request(app.clone(), Method::GET, "/version", Body::empty(), headers).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
        assert_eq!(
            serde_json::from_slice::<Value>(&body).unwrap(),
            json!({"message":"Unauthorized"})
        );
        assert!(!String::from_utf8_lossy(&body).contains("synthetic-controller-only"));
    }
    assert_eq!(
        request(
            app.clone(),
            Method::GET,
            "/version?token=synthetic-controller-only",
            Body::empty(),
            &[]
        )
        .await
        .0,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        request(
            app.clone(),
            Method::GET,
            "/version?token=synthetic-controller-only",
            Body::empty(),
            &[("upgrade", "websocket")]
        )
        .await
        .0,
        StatusCode::OK
    );
    assert_eq!(
        request(
            app.clone(),
            Method::GET,
            "/version?token=wrong",
            Body::empty(),
            &[("upgrade", "websocket"), AUTH[0]]
        )
        .await
        .0,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        request(
            app.clone(),
            Method::GET,
            "/version?token=synthetic-controller-only",
            Body::empty(),
            &[("upgrade", "WebSocket")]
        )
        .await
        .0,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        request(
            app,
            Method::GET,
            "/version?token=",
            Body::empty(),
            &[("upgrade", "websocket"), AUTH[0]]
        )
        .await
        .0,
        StatusCode::OK
    );
}

#[tokio::test]
async fn empty_secret_disables_authentication_and_cors_preflight_stays_outside_auth() {
    let (snapshot, mut config) = fixture("external-controller-cors: {allow-origins: ['https://dashboard.synthetic.test'], allow-private-network: true}");
    let app = app(snapshot.clone(), &config);
    let (status, headers, _) = request(
        app.clone(),
        Method::OPTIONS,
        "/configs",
        Body::empty(),
        &[
            ("origin", "https://dashboard.synthetic.test"),
            ("access-control-request-method", "PATCH"),
            (
                "access-control-request-headers",
                "authorization,content-type",
            ),
            ("access-control-request-private-network", "true"),
        ],
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        headers["access-control-allow-origin"],
        "https://dashboard.synthetic.test"
    );
    assert_eq!(headers["access-control-allow-private-network"], "true");
    let (_, headers, _) = request(
        app,
        Method::GET,
        "/version",
        Body::empty(),
        &[("origin", "https://elsewhere.synthetic.test"), AUTH[0]],
    )
    .await;
    assert!(!headers.contains_key("access-control-allow-origin"));
    config.controller.secret = Default::default();
    assert_eq!(
        request(
            self::app(snapshot, &config),
            Method::GET,
            "/version",
            Body::empty(),
            &[]
        )
        .await
        .0,
        StatusCode::OK
    );
}

#[tokio::test]
async fn ordinary_options_uses_route_errors_and_only_real_preflight_bypasses_routing() {
    let (snapshot, config) =
        fixture("external-controller-cors: {allow-origins: ['https://dashboard.synthetic.test']}");
    let app = app(snapshot, &config);
    for (path, expected, message) in [
        (
            "/version",
            StatusCode::METHOD_NOT_ALLOWED,
            "Method not allowed",
        ),
        ("/not-an-api", StatusCode::NOT_FOUND, "Resource not found"),
    ] {
        for authenticated in [false, true] {
            for extra in [
                vec![],
                vec![("origin", "https://dashboard.synthetic.test")],
                vec![("access-control-request-method", "GET")],
                vec![
                    ("origin", "https://dashboard.synthetic.test"),
                    ("access-control-request-method", ""),
                ],
            ] {
                let mut headers = extra.clone();
                if authenticated {
                    headers.push(AUTH[0]);
                }
                let (status, headers, body) =
                    request(app.clone(), Method::OPTIONS, path, Body::empty(), &headers).await;
                assert_eq!(status, expected, "{path} {extra:?}");
                assert_eq!(
                    serde_json::from_slice::<Value>(&body).unwrap(),
                    json!({"message":message})
                );
                assert_eq!(
                    headers.get("access-control-allow-origin").is_some(),
                    extra.iter().any(|(key, _)| *key == "origin")
                );
                assert!(!headers.contains_key("access-control-allow-methods"));
            }
        }
        let (status, headers, _) = request(
            app.clone(),
            Method::OPTIONS,
            path,
            Body::empty(),
            &[
                ("origin", "https://dashboard.synthetic.test"),
                ("access-control-request-method", "GET"),
            ],
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(
            headers["access-control-allow-origin"],
            "https://dashboard.synthetic.test"
        );
    }
    let (status, headers, _) = request(
        app,
        Method::OPTIONS,
        "/version",
        Body::empty(),
        &[("origin", "https://denied.synthetic.test")],
    )
    .await;
    assert_eq!(status, StatusCode::METHOD_NOT_ALLOWED);
    assert!(!headers.contains_key("access-control-allow-origin"));
}

#[tokio::test]
async fn collection_trailing_slashes_preserve_views_and_authentication() {
    let (snapshot, config) = fixture("");
    let app = app(snapshot, &config);
    for path in [
        "/proxies",
        "/group",
        "/rules",
        "/configs",
        "/providers/proxies",
        "/providers/rules",
    ] {
        let canonical = request(app.clone(), Method::GET, path, Body::empty(), AUTH).await;
        let trailing = format!("{path}/");
        let alias = request(app.clone(), Method::GET, &trailing, Body::empty(), AUTH).await;
        assert_eq!(alias.0, StatusCode::OK, "{trailing}");
        assert_eq!(
            serde_json::from_slice::<Value>(&alias.2).unwrap(),
            serde_json::from_slice::<Value>(&canonical.2).unwrap()
        );
        assert_eq!(
            request(app.clone(), Method::GET, &trailing, Body::empty(), &[])
                .await
                .0,
            StatusCode::UNAUTHORIZED
        );
    }
}

#[tokio::test]
async fn health_errors_match_go_fixed_json_without_opening_upstreams() {
    let (snapshot, config) = fixture("");
    let app = app(snapshot, &config);
    for (path, status, message) in [
        (
            "/proxies/missing/delay?url=http://127.0.0.1:1/",
            StatusCode::NOT_FOUND,
            "Resource not found",
        ),
        (
            "/group/local/delay?url=http://127.0.0.1:1/",
            StatusCode::NOT_FOUND,
            "Resource not found",
        ),
        (
            "/proxies/local/delay?url=http://127.0.0.1:1/&timeout=bad",
            StatusCode::BAD_REQUEST,
            "Body invalid",
        ),
        (
            "/group/chosen/delay?url=http://127.0.0.1:1/&timeout=bad",
            StatusCode::BAD_REQUEST,
            "Body invalid",
        ),
        (
            "/proxies/local/delay?url=http://127.0.0.1:1/&timeout=0",
            StatusCode::GATEWAY_TIMEOUT,
            "Timeout",
        ),
        (
            "/proxies/local/delay?url=http://127.0.0.1:1/&timeout=-1",
            StatusCode::GATEWAY_TIMEOUT,
            "Timeout",
        ),
    ] {
        let (actual, _, body) = request(app.clone(), Method::GET, path, Body::empty(), AUTH).await;
        assert_eq!(actual, status, "{path}");
        assert_eq!(
            serde_json::from_slice::<Value>(&body).unwrap(),
            json!({"message":message}),
            "{path}"
        );
    }
}

#[tokio::test]
async fn views_expose_only_public_fields_and_groups_report_the_direct_selection() {
    let (snapshot, config) = fixture("");
    let app = app(snapshot, &config);
    let (_, _, body) = request(app.clone(), Method::GET, "/proxies", Body::empty(), AUTH).await;
    let proxies: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(proxies["proxies"]["chosen"]["type"], "Selector");
    assert_eq!(
        proxies["proxies"]["chosen"]["all"],
        json!(["local", "blocked"])
    );
    assert_eq!(proxies["proxies"]["chosen"]["now"], "local");
    assert_eq!(proxies["proxies"]["chosen"]["history"], json!([]));
    let (_, _, body) = request(app.clone(), Method::GET, "/group", Body::empty(), AUTH).await;
    assert_eq!(
        serde_json::from_slice::<Value>(&body).unwrap()["proxies"]
            .as_array()
            .unwrap()
            .len(),
        2
    );
    assert_eq!(
        request(
            app.clone(),
            Method::GET,
            "/group/local",
            Body::empty(),
            AUTH
        )
        .await
        .0,
        StatusCode::NOT_FOUND
    );
    for path in [
        "/configs",
        "/rules",
        "/version",
        "/providers/proxies",
        "/providers/rules",
    ] {
        let (status, _, body) = request(app.clone(), Method::GET, path, Body::empty(), AUTH).await;
        assert_eq!(status, StatusCode::OK, "{path}");
        assert!(!String::from_utf8_lossy(&body).contains("synthetic-controller-only"));
    }
}

#[tokio::test]
async fn selectors_reject_bad_bodies_without_changing_live_selection() {
    let (snapshot, config) = fixture("");
    let app = app(snapshot.clone(), &config);
    for body in [
        "",
        "null",
        "{}",
        "{\"name\":\"blocked\",\"extra\":true}",
        "{\"name\":\"local\",\"name\":\"blocked\"}",
        "{\"name\":\"blocked\"} {}",
    ] {
        assert_eq!(
            request(
                app.clone(),
                Method::PUT,
                "/proxies/chosen",
                Body::from(body.to_owned()),
                AUTH
            )
            .await
            .0,
            StatusCode::BAD_REQUEST,
            "{body}"
        );
        assert_eq!(snapshot.proxy_info("chosen").unwrap().now, Some("local"));
    }
    assert_eq!(
        request(
            app.clone(),
            Method::PUT,
            "/proxies/missing",
            Body::from("{\"name\":\"local\"}"),
            AUTH
        )
        .await
        .0,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        request(
            app.clone(),
            Method::PUT,
            "/proxies/local",
            Body::from("{\"name\":\"blocked\"}"),
            AUTH
        )
        .await
        .0,
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        request(
            app.clone(),
            Method::PUT,
            "/proxies/chosen",
            Body::from("{\"name\":\"missing\"}"),
            AUTH
        )
        .await
        .0,
        StatusCode::BAD_REQUEST
    );
    let (status, _, bytes) = request(
        app,
        Method::PUT,
        "/proxies/chosen",
        Body::from("{\"name\":\"blocked\"}"),
        AUTH,
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    assert!(bytes.is_empty());
    assert_eq!(snapshot.proxy_info("chosen").unwrap().now, Some("blocked"));
}

#[tokio::test]
async fn config_patch_is_atomic_and_unknown_effective_fields_are_not_swallowed() {
    let (snapshot, config) = fixture("");
    let app = app(snapshot.clone(), &config);
    for (body, status) in [
        (
            "{\"mode\":\"direct\",\"mixed-port\":12345}",
            StatusCode::NOT_IMPLEMENTED,
        ),
        (
            "{\"mode\":\"direct\",\"mistyped-field\":true}",
            StatusCode::NOT_IMPLEMENTED,
        ),
        ("{\"mode\":\"bogus\"}", StatusCode::BAD_REQUEST),
        (
            "{\"mode\":\"direct\",\"mode\":\"global\"}",
            StatusCode::BAD_REQUEST,
        ),
        ("{\"mode\":\"direct\"} {}", StatusCode::BAD_REQUEST),
    ] {
        assert_eq!(
            request(
                app.clone(),
                Method::PATCH,
                "/configs",
                Body::from(body.to_owned()),
                AUTH
            )
            .await
            .0,
            status
        );
        assert_eq!(snapshot.mode(), RoutingMode::Rule);
    }
    assert_eq!(
        request(
            app.clone(),
            Method::PATCH,
            "/configs",
            Body::from("{\"mode\":\"GlObAl\"}"),
            AUTH
        )
        .await
        .0,
        StatusCode::NO_CONTENT
    );
    assert_eq!(snapshot.mode(), RoutingMode::Global);
    let (_, _, bytes) = request(app, Method::GET, "/configs", Body::empty(), AUTH).await;
    assert_eq!(
        serde_json::from_slice::<Value>(&bytes).unwrap()["mode"],
        "global"
    );
}

#[tokio::test]
async fn body_and_output_budgets_release_when_the_response_is_dropped() {
    let (snapshot, config) = fixture("");
    let state = ApiState::new(snapshot, &config, crate::PreparedUi::disabled()).unwrap();
    let budget = state.output_budget.clone();
    let app = router::router(state);
    let oversized = vec![b' '; 65537];
    assert_eq!(
        request(
            app.clone(),
            Method::PUT,
            "/proxies/chosen",
            Body::from(oversized),
            AUTH
        )
        .await
        .0,
        StatusCode::PAYLOAD_TOO_LARGE
    );
    assert_eq!(budget.available_permits(), OUTPUT_BUDGET);
    let request = || {
        Request::builder()
            .uri("/version")
            .header("authorization", AUTH[0].1)
            .body(Body::empty())
            .unwrap()
    };
    let mut responses = Vec::new();
    for _ in 0..8 {
        responses.push(app.clone().oneshot(request()).await.unwrap());
    }
    assert_eq!(budget.available_permits(), 0);
    assert_eq!(
        app.clone().oneshot(request()).await.unwrap().status(),
        StatusCode::SERVICE_UNAVAILABLE
    );
    drop(responses);
    assert_eq!(budget.available_permits(), OUTPUT_BUDGET);
    assert_eq!(
        app.oneshot(request()).await.unwrap().status(),
        StatusCode::OK
    );
}

#[test]
fn bounded_json_serialization_never_allocates_an_unbounded_response() {
    let response = router::json(json!({"large":"x".repeat(RESPONSE_LIMIT)}));
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
}

#[tokio::test]
async fn known_unimplemented_surfaces_return_501_and_missing_or_wrong_methods_stay_distinct() {
    let (snapshot, config) = fixture("");
    let app = app(snapshot, &config);
    for path in ["/ui", "/ui/index.html"] {
        assert_eq!(
            request(app.clone(), Method::GET, path, Body::empty(), AUTH)
                .await
                .0,
            StatusCode::NOT_IMPLEMENTED
        );
    }
    assert_eq!(
        request(app.clone(), Method::PUT, "/configs", Body::from("{}"), AUTH)
            .await
            .0,
        StatusCode::NOT_IMPLEMENTED
    );
    assert_eq!(
        request(
            app.clone(),
            Method::GET,
            "/does-not-exist",
            Body::empty(),
            AUTH
        )
        .await
        .0,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        request(app, Method::POST, "/version", Body::empty(), AUTH)
            .await
            .0,
        StatusCode::METHOD_NOT_ALLOWED
    );
}

#[tokio::test]
async fn server_shutdown_closes_incomplete_http_connections_and_releases_the_port() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let (snapshot, config) = fixture("");
    let server = ApiServer::bind(
        "127.0.0.1:0".parse().unwrap(),
        snapshot,
        &config,
        crate::PreparedUi::disabled(),
    )
    .unwrap();
    let address = server.local_addr().unwrap();
    let (stop, stopped) = tokio::sync::oneshot::channel();
    let running = tokio::spawn(server.serve(async {
        let _ = stopped.await;
    }));
    let mut client = tokio::net::TcpStream::connect(address).await.unwrap();
    client
        .write_all(b"GET /version HTTP/1.1\r\nHost: incomplete")
        .await
        .unwrap();
    stop.send(()).unwrap();
    tokio::time::timeout(std::time::Duration::from_secs(3), running)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert!(matches!(client.read(&mut [0; 1]).await, Ok(0) | Err(_)));
    assert!(std::net::TcpListener::bind(address).is_ok());
}

#[tokio::test]
async fn http_parser_limits_header_count_and_bytes_before_routing() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let (snapshot, config) = fixture("");
    let server = ApiServer::bind(
        "127.0.0.1:0".parse().unwrap(),
        snapshot,
        &config,
        crate::PreparedUi::disabled(),
    )
    .unwrap();
    let address = server.local_addr().unwrap();
    let (stop, stopped) = tokio::sync::oneshot::channel();
    let running = tokio::spawn(server.serve(async {
        let _ = stopped.await;
    }));
    for extra in [
        (0..65)
            .map(|index| format!("x-{index}: yes\r\n"))
            .collect::<String>(),
        format!("x-large: {}\r\n", "x".repeat(8192)),
    ] {
        let mut client = tokio::net::TcpStream::connect(address).await.unwrap();
        client
            .write_all(
                format!("GET /version HTTP/1.1\r\nHost: synthetic.test\r\n{extra}\r\n").as_bytes(),
            )
            .await
            .unwrap();
        let mut bytes = Vec::new();
        let ended = tokio::time::timeout(
            std::time::Duration::from_secs(3),
            client.read_to_end(&mut bytes),
        )
        .await
        .unwrap();
        // Closing with unread oversized input may reset TCP after Hyper has
        // sent 431. Keep requiring that exact response, including on reset.
        assert!(
            ended.is_ok()
                || ended
                    .as_ref()
                    .is_err_and(|error| error.kind() == std::io::ErrorKind::ConnectionReset),
            "{ended:?}"
        );
        assert!(
            bytes.starts_with(b"HTTP/1.1 431"),
            "{}",
            String::from_utf8_lossy(&bytes)
        );
    }
    stop.send(()).unwrap();
    running.await.unwrap().unwrap();
}

#[tokio::test]
async fn version_delete_and_known_unsupported_subpaths_keep_go_contracts() {
    let (snapshot, config) = fixture("");
    let app = app(snapshot.clone(), &config);
    let (_, _, bytes) = request(app.clone(), Method::GET, "/version", Body::empty(), AUTH).await;
    assert_eq!(
        serde_json::from_slice::<Value>(&bytes).unwrap()["version"],
        concat!("v", env!("CARGO_PKG_VERSION"), "-rust")
    );
    for (name, expected) in [
        ("missing", StatusCode::NOT_FOUND),
        ("chosen", StatusCode::BAD_REQUEST),
        ("local", StatusCode::BAD_REQUEST),
    ] {
        assert_eq!(
            request(
                app.clone(),
                Method::DELETE,
                &format!("/proxies/{name}"),
                Body::empty(),
                AUTH
            )
            .await
            .0,
            expected
        );
    }
    assert_eq!(
        request(
            app.clone(),
            Method::PATCH,
            "/configs",
            Body::from("{\"mode\":null}"),
            AUTH
        )
        .await
        .0,
        StatusCode::NO_CONTENT
    );
    assert_eq!(snapshot.mode(), RoutingMode::Rule);
    for (method, path) in [
        (Method::GET, "/ui/"),
        (Method::POST, "/upgrade/ui"),
        (Method::GET, "/storage/zashboard"),
        (Method::PUT, "/storage/zashboard"),
        (Method::DELETE, "/storage/zashboard"),
    ] {
        assert_eq!(
            request(app.clone(), method, path, Body::empty(), AUTH)
                .await
                .0,
            StatusCode::NOT_IMPLEMENTED
        );
    }
}

#[tokio::test]
async fn large_subscription_rules_fit_four_mib_and_output_permits_follow_the_last_bytes_owner() {
    let (_, mut config) = fixture("");
    config.rules = (0..18129)
        .map(|index| format!("DOMAIN,node-{index}.synthetic.test,DIRECT"))
        .collect();
    let snapshot = Arc::new(RuntimeSnapshot::from_config(&config).unwrap());
    let state = ApiState::new(snapshot, &config, crate::PreparedUi::disabled()).unwrap();
    let budget = state.output_budget.clone();
    let app = router::router(state);
    let query = |path| {
        Request::builder()
            .uri(path)
            .header("authorization", AUTH[0].1)
            .body(Body::empty())
            .unwrap()
    };
    let first = app.clone().oneshot(query("/rules")).await.unwrap();
    let second = app.clone().oneshot(query("/rules/")).await.unwrap();
    assert_eq!(first.status(), StatusCode::OK);
    assert_eq!(second.status(), StatusCode::OK);
    assert_eq!(budget.available_permits(), 0);
    assert_eq!(
        app.oneshot(query("/rules/")).await.unwrap().status(),
        StatusCode::SERVICE_UNAVAILABLE
    );
    let bytes = to_bytes(first.into_body(), RULES_RESPONSE_LIMIT)
        .await
        .unwrap();
    assert!(bytes.len() > RESPONSE_LIMIT);
    assert_eq!(
        serde_json::from_slice::<Value>(&bytes).unwrap()["rules"]
            .as_array()
            .unwrap()
            .len(),
        18129
    );
    assert_eq!(
        budget.available_permits(),
        0,
        "the transmitted Bytes still owns its reservation"
    );
    drop(bytes);
    assert_eq!(budget.available_permits(), RULES_RESPONSE_LIMIT);
    drop(second);
    assert_eq!(budget.available_permits(), OUTPUT_BUDGET);
}

#[tokio::test]
async fn active_close_allows_controller_restart_on_the_same_port() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let (snapshot, config) = fixture("");
    let server = ApiServer::bind(
        "127.0.0.1:0".parse().unwrap(),
        snapshot.clone(),
        &config,
        crate::PreparedUi::disabled(),
    )
    .unwrap();
    let address = server.local_addr().unwrap();
    let (stop, stopped) = tokio::sync::oneshot::channel();
    let running = tokio::spawn(server.serve(async {
        let _ = stopped.await;
    }));
    let mut client = tokio::net::TcpStream::connect(address).await.unwrap();
    client.write_all(b"GET /version HTTP/1.1\r\nHost: synthetic.test\r\nAuthorization: Bearer synthetic-controller-only\r\nConnection: close\r\n\r\n").await.unwrap();
    let mut bytes = Vec::new();
    tokio::time::timeout(
        std::time::Duration::from_secs(3),
        client.read_to_end(&mut bytes),
    )
    .await
    .unwrap()
    .unwrap();
    assert!(bytes.starts_with(b"HTTP/1.1 200"));
    stop.send(()).unwrap();
    running.await.unwrap().unwrap();
    let rebound =
        ApiServer::bind(address, snapshot, &config, crate::PreparedUi::disabled()).unwrap();
    assert_eq!(rebound.local_addr().unwrap(), address);
}

#[tokio::test]
async fn complete_body_at_sixty_four_kib_is_accepted_but_chunked_excess_is_rejected() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let (snapshot, config) = fixture("");
    let app = app(snapshot.clone(), &config);
    let mut exact = b"{\"name\":\"blocked\"}".to_vec();
    exact.resize(BODY_LIMIT, b' ');
    assert_eq!(
        request(app, Method::PUT, "/proxies/chosen", Body::from(exact), AUTH)
            .await
            .0,
        StatusCode::NO_CONTENT
    );
    let server = ApiServer::bind(
        "127.0.0.1:0".parse().unwrap(),
        snapshot,
        &config,
        crate::PreparedUi::disabled(),
    )
    .unwrap();
    let address = server.local_addr().unwrap();
    let (stop, stopped) = tokio::sync::oneshot::channel();
    let running = tokio::spawn(server.serve(async {
        let _ = stopped.await;
    }));
    let mut client = tokio::net::TcpStream::connect(address).await.unwrap();
    let mut wire = b"PUT /proxies/chosen HTTP/1.1\r\nHost: synthetic.test\r\nAuthorization: Bearer synthetic-controller-only\r\nTransfer-Encoding: chunked\r\n\r\n".to_vec();
    wire.extend_from_slice(format!("{:x}\r\n", BODY_LIMIT + 1).as_bytes());
    wire.extend(std::iter::repeat_n(b' ', BODY_LIMIT + 1));
    wire.extend_from_slice(b"\r\n0\r\n\r\n");
    client.write_all(&wire).await.unwrap();
    let mut bytes = Vec::new();
    tokio::time::timeout(
        std::time::Duration::from_secs(3),
        client.read_to_end(&mut bytes),
    )
    .await
    .unwrap()
    .unwrap();
    assert!(
        bytes.starts_with(b"HTTP/1.1 413"),
        "{}",
        String::from_utf8_lossy(&bytes)
    );
    stop.send(()).unwrap();
    running.await.unwrap().unwrap();
}

#[tokio::test(start_paused = true)]
async fn incomplete_body_times_out_without_changing_selection_and_cancellation_releases_input() {
    use std::sync::atomic::{AtomicBool, Ordering};
    struct InputOwner(Arc<AtomicBool>);
    impl Drop for InputOwner {
        fn drop(&mut self) {
            self.0.store(true, Ordering::Release);
        }
    }
    let (snapshot, config) = fixture("");
    let state = ApiState::new(snapshot.clone(), &config, crate::PreparedUi::disabled()).unwrap();
    let budget = state.output_budget.clone();
    let app = router::router(state);
    let dropped = Arc::new(AtomicBool::new(false));
    let owner = InputOwner(dropped.clone());
    let stream = futures_util::stream::poll_fn(move |_| {
        let _retained = &owner;
        std::task::Poll::<Option<io::Result<axum::body::Bytes>>>::Pending
    });
    let response = app
        .oneshot(
            Request::builder()
                .method(Method::PUT)
                .uri("/proxies/chosen")
                .header("authorization", AUTH[0].1)
                .body(Body::from_stream(stream))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::REQUEST_TIMEOUT);
    assert_eq!(response.headers()["connection"], "close");
    assert!(dropped.load(Ordering::Acquire));
    assert_eq!(snapshot.proxy_info("chosen").unwrap().now, Some("local"));
    drop(response);
    assert_eq!(budget.available_permits(), OUTPUT_BUDGET);
}

#[tokio::test]
async fn maximal_long_member_edges_stop_at_the_response_budget_and_release_output_slots() {
    let (_, mut config) = fixture("");
    let long_name = "x".repeat(512);
    config.proxies.truncate(1);
    config.proxies[0].name = long_name.clone();
    config.proxy_groups.truncate(1);
    config.proxy_groups[0].proxies = vec![long_name; 16384];
    config.rules = vec!["MATCH,chosen".into()];
    let snapshot = Arc::new(RuntimeSnapshot::from_config(&config).unwrap());
    let state = ApiState::new(snapshot, &config, crate::PreparedUi::disabled()).unwrap();
    let budget = state.output_budget.clone();
    let app = router::router(state);
    for path in ["/proxies", "/group", "/proxies/chosen"] {
        let (status, _, bytes) = request(app.clone(), Method::GET, path, Body::empty(), AUTH).await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
        assert!(bytes.len() < 256);
        assert_eq!(budget.available_permits(), OUTPUT_BUDGET);
    }
}

#[tokio::test]
async fn automatic_group_view_reports_health_freshness() {
    let config = parse_config_str("proxy-groups: [{name: auto, type: url-test, proxies: [DIRECT], url: 'http://127.0.0.1:9/health'}]").unwrap();
    let snapshot = Arc::new(RuntimeSnapshot::from_config(&config).unwrap());
    let app = app(snapshot.clone(), &config);
    let (_, _, body) = request(
        app.clone(),
        Method::GET,
        "/proxies/auto",
        Body::empty(),
        &[],
    )
    .await;
    let view: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(view["health-stale"], true);
    assert!(view["last-probe-age-ms"].is_null());
    snapshot.record_group_probe("auto", "DIRECT", Some(std::time::Duration::from_millis(10)));
    let (_, _, body) = request(app, Method::GET, "/proxies/auto", Body::empty(), &[]).await;
    let view: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(view["health-stale"], false);
    assert!(view["last-probe-age-ms"].as_u64().is_some());
}

#[tokio::test]
async fn rules_inventory_preserves_port_payloads_and_normalizes_network() {
    let config = parse_config_str("rules: ['NETWORK,UDP,DIRECT', 'SRC-PORT,80/443-1000,DIRECT', 'DST-PORT,9000-8000,REJECT', 'IN-PORT,7890,DIRECT']").unwrap();
    let snapshot = Arc::new(RuntimeSnapshot::from_config(&config).unwrap());
    let (_, _, body) = request(
        app(snapshot, &config),
        Method::GET,
        "/rules",
        Body::empty(),
        &[],
    )
    .await;
    let view: Value = serde_json::from_slice(&body).unwrap();
    let rules = view["rules"].as_array().unwrap();
    for (index, (kind, payload, target)) in [
        ("Network", "udp", "DIRECT"),
        ("SrcPort", "80/443-1000", "DIRECT"),
        ("DstPort", "9000-8000", "REJECT"),
        ("InPort", "7890", "DIRECT"),
    ]
    .into_iter()
    .enumerate()
    {
        assert_eq!(
            rules[index],
            json!({"index":index, "type":kind, "payload":payload, "proxy":target, "size":-1})
        );
    }
}

fn provider_fixture() -> (Arc<RuntimeSnapshot>, Config) {
    fixture("rule-providers: {'inline synthetic': {type: inline, behavior: domain, format: mrs, payload: [private-provider-payload.test, '+.second.test']}}")
}

#[tokio::test]
async fn rule_provider_inventory_reports_inline_metadata_without_payloads() {
    let (snapshot, config) = provider_fixture();
    let app = app(snapshot, &config);
    for path in ["/providers/rules", "/providers/rules/"] {
        let (status, _, body) = request(app.clone(), Method::GET, path, Body::empty(), AUTH).await;
        assert_eq!(status, StatusCode::OK);
        let view: Value = serde_json::from_slice(&body).unwrap();
        let providers = view["providers"].as_object().unwrap();
        assert_eq!(providers.len(), 1);
        let info = providers["inline synthetic"].as_object().unwrap();
        assert_eq!(info.len(), 7);
        assert_eq!(info["behavior"], "Domain");
        assert_eq!(info["format"], "");
        assert_eq!(info["name"], "inline synthetic");
        assert_eq!(info["ruleCount"], 2);
        assert_eq!(info["type"], "Rule");
        assert_eq!(info["vehicleType"], "Inline");
        let updated = info["updatedAt"].as_str().unwrap();
        assert!(updated.contains('T') && updated.ends_with('Z'));
        assert_ne!(updated, "0001-01-01T00:00:00Z");
        assert!(!String::from_utf8_lossy(&body).contains("private-provider-payload"));
        assert!(!String::from_utf8_lossy(&body).contains("synthetic-controller-only"));
    }
    assert_eq!(
        request(
            app,
            Method::GET,
            "/providers/rules/inline%20synthetic",
            Body::empty(),
            AUTH
        )
        .await
        .0,
        StatusCode::METHOD_NOT_ALLOWED
    );
}

#[tokio::test]
async fn rule_provider_updates_report_missing_owner_and_unknown_names() {
    let (snapshot, config) = provider_fixture();
    let app = app(snapshot, &config);
    for path in [
        "/providers/rules/inline%20synthetic",
        "/providers/rules/inline%20synthetic/",
    ] {
        let (status, _, body) = request(app.clone(), Method::PUT, path, Body::empty(), AUTH).await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(
            serde_json::from_slice::<Value>(&body).unwrap(),
            json!({"message":"Rule provider update unavailable"})
        );
    }
    for path in ["/providers/rules/missing", "/providers/rules/missing/"] {
        let (status, _, body) = request(app.clone(), Method::PUT, path, Body::empty(), AUTH).await;
        assert_eq!(status, StatusCode::NOT_FOUND);
        assert_eq!(
            serde_json::from_slice::<Value>(&body).unwrap(),
            json!({"message":"Resource not found"})
        );
    }
}

#[tokio::test]
async fn rule_provider_update_acknowledges_owner_success_and_redacts_failure() {
    for success in [true, false] {
        let (snapshot, config) = provider_fixture();
        let (sender, mut updates) = tokio::sync::mpsc::channel(32);
        snapshot.install_rule_provider_updates(sender).unwrap();
        let owner = tokio::spawn(async move {
            let update = updates.recv().await.unwrap();
            assert_eq!(update.index, 0);
            let result = if success {
                Ok(())
            } else {
                Err(std::io::Error::other("private-provider-owner-failure"))
            };
            let _ = update.response.send(result);
        });
        let (status, _, body) = request(
            app(snapshot, &config),
            Method::PUT,
            "/providers/rules/inline%20synthetic",
            Body::empty(),
            AUTH,
        )
        .await;
        owner.await.unwrap();
        if success {
            assert_eq!(status, StatusCode::NO_CONTENT);
            assert!(body.is_empty());
        } else {
            assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
            assert_eq!(
                serde_json::from_slice::<Value>(&body).unwrap(),
                json!({"message":"Rule provider update unavailable"})
            );
            assert!(!String::from_utf8_lossy(&body).contains("private-provider-owner-failure"));
        }
    }
}

#[tokio::test(start_paused = true)]
async fn rule_provider_update_uses_its_owner_deadline_instead_of_the_ordinary_five_seconds() {
    let (snapshot, config) = provider_fixture();
    let (sender, mut updates) = tokio::sync::mpsc::channel(32);
    snapshot.install_rule_provider_updates(sender).unwrap();
    let app = app(snapshot, &config);
    let client = tokio::spawn(request(
        app,
        Method::PUT,
        "/providers/rules/inline%20synthetic",
        Body::empty(),
        AUTH,
    ));
    let pending = updates.recv().await.unwrap();
    tokio::time::advance(std::time::Duration::from_secs(29)).await;
    assert!(!client.is_finished());
    tokio::time::advance(std::time::Duration::from_secs(1)).await;
    let (status, _, body) = client.await.unwrap();
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(
        serde_json::from_slice::<Value>(&body).unwrap(),
        json!({"message":"Rule provider update unavailable"})
    );
    drop(pending);
}

#[tokio::test]
async fn rule_provider_routes_share_authentication_cors_and_body_limits() {
    let (snapshot, config) = provider_fixture();
    let app = app(snapshot, &config);
    for (method, path) in [
        (Method::GET, "/providers/rules"),
        (Method::PUT, "/providers/rules/inline%20synthetic"),
    ] {
        let (status, _, body) = request(app.clone(), method, path, Body::empty(), &[]).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
        assert!(!String::from_utf8_lossy(&body).contains("synthetic-controller-only"));
    }
    let (status, headers, _) = request(
        app.clone(),
        Method::OPTIONS,
        "/providers/rules/inline%20synthetic",
        Body::empty(),
        &[
            ("origin", "https://dashboard.synthetic.test"),
            ("access-control-request-method", "PUT"),
        ],
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(headers["access-control-allow-origin"], "*");
    assert_eq!(
        request(
            app,
            Method::PUT,
            "/providers/rules/inline%20synthetic",
            Body::from(vec![0; 65537]),
            AUTH
        )
        .await
        .0,
        StatusCode::PAYLOAD_TOO_LARGE
    );
}

#[tokio::test]
async fn rules_inventory_preserves_ip_suffix_host_bits_spelling_and_source_identity() {
    let config = parse_config_str("rules: ['IP-SUFFIX,2001:0DB8:0:0:0:0:0:ABCD/65,DIRECT', 'IP-SUFFIX,192.0.2.7/9,REJECT,src', 'SRC-IP-SUFFIX,::FFFF:192.0.2.7/128,DIRECT,no-resolve']").unwrap();
    let snapshot = Arc::new(RuntimeSnapshot::from_config(&config).unwrap());
    let (status, _, body) = request(
        app(snapshot, &config),
        Method::GET,
        "/rules",
        Body::empty(),
        &[],
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let view: Value = serde_json::from_slice(&body).unwrap();
    let rules = view["rules"].as_array().unwrap();
    for (index, (kind, payload, target)) in [
        ("IPSuffix", "2001:0DB8:0:0:0:0:0:ABCD/65", "DIRECT"),
        ("SrcIPSuffix", "192.0.2.7/9", "REJECT"),
        ("SrcIPSuffix", "::FFFF:192.0.2.7/128", "DIRECT"),
    ]
    .into_iter()
    .enumerate()
    {
        assert_eq!(
            rules[index],
            json!({"index":index,"type":kind,"payload":payload,"proxy":target,"size":-1})
        );
    }
}
