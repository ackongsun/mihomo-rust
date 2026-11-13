use super::*;

use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use axum::body::{to_bytes, Body};
use axum::http::{header, Method, Request, StatusCode};
use mihomo_config::parse_config_str;
use serde_json::{json, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::{mpsc, oneshot};
use tower::ServiceExt;

const SECRET: &str = "synthetic-reload-controller-secret";
const ORIGIN: &str = "https://reload.synthetic.test";

fn config() -> Config {
    parse_config_str(&format!(
        "secret: {SECRET}\nexternal-controller: 127.0.0.1:0\nexternal-controller-cors: {{allow-origins: ['{ORIGIN}']}}\nprofile: {{store-selected: false}}\nrules: ['MATCH,DIRECT']"
    )).unwrap()
}

#[derive(Clone, Copy)]
enum Outcome {
    Immediate(ConfigReloadError),
    Receipt(Result<(), ConfigReloadError>),
}

struct Stub {
    requests: Mutex<Vec<ConfigReloadRequest>>,
    outcome: Outcome,
}

impl Stub {
    fn successful() -> Arc<Self> {
        Arc::new(Self {
            requests: Mutex::new(Vec::new()),
            outcome: Outcome::Receipt(Ok(())),
        })
    }
}

impl ConfigReloader for Stub {
    fn reload(
        &self,
        request: ConfigReloadRequest,
    ) -> Result<ConfigReloadReceipt, ConfigReloadError> {
        self.requests.lock().unwrap().push(request);
        match self.outcome {
            Outcome::Immediate(error) => Err(error),
            Outcome::Receipt(result) => Ok(Box::pin(std::future::ready(result))),
        }
    }
}

fn app(reloader: Option<Arc<dyn ConfigReloader>>) -> axum::Router {
    let config = config();
    let snapshot = Arc::new(RuntimeSnapshot::from_config(&config).unwrap());
    let mut state = ApiState::new(snapshot, &config, PreparedUi::disabled()).unwrap();
    state.config_reloader = reloader;
    router::router(state)
}

async fn put(
    app: axum::Router,
    path: &str,
    body: impl Into<Body>,
    authenticated: bool,
) -> (StatusCode, axum::http::HeaderMap, Vec<u8>) {
    let mut request = Request::builder()
        .method(Method::PUT)
        .uri(path)
        .header(header::ORIGIN, ORIGIN);
    if authenticated {
        request = request.header(header::AUTHORIZATION, format!("Bearer {SECRET}"));
    }
    let response = app
        .oneshot(request.body(body.into()).unwrap())
        .await
        .unwrap();
    let (parts, body) = response.into_parts();
    let body = to_bytes(body, RESPONSE_LIMIT).await.unwrap().to_vec();
    (parts.status, parts.headers, body)
}

#[tokio::test]
async fn reload_body_matches_go_null_unknown_duplicate_and_payload_precedence_semantics() {
    for (body, payload, path) in [
        ("{}", "", ""),
        ("null", "", ""),
        (r#"{"path":null,"payload":null}"#, "", ""),
        (
            r#"{"path":"/synthetic/config.yaml"}"#,
            "",
            "/synthetic/config.yaml",
        ),
        (
            r#"{"path":"relative-ignored","payload":"rules: ['MATCH,REJECT']"}"#,
            "rules: ['MATCH,REJECT']",
            "relative-ignored",
        ),
        (r#"{"payload":"first","payload":"last"}"#, "last", ""),
        (r#"{"payload":"retained","payload":null}"#, "retained", ""),
        (r#"{"path":"retained","path":null}"#, "", "retained"),
        (
            r#"{"payload":"first","PAYLOAD":"last","Path":"chosen"}"#,
            "last",
            "chosen",
        ),
        (r#"{"payload":"first","payload":""}"#, "", ""),
        (
            r#"{"unrelated":{"private-synthetic-value":[null,1,true]},"payload":"ok"}"#,
            "ok",
            "",
        ),
    ] {
        let reloader = Stub::successful();
        let (status, headers, response) = put(
            app(Some(reloader.clone())),
            "/configs/",
            body.to_owned(),
            true,
        )
        .await;
        assert_eq!(status, StatusCode::NO_CONTENT, "{body}");
        assert!(response.is_empty());
        assert_eq!(headers[header::ACCESS_CONTROL_ALLOW_ORIGIN], ORIGIN);
        let requests = reloader.requests.lock().unwrap();
        assert_eq!(requests.len(), 1);
        assert_eq!(requests[0].payload, payload);
        assert_eq!(requests[0].path, path);
        assert!(!requests[0].force);
    }
}

#[tokio::test]
async fn reload_force_is_exact_true_and_uses_the_first_same_name_query_value() {
    for (query, expected) in [
        ("", false),
        ("?force=true", true),
        ("?force=%74rue", true),
        ("?force=True", false),
        ("?force=TRUE", false),
        ("?force=1", false),
        ("?force=false&force=true", false),
        ("?force=&force=true", false),
        ("?force=true&force=false", true),
        ("?Force=true", false),
        ("?other=true&%66orce=true", true),
    ] {
        let reloader = Stub::successful();
        assert_eq!(
            put(
                app(Some(reloader.clone())),
                &format!("/configs{query}"),
                "{}",
                true
            )
            .await
            .0,
            StatusCode::NO_CONTENT
        );
        assert_eq!(
            reloader.requests.lock().unwrap()[0].force,
            expected,
            "{query}"
        );
    }
}

#[tokio::test]
async fn malformed_body_and_rust_single_json_policy_reject_without_admission_or_echo() {
    for body in [
        "",
        "[]",
        "true",
        "42",
        r#""private-synthetic-value""#,
        r#"{"path":42}"#,
        r#"{"payload":false}"#,
        r#"{"payload":[]}"#,
        r#"{"payload":{},"path":"private-synthetic-value"}"#,
        r#"{"payload":"private-synthetic-value"}{}"#,
        r#"{"payload":"private-synthetic-value"} trailing"#,
    ] {
        let reloader = Stub::successful();
        let (status, _, response) = put(
            app(Some(reloader.clone())),
            "/configs",
            body.to_owned(),
            true,
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(
            serde_json::from_slice::<Value>(&response).unwrap(),
            json!({"message":"Body invalid"})
        );
        assert!(reloader.requests.lock().unwrap().is_empty());
    }
}

#[tokio::test]
async fn authentication_and_body_capacity_precede_reload_admission() {
    let reloader = Stub::successful();
    let app = app(Some(reloader.clone()));
    for body in [
        "{}".to_owned(),
        "invalid-private-synthetic-value".into(),
        "x".repeat(BODY_LIMIT + 1),
    ] {
        assert_eq!(
            put(app.clone(), "/configs?force=true", body, false).await.0,
            StatusCode::UNAUTHORIZED
        );
    }
    let payload = "x".repeat(BODY_LIMIT - br#"{"payload":""}"#.len());
    let body = serde_json::to_vec(&json!({"payload":payload})).unwrap();
    assert_eq!(body.len(), BODY_LIMIT);
    assert_eq!(
        put(app.clone(), "/configs", body, true).await.0,
        StatusCode::NO_CONTENT
    );
    let calls = reloader.requests.lock().unwrap().len();
    let (status, _, response) = put(app, "/configs", vec![b'x'; BODY_LIMIT + 1], true).await;
    assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE);
    assert_eq!(
        serde_json::from_slice::<Value>(&response).unwrap(),
        json!({"message":"Body too large"})
    );
    assert_eq!(reloader.requests.lock().unwrap().len(), calls);
}

#[tokio::test]
async fn default_standalone_server_keeps_configs_put_unsupported() {
    for body in ["{}", "null", "invalid-private-synthetic-value"] {
        let (status, _, response) = put(app(None), "/configs", body, true).await;
        assert_eq!(status, StatusCode::NOT_IMPLEMENTED);
        assert_eq!(
            serde_json::from_slice::<Value>(&response).unwrap(),
            json!({"message":"Not implemented"})
        );
    }
}

#[tokio::test]
async fn callback_errors_are_fixed_for_both_admission_and_receipt_failures() {
    for (error, status, message) in [
        (
            ConfigReloadError::NotImplemented,
            StatusCode::NOT_IMPLEMENTED,
            "Not implemented",
        ),
        (
            ConfigReloadError::InvalidConfig,
            StatusCode::BAD_REQUEST,
            "Configuration invalid",
        ),
        (
            ConfigReloadError::InvalidPath,
            StatusCode::BAD_REQUEST,
            "Configuration path invalid",
        ),
        (
            ConfigReloadError::RequiresRestart,
            StatusCode::CONFLICT,
            "Configuration changes require restart",
        ),
        (
            ConfigReloadError::Busy,
            StatusCode::CONFLICT,
            "Configuration reload busy",
        ),
        (
            ConfigReloadError::Stale,
            StatusCode::CONFLICT,
            "Runtime generation changed",
        ),
        (
            ConfigReloadError::Stopped,
            StatusCode::SERVICE_UNAVAILABLE,
            "Configuration reload stopped",
        ),
        (
            ConfigReloadError::PreparationFailed,
            StatusCode::SERVICE_UNAVAILABLE,
            "Configuration preparation failed",
        ),
        (
            ConfigReloadError::CommitFailed,
            StatusCode::SERVICE_UNAVAILABLE,
            "Configuration activation failed",
        ),
        (
            ConfigReloadError::RetainedLimit,
            StatusCode::SERVICE_UNAVAILABLE,
            "Retired generation capacity exceeded",
        ),
        (
            ConfigReloadError::RecoveryRequired,
            StatusCode::SERVICE_UNAVAILABLE,
            "Configuration recovery required",
        ),
        (
            ConfigReloadError::Unavailable,
            StatusCode::SERVICE_UNAVAILABLE,
            "Configuration reload unavailable",
        ),
        (
            ConfigReloadError::CommittedButStopped,
            StatusCode::SERVICE_UNAVAILABLE,
            "Configuration committed but service stopped",
        ),
    ] {
        for outcome in [Outcome::Immediate(error), Outcome::Receipt(Err(error))] {
            let reloader = Arc::new(Stub {
                requests: Mutex::new(Vec::new()),
                outcome,
            });
            let (actual, _, body) = put(
                app(Some(reloader)),
                "/configs",
                r#"{"path":"/private-synthetic-path","payload":"private-synthetic-payload"}"#,
                true,
            )
            .await;
            assert_eq!(actual, status);
            assert_eq!(
                serde_json::from_slice::<Value>(&body).unwrap(),
                json!({"message":message})
            );
            assert!(!String::from_utf8_lossy(&body).contains("private-synthetic"));
        }
    }
}

type PendingJob = (
    ConfigReloadRequest,
    oneshot::Sender<Result<(), ConfigReloadError>>,
);

struct Queued {
    sender: mpsc::Sender<PendingJob>,
}

impl ConfigReloader for Queued {
    fn reload(
        &self,
        request: ConfigReloadRequest,
    ) -> Result<ConfigReloadReceipt, ConfigReloadError> {
        let (response, receipt) = oneshot::channel();
        self.sender
            .try_send((request, response))
            .map_err(|_| ConfigReloadError::Busy)?;
        Ok(Box::pin(async move {
            receipt.await.unwrap_or(Err(ConfigReloadError::Unavailable))
        }))
    }
}

#[tokio::test]
async fn success_awaits_the_actual_completion_receipt() {
    let (sender, mut worker) = mpsc::channel(1);
    let mut request = tokio::spawn(put(
        app(Some(Arc::new(Queued { sender }))),
        "/configs",
        "{}",
        true,
    ));
    let (_, completed) = worker.recv().await.unwrap();
    assert!(
        tokio::time::timeout(Duration::from_millis(10), &mut request)
            .await
            .is_err()
    );
    completed.send(Ok(())).unwrap();
    let (status, _, body) = request.await.unwrap();
    assert_eq!(status, StatusCode::NO_CONTENT);
    assert!(body.is_empty());
}

#[tokio::test(start_paused = true)]
async fn request_timeout_does_not_cancel_the_owned_reload_worker() {
    let (sender, mut queue) = mpsc::channel(1);
    let (admitted, accepted) = oneshot::channel();
    let (release, released) = oneshot::channel();
    let committed = Arc::new(AtomicBool::new(false));
    let result = committed.clone();
    let worker = tokio::spawn(async move {
        let (_, response): PendingJob = queue.recv().await.unwrap();
        admitted.send(()).unwrap();
        released.await.unwrap();
        result.store(true, Ordering::SeqCst);
        let _ = response.send(Ok(()));
    });
    let request = tokio::spawn(put(
        app(Some(Arc::new(Queued { sender }))),
        "/configs",
        "{}",
        true,
    ));
    accepted.await.unwrap();
    tokio::time::advance(Duration::from_secs(31)).await;
    assert_eq!(request.await.unwrap().0, StatusCode::REQUEST_TIMEOUT);
    assert!(!committed.load(Ordering::SeqCst));
    release.send(()).unwrap();
    worker.await.unwrap();
    assert!(committed.load(Ordering::SeqCst));
}

#[tokio::test]
async fn dropping_request_observation_does_not_cancel_the_owned_worker() {
    let (sender, mut queue) = mpsc::channel(1);
    let (admitted, accepted) = oneshot::channel();
    let (release, released) = oneshot::channel();
    let committed = Arc::new(AtomicBool::new(false));
    let result = committed.clone();
    let worker = tokio::spawn(async move {
        let (_, response): PendingJob = queue.recv().await.unwrap();
        admitted.send(()).unwrap();
        released.await.unwrap();
        result.store(true, Ordering::SeqCst);
        response.send(Ok(())).is_err()
    });
    let request = tokio::spawn(put(
        app(Some(Arc::new(Queued { sender }))),
        "/configs",
        "{}",
        true,
    ));
    accepted.await.unwrap();
    request.abort();
    assert!(request.await.unwrap_err().is_cancelled());
    assert!(!committed.load(Ordering::SeqCst));
    release.send(()).unwrap();
    assert!(
        worker.await.unwrap(),
        "the HTTP observer has gone, not the worker job"
    );
    assert!(committed.load(Ordering::SeqCst));
}

#[tokio::test]
async fn dynamic_request_states_keep_the_callback_after_generation_publication() {
    let config = config();
    let generations = RuntimeGenerations::from_config(&config).unwrap();
    let previous = generations.pin().unwrap();
    let reloader = Stub::successful();
    let source = ApiSource::with_generations(generations.clone(), &config, PreparedUi::disabled())
        .unwrap()
        .with_config_reloader(reloader.clone());
    let app = router::router_with_source(source);
    assert_eq!(
        put(app.clone(), "/configs", "{}", true).await.0,
        StatusCode::NO_CONTENT
    );
    let candidate = generations.compile_candidate(&config).unwrap();
    drop(generations.try_commit(&previous, candidate).unwrap());
    assert_eq!(
        put(app, "/configs", "{}", true).await.0,
        StatusCode::NO_CONTENT
    );
    assert_eq!(reloader.requests.lock().unwrap().len(), 2);
}

#[tokio::test]
async fn consuming_server_builder_wires_the_callback_without_changing_bind() {
    let config = config();
    let snapshot = Arc::new(RuntimeSnapshot::from_config(&config).unwrap());
    let reloader = Stub::successful();
    let server = ApiServer::bind(
        "127.0.0.1:0".parse().unwrap(),
        snapshot,
        &config,
        PreparedUi::disabled(),
    )
    .unwrap()
    .with_config_reloader(reloader.clone());
    let address = server.local_addr().unwrap();
    let (stop, stopped) = oneshot::channel();
    let serving = tokio::spawn(server.serve(async {
        let _ = stopped.await;
    }));
    let mut socket = TcpStream::connect(address).await.unwrap();
    socket.write_all(format!("PUT /configs HTTP/1.1\r\nHost: synthetic.test\r\nAuthorization: Bearer {SECRET}\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{{}}").as_bytes()).await.unwrap();
    let mut bytes = Vec::new();
    tokio::time::timeout(Duration::from_secs(3), socket.read_to_end(&mut bytes))
        .await
        .unwrap()
        .unwrap();
    assert!(bytes.starts_with(b"HTTP/1.1 204 "));
    assert_eq!(reloader.requests.lock().unwrap().len(), 1);
    stop.send(()).unwrap();
    serving.await.unwrap().unwrap();
}
