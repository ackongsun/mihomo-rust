//! PATCH parsing, atomic admission, and observer lifetime contracts.
use super::*;

use std::{
    sync::atomic::{AtomicBool, Ordering},
    time::Duration,
};

use axum::{
    body::{to_bytes, Body},
    http::{header, Method, Request, StatusCode},
};
use mihomo_config::{parse_config_str, LogLevel};
use mihomo_core::RoutingMode;
use serde_json::{json, Value};
use tokio::sync::{mpsc, oneshot};
use tower::ServiceExt;

const SECRET: &str = "synthetic-patch-controller-secret";
const ORIGIN: &str = "https://patch.synthetic.test";

fn fixture() -> (Arc<RuntimeSnapshot>, Config) {
    let config = parse_config_str(&format!("secret: {SECRET}\nexternal-controller: 127.0.0.1:0\nexternal-controller-cors: {{allow-origins: ['{ORIGIN}']}}\nlog: {{log-level: warning}}\nprofile: {{store-selected: false}}\nrules: ['MATCH,DIRECT']")).unwrap();
    (
        Arc::new(RuntimeSnapshot::from_config(&config).unwrap()),
        config,
    )
}

fn app(
    snapshot: Arc<RuntimeSnapshot>,
    config: &Config,
    callback: Option<Arc<dyn ConfigReloader>>,
) -> (axum::Router, Arc<Semaphore>) {
    let mut state = ApiState::new(snapshot, config, PreparedUi::disabled()).unwrap();
    state.config_reloader = callback;
    let budget = state.output_budget.clone();
    (router::router(state), budget)
}

async fn send(
    app: axum::Router,
    method: Method,
    path: &str,
    body: impl Into<Body>,
    authenticated: bool,
) -> (StatusCode, axum::http::HeaderMap, Vec<u8>) {
    let mut builder = Request::builder()
        .method(method)
        .uri(path)
        .header(header::ORIGIN, ORIGIN);
    if authenticated {
        builder = builder.header(header::AUTHORIZATION, format!("Bearer {SECRET}"));
    }
    let response = app
        .oneshot(builder.body(body.into()).unwrap())
        .await
        .unwrap();
    let (parts, body) = response.into_parts();
    (
        parts.status,
        parts.headers,
        to_bytes(body, RESPONSE_LIMIT).await.unwrap().to_vec(),
    )
}

async fn patch(
    app: axum::Router,
    body: impl Into<Body>,
) -> (StatusCode, axum::http::HeaderMap, Vec<u8>) {
    send(app, Method::PATCH, "/configs/", body, true).await
}

async fn view(app: axum::Router) -> Value {
    let (status, _, bytes) = send(app, Method::GET, "/configs", Body::empty(), true).await;
    assert_eq!(status, StatusCode::OK);
    serde_json::from_slice(&bytes).unwrap()
}

#[derive(Clone, Copy)]
enum Outcome {
    Immediate(ConfigReloadError),
    Receipt(Result<(), ConfigReloadError>),
}

struct Stub {
    requests: Mutex<Vec<ConfigPatchRequest>>,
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
    fn reload(&self, _: ConfigReloadRequest) -> Result<ConfigReloadReceipt, ConfigReloadError> {
        Err(ConfigReloadError::NotImplemented)
    }
    fn patch(&self, request: ConfigPatchRequest) -> Result<ConfigReloadReceipt, ConfigReloadError> {
        self.requests.lock().unwrap().push(request);
        match self.outcome {
            Outcome::Immediate(error) => Err(error),
            Outcome::Receipt(result) => Ok(Box::pin(std::future::ready(result))),
        }
    }
}

#[tokio::test]
async fn valid_patch_values_normalize_ascii_case_and_null_is_unchanged() {
    for (body, mode, level) in [
        (
            r#"{"mode":"RuLe","log-level":"DeBuG"}"#,
            Some(RoutingMode::Rule),
            Some(LogLevel::Debug),
        ),
        (
            r#"{"mode":"DIRECT","log-level":"INFO"}"#,
            Some(RoutingMode::Direct),
            Some(LogLevel::Info),
        ),
        (
            r#"{"mode":"global","log-level":"warning"}"#,
            Some(RoutingMode::Global),
            Some(LogLevel::Warning),
        ),
        (r#"{"log-level":"ERROR"}"#, None, Some(LogLevel::Error)),
        (
            r#"{"mode":null,"log-level":"SILENT"}"#,
            None,
            Some(LogLevel::Silent),
        ),
        (
            r#"{"mode":"direct","log-level":null}"#,
            Some(RoutingMode::Direct),
            None,
        ),
    ] {
        let (snapshot, config) = fixture();
        let callback = Stub::successful();
        let (app, budget) = app(snapshot.clone(), &config, Some(callback.clone()));
        let (status, headers, response) = patch(app, body).await;
        assert_eq!(status, StatusCode::NO_CONTENT, "{body}");
        assert!(response.is_empty());
        assert_eq!(headers[header::ACCESS_CONTROL_ALLOW_ORIGIN], ORIGIN);
        let requests = callback.requests.lock().unwrap();
        assert_eq!(requests.len(), 1);
        assert_eq!(requests[0].mode, mode);
        assert_eq!(requests[0].log_level, level);
        // A callback owns the mutation; the API never applies either field.
        assert_eq!(snapshot.control_state().mode, RoutingMode::Rule);
        assert_eq!(snapshot.control_state().log_level, LogLevel::Warning);
        assert_eq!(budget.available_permits(), OUTPUT_BUDGET);
    }
}

#[tokio::test]
async fn empty_or_all_null_patch_is_a_noop_without_callback_admission() {
    let (snapshot, config) = fixture();
    let callback = Stub::successful();
    let (app, _) = app(snapshot, &config, Some(callback.clone()));
    for body in [
        "{}",
        r#"{"mode":null}"#,
        r#"{"log-level":null}"#,
        r#"{"mode":null,"log-level":null}"#,
    ] {
        assert_eq!(patch(app.clone(), body).await.0, StatusCode::NO_CONTENT);
    }
    assert!(callback.requests.lock().unwrap().is_empty());
}

#[tokio::test]
async fn malformed_duplicate_unknown_and_mixed_invalid_fields_never_partially_apply() {
    let (snapshot, config) = fixture();
    let callback = Stub::successful();
    let (app, _) = app(snapshot.clone(), &config, Some(callback.clone()));
    for (body, expected) in [
        ("", StatusCode::BAD_REQUEST),
        ("null", StatusCode::BAD_REQUEST),
        ("[]", StatusCode::BAD_REQUEST),
        ("true", StatusCode::BAD_REQUEST),
        ("7", StatusCode::BAD_REQUEST),
        (
            r#"{"mode":"bogus","log-level":"debug"}"#,
            StatusCode::BAD_REQUEST,
        ),
        (
            r#"{"mode":"direct","log-level":"warn"}"#,
            StatusCode::BAD_REQUEST,
        ),
        (
            r#"{"mode":"direct","log-level":" trace "}"#,
            StatusCode::BAD_REQUEST,
        ),
        (
            r#"{"mode":true,"log-level":"debug"}"#,
            StatusCode::BAD_REQUEST,
        ),
        (
            r#"{"mode":"direct","log-level":42}"#,
            StatusCode::BAD_REQUEST,
        ),
        (
            r#"{"mode":"direct","log-level":{}}"#,
            StatusCode::BAD_REQUEST,
        ),
        (
            r#"{"mode":"direct","log-level":[]}"#,
            StatusCode::BAD_REQUEST,
        ),
        (
            r#"{"log-level":"debug","log-level":"info"}"#,
            StatusCode::BAD_REQUEST,
        ),
        (r#"{"mode":null,"mode":"direct"}"#, StatusCode::BAD_REQUEST),
        (
            r#"{"mode":"direct","\u006dode":"rule"}"#,
            StatusCode::BAD_REQUEST,
        ),
        (r#"{"log-level":"debug"} {}"#, StatusCode::BAD_REQUEST),
        (
            r#"{"mode":"direct","log-level":"İnfo"}"#,
            StatusCode::BAD_REQUEST,
        ),
        (
            r#"{"mode":"direct","mixed-port":1234}"#,
            StatusCode::NOT_IMPLEMENTED,
        ),
        (
            r#"{"mode":"direct","private-unknown-value":null}"#,
            StatusCode::NOT_IMPLEMENTED,
        ),
        (r#"{"MODE":"direct"}"#, StatusCode::NOT_IMPLEMENTED),
        (r#"{"Log-Level":"debug"}"#, StatusCode::NOT_IMPLEMENTED),
    ] {
        let (status, _, bytes) = patch(app.clone(), body).await;
        assert_eq!(status, expected, "{body}");
        assert!(!String::from_utf8_lossy(&bytes).contains("private-unknown"));
        assert_eq!(snapshot.control_state().mode, RoutingMode::Rule);
        assert_eq!(snapshot.control_state().log_level, LogLevel::Warning);
    }
    assert!(callback.requests.lock().unwrap().is_empty());
}

#[tokio::test]
async fn standalone_mode_fallback_stays_atomic_when_a_nonnull_level_is_unsupported() {
    let (snapshot, config) = fixture();
    let (app, _) = app(snapshot.clone(), &config, None);
    for level in ["warning", "debug", "silent"] {
        let (status, _, _) = patch(
            app.clone(),
            json!({"mode":"direct","log-level":level}).to_string(),
        )
        .await;
        assert_eq!(status, StatusCode::NOT_IMPLEMENTED);
        assert_eq!(snapshot.control_state().mode, RoutingMode::Rule);
        assert_eq!(snapshot.control_state().log_level, LogLevel::Warning);
    }
    assert_eq!(
        patch(app.clone(), r#"{"mode":"DiReCt","log-level":null}"#)
            .await
            .0,
        StatusCode::NO_CONTENT
    );
    assert_eq!(view(app).await["mode"], "direct");
    assert_eq!(snapshot.control_state().log_level, LogLevel::Warning);
}

#[tokio::test]
async fn default_patch_trait_method_rejects_without_calling_reload_or_mutating_snapshot() {
    struct ReloadOnly;
    impl ConfigReloader for ReloadOnly {
        fn reload(&self, _: ConfigReloadRequest) -> Result<ConfigReloadReceipt, ConfigReloadError> {
            panic!("PATCH was dispatched as PUT")
        }
    }
    let (snapshot, config) = fixture();
    let (app, _) = app(snapshot.clone(), &config, Some(Arc::new(ReloadOnly)));
    let (status, _, bytes) = patch(app, r#"{"mode":"direct","log-level":"debug"}"#).await;
    assert_eq!(status, StatusCode::NOT_IMPLEMENTED);
    assert_eq!(
        serde_json::from_slice::<Value>(&bytes).unwrap(),
        json!({"message":"Not implemented"})
    );
    assert_eq!(snapshot.control_state().mode, RoutingMode::Rule);
}

#[tokio::test]
async fn patch_callback_errors_share_fixed_put_response_classes() {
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
            let (snapshot, config) = fixture();
            let callback = Arc::new(Stub {
                requests: Mutex::new(Vec::new()),
                outcome,
            });
            let (app, _) = app(snapshot.clone(), &config, Some(callback));
            let (actual, _, bytes) = patch(app, r#"{"mode":"direct","log-level":"silent"}"#).await;
            assert_eq!(actual, status);
            assert_eq!(
                serde_json::from_slice::<Value>(&bytes).unwrap(),
                json!({"message":message})
            );
            assert_eq!(snapshot.control_state().mode, RoutingMode::Rule);
            assert_eq!(snapshot.control_state().log_level, LogLevel::Warning);
        }
    }
}

#[tokio::test]
async fn authentication_and_body_limits_precede_patch_callback_admission() {
    let (snapshot, config) = fixture();
    let callback = Stub::successful();
    let (app, budget) = app(snapshot, &config, Some(callback.clone()));
    for body in [
        b"invalid-private-value".to_vec(),
        vec![b'x'; BODY_LIMIT + 1],
    ] {
        assert_eq!(
            send(app.clone(), Method::PATCH, "/configs", body, false)
                .await
                .0,
            StatusCode::UNAUTHORIZED
        );
    }
    let mut body = br#"{"mode":"direct","log-level":"debug"}"#.to_vec();
    body.resize(BODY_LIMIT, b' ');
    assert_eq!(patch(app.clone(), body).await.0, StatusCode::NO_CONTENT);
    assert_eq!(
        patch(app.clone(), vec![b' '; BODY_LIMIT + 1]).await.0,
        StatusCode::PAYLOAD_TOO_LARGE
    );
    assert_eq!(callback.requests.lock().unwrap().len(), 1);
    assert_eq!(budget.available_permits(), OUTPUT_BUDGET);
}

#[tokio::test(start_paused = true)]
async fn incomplete_patch_body_keeps_the_existing_five_second_read_deadline() {
    let (snapshot, config) = fixture();
    let callback = Stub::successful();
    let (app, budget) = app(snapshot, &config, Some(callback.clone()));
    let body = Body::from_stream(futures_util::stream::pending::<
        Result<axum::body::Bytes, std::io::Error>,
    >());
    let request = tokio::spawn(patch(app, body));
    tokio::task::yield_now().await;
    tokio::time::advance(Duration::from_secs(5)).await;
    tokio::task::yield_now().await;
    assert!(
        request.is_finished(),
        "body timeout must not inherit the 31-second observer deadline"
    );
    assert_eq!(request.await.unwrap().0, StatusCode::REQUEST_TIMEOUT);
    assert!(callback.requests.lock().unwrap().is_empty());
    assert_eq!(budget.available_permits(), OUTPUT_BUDGET);
}

type PendingPatch = (
    ConfigPatchRequest,
    oneshot::Sender<Result<(), ConfigReloadError>>,
);
struct Queued {
    sender: mpsc::Sender<PendingPatch>,
}
impl ConfigReloader for Queued {
    fn reload(&self, _: ConfigReloadRequest) -> Result<ConfigReloadReceipt, ConfigReloadError> {
        Err(ConfigReloadError::NotImplemented)
    }
    fn patch(&self, request: ConfigPatchRequest) -> Result<ConfigReloadReceipt, ConfigReloadError> {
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
async fn patch_ack_waits_for_atomic_commit_and_get_reads_the_actual_control_pair() {
    let (snapshot, config) = fixture();
    let (sender, mut queue) = mpsc::channel(1);
    let (app, budget) = app(snapshot.clone(), &config, Some(Arc::new(Queued { sender })));
    let mut request = tokio::spawn(patch(
        app.clone(),
        r#"{"mode":"direct","log-level":"debug"}"#,
    ));
    let (change, response) = queue.recv().await.unwrap();
    assert!(
        tokio::time::timeout(Duration::from_millis(10), &mut request)
            .await
            .is_err()
    );
    let before = view(app.clone()).await;
    assert_eq!(before["mode"], "rule");
    assert_eq!(before["log-level"], "warning");
    assert!(snapshot.patch_control(change.mode, change.log_level));
    response.send(Ok(())).unwrap();
    assert_eq!(request.await.unwrap().0, StatusCode::NO_CONTENT);
    let after = view(app).await;
    assert_eq!(after["mode"], "direct");
    assert_eq!(after["log-level"], "debug");
    assert_eq!(budget.available_permits(), OUTPUT_BUDGET);
}

#[tokio::test(start_paused = true)]
async fn patch_observer_timeout_does_not_cancel_admitted_control_work() {
    let (snapshot, config) = fixture();
    let (sender, mut queue) = mpsc::channel(1);
    let (app, budget) = app(snapshot.clone(), &config, Some(Arc::new(Queued { sender })));
    let (release, released) = oneshot::channel();
    let (admitted, accepted) = oneshot::channel();
    let committed = Arc::new(AtomicBool::new(false));
    let done = committed.clone();
    let runtime = snapshot.clone();
    let worker = tokio::spawn(async move {
        let (change, response): PendingPatch = queue.recv().await.unwrap();
        admitted.send(()).unwrap();
        released.await.unwrap();
        runtime.patch_control(change.mode, change.log_level);
        done.store(true, Ordering::SeqCst);
        let _ = response.send(Ok(()));
    });
    let request = tokio::spawn(patch(app, r#"{"mode":"global","log-level":"silent"}"#));
    accepted.await.unwrap();
    tokio::time::advance(Duration::from_secs(6)).await;
    tokio::task::yield_now().await;
    assert!(
        !request.is_finished(),
        "PATCH must use the long-operation observer budget"
    );
    tokio::time::advance(Duration::from_secs(25)).await;
    assert_eq!(request.await.unwrap().0, StatusCode::REQUEST_TIMEOUT);
    assert!(!committed.load(Ordering::SeqCst));
    assert_eq!(budget.available_permits(), OUTPUT_BUDGET);
    release.send(()).unwrap();
    worker.await.unwrap();
    assert_eq!(snapshot.control_state().mode, RoutingMode::Global);
    assert_eq!(snapshot.control_state().log_level, LogLevel::Silent);
    assert!(committed.load(Ordering::SeqCst));
}

#[tokio::test]
async fn dropping_patch_observation_releases_api_budget_but_keeps_owned_work() {
    let (snapshot, config) = fixture();
    let (sender, mut queue) = mpsc::channel(1);
    let (app, budget) = app(snapshot.clone(), &config, Some(Arc::new(Queued { sender })));
    let request = tokio::spawn(patch(app, r#"{"mode":"direct","log-level":"debug"}"#));
    let (change, response) = queue.recv().await.unwrap();
    request.abort();
    assert!(request.await.unwrap_err().is_cancelled());
    assert_eq!(snapshot.control_state().mode, RoutingMode::Rule);
    assert_eq!(budget.available_permits(), OUTPUT_BUDGET);
    snapshot.patch_control(change.mode, change.log_level);
    assert!(response.send(Ok(())).is_err());
    assert_eq!(snapshot.control_state().mode, RoutingMode::Direct);
    assert_eq!(snapshot.control_state().log_level, LogLevel::Debug);
}
