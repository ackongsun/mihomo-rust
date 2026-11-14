use super::*;

use axum::body::{to_bytes, Body};
use axum::http::{Method, Request, StatusCode};
use mihomo_config::parse_config_str;
use serde_json::{json, Value};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;
use tower::ServiceExt;

fn config(store: bool) -> Config {
    parse_config_str(&format!(
        "profile: {{store-selected: {store}}}\nproxies: [{{name: first, type: direct}}, {{name: second, type: direct}}, {{name: outsider, type: direct}}]\nproxy-groups:\n  - {{name: chosen, type: select, proxies: [first, second]}}\n  - {{name: auto, type: url-test, proxies: [first, second], url: 'http://127.0.0.1:1/health', interval: 3600, tolerance: 0}}\n  - {{name: backup, type: fallback, proxies: [first, second], url: 'http://127.0.0.1:1/health', interval: 3600}}\n  - {{name: balanced, type: load-balance, proxies: [first, second], url: 'http://127.0.0.1:1/health', interval: 3600}}\nrules: ['MATCH,auto']"
    ))
    .unwrap()
}

fn app(snapshot: Arc<RuntimeSnapshot>, config: &Config) -> axum::Router {
    router::router(ApiState::new(snapshot, config, PreparedUi::disabled()).unwrap())
}

async fn request(
    app: &axum::Router,
    method: Method,
    path: &str,
    body: Value,
) -> (StatusCode, Value) {
    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .method(method)
                .uri(path)
                .header("content-type", "application/json")
                .body(Body::from(serde_json::to_vec(&body).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();
    let status = response.status();
    let bytes = to_bytes(response.into_body(), RESPONSE_LIMIT)
        .await
        .unwrap();
    let body = if bytes.is_empty() {
        Value::Null
    } else {
        serde_json::from_slice(&bytes).unwrap()
    };
    (status, body)
}

async fn view(app: &axum::Router, group: &str) -> Value {
    let (status, value) =
        request(app, Method::GET, &format!("/proxies/{group}"), Value::Null).await;
    assert_eq!(status, StatusCode::OK);
    value
}

async fn put(app: &axum::Router, group: &str, member: &str) {
    assert_eq!(
        request(
            app,
            Method::PUT,
            &format!("/proxies/{group}"),
            json!({"name": member})
        )
        .await,
        (StatusCode::NO_CONTENT, Value::Null)
    );
}

async fn delete(app: &axum::Router, group: &str) {
    assert_eq!(
        request(
            app,
            Method::DELETE,
            &format!("/proxies/{group}"),
            Value::Null
        )
        .await,
        (StatusCode::NO_CONTENT, Value::Null)
    );
}

#[tokio::test]
async fn put_accepts_select_and_automatic_groups_and_preserves_exact_error_contract() {
    let config = config(false);
    let snapshot = Arc::new(RuntimeSnapshot::from_config(&config).unwrap());
    let app = app(snapshot, &config);
    for group in ["chosen", "auto", "backup"] {
        put(&app, group, "second").await;
        let before = view(&app, group).await;
        assert_eq!(before["now"], "second");
        if group != "chosen" {
            assert_eq!(before["fixed"], "second");
        }
        for member in ["", "missing", "outsider"] {
            assert_eq!(
                request(
                    &app,
                    Method::PUT,
                    &format!("/proxies/{group}"),
                    json!({"name": member})
                )
                .await,
                (
                    StatusCode::BAD_REQUEST,
                    json!({"message": "Selector update error: proxy not exist"})
                )
            );
            assert_eq!(view(&app, group).await, before);
        }
    }
    for group in ["balanced", "first"] {
        for (method, message) in [
            (Method::PUT, "Must be a Selector"),
            (Method::DELETE, "Body invalid"),
        ] {
            assert_eq!(
                request(
                    &app,
                    method,
                    &format!("/proxies/{group}"),
                    json!({"name": "second"})
                )
                .await,
                (StatusCode::BAD_REQUEST, json!({"message": message}))
            );
        }
    }
    for method in [Method::PUT, Method::DELETE] {
        assert_eq!(
            request(&app, method, "/proxies/missing", json!({"name": "first"})).await,
            (
                StatusCode::NOT_FOUND,
                json!({"message": "Resource not found"})
            )
        );
    }
    assert_eq!(
        request(&app, Method::DELETE, "/proxies/chosen", Value::Null).await,
        (StatusCode::BAD_REQUEST, json!({"message": "Body invalid"}))
    );
}

#[tokio::test]
async fn automatic_views_publish_fixed_even_when_put_matches_current_now() {
    let config = config(false);
    let snapshot = Arc::new(RuntimeSnapshot::from_config(&config).unwrap());
    let app = app(snapshot, &config);
    for group in ["auto", "backup"] {
        assert_eq!(view(&app, group).await["fixed"], "");
        let current = view(&app, group).await["now"].as_str().unwrap().to_owned();
        put(&app, group, &current).await;
        assert_eq!(view(&app, group).await["fixed"], current);
        let (_, groups) = request(&app, Method::GET, "/group", Value::Null).await;
        assert_eq!(
            groups["proxies"]
                .as_array()
                .unwrap()
                .iter()
                .find(|entry| entry["name"] == group)
                .unwrap()["fixed"],
            current
        );
        delete(&app, group).await;
        assert_eq!(view(&app, group).await["fixed"], "");
        delete(&app, group).await;
    }
    for group in ["chosen", "balanced", "first"] {
        assert!(view(&app, group).await.get("fixed").is_none());
    }
}

#[tokio::test]
async fn healthy_fixed_member_overrides_faster_health_and_unfix_restores_automatic_choice() {
    let config = config(false);
    let snapshot = Arc::new(RuntimeSnapshot::from_config(&config).unwrap());
    let app = app(snapshot.clone(), &config);
    for group in ["auto", "backup"] {
        snapshot.record_group_probe(group, "first", Some(Duration::from_millis(10)));
        snapshot.record_group_probe(group, "second", Some(Duration::from_millis(80)));
        put(&app, group, "second").await;
        snapshot.record_group_probe(group, "first", Some(Duration::from_millis(1)));
        assert_eq!(view(&app, group).await["now"], "second");
        assert_eq!(view(&app, group).await["fixed"], "second");
        delete(&app, group).await;
        assert_eq!(view(&app, group).await["now"], "first");
        assert_eq!(view(&app, group).await["fixed"], "");
    }
}

#[tokio::test]
async fn urltest_retains_dead_fixed_member_for_recovery_while_fallback_clears_it() {
    let config = config(false);
    let snapshot = Arc::new(RuntimeSnapshot::from_config(&config).unwrap());
    let app = app(snapshot.clone(), &config);
    for group in ["auto", "backup"] {
        snapshot.record_group_probe(group, "first", Some(Duration::from_millis(10)));
        snapshot.record_group_probe(group, "second", Some(Duration::from_millis(80)));
        put(&app, group, "second").await;
        snapshot.record_group_probe(group, "second", None);
        let dead = view(&app, group).await;
        assert_eq!(dead["now"], "first");
        assert_eq!(dead["fixed"], if group == "auto" { "second" } else { "" });
        snapshot.record_group_probe(group, "second", Some(Duration::from_millis(80)));
        let restored = view(&app, group).await;
        assert_eq!(
            restored["now"],
            if group == "auto" { "second" } else { "first" }
        );
    }
}

#[tokio::test]
async fn group_delay_unfixes_before_query_validation_but_single_delay_does_not() {
    let config = config(false);
    let snapshot = Arc::new(RuntimeSnapshot::from_config(&config).unwrap());
    let app = app(snapshot, &config);
    for group in ["auto", "backup"] {
        for (query, expected) in [
            (
                "url=http://127.0.0.1:1/health&timeout=bad",
                StatusCode::BAD_REQUEST,
            ),
            (
                "url=http://127.0.0.1:1/health&timeout=0",
                StatusCode::GATEWAY_TIMEOUT,
            ),
            (
                "url=http://127.0.0.1:1/health&timeout=1000&expected=garbage",
                StatusCode::BAD_REQUEST,
            ),
            ("url=not-a-url&timeout=1000", StatusCode::BAD_REQUEST),
        ] {
            put(&app, group, "second").await;
            let single = format!("/proxies/{group}/delay?{query}");
            assert_eq!(
                request(&app, Method::GET, &single, Value::Null).await.0,
                expected
            );
            assert_eq!(view(&app, group).await["fixed"], "second");
            let grouped = format!("/group/{group}/delay?{query}");
            assert_eq!(
                request(&app, Method::GET, &grouped, Value::Null).await.0,
                expected
            );
            assert_eq!(view(&app, group).await["fixed"], "");
        }
    }
    put(&app, "chosen", "second").await;
    assert_eq!(
        request(
            &app,
            Method::GET,
            "/group/chosen/delay?timeout=bad",
            Value::Null
        )
        .await
        .0,
        StatusCode::BAD_REQUEST
    );
    assert_eq!(view(&app, "chosen").await["now"], "second");
    assert_eq!(
        request(
            &app,
            Method::GET,
            "/group/balanced/delay?timeout=bad",
            Value::Null
        )
        .await
        .0,
        StatusCode::BAD_REQUEST
    );
}

struct Directory(PathBuf);

impl Directory {
    fn new() -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let path = std::env::temp_dir().join(format!(
            "mihomo-api-auto-selected-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir(&path).unwrap();
        Self(path)
    }
}

impl Drop for Directory {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[tokio::test]
async fn restart_restores_explicit_fixed_and_cleared_selections_never_resurrect() {
    let directory = Directory::new();
    let config = config(true);
    let snapshot = Arc::new(RuntimeSnapshot::from_config(&config).unwrap());
    snapshot.initialize_selected(&directory.0).unwrap();
    let app = app(snapshot.clone(), &config);
    for group in ["auto", "backup"] {
        put(&app, group, "first").await;
    }
    snapshot.flush_selected().unwrap();
    let restored = Arc::new(RuntimeSnapshot::from_config(&config).unwrap());
    restored.initialize_selected(&directory.0).unwrap();
    let restored_app = self::app(restored.clone(), &config);
    for group in ["auto", "backup"] {
        assert_eq!(view(&restored_app, group).await["fixed"], "first");
    }
    delete(&restored_app, "auto").await;
    request(
        &restored_app,
        Method::GET,
        "/group/backup/delay?timeout=bad",
        Value::Null,
    )
    .await;
    restored.flush_selected().unwrap();
    let final_snapshot = Arc::new(RuntimeSnapshot::from_config(&config).unwrap());
    final_snapshot.initialize_selected(&directory.0).unwrap();
    let final_app = self::app(final_snapshot, &config);
    for group in ["auto", "backup"] {
        assert_eq!(view(&final_app, group).await["fixed"], "");
    }
}

#[tokio::test]
async fn generation_reload_inherits_only_explicit_fixed_and_rejects_retired_writes() {
    let directory = Directory::new();
    let config = config(true);
    let generations = RuntimeGenerations::from_config(&config).unwrap();
    let previous = generations.pin().unwrap();
    previous
        .snapshot()
        .initialize_selected(&directory.0)
        .unwrap();
    let app = router::router_with_source(
        ApiSource::with_generations(generations.clone(), &config, PreparedUi::disabled()).unwrap(),
    );
    // A health-selected current member must never turn into an explicit pin.
    previous
        .snapshot()
        .record_group_probe("auto", "first", None);
    previous
        .snapshot()
        .record_group_probe("auto", "second", Some(Duration::from_millis(10)));
    assert_eq!(view(&app, "auto").await["now"], "second");
    put(&app, "backup", "first").await;
    let candidate = generations.compile_candidate(&config).unwrap();
    candidate
        .snapshot()
        .initialize_selected_from(previous.snapshot(), &directory.0)
        .unwrap();
    drop(generations.try_commit(&previous, candidate).unwrap());
    assert_eq!(view(&app, "auto").await["fixed"], "");
    assert_eq!(view(&app, "backup").await["fixed"], "first");
    let retired = self::app(previous.snapshot().clone(), &config);
    for method in [Method::PUT, Method::DELETE] {
        assert_eq!(
            request(
                &retired,
                method,
                "/proxies/backup",
                json!({"name": "second"})
            )
            .await,
            (
                StatusCode::CONFLICT,
                json!({"message": "Selection unavailable"})
            )
        );
    }
}

#[tokio::test]
async fn disabled_storage_does_not_read_or_overwrite_preexisting_fixed_cache() {
    let directory = Directory::new();
    let stored_config = config(true);
    let stored = Arc::new(RuntimeSnapshot::from_config(&stored_config).unwrap());
    stored.initialize_selected(&directory.0).unwrap();
    put(&app(stored.clone(), &stored_config), "auto", "second").await;
    stored.flush_selected().unwrap();
    let before = std::fs::read(directory.0.join("selected-cache")).unwrap();
    let disabled_config = config(false);
    let disabled = Arc::new(RuntimeSnapshot::from_config(&disabled_config).unwrap());
    disabled.initialize_selected(&directory.0).unwrap();
    let app = app(disabled.clone(), &disabled_config);
    assert_eq!(view(&app, "auto").await["fixed"], "");
    put(&app, "auto", "first").await;
    delete(&app, "auto").await;
    disabled.flush_selected().unwrap();
    assert_eq!(
        std::fs::read(directory.0.join("selected-cache")).unwrap(),
        before
    );
}
