use super::*;
use axum::body::{to_bytes, Body};
use futures_util::FutureExt;
use mihomo_config::parse_config_str;
use tokio::net::{TcpListener, TcpStream};
use tokio::task::{JoinHandle, JoinSet};
use tower::ServiceExt;

const WAIT: Duration = Duration::from_secs(3);

fn api(groups: &[(&str, &[&str])]) -> ApiState {
    let mut names = std::collections::BTreeSet::new();
    for (_, members) in groups {
        names.extend(members.iter().copied());
    }
    let nodes: Vec<_> = names
        .into_iter()
        .map(|name| json!({"name": name, "type": "direct"}))
        .collect();
    let groups: Vec<_> = groups
        .iter()
        .map(|(name, members)| json!({"name": name, "type": "select", "proxies": members}))
        .collect();
    let config = parse_config_str(&json!({"proxies": nodes, "proxy-groups": groups, "rules": ["MATCH,REJECT"], "profile": {"store-selected": false}}).to_string()).unwrap();
    let snapshot = Arc::new(RuntimeSnapshot::from_config(&config).unwrap());
    snapshot.initialize_resolver().unwrap();
    // These HTTP-only probes need no native trust loading. Build the same
    // immutable state with an explicitly empty synthetic TLS root store.
    let health = Arc::new(HealthState::with_tls(
        snapshot.clone(),
        TlsClient::from_roots(rustls::RootCertStore::empty()).unwrap(),
    ));
    ApiState {
        _generation: None,
        logs: mihomo_log::LogBus::global(),
        statistics: Arc::new(
            crate::statistics::Statistics::new(snapshot.connections().clone()).unwrap(),
        ),
        snapshot,
        health,
        config: Arc::new(crate::ConfigView {
            runtime: config.runtime.clone(),
            port: 0,
            socks_port: 0,
            mixed_port: 0,
            redir_port: 0,
            tproxy_port: 0,
            allow_lan: false,
            bind_address: "*".into(),
            log_level: "silent".into(),
        }),
        secret: Arc::from([]),
        cors: config.controller.cors.clone(),
        output_budget: Arc::new(Semaphore::new(crate::OUTPUT_BUDGET)),
        ui: crate::PreparedUi::disabled(),
        config_reloader: None,
    }
}

fn request(origin: &TcpListener, timeout: u64) -> Request {
    let url = format!("http://{}/lifecycle", origin.local_addr().unwrap());
    let query = form_urlencoded::Serializer::new(String::new())
        .append_pair("url", &url)
        .append_pair("timeout", &timeout.to_string())
        .finish();
    axum::http::Request::builder()
        .uri(format!("/delay?{query}"))
        .body(Body::empty())
        .unwrap()
}

fn proxy(state: &ApiState, origin: &TcpListener) -> JoinHandle<Response> {
    tokio::spawn(proxy_delay(
        State(state.clone()),
        Path("DIRECT".into()),
        request(origin, 5000),
    ))
}

fn group(state: &ApiState, origin: &TcpListener, name: &str) -> JoinHandle<Response> {
    tokio::spawn(group_delay(
        State(state.clone()),
        Path(name.into()),
        request(origin, 5000),
    ))
}

async fn head(origin: &TcpListener) -> TcpStream {
    tokio::time::timeout(WAIT, async {
        let (mut socket, _) = origin.accept().await.unwrap();
        let mut bytes = vec![0; 8192];
        let mut used = 0;
        while !bytes[..used].windows(4).any(|bytes| bytes == b"\r\n\r\n") {
            assert!(used < bytes.len());
            let count = socket.read(&mut bytes[used..]).await.unwrap();
            assert_ne!(count, 0, "probe closed before its HEAD was delivered");
            used += count;
        }
        assert!(bytes[..used].starts_with(b"HEAD /lifecycle HTTP/1.1\r\n"));
        socket
    })
    .await
    .expect("admitted probe must deliver HEAD to the local origin")
}

async fn cancelled(task: JoinHandle<Response>) {
    task.abort();
    match tokio::time::timeout(WAIT, task).await.unwrap() {
        Err(error) => assert!(error.is_cancelled()),
        Ok(_) => panic!("held probe returned before cancellation"),
    }
}

async fn closed(mut sockets: Vec<TcpStream>) {
    for socket in &mut sockets {
        let mut byte = [0];
        assert_eq!(
            tokio::time::timeout(WAIT, socket.read(&mut byte))
                .await
                .unwrap()
                .unwrap(),
            0
        );
    }
}

#[tokio::test]
async fn eight_handler_probes_reach_origin_ninth_is_rejected_and_abort_releases_every_socket() {
    let state = api(&[]);
    let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mut tasks = Vec::new();
    for _ in 0..MAX_PROBES {
        tasks.push(proxy(&state, &origin));
    }
    let mut sockets = Vec::new();
    for _ in 0..MAX_PROBES {
        sockets.push(head(&origin).await);
    }
    assert_eq!(state.health.budget.available_permits(), 0);
    let response = tokio::time::timeout(
        WAIT,
        proxy_delay(
            State(state.clone()),
            Path("DIRECT".into()),
            request(&origin, 5000),
        ),
    )
    .await
    .unwrap();
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert!(origin.accept().now_or_never().is_none());
    for task in tasks {
        cancelled(task).await;
    }
    closed(sockets).await;
    assert_eq!(state.health.budget.available_permits(), MAX_PROBES);
    state.snapshot.shutdown_resolver().await;
}

#[tokio::test]
async fn individual_and_group_probes_share_the_same_eight_network_slots() {
    let state = api(&[("chosen", &["one"])]);
    let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mut tasks = Vec::new();
    for _ in 0..MAX_PROBES {
        tasks.push(proxy(&state, &origin));
    }
    let mut sockets = Vec::new();
    for _ in 0..MAX_PROBES {
        sockets.push(head(&origin).await);
    }
    let mut queued = Box::pin(group_delay(
        State(state.clone()),
        Path("chosen".into()),
        request(&origin, 5000),
    ));
    assert!(queued.as_mut().now_or_never().is_none());
    assert_eq!(state.health.groups.available_permits(), 1);
    assert_eq!(state.health.budget.available_permits(), 0);
    assert!(origin.accept().now_or_never().is_none());
    cancelled(tasks.pop().unwrap()).await;
    // Poll the queued handler while observing its newly admitted HEAD; no
    // request retry or timer delay is used to make the capacity available.
    let admitted = tokio::select! {
        socket = head(&origin) => socket,
        _ = &mut queued => panic!("group completed before the held origin answered"),
    };
    sockets.push(admitted);
    assert_eq!(state.health.budget.available_permits(), 0);
    let response = proxy_delay(
        State(state.clone()),
        Path("DIRECT".into()),
        request(&origin, 5000),
    )
    .await;
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    drop(queued);
    for task in tasks {
        cancelled(task).await;
    }
    closed(sockets).await;
    assert_eq!(state.health.budget.available_permits(), MAX_PROBES);
    assert_eq!(state.health.groups.available_permits(), 2);
    assert_eq!(
        state.snapshot.proxy_info("chosen").unwrap().now,
        Some("one")
    );
    state.snapshot.shutdown_resolver().await;
}

#[tokio::test]
async fn two_group_requests_are_admitted_third_rejects_and_cancellation_reclaims_both_budgets() {
    let state = api(&[
        ("first", &["a", "b", "c", "d"]),
        ("second", &["e", "f", "g", "h"]),
        ("third", &["i"]),
    ]);
    let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let first = group(&state, &origin, "first");
    let second = group(&state, &origin, "second");
    let mut sockets = Vec::new();
    for _ in 0..MAX_PROBES {
        sockets.push(head(&origin).await);
    }
    assert_eq!(state.health.groups.available_permits(), 0);
    assert_eq!(state.health.budget.available_permits(), 0);
    let response = tokio::time::timeout(
        WAIT,
        group_delay(
            State(state.clone()),
            Path("third".into()),
            request(&origin, 5000),
        ),
    )
    .await
    .unwrap();
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert!(origin.accept().now_or_never().is_none());
    cancelled(first).await;
    cancelled(second).await;
    closed(sockets).await;
    assert_eq!(state.health.groups.available_permits(), 2);
    assert_eq!(state.health.budget.available_permits(), MAX_PROBES);
    state.snapshot.shutdown_resolver().await;
}

#[tokio::test]
async fn group_deadline_includes_waiting_for_shared_slots_and_all_queued_members() {
    let names: Vec<_> = (0..16).map(|index| format!("node{index}")).collect();
    let members: Vec<_> = names.iter().map(String::as_str).collect();
    let state = api(&[("chosen", &members)]);
    let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let occupied: Vec<_> = (0..MAX_PROBES)
        .map(|_| state.health.budget.clone().try_acquire_owned().unwrap())
        .collect();
    tokio::time::pause();
    let start = Instant::now();
    let mut probe = Box::pin(group_delay(
        State(state.clone()),
        Path("chosen".into()),
        request(&origin, 100),
    ));
    assert!(probe.as_mut().now_or_never().is_none());
    tokio::time::advance(Duration::from_millis(101)).await;
    let response = probe
        .as_mut()
        .now_or_never()
        .expect("all queued batches must share the original absolute deadline");
    assert_eq!(response.status(), StatusCode::GATEWAY_TIMEOUT);
    assert_eq!(start.elapsed(), Duration::from_millis(101));
    assert!(origin.accept().now_or_never().is_none());
    assert_eq!(state.health.groups.available_permits(), 2);
    assert_eq!(state.health.budget.available_permits(), 0);
    assert_eq!(
        state.snapshot.proxy_info("chosen").unwrap().now,
        Some("node0")
    );
    {
        let store = state.health.histories.lock().unwrap();
        assert_eq!(store.nodes.len(), members.len());
        assert!(store
            .nodes
            .values()
            .all(|node| !node.alive && node.history.len() == 1));
    }
    drop(probe);
    drop(occupied);
    tokio::time::resume();
    assert_eq!(state.health.budget.available_permits(), MAX_PROBES);
    state.snapshot.shutdown_resolver().await;
}

#[tokio::test]
async fn group_delay_deduplicates_direct_members_and_does_not_switch_the_selector() {
    let state = api(&[("chosen", &["first", "second", "first", "second"])]);
    state.snapshot.try_select_group("chosen", "second").unwrap();
    let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let task = group(&state, &origin, "chosen");
    let mut first = head(&origin).await;
    let mut second = head(&origin).await;
    assert_eq!(state.health.budget.available_permits(), MAX_PROBES - 2);
    assert!(origin.accept().now_or_never().is_none());
    first
        .write_all(b"HTTP/1.1 204 No Content\r\n\r\n")
        .await
        .unwrap();
    second
        .write_all(b"HTTP/1.1 204 No Content\r\n\r\n")
        .await
        .unwrap();
    let response = tokio::time::timeout(WAIT, task).await.unwrap().unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let bytes = to_bytes(response.into_body(), 4096).await.unwrap();
    let values: BTreeMap<String, u16> = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(
        values.keys().map(String::as_str).collect::<Vec<_>>(),
        ["first", "second"]
    );
    assert_eq!(
        state.snapshot.proxy_info("chosen").unwrap().now,
        Some("second")
    );
    assert_eq!(state.health.budget.available_permits(), MAX_PROBES);
    assert_eq!(state.health.groups.available_permits(), 2);
    {
        let store = state.health.histories.lock().unwrap();
        assert_eq!(store.nodes.len(), 2);
        assert!(store
            .nodes
            .values()
            .all(|node| node.alive && node.history.len() == 1));
    }
    state.snapshot.shutdown_resolver().await;
}

fn routed_request(origin: &TcpListener, timeout: u64, path: &str) -> Request {
    let mut request = request(origin, timeout);
    let uri = format!("{path}?{}", request.uri().query().unwrap())
        .parse()
        .unwrap();
    *request.uri_mut() = uri;
    request
}

async fn routed_held_probes(
    state: &ApiState,
    origin: &TcpListener,
) -> (JoinSet<Response>, Vec<TcpStream>) {
    let mut tasks = JoinSet::new();
    for _ in 0..MAX_PROBES {
        let app = crate::router::router(state.clone());
        let request = routed_request(origin, 5000, "/proxies/DIRECT/delay");
        tasks.spawn(async move { app.oneshot(request).await.unwrap() });
    }
    let mut sockets = Vec::new();
    for _ in 0..MAX_PROBES {
        sockets.push(head(origin).await);
    }
    (tasks, sockets)
}

async fn routed_abort_all(tasks: &mut JoinSet<Response>) {
    tasks.abort_all();
    tokio::time::timeout(WAIT, async {
        while let Some(result) = tasks.join_next().await {
            assert!(result.unwrap_err().is_cancelled());
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn routed_eight_pending_single_probes_preserve_connections_and_configs_output_headroom() {
    tokio::time::timeout(Duration::from_secs(5), async {
        let state = api(&[]);
        let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let (mut tasks, sockets) = routed_held_probes(&state, &origin).await;
        assert_eq!(state.health.budget.available_permits(), 0);
        assert!(state.output_budget.available_permits() >= 2 * 1024 * 1024);
        for path in ["/connections", "/configs"] {
            let request = axum::http::Request::builder()
                .uri(path)
                .body(Body::empty())
                .unwrap();
            let response = crate::router::router(state.clone())
                .oneshot(request)
                .await
                .unwrap();
            assert_eq!(
                response.status(),
                StatusCode::OK,
                "held health probes cannot starve {path}"
            );
            drop(response);
        }
        routed_abort_all(&mut tasks).await;
        closed(sockets).await;
        assert_eq!(state.health.budget.available_permits(), MAX_PROBES);
        assert_eq!(
            state.output_budget.available_permits(),
            crate::OUTPUT_BUDGET
        );
        state.snapshot.shutdown_resolver().await;
    })
    .await
    .expect("routed health output isolation must stay within the original deadline");
}

#[tokio::test]
async fn routed_ninth_probe_reports_health_capacity_and_abort_returns_all_reservations() {
    tokio::time::timeout(Duration::from_secs(5), async {
        let state = api(&[]);
        let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let (mut tasks, sockets) = routed_held_probes(&state, &origin).await;
        let response = crate::router::router(state.clone())
            .oneshot(routed_request(&origin, 5000, "/proxies/DIRECT/delay"))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
        let bytes = to_bytes(response.into_body(), 4096).await.unwrap();
        assert_eq!(
            bytes.as_ref(),
            b"{\"message\":\"Health check capacity exhausted\"}"
        );
        assert!(
            origin.accept().now_or_never().is_none(),
            "rejected ninth probe must not contact origin"
        );
        drop(bytes);
        routed_abort_all(&mut tasks).await;
        closed(sockets).await;
        assert_eq!(state.health.budget.available_permits(), MAX_PROBES);
        assert_eq!(state.health.groups.available_permits(), 2);
        assert_eq!(
            state.output_budget.available_permits(),
            crate::OUTPUT_BUDGET
        );
        state.snapshot.shutdown_resolver().await;
    })
    .await
    .expect("routed health rejection and cancellation must release every owner");
}

#[tokio::test]
async fn routed_single_proxy_static_errors_keep_small_reservations_until_the_last_bytes_clone_drops(
) {
    tokio::time::timeout(Duration::from_secs(5), async {
        let state = api(&[]);
        let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let cases = [
            (
                routed_request(&origin, 5000, "/proxies/not-a-proxy/delay"),
                StatusCode::NOT_FOUND,
                "Resource not found",
            ),
            (
                axum::http::Request::builder()
                    .uri("/proxies/DIRECT/delay?timeout=5000")
                    .body(Body::empty())
                    .unwrap(),
                StatusCode::BAD_REQUEST,
                "Body invalid",
            ),
            (
                routed_request(&origin, 0, "/proxies/DIRECT/delay"),
                StatusCode::GATEWAY_TIMEOUT,
                "Timeout",
            ),
        ];
        for (request, status, message) in cases {
            let response = crate::router::router(state.clone())
                .oneshot(request)
                .await
                .unwrap();
            assert_eq!(response.status(), status);
            let reservation = crate::OUTPUT_BUDGET - state.output_budget.available_permits();
            assert!(
                (1..=4096).contains(&reservation),
                "a fixed single-proxy error cannot reserve a one-MiB output slot"
            );
            let bytes = to_bytes(response.into_body(), 4096).await.unwrap();
            assert_eq!(
                serde_json::from_slice::<serde_json::Value>(&bytes).unwrap(),
                json!({"message": message})
            );
            let last = bytes.clone();
            assert_eq!(
                state.output_budget.available_permits(),
                crate::OUTPUT_BUDGET - reservation
            );
            drop(bytes);
            assert_eq!(
                state.output_budget.available_permits(),
                crate::OUTPUT_BUDGET - reservation
            );
            drop(last);
            assert_eq!(
                state.output_budget.available_permits(),
                crate::OUTPUT_BUDGET
            );
            assert_eq!(state.health.budget.available_permits(), MAX_PROBES);
            assert!(origin.accept().now_or_never().is_none());
        }
        state.snapshot.shutdown_resolver().await;
    })
    .await
    .expect(
        "routed fixed health errors must retain their original JSON and bounded Bytes ownership",
    );
}

#[tokio::test]
async fn routed_group_delay_keeps_one_mib_reservation_and_serializes_more_than_four_kib() {
    tokio::time::timeout(Duration::from_secs(5), async {
        let names: Vec<_> = (0..48)
            .map(|index| format!("node{index:02}-{}", "x".repeat(96)))
            .collect();
        let members: Vec<_> = names.iter().map(String::as_str).collect();
        let state = api(&[("wide", &members)]);
        let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let app = crate::router::router(state.clone());
        let request = routed_request(&origin, 5000, "/group/wide/delay");
        let mut tasks = JoinSet::new();
        tasks.spawn(async move { app.oneshot(request).await.unwrap() });
        let mut first = head(&origin).await;
        assert_eq!(
            state.output_budget.available_permits(),
            crate::OUTPUT_BUDGET - crate::RESPONSE_LIMIT
        );
        first
            .write_all(b"HTTP/1.1 204 No Content\r\n\r\n")
            .await
            .unwrap();
        drop(first);
        for _ in 1..members.len() {
            let mut socket = head(&origin).await;
            socket
                .write_all(b"HTTP/1.1 204 No Content\r\n\r\n")
                .await
                .unwrap();
        }
        let response = tasks.join_next().await.unwrap().unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let bytes = to_bytes(response.into_body(), crate::RESPONSE_LIMIT)
            .await
            .unwrap();
        assert!(
            bytes.len() > 4096,
            "variable group member names need the existing large response contract"
        );
        let delays: BTreeMap<String, u16> = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(
            delays.keys().map(String::as_str).collect::<Vec<_>>(),
            members
        );
        assert_eq!(
            state.output_budget.available_permits(),
            crate::OUTPUT_BUDGET - crate::RESPONSE_LIMIT
        );
        drop(bytes);
        assert_eq!(
            state.output_budget.available_permits(),
            crate::OUTPUT_BUDGET
        );
        assert_eq!(state.health.budget.available_permits(), MAX_PROBES);
        assert_eq!(state.health.groups.available_permits(), 2);
        assert!(tasks.is_empty());
        state.snapshot.shutdown_resolver().await;
    })
    .await
    .expect("routed group health output must retain its one-MiB contract");
}
