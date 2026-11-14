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
    api_config(config)
}

fn api_config(config: mihomo_config::Config) -> ApiState {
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
async fn eight_handler_probes_reach_origin_ninth_queues_then_reaches_origin_after_release() {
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
    let mut ninth = Box::pin(proxy_delay(
        State(state.clone()),
        Path("DIRECT".into()),
        request(&origin, 5000),
    ));
    assert!(ninth.as_mut().now_or_never().is_none());
    assert!(origin.accept().now_or_never().is_none());
    cancelled(tasks.pop().unwrap()).await;
    let mut admitted = tokio::select! {
        socket = head(&origin) => socket,
        _ = &mut ninth => panic!("queued ninth returned before its real HEAD response"),
    };
    assert_eq!(state.health.budget.in_use(), MAX_PROBES);
    tokio::time::sleep(Duration::from_millis(2)).await;
    admitted
        .write_all(b"HTTP/1.1 204 No Content\r\n\r\n")
        .await
        .unwrap();
    let response = tokio::time::timeout(WAIT, ninth).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let bytes = to_bytes(response.into_body(), 4096).await.unwrap();
    assert!(
        serde_json::from_slice::<Value>(&bytes).unwrap()["delay"]
            .as_u64()
            .unwrap()
            > 0
    );
    sockets.push(admitted);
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
    let mut individual = Box::pin(proxy_delay(
        State(state.clone()),
        Path("DIRECT".into()),
        request(&origin, 5000),
    ));
    assert!(individual.as_mut().now_or_never().is_none());
    assert!(origin.accept().now_or_never().is_none());
    drop(individual);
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
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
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
        assert!(
            store.nodes.is_empty(),
            "local queue expiry is not a node failure"
        );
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
        let mut waiting = Vec::new();
        for _ in 0..16 {
            let mut pending =
                Box::pin(crate::router::router(state.clone()).oneshot(routed_request(
                    &origin,
                    5000,
                    "/proxies/DIRECT/delay",
                )));
            assert!(pending.as_mut().now_or_never().is_none());
            waiting.push(pending);
        }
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
        drop(waiting);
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
async fn routed_ninth_probe_queues_and_cancellation_returns_its_small_reservation() {
    tokio::time::timeout(Duration::from_secs(5), async {
        let state = api(&[]);
        let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let (mut tasks, sockets) = routed_held_probes(&state, &origin).await;
        let mut ninth = Box::pin(crate::router::router(state.clone()).oneshot(routed_request(
            &origin,
            5000,
            "/proxies/DIRECT/delay",
        )));
        assert!(ninth.as_mut().now_or_never().is_none());
        assert_eq!(
            state.output_budget.available_permits(),
            crate::OUTPUT_BUDGET - 9 * PROXY_DELAY_RESPONSE_LIMIT
        );
        assert!(
            origin.accept().now_or_never().is_none(),
            "queued ninth probe must not contact origin before admission"
        );
        drop(ninth);
        assert_eq!(
            state.output_budget.available_permits(),
            crate::OUTPUT_BUDGET - 8 * PROXY_DELAY_RESPONSE_LIMIT
        );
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

fn occupied_network(state: &ApiState) -> Vec<mihomo_budget::Permit> {
    (0..MAX_PROBES)
        .map(|_| state.health.budget.clone().try_acquire_owned().unwrap())
        .collect()
}

fn history(state: &ApiState, name: &str) -> Value {
    let mut value = json!({});
    state.health.overlay_proxy(name, &mut value);
    value
}

#[tokio::test]
async fn sixteen_api_waiters_are_bounded_and_cancelling_one_restores_one_pending_slot() {
    let state = api(&[]);
    let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let occupied = occupied_network(&state);
    let mut waiting = Vec::new();
    for _ in 0..16 {
        let mut probe = Box::pin(proxy_delay(
            State(state.clone()),
            Path("DIRECT".into()),
            request(&origin, 5000),
        ));
        assert!(probe.as_mut().now_or_never().is_none());
        waiting.push(probe);
    }
    let response = proxy_delay(
        State(state.clone()),
        Path("DIRECT".into()),
        request(&origin, 5000),
    )
    .await;
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(
        to_bytes(response.into_body(), 4096).await.unwrap().as_ref(),
        b"{\"message\":\"Health check capacity exhausted\"}"
    );
    assert!(origin.accept().now_or_never().is_none());
    assert!(state.health.histories.lock().unwrap().nodes.is_empty());
    drop(waiting.pop());
    let mut replacement = Box::pin(proxy_delay(
        State(state.clone()),
        Path("DIRECT".into()),
        request(&origin, 5000),
    ));
    assert!(replacement.as_mut().now_or_never().is_none());
    assert_eq!(
        proxy_delay(
            State(state.clone()),
            Path("DIRECT".into()),
            request(&origin, 5000)
        )
        .await
        .status(),
        StatusCode::SERVICE_UNAVAILABLE
    );
    drop(replacement);
    drop(waiting);
    // The full sixteen-slot queue must be reusable after cancellation.
    let mut reused = Vec::new();
    for _ in 0..16 {
        let mut probe = Box::pin(proxy_delay(
            State(state.clone()),
            Path("DIRECT".into()),
            request(&origin, 5000),
        ));
        assert!(probe.as_mut().now_or_never().is_none());
        reused.push(probe);
    }
    drop(reused);
    drop(occupied);
    assert_eq!(state.health.budget.available_permits(), MAX_PROBES);
    assert!(origin.accept().now_or_never().is_none());
    assert!(state.health.histories.lock().unwrap().nodes.is_empty());
    state.snapshot.shutdown_resolver().await;
}

#[tokio::test]
async fn two_group_fanouts_share_the_same_sixteen_waiting_slots_with_individual_requests() {
    let state = api(&[
        ("first", &["a", "b", "c", "d", "e", "f", "g", "h"]),
        ("second", &["i", "j", "k", "l", "m", "n", "o", "p"]),
    ]);
    let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let occupied = occupied_network(&state);
    let mut first = Box::pin(group_delay(
        State(state.clone()),
        Path("first".into()),
        request(&origin, 5000),
    ));
    let mut second = Box::pin(group_delay(
        State(state.clone()),
        Path("second".into()),
        request(&origin, 5000),
    ));
    assert!(first.as_mut().now_or_never().is_none());
    assert!(second.as_mut().now_or_never().is_none());
    assert_eq!(state.health.groups.available_permits(), 0);
    assert_eq!(
        proxy_delay(
            State(state.clone()),
            Path("DIRECT".into()),
            request(&origin, 5000)
        )
        .await
        .status(),
        StatusCode::SERVICE_UNAVAILABLE
    );
    drop(first);
    let mut individuals = Vec::new();
    for _ in 0..8 {
        let mut probe = Box::pin(proxy_delay(
            State(state.clone()),
            Path("DIRECT".into()),
            request(&origin, 5000),
        ));
        assert!(probe.as_mut().now_or_never().is_none());
        individuals.push(probe);
    }
    assert_eq!(
        proxy_delay(
            State(state.clone()),
            Path("DIRECT".into()),
            request(&origin, 5000)
        )
        .await
        .status(),
        StatusCode::SERVICE_UNAVAILABLE
    );
    drop(individuals);
    drop(second);
    drop(occupied);
    assert!(origin.accept().now_or_never().is_none());
    assert!(state.health.histories.lock().unwrap().nodes.is_empty());
    assert_eq!(state.health.groups.available_permits(), 2);
    assert_eq!(state.health.budget.available_permits(), MAX_PROBES);
    state.snapshot.shutdown_resolver().await;
}

#[tokio::test]
async fn queued_single_requests_keep_fifo_order_when_a_new_fast_path_arrives() {
    let state = api(&[("names", &["first", "second", "third"])]);
    let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mut occupied = occupied_network(&state);
    let mut first = Box::pin(proxy_delay(
        State(state.clone()),
        Path("first".into()),
        request(&origin, 5000),
    ));
    let mut second = Box::pin(proxy_delay(
        State(state.clone()),
        Path("second".into()),
        request(&origin, 5000),
    ));
    assert!(first.as_mut().now_or_never().is_none());
    assert!(second.as_mut().now_or_never().is_none());
    drop(occupied.pop());
    let mut socket = tokio::select! {
        socket = head(&origin) => socket,
        _ = &mut first => panic!("first waiter completed before its actual HEAD"),
    };
    tokio::time::sleep(Duration::from_millis(2)).await;
    socket
        .write_all(b"HTTP/1.1 204 No Content\r\n\r\n")
        .await
        .unwrap();
    assert_eq!(first.await.status(), StatusCode::OK);
    // Second already owns the FIFO position even before being polled again.
    let mut third = Box::pin(proxy_delay(
        State(state.clone()),
        Path("third".into()),
        request(&origin, 5000),
    ));
    assert!(third.as_mut().now_or_never().is_none());
    assert!(origin.accept().now_or_never().is_none());
    let mut next = tokio::select! {
        socket = head(&origin) => socket,
        _ = &mut second => panic!("second waiter completed without its HEAD"),
    };
    tokio::time::sleep(Duration::from_millis(2)).await;
    next.write_all(b"HTTP/1.1 204 No Content\r\n\r\n")
        .await
        .unwrap();
    assert_eq!(second.await.status(), StatusCode::OK);
    assert_eq!(
        history(&state, "first")["history"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    assert_eq!(
        history(&state, "second")["history"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    assert!(history(&state, "third")["history"]
        .as_array()
        .unwrap()
        .is_empty());
    drop(third);
    closed(vec![socket, next]).await;
    drop(occupied);
    assert_eq!(state.health.budget.available_permits(), MAX_PROBES);
    state.snapshot.shutdown_resolver().await;
}

#[tokio::test]
async fn single_admission_expiry_is_exact_and_does_not_change_existing_history() {
    for (network_ms, waiting_ms) in [(100, 10_000), (25_000, 5_000), (30_000, 0), (32_767, 0)] {
        let state = api(&[]);
        let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
        state
            .health
            .record("DIRECT", "http://synthetic.invalid/prior", Some(7), true);
        let before = history(&state, "DIRECT");
        let occupied = occupied_network(&state);
        tokio::time::pause();
        let admission_deadline = Instant::now() + Duration::from_millis(waiting_ms);
        let mut queued = Box::pin(proxy_delay(
            State(state.clone()),
            Path("DIRECT".into()),
            request(&origin, network_ms),
        ));
        let response = if waiting_ms == 0 {
            queued
                .as_mut()
                .now_or_never()
                .expect("zero admission allowance must not wait")
        } else {
            assert!(queued.as_mut().now_or_never().is_none());
            tokio::time::advance(Duration::from_millis(waiting_ms - 1)).await;
            assert!(queued.as_mut().now_or_never().is_none());
            tokio::time::advance(Duration::from_millis(1)).await;
            // The business cutoff remains unchanged. Fence the same deadline
            // so Tokio's millisecond timer wheel has processed its due tick.
            tokio::time::sleep_until(admission_deadline).await;
            let observed = Instant::now();
            assert!(observed >= admission_deadline);
            assert!(observed - admission_deadline <= Duration::from_millis(1));
            queued
                .as_mut()
                .now_or_never()
                .expect("admission expired at its original absolute deadline")
        };
        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(history(&state, "DIRECT"), before);
        assert!(origin.accept().now_or_never().is_none());
        drop(queued);
        drop(occupied);
        tokio::time::resume();
        assert_eq!(state.health.budget.available_permits(), MAX_PROBES);
        state.snapshot.shutdown_resolver().await;
    }
}

#[tokio::test]
async fn closing_shared_network_budget_wakes_queued_single_without_history_or_dial() {
    let state = api(&[("chosen", &["one"])]);
    let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
    state
        .health
        .record("DIRECT", "http://synthetic.invalid/prior", Some(7), true);
    let before = history(&state, "DIRECT");
    let occupied = occupied_network(&state);
    let mut queued = Box::pin(proxy_delay(
        State(state.clone()),
        Path("DIRECT".into()),
        request(&origin, 5000),
    ));
    assert!(queued.as_mut().now_or_never().is_none());
    let mut queued_group = Box::pin(group_delay(
        State(state.clone()),
        Path("chosen".into()),
        request(&origin, 5000),
    ));
    assert!(queued_group.as_mut().now_or_never().is_none());
    state.health.budget.close();
    assert_eq!(
        tokio::time::timeout(WAIT, &mut queued)
            .await
            .unwrap()
            .status(),
        StatusCode::SERVICE_UNAVAILABLE
    );
    assert_eq!(
        tokio::time::timeout(WAIT, &mut queued_group)
            .await
            .unwrap()
            .status(),
        StatusCode::SERVICE_UNAVAILABLE
    );
    assert_eq!(history(&state, "DIRECT"), before);
    assert!(history(&state, "one")["history"]
        .as_array()
        .unwrap()
        .is_empty());
    assert!(origin.accept().now_or_never().is_none());
    drop(queued);
    drop(queued_group);
    drop(occupied);
    assert_eq!(state.health.budget.in_use(), 0);
    assert_eq!(state.health.groups.available_permits(), 2);
    state.snapshot.shutdown_resolver().await;
}

async fn single_network_clock_after_queue(success: bool) {
    let state = api(&[]);
    let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mut occupied = occupied_network(&state);
    tokio::time::pause();
    let mut queued = Box::pin(proxy_delay(
        State(state.clone()),
        Path("DIRECT".into()),
        request(&origin, 5000),
    ));
    assert!(queued.as_mut().now_or_never().is_none());
    tokio::time::advance(Duration::from_secs(9)).await;
    assert!(queued.as_mut().now_or_never().is_none());
    assert!(state.health.histories.lock().unwrap().nodes.is_empty());
    drop(occupied.pop());
    let admitted_at = Instant::now();
    assert!(queued.as_mut().now_or_never().is_none());
    tokio::time::resume();
    let mut socket = tokio::select! {
        socket = head(&origin) => socket,
        _ = &mut queued => panic!("queue wait consumed the network timeout"),
    };
    tokio::time::pause();
    tokio::time::advance(Duration::from_millis(500)).await;
    assert!(queued.as_mut().now_or_never().is_none());
    if success {
        tokio::time::resume();
        socket
            .write_all(b"HTTP/1.1 204 No Content\r\n\r\n")
            .await
            .unwrap();
        let response = tokio::time::timeout(WAIT, &mut queued).await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let bytes = to_bytes(response.into_body(), 4096).await.unwrap();
        let delay = serde_json::from_slice::<Value>(&bytes).unwrap()["delay"]
            .as_u64()
            .unwrap();
        assert!(
            (500..5000).contains(&delay),
            "delay must include network work and exclude nine-second queue wait: {delay}"
        );
    } else {
        let elapsed = admitted_at.elapsed();
        assert!(elapsed < Duration::from_millis(4999));
        tokio::time::advance(Duration::from_millis(4999) - elapsed).await;
        assert!(queued.as_mut().now_or_never().is_none());
        tokio::time::advance(Duration::from_millis(1)).await;
        let network_deadline = admitted_at + Duration::from_millis(5000);
        tokio::time::sleep_until(network_deadline).await;
        let observed = Instant::now();
        assert!(observed >= network_deadline);
        assert!(observed - network_deadline <= Duration::from_millis(1));
        let response = queued
            .as_mut()
            .now_or_never()
            .expect("admitted network deadline must not renew");
        assert_eq!(response.status(), StatusCode::GATEWAY_TIMEOUT);
        tokio::time::resume();
    }
    let view = history(&state, "DIRECT");
    assert_eq!(view["history"].as_array().unwrap().len(), 1);
    assert_eq!(view["alive"], success);
    if !success {
        assert_eq!(view["history"][0]["delay"], 0);
    }
    drop(queued);
    closed(vec![socket]).await;
    drop(occupied);
    assert_eq!(state.health.budget.available_permits(), MAX_PROBES);
    state.snapshot.shutdown_resolver().await;
}

#[tokio::test]
async fn successful_single_probe_reports_only_network_delay_after_nine_seconds_queued() {
    single_network_clock_after_queue(true).await;
}

#[tokio::test]
async fn single_probe_gets_its_full_network_timeout_after_nine_seconds_queued() {
    single_network_clock_after_queue(false).await;
}

#[tokio::test]
async fn group_actual_network_timeout_is_504_but_unadmitted_members_keep_history_untouched() {
    let state = api(&[("chosen", &["a", "b"])]);
    let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mut occupied = occupied_network(&state);
    drop(occupied.pop());
    let mut probe = Box::pin(group_delay(
        State(state.clone()),
        Path("chosen".into()),
        request(&origin, 100),
    ));
    let socket = tokio::select! {
        socket = head(&origin) => socket,
        _ = &mut probe => panic!("group completed without an actual admitted HEAD"),
    };
    tokio::time::pause();
    tokio::time::advance(Duration::from_millis(101)).await;
    let response = probe
        .as_mut()
        .now_or_never()
        .expect("group retains one absolute deadline");
    assert_eq!(response.status(), StatusCode::GATEWAY_TIMEOUT);
    assert_eq!(history(&state, "a")["alive"], false);
    assert_eq!(history(&state, "a")["history"].as_array().unwrap().len(), 1);
    assert_eq!(history(&state, "a")["history"][0]["delay"], 0);
    assert!(history(&state, "b")["history"]
        .as_array()
        .unwrap()
        .is_empty());
    assert!(origin.accept().now_or_never().is_none());
    drop(probe);
    tokio::time::resume();
    closed(vec![socket]).await;
    drop(occupied);
    assert_eq!(state.health.groups.available_permits(), 2);
    assert_eq!(state.health.budget.available_permits(), MAX_PROBES);
    state.snapshot.shutdown_resolver().await;
}

#[tokio::test]
async fn all_four_group_kinds_use_query_url_except_urltest_uses_its_configured_url() {
    let configured = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let queried = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let configured_url = format!("http://{}/lifecycle", configured.local_addr().unwrap());
    let groups: Vec<_> = ["select", "url-test", "fallback", "load-balance"]
        .into_iter()
        .map(|kind| {
            let mut group = json!({"name": kind, "type": kind, "proxies": ["one"]});
            if kind != "select" {
                group["url"] = json!(configured_url);
                group["interval"] = json!(3600);
            }
            group
        })
        .collect();
    let config = parse_config_str(
        &json!({"proxies": [{"name": "one", "type": "direct"}],
        "proxy-groups": groups, "rules": ["MATCH,REJECT"], "profile": {"store-selected": false}})
        .to_string(),
    )
    .unwrap();
    let state = api_config(config);
    for kind in ["select", "url-test", "fallback", "load-balance"] {
        let mut probe = Box::pin(group_delay(
            State(state.clone()),
            Path(kind.into()),
            request(&queried, 5000),
        ));
        let (selected, unused) = if kind == "url-test" {
            (&configured, &queried)
        } else {
            (&queried, &configured)
        };
        let mut socket = tokio::select! {
            socket = head(selected) => socket,
            response = &mut probe => panic!("{kind} group returned {} before its HEAD", response.status()),
        };
        assert!(unused.accept().now_or_never().is_none());
        socket
            .write_all(b"HTTP/1.1 204 No Content\r\n\r\n")
            .await
            .unwrap();
        let response = tokio::time::timeout(WAIT, &mut probe).await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let values: BTreeMap<String, u16> =
            serde_json::from_slice(&to_bytes(response.into_body(), 4096).await.unwrap()).unwrap();
        assert_eq!(
            values.keys().map(String::as_str).collect::<Vec<_>>(),
            ["one"]
        );
        drop(probe);
        closed(vec![socket]).await;
    }
    let invalid = axum::http::Request::builder()
        .uri("/delay?url=not-http&timeout=100")
        .body(Body::empty())
        .unwrap();
    assert_eq!(
        group_delay(State(state.clone()), Path("url-test".into()), invalid)
            .await
            .status(),
        StatusCode::BAD_REQUEST
    );
    for name in ["one", "missing"] {
        assert_eq!(
            group_delay(
                State(state.clone()),
                Path(name.into()),
                request(&queried, 100)
            )
            .await
            .status(),
            StatusCode::NOT_FOUND
        );
    }
    assert!(configured.accept().now_or_never().is_none());
    assert!(queried.accept().now_or_never().is_none());
    state.snapshot.shutdown_resolver().await;
}

#[tokio::test]
async fn nonpositive_requested_timeout_keeps_its_explicit_504_contract_when_network_is_full() {
    let state = api(&[("chosen", &["one"])]);
    let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let occupied = occupied_network(&state);
    for timeout in ["0", "-1"] {
        let make_request = || {
            axum::http::Request::builder()
                .uri(format!(
                    "/delay?url=http://{}/lifecycle&timeout={timeout}",
                    origin.local_addr().unwrap()
                ))
                .body(Body::empty())
                .unwrap()
        };
        assert_eq!(
            proxy_delay(State(state.clone()), Path("DIRECT".into()), make_request())
                .await
                .status(),
            StatusCode::GATEWAY_TIMEOUT
        );
        assert_eq!(
            group_delay(State(state.clone()), Path("chosen".into()), make_request())
                .await
                .status(),
            StatusCode::GATEWAY_TIMEOUT
        );
    }
    assert_eq!(
        history(&state, "DIRECT")["history"]
            .as_array()
            .unwrap()
            .len(),
        2
    );
    assert_eq!(history(&state, "DIRECT")["alive"], false);
    assert!(history(&state, "one")["history"]
        .as_array()
        .unwrap()
        .is_empty());
    assert!(origin.accept().now_or_never().is_none());
    drop(occupied);
    state.snapshot.shutdown_resolver().await;
}

#[tokio::test]
async fn single_admission_rejects_a_permit_granted_at_the_nominal_deadline_without_timer_fence() {
    let state = api(&[]);
    let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
    state
        .health
        .record("DIRECT", "http://synthetic.invalid/prior", Some(7), true);
    let before = history(&state, "DIRECT");
    let mut occupied = occupied_network(&state);
    tokio::time::pause();
    let deadline = Instant::now() + Duration::from_secs(10);
    let mut queued = Box::pin(proxy_delay(
        State(state.clone()),
        Path("DIRECT".into()),
        request(&origin, 5000),
    ));
    assert!(queued.as_mut().now_or_never().is_none());
    tokio::time::advance(Duration::from_millis(9999)).await;
    assert!(queued.as_mut().now_or_never().is_none());
    tokio::time::advance(Duration::from_millis(1)).await;
    assert_eq!(Instant::now(), deadline);
    // Wake the actual FIFO acquisition with a real permit at the exact cutoff.
    // The explicit admission guard must reject it even if Sleep is not ready.
    drop(occupied.pop());
    let response = queued
        .as_mut()
        .now_or_never()
        .expect("a ready permit at the nominal cutoff must be rejected immediately");
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(Instant::now(), deadline);
    assert!(origin.accept().now_or_never().is_none());
    assert_eq!(history(&state, "DIRECT"), before);
    assert_eq!(state.health.budget.in_use(), MAX_PROBES - 1);
    assert_eq!(state.health.budget.available_permits(), 1);
    drop(queued);
    drop(occupied);
    tokio::time::resume();
    assert_eq!(state.health.budget.available_permits(), MAX_PROBES);
    state.snapshot.shutdown_resolver().await;
}
