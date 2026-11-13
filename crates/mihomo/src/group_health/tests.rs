use std::time::Duration;

use mihomo_common::{Destination, FlowMetadata, Network};
use mihomo_config::parse_config_str;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
    time::timeout,
};

use super::*;

fn snapshot(groups: &str) -> Arc<RuntimeSnapshot> {
    let config =
        parse_config_str(&format!("proxy-groups:\n{groups}\nrules: ['MATCH,auto']")).unwrap();
    let snapshot = Arc::new(RuntimeSnapshot::from_config(&config).unwrap());
    snapshot.initialize_resolver().unwrap();
    snapshot
}

#[tokio::test]
async fn prepared_checks_do_not_connect_and_serving_publishes_real_health() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let snapshot = snapshot(&format!(
        "  - {{name: auto, type: url-test, proxies: [REJECT, DIRECT], url: 'http://{address}/health', interval: 300}}"
    ));
    let prepared = Prepared::new(snapshot.clone()).unwrap();
    assert!(timeout(Duration::from_millis(20), listener.accept())
        .await
        .is_err());
    let flow = FlowMetadata::new(Network::Tcp, Destination::Ip(address.ip()), address.port());
    let before = snapshot.tcp_route(&flow).await.unwrap();
    let (stop, stopped) = watch::channel(false);
    let service = tokio::spawn(prepared.serve(stopped));
    let (mut socket, _) = timeout(Duration::from_secs(2), listener.accept())
        .await
        .unwrap()
        .unwrap();
    let mut request = [0; 1024];
    let mut used = 0;
    timeout(Duration::from_secs(2), async {
        while !request[..used].windows(4).any(|part| part == b"\r\n\r\n") {
            let count = socket.read(&mut request[used..]).await.unwrap();
            assert_ne!(count, 0);
            used += count;
        }
    })
    .await
    .unwrap();
    assert!(request[..used].starts_with(b"HEAD /health HTTP/1.1\r\n"));
    socket
        .write_all(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n")
        .await
        .unwrap();
    timeout(Duration::from_secs(2), async {
        while snapshot.proxy_info("auto").unwrap().now != Some("DIRECT") {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    assert_ne!(snapshot.tcp_route(&flow).await.unwrap(), before);
    stop.send(true).unwrap();
    timeout(Duration::from_secs(2), service)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    snapshot.shutdown_resolver().await;
}

#[tokio::test]
async fn scheduler_bounds_inflight_probes_and_shutdown_closes_them() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let groups = (0..12)
        .map(|index| {
            let name = if index == 0 { "auto".to_string() } else { format!("auto{index}") };
            format!("  - {{name: {name}, type: url-test, proxies: [DIRECT], url: 'http://{address}/{index}', interval: 300}}")
        })
        .collect::<Vec<_>>()
        .join("\n");
    let snapshot = snapshot(&groups);
    let prepared = Prepared::new(snapshot.clone()).unwrap();
    let (stop, stopped) = watch::channel(false);
    let service = tokio::spawn(prepared.serve(stopped));
    let mut sockets = Vec::new();
    for _ in 0..MAX_PROBES {
        let (socket, _) = timeout(Duration::from_secs(2), listener.accept())
            .await
            .unwrap()
            .unwrap();
        sockets.push(socket);
    }
    assert!(timeout(Duration::from_millis(20), listener.accept())
        .await
        .is_err());
    stop.send(true).unwrap();
    timeout(Duration::from_secs(2), service)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    for mut socket in sockets {
        timeout(Duration::from_secs(2), async {
            let mut bytes = [0; 1024];
            loop {
                match socket.read(&mut bytes).await {
                    Ok(0) => break,
                    Ok(_) => {}
                    Err(error)
                        if matches!(
                            error.kind(),
                            io::ErrorKind::ConnectionReset | io::ErrorKind::ConnectionAborted
                        ) =>
                    {
                        break
                    }
                    Err(error) => panic!("unexpected probe shutdown error: {error}"),
                }
            }
        })
        .await
        .unwrap();
    }
    snapshot.shutdown_resolver().await;
}

async fn reply(socket: &mut tokio::net::TcpStream) {
    let mut request = [0; 1024];
    let mut used = 0;
    timeout(Duration::from_secs(2), async {
        while !request[..used].windows(4).any(|part| part == b"\r\n\r\n") {
            let count = socket.read(&mut request[used..]).await.unwrap();
            assert_ne!(count, 0);
            used += count;
        }
        socket
            .write_all(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n")
            .await
            .unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn identical_probes_are_shared_across_groups() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let groups = (0..12).map(|index| {
        let name = if index == 0 { "auto".to_string() } else { format!("auto{index}") };
        format!("  - {{name: {name}, type: url-test, proxies: [DIRECT], url: 'http://{address}/health', interval: 300}}")
    }).collect::<Vec<_>>().join("\n");
    let snapshot = snapshot(&groups);
    let prepared = Prepared::new(snapshot.clone()).unwrap();
    assert_eq!(prepared.specs.len(), 1);
    let (stop, stopped) = watch::channel(false);
    let service = tokio::spawn(prepared.serve(stopped));
    let (mut socket, _) = timeout(Duration::from_secs(2), listener.accept())
        .await
        .unwrap()
        .unwrap();
    assert!(timeout(Duration::from_millis(20), listener.accept())
        .await
        .is_err());
    reply(&mut socket).await;
    timeout(Duration::from_secs(2), async {
        while snapshot
            .automatic_group_plans()
            .iter()
            .any(|plan| snapshot.group_last_probe_age(&plan.name).is_none())
        {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    assert!(timeout(Duration::from_millis(20), listener.accept())
        .await
        .is_err());
    stop.send(true).unwrap();
    service.await.unwrap().unwrap();
    snapshot.shutdown_resolver().await;
}

#[tokio::test]
async fn different_probe_timeouts_and_urls_do_not_share_results() {
    let snapshot = snapshot("  - {name: auto, type: url-test, proxies: [DIRECT], url: 'http://127.0.0.1/first', timeout: 1000}\n  - {name: other, type: fallback, proxies: [DIRECT], url: 'http://127.0.0.1/first', timeout: 2000}\n  - {name: third, type: fallback, proxies: [DIRECT], url: 'http://127.0.0.1/second', timeout: 1000}");
    let prepared = Prepared::new(snapshot.clone()).unwrap();
    assert_eq!(prepared.specs.len(), 3);
    snapshot.shutdown_resolver().await;
}

#[tokio::test]
async fn failure_requests_merge_into_one_nonoverlapping_fresh_round() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let snapshot = snapshot(&format!("  - {{name: auto, type: url-test, proxies: [DIRECT], url: 'http://{address}/', interval: 300}}"));
    let flow = FlowMetadata::new(Network::Tcp, Destination::Ip(address.ip()), address.port());
    let route = snapshot.tcp_route(&flow).await.unwrap();
    let (stop, stopped) = watch::channel(false);
    let service = tokio::spawn(Prepared::new(snapshot.clone()).unwrap().serve(stopped));
    let (mut first, _) = timeout(Duration::from_secs(2), listener.accept())
        .await
        .unwrap()
        .unwrap();
    for _ in 0..8 {
        snapshot.report_outbound_failure(route, io::ErrorKind::ConnectionRefused);
    }
    assert!(timeout(Duration::from_millis(30), listener.accept())
        .await
        .is_err());
    reply(&mut first).await;
    // A recently completed result must not suppress the requested recovery check.
    let (mut second, _) = timeout(Duration::from_secs(2), listener.accept())
        .await
        .unwrap()
        .unwrap();
    reply(&mut second).await;
    assert!(timeout(Duration::from_millis(30), listener.accept())
        .await
        .is_err());
    stop.send(true).unwrap();
    service.await.unwrap().unwrap();
    snapshot.shutdown_resolver().await;
}

#[tokio::test]
async fn runtime_probe_budget_is_honored() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let groups = (0..4).map(|index| {
        let name = if index == 0 { "auto".to_string() } else { format!("auto{index}") };
        format!("  - {{name: {name}, type: url-test, proxies: [DIRECT], url: 'http://{address}/{index}'}}")
    }).collect::<Vec<_>>().join("\n");
    let mut config =
        parse_config_str(&format!("proxy-groups:\n{groups}\nrules: ['MATCH,auto']")).unwrap();
    config.runtime.health_check_concurrency = 2;
    let snapshot = Arc::new(RuntimeSnapshot::from_config(&config).unwrap());
    snapshot.initialize_resolver().unwrap();
    let (stop, stopped) = watch::channel(false);
    let service = tokio::spawn(Prepared::new(snapshot.clone()).unwrap().serve(stopped));
    let mut sockets = Vec::new();
    for _ in 0..2 {
        sockets.push(
            timeout(Duration::from_secs(2), listener.accept())
                .await
                .unwrap()
                .unwrap()
                .0,
        );
    }
    assert!(timeout(Duration::from_millis(30), listener.accept())
        .await
        .is_err());
    reply(&mut sockets[0]).await;
    sockets.push(
        timeout(Duration::from_secs(2), listener.accept())
            .await
            .unwrap()
            .unwrap()
            .0,
    );
    assert!(timeout(Duration::from_millis(30), listener.accept())
        .await
        .is_err());
    stop.send(true).unwrap();
    timeout(Duration::from_secs(2), service)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    snapshot.shutdown_resolver().await;
}

#[tokio::test]
async fn health_probe_failures_do_not_request_recursive_probes() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let snapshot = snapshot(&format!("  - {{name: auto, type: url-test, proxies: [DIRECT], url: 'http://{address}/', interval: 300}}"));
    let (stop, stopped) = watch::channel(false);
    let service = tokio::spawn(Prepared::new(snapshot.clone()).unwrap().serve(stopped));
    let (socket, _) = timeout(Duration::from_secs(2), listener.accept())
        .await
        .unwrap()
        .unwrap();
    drop(socket);
    timeout(Duration::from_secs(2), async {
        while snapshot.group_last_probe_age("auto").is_none() {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    assert!(timeout(Duration::from_millis(30), listener.accept())
        .await
        .is_err());
    stop.send(true).unwrap();
    service.await.unwrap().unwrap();
    snapshot.shutdown_resolver().await;
}

#[tokio::test]
async fn one_second_group_intervals_perform_new_probes_each_round() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let snapshot = snapshot(&format!(
        "  - {{name: auto, type: url-test, proxies: [DIRECT], url: 'http://{address}/', interval: 1}}\n  - {{name: other, type: fallback, proxies: [DIRECT], url: 'http://{address}/', interval: 1}}"
    ));
    let (stop, stopped) = watch::channel(false);
    let service = tokio::spawn(Prepared::new(snapshot.clone()).unwrap().serve(stopped));
    for _ in 0..3 {
        // Both groups share one network probe each round; the five-second
        // cross-group cache must not replace the next one-second measurement.
        let (mut socket, _) = timeout(Duration::from_secs(2), listener.accept())
            .await
            .unwrap()
            .unwrap();
        reply(&mut socket).await;
        assert!(timeout(Duration::from_millis(30), listener.accept())
            .await
            .is_err());
    }
    stop.send(true).unwrap();
    service.await.unwrap().unwrap();
    snapshot.shutdown_resolver().await;
}

#[tokio::test(start_paused = true)]
async fn shared_budget_wait_does_not_publish_false_failure_or_consume_probe_deadline() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let snapshot = snapshot(&format!("  - {{name: auto, type: url-test, proxies: [DIRECT], url: 'http://{address}/', timeout: 5000}}"));
    let budget = snapshot.health_probe_budget();
    let capacity = snapshot.health_probe_concurrency();
    let mut held = Vec::new();
    for _ in 0..capacity {
        held.push(budget.clone().acquire_owned().await.unwrap());
    }
    let (stop, stopped) = watch::channel(false);
    let service = tokio::spawn(Prepared::new(snapshot.clone()).unwrap().serve(stopped));
    tokio::task::yield_now().await;
    tokio::time::advance(Duration::from_secs(11)).await;
    tokio::task::yield_now().await;
    assert!(snapshot.group_last_probe_age("auto").is_none());
    let flow = FlowMetadata::new(Network::Tcp, Destination::Ip(address.ip()), address.port());
    assert!(snapshot.tcp_route(&flow).await.is_ok());
    assert!(timeout(Duration::from_millis(1), listener.accept())
        .await
        .is_err());
    // The contention assertions use virtual time; real loopback readiness
    // must not race Tokio's automatic advancement to the accept deadline.
    tokio::time::resume();
    drop(held);
    let (mut socket, _) = timeout(Duration::from_secs(2), listener.accept())
        .await
        .unwrap()
        .unwrap();
    reply(&mut socket).await;
    timeout(Duration::from_secs(2), async {
        while snapshot.group_last_probe_age("auto").is_none() {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    assert!(snapshot.tcp_route(&flow).await.is_ok());
    assert_eq!(budget.available_permits(), capacity);
    stop.send(true).unwrap();
    service.await.unwrap().unwrap();
    snapshot.shutdown_resolver().await;
}

#[tokio::test(start_paused = true)]
async fn shutdown_cancels_shared_budget_waiter_without_acquiring_capacity() {
    let snapshot =
        snapshot("  - {name: auto, type: url-test, proxies: [DIRECT], url: 'http://127.0.0.1:1/'}");
    let budget = snapshot.health_probe_budget();
    let capacity = snapshot.health_probe_concurrency();
    let mut held = Vec::new();
    for _ in 0..capacity {
        held.push(budget.clone().acquire_owned().await.unwrap());
    }
    let (stop, stopped) = watch::channel(false);
    let service = tokio::spawn(Prepared::new(snapshot.clone()).unwrap().serve(stopped));
    tokio::task::yield_now().await;
    tokio::time::advance(Duration::from_secs(11)).await;
    tokio::task::yield_now().await;
    assert!(snapshot.group_last_probe_age("auto").is_none());
    stop.send(true).unwrap();
    timeout(Duration::from_secs(2), service)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    drop(held);
    assert_eq!(budget.available_permits(), capacity);
    let mut all = Vec::new();
    for _ in 0..capacity {
        all.push(
            timeout(Duration::from_secs(1), budget.clone().acquire_owned())
                .await
                .unwrap()
                .unwrap(),
        );
    }
    snapshot.shutdown_resolver().await;
}

#[tokio::test]
async fn requested_group_rechecks_after_joining_a_probe_started_before_its_request() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let config = parse_config_str(&format!(
        "proxy-groups:\n  - {{name: auto, type: url-test, proxies: [DIRECT], url: 'http://{address}/', interval: 30}}\n  - {{name: other, type: fallback, proxies: [DIRECT, REJECT], url: 'http://{address}/', interval: 300}}\nrules: ['DOMAIN,rejected.test,REJECT', 'MATCH,auto']"
    )).unwrap();
    let snapshot = Arc::new(RuntimeSnapshot::from_config(&config).unwrap());
    snapshot.initialize_resolver().unwrap();
    let rejected = snapshot
        .tcp_route(&FlowMetadata::new(
            Network::Tcp,
            Destination::Domain("rejected.test".into()),
            1,
        ))
        .await
        .unwrap();
    let (stop, stopped) = watch::channel(false);
    let service = tokio::spawn(Prepared::new(snapshot.clone()).unwrap().serve(stopped));
    let (mut initial, _) = timeout(Duration::from_secs(2), listener.accept())
        .await
        .unwrap()
        .unwrap();
    reply(&mut initial).await;
    timeout(Duration::from_secs(2), async {
        while snapshot.group_last_probe_age("auto").is_none() {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();

    // Only auto is due: other finished its initial round and waits 300s.
    tokio::time::pause();
    tokio::time::advance(Duration::from_secs(31)).await;
    tokio::time::resume();
    let (old_probe, _) = timeout(Duration::from_secs(2), listener.accept())
        .await
        .unwrap()
        .unwrap();
    snapshot.record_group_probe("other", "DIRECT", None);
    snapshot.record_group_probe("other", "REJECT", None);
    assert!(snapshot.proxy_info("other").unwrap().now.is_none());
    let marked_dead = std::time::Instant::now();
    // REJECT belongs only to other, so this requests no auto round.
    snapshot.report_outbound_failure(rejected, io::ErrorKind::ConnectionRefused);
    timeout(Duration::from_secs(2), async {
        // other's REJECT measurement proves its requested round has started
        // and subscribed to the still-blocked shared DIRECT probe.
        while snapshot.group_last_probe_age("other").unwrap() >= marked_dead.elapsed() {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    drop(old_probe);

    // auto waits another 30s. This new HEAD must come from other's preserved
    // recovery request, rather than its joined pre-request failure/cache.
    let (mut fresh, _) = timeout(Duration::from_secs(2), listener.accept())
        .await
        .unwrap()
        .unwrap();
    reply(&mut fresh).await;
    timeout(Duration::from_secs(2), async {
        while snapshot.proxy_info("other").unwrap().now != Some("DIRECT") {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    stop.send(true).unwrap();
    service.await.unwrap().unwrap();
    snapshot.shutdown_resolver().await;
}

#[tokio::test]
async fn retirement_ack_stops_new_probes_but_drains_admitted_checks() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let config = parse_config_str(&format!("runtime: {{health-check-concurrency: 1}}\nproxy-groups:\n  - {{name: auto, type: url-test, proxies: [DIRECT], url: 'http://{address}/first'}}\n  - {{name: other, type: url-test, proxies: [DIRECT], url: 'http://{address}/second'}}\nrules: ['MATCH,auto']")).unwrap();
    let snapshot = Arc::new(RuntimeSnapshot::from_config(&config).unwrap());
    snapshot.initialize_resolver().unwrap();
    let budget = snapshot.health_probe_budget();
    let (retire, retiring) = watch::channel(false);
    let (_stop, stopping) = watch::channel(false);
    let (ack, retired) = tokio::sync::oneshot::channel();
    let service = tokio::spawn(
        Prepared::new(snapshot.clone())
            .unwrap()
            .serve_retiring(retiring, stopping, ack),
    );
    let (mut socket, _) = timeout(Duration::from_secs(2), listener.accept())
        .await
        .unwrap()
        .unwrap();
    retire.send(true).unwrap();
    timeout(Duration::from_secs(2), retired)
        .await
        .unwrap()
        .unwrap();
    assert!(!service.is_finished());
    assert_eq!(budget.in_use(), 1);
    assert!(timeout(Duration::from_millis(30), listener.accept())
        .await
        .is_err());
    reply(&mut socket).await;
    timeout(Duration::from_secs(2), service)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(budget.in_use(), 0);
    assert!(
        snapshot.group_last_probe_age("auto").is_some()
            || snapshot.group_last_probe_age("other").is_some()
    );
    assert!(timeout(Duration::from_millis(30), listener.accept())
        .await
        .is_err());
    snapshot.shutdown_resolver().await;
}

#[tokio::test]
async fn full_stop_cancels_checks_already_draining_after_retirement() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let snapshot = snapshot(&format!("  - {{name: auto, type: url-test, proxies: [DIRECT], url: 'http://{address}/', timeout: 5000}}"));
    let budget = snapshot.health_probe_budget();
    let (retire, retiring) = watch::channel(false);
    let (stop, stopping) = watch::channel(false);
    let (ack, retired) = tokio::sync::oneshot::channel();
    let service = tokio::spawn(
        Prepared::new(snapshot.clone())
            .unwrap()
            .serve_retiring(retiring, stopping, ack),
    );
    let (mut socket, _) = timeout(Duration::from_secs(2), listener.accept())
        .await
        .unwrap()
        .unwrap();
    retire.send(true).unwrap();
    timeout(Duration::from_secs(2), retired)
        .await
        .unwrap()
        .unwrap();
    assert!(!service.is_finished());
    stop.send(true).unwrap();
    timeout(Duration::from_secs(2), service)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(budget.in_use(), 0);
    timeout(Duration::from_secs(2), async {
        let mut bytes = [0; 1024];
        loop {
            match socket.read(&mut bytes).await {
                Ok(0) => break,
                Ok(_) => {}
                Err(error)
                    if matches!(
                        error.kind(),
                        io::ErrorKind::ConnectionReset | io::ErrorKind::ConnectionAborted
                    ) =>
                {
                    break
                }
                Err(error) => panic!("unexpected drain cancellation: {error}"),
            }
        }
    })
    .await
    .unwrap();
    snapshot.shutdown_resolver().await;
}

#[tokio::test]
async fn retirement_drops_budget_waiter_and_empty_scheduler_acknowledges() {
    let snapshot =
        snapshot("  - {name: auto, type: url-test, proxies: [DIRECT], url: 'http://127.0.0.1:1/'}");
    let budget = snapshot.health_probe_budget();
    let mut held = Vec::new();
    for _ in 0..budget.limit() {
        held.push(budget.clone().acquire_owned().await.unwrap());
    }
    let (retire, retiring) = watch::channel(false);
    let (_stop, stopping) = watch::channel(false);
    let (ack, retired) = tokio::sync::oneshot::channel();
    let service = tokio::spawn(
        Prepared::new(snapshot.clone())
            .unwrap()
            .serve_retiring(retiring, stopping, ack),
    );
    tokio::task::yield_now().await;
    retire.send(true).unwrap();
    timeout(Duration::from_secs(2), retired)
        .await
        .unwrap()
        .unwrap();
    timeout(Duration::from_secs(2), service)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    drop(held);
    assert_eq!(budget.available_permits(), budget.limit());
    assert!(snapshot.group_last_probe_age("auto").is_none());
    snapshot.shutdown_resolver().await;

    let empty = Arc::new(RuntimeSnapshot::from_config(&parse_config_str("{}").unwrap()).unwrap());
    let (_retire, retiring) = watch::channel(false);
    let (_stop, stopping) = watch::channel(false);
    let (ack, retired) = tokio::sync::oneshot::channel();
    let service = tokio::spawn(
        Prepared::new(empty)
            .unwrap()
            .serve_retiring(retiring, stopping, ack),
    );
    timeout(Duration::from_secs(2), retired)
        .await
        .unwrap()
        .unwrap();
    timeout(Duration::from_secs(2), service)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
}

#[tokio::test]
async fn retirement_keeps_the_original_inflight_probe_deadline() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let snapshot = snapshot(&format!("  - {{name: auto, type: url-test, proxies: [DIRECT], url: 'http://{address}/', timeout: 5000}}"));
    let budget = snapshot.health_probe_budget();
    let (retire, retiring) = watch::channel(false);
    let (_stop, stopping) = watch::channel(false);
    let (ack, retired) = tokio::sync::oneshot::channel();
    let service = tokio::spawn(
        Prepared::new(snapshot.clone())
            .unwrap()
            .serve_retiring(retiring, stopping, ack),
    );
    let (mut socket, _) = timeout(Duration::from_secs(2), listener.accept())
        .await
        .unwrap()
        .unwrap();
    let mut head = [0; 1024];
    let mut used = 0;
    timeout(Duration::from_secs(2), async {
        while !head[..used].ends_with(b"\r\n\r\n") {
            let read = socket.read(&mut head[used..]).await.unwrap();
            assert!(read > 0);
            used += read;
        }
    })
    .await
    .unwrap();
    // The HEAD proves that the original network deadline is already running.
    tokio::time::pause();
    tokio::time::advance(Duration::from_secs(4)).await;
    retire.send(true).unwrap();
    retired.await.unwrap();
    assert_eq!(budget.in_use(), 1);
    tokio::time::advance(Duration::from_secs(2)).await;
    timeout(Duration::from_millis(10), service)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(budget.in_use(), 0);
    assert!(snapshot.group_last_probe_age("auto").is_some());
    snapshot.shutdown_resolver().await;
}
