use std::io;
use std::time::Duration;

use mihomo_common::{Destination, FlowMetadata, Network};
use mihomo_config::parse_config_str;
use tokio::net::TcpListener;

use crate::RuntimeSnapshot;

fn snapshot(port: u16) -> RuntimeSnapshot {
    RuntimeSnapshot::from_config(
        &parse_config_str(&format!(
            "proxies: [{{name: local, type: socks5, server: 127.0.0.1, port: {port}}}]\n\
         proxy-groups: [{{name: auto, type: url-test, proxies: [local]}}]\n\
         rules: ['MATCH,auto']"
        ))
        .unwrap(),
    )
    .unwrap()
}

fn flow() -> FlowMetadata {
    FlowMetadata::new(
        Network::Tcp,
        Destination::Ip("192.0.2.1".parse().unwrap()),
        443,
    )
}

#[tokio::test]
async fn explicit_probe_failure_does_not_feed_back_but_ordinary_dial_failure_does() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let snapshot = snapshot(listener.local_addr().unwrap().port());
    // Hold the listener port, returning a broken SOCKS handshake for each dial.
    let server = tokio::spawn(async move {
        loop {
            let (socket, _) = listener.accept().await.unwrap();
            drop(socket);
        }
    });
    for _ in 0..6 {
        assert!(snapshot.connect_tcp_via("local", &flow()).await.is_err());
    }
    assert!(snapshot.take_group_probe_requests().is_empty());
    for _ in 0..5 {
        assert!(snapshot.connect_tcp(&flow()).await.is_err());
    }
    // Request bits retain their wakeup even when the waiter starts later.
    tokio::time::timeout(Duration::from_secs(1), snapshot.wait_group_probe_request())
        .await
        .unwrap();
    assert_eq!(snapshot.take_group_probe_requests(), ["auto"]);
    assert_eq!(snapshot.proxy_info("auto").unwrap().now, Some("local"));
    server.abort();
}

#[tokio::test]
async fn selected_leaf_deadlines_request_refresh() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let snapshot = snapshot(listener.local_addr().unwrap().port());
    let server = tokio::spawn(async move {
        let mut sockets = Vec::new();
        loop {
            sockets.push(listener.accept().await.unwrap().0);
        }
    });
    for _ in 0..5 {
        assert_eq!(
            snapshot
                .connect_tcp_with_deadline(
                    &flow(),
                    tokio::time::Instant::now() + Duration::from_millis(20)
                )
                .await
                .unwrap_err()
                .kind(),
            io::ErrorKind::TimedOut
        );
    }
    assert_eq!(snapshot.take_group_probe_requests(), ["auto"]);
    server.abort();
}

#[test]
fn configured_health_interval_drives_freshness_plan_and_control_view() {
    let config = parse_config_str(
        "runtime: {health-check-interval: 300, health-check-concurrency: 3}\n\
         proxy-groups: [{name: auto, type: url-test, interval: 86400, proxies: [DIRECT]}]",
    )
    .unwrap();
    let snapshot = RuntimeSnapshot::from_config(&config).unwrap();
    assert_eq!(snapshot.health_probe_concurrency(), 3);
    assert_eq!(
        snapshot.automatic_group_plans()[0].interval,
        Duration::from_secs(300)
    );
    let info = snapshot.proxy_info("auto").unwrap();
    assert_eq!(info.health_stale, Some(true));
    assert_eq!(info.last_probe_age, None);
    assert_eq!(snapshot.proxy_info("DIRECT").unwrap().health_stale, None);
    snapshot.record_group_probe("auto", "DIRECT", Some(Duration::from_millis(1)));
    let info = snapshot.proxy_info("auto").unwrap();
    assert_eq!(info.health_stale, Some(false));
    assert!(info.last_probe_age.unwrap() < Duration::from_secs(1));
}

#[tokio::test]
async fn policy_rejections_never_request_group_health_refresh() {
    for member in ["REJECT", "REJECT-DROP", "named-reject"] {
        let config = parse_config_str(&format!(
            "proxies: [{{name: named-reject, type: reject}}]\n\
             proxy-groups: [{{name: auto, type: fallback, proxies: [{member}]}}]\n\
             rules: ['MATCH,auto']"
        ))
        .unwrap();
        let snapshot = RuntimeSnapshot::from_config(&config).unwrap();
        for _ in 0..5 {
            let error = snapshot.connect_tcp(&flow()).await.unwrap_err();
            assert!(error
                .get_ref()
                .is_some_and(|source| source.is::<crate::PolicyRejection>()));
        }
        assert!(snapshot.take_group_probe_requests().is_empty(), "{member}");
    }
}
