use super::*;
use mihomo_common::{Destination, FlowMetadata, Network};
use mihomo_config::parse_config_str;
use mihomo_core::{ConnectionContext, ConnectionGuard, RuntimeSnapshot};
use tokio::time::{advance, Duration};

async fn source() -> (Arc<ConnectionRegistry>, ConnectionGuard) {
    let config = parse_config_str("rules: ['MATCH,DIRECT']").unwrap();
    let snapshot = RuntimeSnapshot::from_config(&config).unwrap();
    let flow = FlowMetadata::new(
        Network::Udp,
        Destination::Ip("127.0.0.1".parse().unwrap()),
        8080,
    )
    .with_source_addr("127.0.0.1:23001".parse().unwrap());
    // The statistics fixture declares a synthetic established UDP channel;
    // no socket, system resolver, packet or real proxy is needed.
    let guard = snapshot
        .udp_route_tracked(&flow, ConnectionContext::new("Socks5", None))
        .await
        .unwrap()
        .register()
        .unwrap();
    (snapshot.connections().clone(), guard)
}

#[tokio::test(start_paused = true)]
async fn shared_sampling_starts_after_one_second_and_reads_do_not_reset_rates() {
    let (registry, guard) = source().await;
    let statistics = Arc::new(Statistics::new(registry.clone()).unwrap());
    let mut updates = statistics.current.subscribe();
    let running = tokio::spawn(statistics.clone().run_with_reader(|| Ok(4 * 1024 * 1024)));
    tokio::task::yield_now().await;
    guard.record_upload(17);
    guard.record_download(23);
    advance(Duration::from_millis(999)).await;
    assert_eq!(
        statistics.current(),
        TrafficSample {
            up_total: 17,
            down_total: 23,
            ..TrafficSample::default()
        }
    );
    assert_eq!(registry.memory_usage(), 0);
    advance(Duration::from_millis(1)).await;
    updates.changed().await.unwrap();
    let active = TrafficSample {
        up: 17,
        down: 23,
        up_total: 17,
        down_total: 23,
    };
    for _ in 0..8 {
        assert_eq!(statistics.current(), active);
    }
    assert_eq!(registry.memory_usage(), 4 * 1024 * 1024);
    assert_eq!(registry.snapshot().memory, 4 * 1024 * 1024);
    assert_eq!(
        serde_json::to_value(active).unwrap(),
        serde_json::json!({"up": 17, "down": 23, "upTotal": 17, "downTotal": 23})
    );
    drop(guard);
    advance(Duration::from_secs(1)).await;
    updates.changed().await.unwrap();
    assert_eq!(
        statistics.current(),
        TrafficSample {
            up: 0,
            down: 0,
            ..active
        }
    );
    running.abort();
    assert!(running.await.unwrap_err().is_cancelled());
}

#[tokio::test(start_paused = true)]
async fn live_totals_advance_between_ticks_without_consuming_the_shared_rate_window() {
    let (registry, guard) = source().await;
    let statistics = Arc::new(Statistics::new(registry).unwrap());
    // Bytes arriving after construction but before the sampler is polled
    // belong to its first window; live views must not swallow that baseline.
    guard.record_upload(5);
    assert_eq!(statistics.current().up_total, 5);
    let mut updates = statistics.current.subscribe();
    let running = tokio::spawn(statistics.clone().run_with_reader(|| Ok(4096)));
    tokio::task::yield_now().await;
    advance(Duration::from_secs(1)).await;
    updates.changed().await.unwrap();
    assert_eq!(statistics.current().up, 5);
    guard.record_upload(7);
    guard.record_download(3);
    let between = TrafficSample {
        up: 5,
        down: 0,
        up_total: 12,
        down_total: 3,
    };
    for _ in 0..8 {
        assert_eq!(statistics.current(), between);
    }
    assert_eq!(statistics.current.borrow().up_total, 5);
    advance(Duration::from_secs(1)).await;
    updates.changed().await.unwrap();
    assert_eq!(
        statistics.current(),
        TrafficSample {
            up: 7,
            down: 3,
            ..between
        }
    );
    running.abort();
    assert!(running.await.unwrap_err().is_cancelled());
}

#[tokio::test(start_paused = true)]
async fn sampler_uses_one_window_and_recovers_its_owner_after_cancellation() {
    let (registry, guard) = source().await;
    guard.record_upload(5);
    let statistics = Arc::new(Statistics::new(registry).unwrap());
    assert_eq!(statistics.current().up_total, 5);
    assert_eq!(statistics.current().up, 0);
    let mut updates = statistics.current.subscribe();
    let running = tokio::spawn(statistics.clone().run_with_reader(|| Ok(1024)));
    tokio::task::yield_now().await;
    let duplicate = statistics.clone().run_with_reader(|| Ok(2048)).await;
    assert_eq!(duplicate.unwrap_err().kind(), io::ErrorKind::AlreadyExists);
    guard.record_upload(3);
    advance(Duration::from_secs(1)).await;
    updates.changed().await.unwrap();
    assert_eq!(statistics.current().up, 3);
    assert_eq!(statistics.current().up_total, 8);
    running.abort();
    assert!(running.await.unwrap_err().is_cancelled());
    let weak = Arc::downgrade(&statistics);
    drop(statistics);
    assert!(weak.upgrade().is_none());
}

#[tokio::test(start_paused = true)]
async fn sampling_failure_propagates_without_replacing_last_valid_rate_or_memory() {
    let (registry, guard) = source().await;
    let statistics = Arc::new(Statistics::new(registry.clone()).unwrap());
    let mut updates = statistics.current.subscribe();
    let mut calls = 0;
    let running = tokio::spawn(statistics.clone().run_with_reader(move || {
        calls += 1;
        if calls == 1 {
            Ok(4096)
        } else {
            Err(io::Error::other("synthetic RSS failure"))
        }
    }));
    tokio::task::yield_now().await;
    guard.record_upload(7);
    advance(Duration::from_secs(1)).await;
    updates.changed().await.unwrap();
    let valid = statistics.current();
    guard.record_upload(2);
    advance(Duration::from_secs(1)).await;
    assert_eq!(
        running.await.unwrap().unwrap_err().kind(),
        io::ErrorKind::Other
    );
    assert_eq!(*statistics.current.borrow(), valid);
    assert_eq!(
        statistics.current(),
        TrafficSample {
            up_total: 9,
            ..valid
        }
    );
    assert_eq!(registry.memory_usage(), 4096);
    assert_eq!(registry.traffic_totals(), (9, 0));
}

#[tokio::test(start_paused = true)]
async fn production_sampler_publishes_real_resident_bytes_and_drops_with_its_task() {
    let (registry, _guard) = source().await;
    let statistics = Arc::new(Statistics::new(registry.clone()).unwrap());
    assert_eq!(registry.memory_usage(), 0);
    let mut updates = statistics.current.subscribe();
    let running = tokio::spawn(statistics.clone().run());
    tokio::task::yield_now().await;
    advance(Duration::from_secs(1)).await;
    updates.changed().await.unwrap();
    assert!(registry.memory_usage() >= 4096);
    assert_eq!(registry.memory_usage() % 1024, 0);
    running.abort();
    assert!(running.await.unwrap_err().is_cancelled());
    let last = registry.memory_usage();
    advance(Duration::from_secs(10)).await;
    assert_eq!(registry.memory_usage(), last);
    let weak = Arc::downgrade(&statistics);
    drop(statistics);
    assert!(weak.upgrade().is_none());
}
