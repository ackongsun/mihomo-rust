use super::*;
use std::io::{self, Write};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Mutex;
use std::time::Duration;
use tokio::sync::broadcast::error::TryRecvError;
use tracing_subscriber::prelude::*;

fn subscriber(bus: LogBus) -> impl Subscriber + Send + Sync {
    tracing_subscriber::registry().with(layer(bus))
}

#[test]
fn level_names_and_order_match_the_case_sensitive_controller_query() {
    for (text, level) in [
        ("debug", LogLevel::Debug),
        ("info", LogLevel::Info),
        ("warning", LogLevel::Warning),
        ("error", LogLevel::Error),
        ("silent", LogLevel::Silent),
    ] {
        assert_eq!(LogLevel::parse(text), Some(level));
        assert_eq!(level.as_str(), text);
    }
    for text in ["", "warn", "INFO", "trace", "off", " info", "info\n"] {
        assert_eq!(LogLevel::parse(text), None, "{text:?}");
    }
    assert!(LogLevel::Debug < LogLevel::Info);
    assert!(LogLevel::Info < LogLevel::Warning);
    assert!(LogLevel::Warning < LogLevel::Error);
    assert!(LogLevel::Error < LogLevel::Silent);
}

#[test]
fn catalog_is_complete_but_unknown_formatted_messages_are_not_exported() {
    let bus = LogBus::new();
    let mut receiver = bus.subscribe();
    tracing::subscriber::with_default(subscriber(bus), || {
        for message in MESSAGES {
            tracing::info!(target: "mihomo::catalog", "{message}");
        }
        tracing::info!(target: "mihomo", "unknown message contains Bearer secret");
        tracing::warn!(target: "mihomo", "{}", "s".repeat(64 * 1024));
    });
    for message in MESSAGES {
        let event = receiver.try_recv().unwrap();
        assert_eq!(event.level(), LogLevel::Info);
        assert_eq!(event.payload(), *message);
    }
    assert!(matches!(receiver.try_recv(), Err(TryRecvError::Closed)));
}

#[test]
fn trusted_application_targets_and_all_four_event_levels_are_preserved() {
    let bus = LogBus::new();
    let mut receiver = bus.subscribe();
    tracing::subscriber::with_default(subscriber(bus.clone()), || {
        tracing::debug!(target: "mihomo", "controller routing mode updated");
        tracing::info!(target: "mihomo::runtime", "mihomo proxy runtime started");
        tracing::warn!(target: "mihomo_api::controller", "automatic group health refresh requested");
        tracing::error!(target: "mihomo_dns", "proxy runtime stopped after a subsystem failure");
        tracing::trace!(target: "mihomo", "mihomo shutting down");
        tracing::warn!(target: "mihomo-other", "mihomo shutting down");
        tracing::warn!(target: "mihomoX", "mihomo shutting down");
        tracing::warn!(target: "hickory_proto", "mihomo shutting down");
        tracing::error!(target: "tungstenite", "mihomo shutting down");
    });
    for expected in [
        LogLevel::Debug,
        LogLevel::Info,
        LogLevel::Warning,
        LogLevel::Error,
    ] {
        assert_eq!(receiver.try_recv().unwrap().level(), expected);
    }
    assert!(matches!(receiver.try_recv(), Err(TryRecvError::Empty)));
}

#[test]
fn sensitive_fields_and_unknown_debug_values_are_not_even_formatted() {
    struct Forbidden(Arc<AtomicUsize>);
    impl fmt::Debug for Forbidden {
        fn fmt(&self, _: &mut fmt::Formatter<'_>) -> fmt::Result {
            self.0.fetch_add(1, Ordering::Relaxed);
            panic!("an unapproved field was formatted");
        }
    }
    let formatted = Arc::new(AtomicUsize::new(0));
    let bus = LogBus::new();
    let mut receiver = bus.subscribe();
    let secret = "synthetic-password-token";
    tracing::subscriber::with_default(subscriber(bus.clone()), || {
        tracing::warn!(target: "mihomo", password = secret, token = secret,
            uuid = "b831381d-6324-4d53-ad4f-8cda48b30811",
            authorization = "Bearer synthetic-secret",
            url = "https://user:password@synthetic.test/?token=secret",
            reason = ?Forbidden(formatted.clone()), error = ?Forbidden(formatted.clone()),
            "unsupported proxy node isolated from the TCP data path");
        tracing::warn!(target: "mihomo", "url=https://user:password@synthetic.test/?token={secret}");
        tracing::warn!(target: "mihomo", "uuid=b831381d-6324-4d53-ad4f-8cda48b30811\nBearer {secret}");
    });
    assert_eq!(formatted.load(Ordering::Relaxed), 0);
    let event = receiver.try_recv().unwrap();
    assert_eq!(
        event.payload(),
        "unsupported proxy node isolated from the TCP data path"
    );
    assert!(!event.payload().contains(secret));
    assert!(!event.payload().contains("Bearer"));
    assert!(!event.payload().contains("password"));
    assert!(!event.payload().contains("b831381d"));
    assert!(!event.payload().contains("https://"));
    assert!(matches!(receiver.try_recv(), Err(TryRecvError::Empty)));
}

#[test]
fn approved_scalar_fields_and_fixed_enums_are_bounded_and_diagnostic() {
    let bus = LogBus::new();
    let mut receiver = bus.subscribe();
    tracing::subscriber::with_default(subscriber(bus.clone()), || {
        tracing::info!(target: "mihomo", proxies = u64::MAX, rules = 4, listeners = 2,
            dns_listening = true, tcp_max_connections = 256, udp_max_connections = 64,
            health_check_concurrency = 8, proxy_index = 1, provider_index = 99,
            "mihomo proxy runtime started");
        tracing::debug!(target: "mihomo_api", mode = "rule", "controller routing mode updated");
        tracing::warn!(target: "mihomo", kind = ?io::ErrorKind::TimedOut,
            error_kind = ?io::ErrorKind::PermissionDenied,
            "rule-provider update failed; retaining previous content");
        tracing::debug!(target: "mihomo_api", mode = "secret\nBearer private",
            "controller routing mode updated");
        tracing::warn!(target: "mihomo", kind = "Bearer secret",
            "proxy runtime stopped after a subsystem failure");
    });
    let payload = receiver.try_recv().unwrap();
    assert!(payload.payload().contains("proxies=18446744073709551615"));
    assert!(payload.payload().contains("dns_listening=true"));
    assert!(
        !payload.payload().contains("provider_index"),
        "ninth approved field exceeds the per-event allowance"
    );
    assert!(payload.payload().len() <= MAX_PAYLOAD_BYTES);
    assert_eq!(
        receiver.try_recv().unwrap().payload(),
        "controller routing mode updated mode=rule"
    );
    assert_eq!(receiver.try_recv().unwrap().payload(), "rule-provider update failed; retaining previous content kind=TimedOut error_kind=PermissionDenied");
    assert_eq!(
        receiver.try_recv().unwrap().payload(),
        "controller routing mode updated"
    );
    assert_eq!(
        receiver.try_recv().unwrap().payload(),
        "proxy runtime stopped after a subsystem failure"
    );
}

#[test]
fn text_limits_preserve_utf8_and_include_the_truncation_marker() {
    for limit in 0..32 {
        let mut text = LimitedText::new(limit);
        let _ = write!(&mut text, "中文🙂\n{}", "x".repeat(64));
        assert!(text.value.len() <= limit);
        assert!(std::str::from_utf8(text.value.as_bytes()).is_ok());
        assert!(text.truncated);
        assert!(text.value.ends_with(&".".repeat(limit.min(3))));
    }
    let mut text = LimitedText::new(11);
    text.write_str("中文🙂\n").unwrap();
    assert!(text.write_str("later").is_err());
    assert_eq!(text.value, "中文...");
    let mut text = LimitedText::new(4);
    write!(&mut text, "test").unwrap();
    assert!(!text.truncated);
    assert_eq!(text.value, "test");
    assert!(write!(&mut text, "tail").is_err());
    assert_eq!(text.value, "t...");
}

#[test]
fn subscribers_only_observe_future_events_and_release_their_slots() {
    let bus = LogBus::new();
    let subscriber = tracing::Dispatch::new(subscriber(bus.clone()));
    tracing::dispatcher::with_default(&subscriber, || {
        tracing::info!(target: "mihomo", "mihomo proxy runtime started");
    });
    assert_eq!(bus.receiver_count(), 0);
    let mut receiver = bus.subscribe();
    assert_eq!(bus.receiver_count(), 1);
    assert!(matches!(receiver.try_recv(), Err(TryRecvError::Empty)));
    tracing::dispatcher::with_default(&subscriber, || {
        tracing::info!(target: "mihomo", "mihomo shutting down");
    });
    assert_eq!(
        receiver.try_recv().unwrap().payload(),
        "mihomo shutting down"
    );
    drop(receiver);
    assert_eq!(bus.receiver_count(), 0);
}

#[test]
fn slow_subscriber_reports_lag_without_retaining_more_than_the_fixed_ring() {
    let bus = LogBus::new();
    let mut receiver = bus.subscribe();
    for index in 0..512 {
        bus.publish(LogEvent {
            level: LogLevel::Info,
            payload: index.to_string(),
        });
    }
    assert_eq!(receiver.try_recv().unwrap_err(), TryRecvError::Lagged(256));
    for index in 256..512 {
        assert_eq!(receiver.try_recv().unwrap().payload(), index.to_string());
    }
    assert!(matches!(receiver.try_recv(), Err(TryRecvError::Empty)));
}

#[test]
fn a_full_ring_never_waits_for_slow_subscribers() {
    let bus = LogBus::new();
    let _receiver = bus.subscribe();
    let (completed, done) = std::sync::mpsc::sync_channel(1);
    let producer = std::thread::spawn(move || {
        for _ in 0..4096 {
            bus.publish(LogEvent {
                level: LogLevel::Debug,
                payload: "controller routing mode updated".into(),
            });
        }
        completed.send(()).unwrap();
    });
    done.recv_timeout(Duration::from_secs(3)).unwrap();
    producer.join().unwrap();
}

#[test]
fn receivers_close_after_the_last_private_bus_is_dropped() {
    let bus = LogBus::new();
    let copy = bus.clone();
    let mut receiver = bus.subscribe();
    drop(bus);
    assert!(matches!(receiver.try_recv(), Err(TryRecvError::Empty)));
    drop(copy);
    assert!(matches!(receiver.try_recv(), Err(TryRecvError::Closed)));
}

#[derive(Clone)]
struct Capture(Arc<Mutex<Vec<u8>>>);
impl Write for Capture {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(bytes);
        Ok(bytes.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[test]
fn file_filter_does_not_disable_debug_events_or_other_file_targets() {
    for file_level in ["off", "info"] {
        let output = Arc::new(Mutex::new(Vec::new()));
        let captured = output.clone();
        let bus = LogBus::new();
        let mut receiver = bus.subscribe();
        let subscriber = tracing_subscriber::registry()
            .with(
                tracing_subscriber::fmt::layer()
                    .without_time()
                    .with_ansi(false)
                    .with_writer(move || Capture(captured.clone()))
                    .with_filter(tracing_subscriber::EnvFilter::new(file_level)),
            )
            .with(layer(bus.clone()));
        tracing::subscriber::with_default(subscriber, || {
            tracing::debug!(target: "mihomo_api", mode = "direct", "controller routing mode updated");
            tracing::info!(target: "outside::diagnostic", "non-application-file-record");
        });
        assert_eq!(receiver.try_recv().unwrap().level(), LogLevel::Debug);
        assert!(matches!(receiver.try_recv(), Err(TryRecvError::Empty)));
        let output = String::from_utf8(output.lock().unwrap().clone()).unwrap();
        assert_eq!(
            output.contains("non-application-file-record"),
            file_level == "info"
        );
        assert!(!output.contains("controller routing mode updated"));
    }
}

#[test]
fn global_bus_clones_share_the_same_subscription_lifecycle() {
    let first = LogBus::global();
    let second = LogBus::global();
    let before = first.receiver_count();
    let receiver = second.subscribe();
    assert_eq!(first.receiver_count(), before + 1);
    drop(receiver);
    assert_eq!(first.receiver_count(), before);
}

#[test]
fn runtime_failure_service_and_exit_fields_accept_only_fixed_values() {
    let bus = LogBus::new();
    let mut receiver = bus.subscribe();
    tracing::subscriber::with_default(subscriber(bus.clone()), || {
        for service in [
            "tcp-listeners",
            "tun",
            "controller",
            "dns-listener",
            "transparent-udp",
            "tproxy-tcp",
            "redir-tcp",
            "rule-providers",
            "health-checks",
            "selected-persistence",
            "dns-persistence",
        ] {
            for exit in ["returned-error", "unexpected-return", "panic", "cancelled"] {
                tracing::error!(target: "mihomo", service, exit, kind = ?io::ErrorKind::BrokenPipe, "proxy runtime stopped after a subsystem failure");
            }
        }
    });
    for service in [
        "tcp-listeners",
        "tun",
        "controller",
        "dns-listener",
        "transparent-udp",
        "tproxy-tcp",
        "redir-tcp",
        "rule-providers",
        "health-checks",
        "selected-persistence",
        "dns-persistence",
    ] {
        for exit in ["returned-error", "unexpected-return", "panic", "cancelled"] {
            let event = receiver.try_recv().unwrap();
            assert_eq!(event.payload(), format!("proxy runtime stopped after a subsystem failure service={service} exit={exit} kind=BrokenPipe"));
        }
    }
    assert!(matches!(receiver.try_recv(), Err(TryRecvError::Empty)));
}

#[test]
fn unknown_runtime_failure_identity_fields_are_not_formatted_or_exposed() {
    struct Forbidden(Arc<AtomicUsize>);
    impl fmt::Debug for Forbidden {
        fn fmt(&self, _: &mut fmt::Formatter<'_>) -> fmt::Result {
            self.0.fetch_add(1, Ordering::Relaxed);
            panic!("an unapproved identity field was formatted");
        }
    }
    let bus = LogBus::new();
    let mut receiver = bus.subscribe();
    let formatted = Arc::new(AtomicUsize::new(0));
    tracing::subscriber::with_default(subscriber(bus.clone()), || {
        tracing::error!(target: "mihomo", service = "private-service\nBearer secret", exit = "private-exit", "proxy runtime stopped after a subsystem failure");
        tracing::error!(target: "mihomo", service = ?Forbidden(formatted.clone()), exit = ?Forbidden(formatted.clone()), "proxy runtime stopped after a subsystem failure");
    });
    assert_eq!(formatted.load(Ordering::Relaxed), 0);
    for _ in 0..2 {
        assert_eq!(
            receiver.try_recv().unwrap().payload(),
            "proxy runtime stopped after a subsystem failure"
        );
    }
}
