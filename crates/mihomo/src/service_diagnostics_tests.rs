use super::*;

struct PrivateSource;
impl fmt::Debug for PrivateSource {
    fn fmt(&self, _: &mut fmt::Formatter<'_>) -> fmt::Result {
        panic!("source Debug must not be evaluated")
    }
}
impl fmt::Display for PrivateSource {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("private-source-sentinel\ncredential=value")
    }
}
impl std::error::Error for PrivateSource {}

#[test]
fn returned_errors_keep_kind_and_source_without_exposing_source_text() {
    for kind in [
        io::ErrorKind::Interrupted,
        io::ErrorKind::PermissionDenied,
        io::ErrorKind::Other,
    ] {
        let error = task_result(
            ServiceKind::RuleProviders,
            Ok(Err(io::Error::new(kind, PrivateSource))),
            false,
        )
        .unwrap_err();
        assert_eq!(error.kind(), kind);
        let diagnostic = runtime_failure(&error).unwrap();
        assert_eq!(diagnostic.service(), "rule-providers");
        assert_eq!(diagnostic.exit(), "returned-error");
        assert!(!format!("{error} {error:?} {diagnostic:?}").contains("private-source-sentinel"));
        let inner = error.get_ref().unwrap();
        let original = inner.source().unwrap().downcast_ref::<io::Error>().unwrap();
        assert_eq!(original.kind(), kind);
        assert!(original.get_ref().unwrap().is::<PrivateSource>());
    }
}

#[test]
fn expected_stop_accepts_success_but_active_success_is_an_unexpected_return() {
    assert!(task_result(ServiceKind::DnsListener, Ok(Ok(())), true).is_ok());
    let error = task_result(ServiceKind::DnsListener, Ok(Ok(())), false).unwrap_err();
    let diagnostic = runtime_failure(&error).unwrap();
    assert_eq!(diagnostic.service(), "dns-listener");
    assert_eq!(diagnostic.exit(), "unexpected-return");
    assert_eq!(error.kind(), io::ErrorKind::Other);
    assert!(error.get_ref().unwrap().source().is_none());
    let stopped_error = task_result(
        ServiceKind::DnsListener,
        Ok(Err(io::Error::new(
            io::ErrorKind::Interrupted,
            "private-source-sentinel",
        ))),
        true,
    )
    .unwrap_err();
    assert_eq!(stopped_error.kind(), io::ErrorKind::Interrupted);
    assert_eq!(
        runtime_failure(&stopped_error).unwrap().exit(),
        "returned-error"
    );
}

#[tokio::test]
async fn panic_and_cancellation_are_classified_without_retaining_payloads() {
    let panic = tokio::spawn(async { panic!("private-panic-sentinel") }).await;
    let error = task_result(ServiceKind::Controller, panic, false).unwrap_err();
    assert_eq!(runtime_failure(&error).unwrap().service(), "controller");
    assert_eq!(runtime_failure(&error).unwrap().exit(), "panic");
    assert!(!format!("{error} {error:?}").contains("private-panic-sentinel"));
    assert!(error.get_ref().unwrap().source().is_none());

    for stopping in [false, true] {
        let task = tokio::spawn(std::future::pending::<io::Result<()>>());
        task.abort();
        let error = task_result(ServiceKind::Tun, task.await, stopping).unwrap_err();
        assert_eq!(runtime_failure(&error).unwrap().service(), "tun");
        assert_eq!(runtime_failure(&error).unwrap().exit(), "cancelled");
        assert!(error.get_ref().unwrap().source().is_none());
    }
}

#[test]
fn unrelated_errors_have_no_fabricated_service_identity() {
    assert!(runtime_failure(&io::Error::other("private-source-sentinel")).is_none());
}

#[test]
fn classification_does_not_log_below_the_consuming_boundary() {
    use std::sync::{
        atomic::{AtomicUsize, Ordering},
        Arc,
    };
    use tracing_subscriber::{layer::SubscriberExt, Layer};
    struct CountEvents(Arc<AtomicUsize>);
    impl<S: tracing::Subscriber> Layer<S> for CountEvents {
        fn on_event(&self, _: &tracing::Event<'_>, _: tracing_subscriber::layer::Context<'_, S>) {
            self.0.fetch_add(1, Ordering::Relaxed);
        }
    }
    let count = Arc::new(AtomicUsize::new(0));
    let dispatch =
        tracing::Dispatch::new(tracing_subscriber::registry().with(CountEvents(count.clone())));
    tracing::dispatcher::with_default(&dispatch, || {
        let error = task_result(
            ServiceKind::SelectedPersistence,
            Ok(Err(io::Error::other(PrivateSource))),
            false,
        )
        .unwrap_err();
        assert_eq!(
            runtime_failure(&error).unwrap().service(),
            "selected-persistence"
        );
        assert!(task_result(ServiceKind::SelectedPersistence, Ok(Ok(())), true).is_ok());
    });
    assert_eq!(count.load(Ordering::Relaxed), 0);
}
