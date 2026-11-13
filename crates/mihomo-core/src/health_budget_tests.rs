use std::sync::Arc;

use mihomo_config::{parse_config_str, Config};

use crate::{GenerationCommitError, RuntimeGenerations, RuntimeSnapshot};

fn config(limit: usize) -> Config {
    parse_config_str(&format!("runtime: {{health-check-concurrency: {limit}}}\nprofile: {{store-selected: false}}\nrules: ['MATCH,DIRECT']")).unwrap()
}

#[test]
fn candidates_share_budget_without_changing_live_limit_until_successful_publication() {
    let runtime = RuntimeGenerations::from_config(&config(3)).unwrap();
    let original = runtime.pin().unwrap();
    let budget = original.snapshot().health_probe_budget();
    let first = budget.clone().try_acquire_owned().unwrap();
    let second = budget.clone().try_acquire_owned().unwrap();
    let third = budget.clone().try_acquire_owned().unwrap();
    let candidate = runtime.compile_candidate(&config(1)).unwrap();
    assert!(Arc::ptr_eq(
        &budget,
        &candidate.snapshot().health_probe_budget()
    ));
    assert_eq!(budget.limit(), 3);
    let mut invalid = config(3);
    invalid.runtime.health_check_concurrency = 0;
    assert!(runtime.compile_candidate(&invalid).is_err());
    invalid.runtime.health_check_concurrency = usize::MAX;
    assert!(RuntimeGenerations::from_config(&invalid).is_err());
    assert!(RuntimeSnapshot::from_config(&invalid).is_err());
    assert_eq!(budget.limit(), 3);
    assert_eq!(
        runtime
            .try_commit_with(&original, candidate.clone(), |_| Err(
                GenerationCommitError::ActivationFailed
            ))
            .unwrap_err(),
        GenerationCommitError::ActivationFailed
    );
    assert_eq!(budget.limit(), 3);
    drop(runtime.try_commit(&original, candidate.clone()).unwrap());
    assert_eq!(budget.limit(), 1);
    assert_eq!(budget.in_use(), 3);
    assert!(budget.clone().try_acquire_owned().is_err());
    drop(first);
    drop(second);
    assert!(budget.clone().try_acquire_owned().is_err());
    drop(third);
    let held = budget.clone().try_acquire_owned().unwrap();
    let increased = runtime.compile_candidate(&config(4)).unwrap();
    assert_eq!(budget.limit(), 1);
    drop(runtime.try_commit(&candidate, increased).unwrap());
    assert_eq!(budget.limit(), 4);
    assert_eq!(budget.available_permits(), 3);
    drop(held);
    assert_eq!(budget.available_permits(), 4);
    // Independent snapshots must not accidentally share process-global state.
    let independent = RuntimeSnapshot::from_config(&config(2)).unwrap();
    assert!(!Arc::ptr_eq(&budget, &independent.health_probe_budget()));
    assert_eq!(independent.health_probe_budget().limit(), 2);
}

#[test]
fn stale_and_retained_limit_rejections_leave_shared_probe_capacity_unchanged() {
    let runtime = RuntimeGenerations::from_config(&config(3)).unwrap();
    let original = runtime.pin().unwrap();
    let budget = original.snapshot().health_probe_budget();
    let stale = runtime.compile_candidate(&config(1)).unwrap();
    let mut pins = vec![original.clone()];
    for limit in [4, 5, 6, 7] {
        let old = runtime.pin().unwrap();
        let candidate = runtime.compile_candidate(&config(limit)).unwrap();
        drop(runtime.try_commit(&old, candidate).unwrap());
        if limit != 7 {
            pins.push(runtime.pin().unwrap());
        }
    }
    assert_eq!(budget.limit(), 7);
    assert_eq!(
        runtime.try_commit(&original, stale).unwrap_err(),
        GenerationCommitError::Stale
    );
    assert_eq!(budget.limit(), 7);
    let current = runtime.pin().unwrap();
    let rejected = runtime.compile_candidate(&config(2)).unwrap();
    assert_eq!(
        runtime.try_commit(&current, rejected).unwrap_err(),
        GenerationCommitError::RetainedLimit
    );
    assert_eq!(budget.limit(), 7);
    drop(pins);
}

#[tokio::test]
async fn growing_a_committed_budget_wakes_waiters_from_old_and_new_snapshots() {
    let runtime = RuntimeGenerations::from_config(&config(1)).unwrap();
    let old = runtime.pin().unwrap();
    let budget = old.snapshot().health_probe_budget();
    let held = budget.clone().acquire_owned().await.unwrap();
    let waiting = tokio::spawn(budget.clone().acquire_owned());
    tokio::task::yield_now().await;
    assert!(!waiting.is_finished());
    let candidate = runtime.compile_candidate(&config(2)).unwrap();
    drop(runtime.try_commit(&old, candidate.clone()).unwrap());
    let admitted = tokio::time::timeout(std::time::Duration::from_secs(2), waiting)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(budget.in_use(), 2);
    assert!(candidate
        .snapshot()
        .health_probe_budget()
        .try_acquire_owned()
        .is_err());
    drop((held, admitted));
    assert_eq!(budget.available_permits(), 2);
}

#[test]
fn growth_waker_can_pin_the_published_generation_without_reentering_its_lock() {
    use std::{
        future::Future,
        sync::atomic::{AtomicBool, Ordering},
        task::{Context, Poll, Wake, Waker},
    };

    struct PinOnWake {
        runtime: RuntimeGenerations,
        observed: AtomicBool,
    }
    impl Wake for PinOnWake {
        fn wake(self: Arc<Self>) {
            self.wake_by_ref();
        }
        fn wake_by_ref(self: &Arc<Self>) {
            let pin = self.runtime.pin().unwrap();
            assert_eq!(pin.snapshot().health_probe_budget().limit(), 2);
            self.observed.store(true, Ordering::Relaxed);
        }
    }
    let runtime = RuntimeGenerations::from_config(&config(1)).unwrap();
    let old = runtime.pin().unwrap();
    let budget = old.snapshot().health_probe_budget();
    let held = budget.clone().try_acquire_owned().unwrap();
    let wake = Arc::new(PinOnWake {
        runtime: runtime.clone(),
        observed: AtomicBool::new(false),
    });
    let waker = Waker::from(wake.clone());
    let mut context = Context::from_waker(&waker);
    let mut waiting = Box::pin(budget.clone().acquire_owned());
    assert!(waiting.as_mut().poll(&mut context).is_pending());
    let candidate = runtime.compile_candidate(&config(2)).unwrap();
    drop(runtime.try_commit(&old, candidate).unwrap());
    assert!(wake.observed.load(Ordering::Relaxed));
    let Poll::Ready(Ok(admitted)) = waiting.as_mut().poll(&mut context) else {
        panic!("expanded capacity must admit its queued waiter");
    };
    assert_eq!(budget.in_use(), 2);
    drop((held, admitted));
}
