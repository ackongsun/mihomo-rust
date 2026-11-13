use super::*;
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Barrier, Weak};
use std::task::{Context, Poll, Wake, Waker};

fn poll_once<F: Future>(future: Pin<&mut F>, waker: &Waker) -> Poll<F::Output> {
    future.poll(&mut Context::from_waker(waker))
}

#[test]
fn zero_capacity_can_grow_and_raii_drop_restores_capacity() {
    let budget = Arc::new(Budget::new(0));
    assert_eq!(budget.limit(), 0);
    assert_eq!(budget.in_use(), 0);
    assert_eq!(budget.available_permits(), 0);
    assert!(matches!(
        budget.clone().try_acquire_owned(),
        Err(TryAcquireError::NoPermits)
    ));
    budget.set_limit(2);
    let first = budget.clone().try_acquire_owned().unwrap();
    let second = budget.clone().try_acquire_owned().unwrap();
    assert_eq!(budget.in_use(), 2);
    assert_eq!(budget.available_permits(), 0);
    drop(first);
    assert_eq!(budget.in_use(), 1);
    assert_eq!(budget.available_permits(), 1);
    drop(second);
    assert_eq!(budget.available_permits(), 2);
}

#[tokio::test]
async fn shrinking_below_in_use_keeps_old_permits_but_blocks_new_admission() {
    let budget = Arc::new(Budget::new(4));
    let mut held = (0..4)
        .map(|_| budget.clone().try_acquire_owned().unwrap())
        .collect::<Vec<_>>();
    budget.set_limit(1);
    assert_eq!(budget.limit(), 1);
    assert_eq!(budget.in_use(), 4);
    let mut waiting = Box::pin(budget.clone().acquire_owned());
    assert!(poll_once(waiting.as_mut(), Waker::noop()).is_pending());
    for remaining in [3, 2, 1] {
        drop(held.pop());
        assert_eq!(budget.in_use(), remaining);
        assert_eq!(budget.available_permits(), 0);
        assert!(matches!(
            budget.clone().try_acquire_owned(),
            Err(TryAcquireError::NoPermits)
        ));
        assert!(poll_once(waiting.as_mut(), Waker::noop()).is_pending());
    }
    drop(held.pop());
    let permit = waiting.await.unwrap();
    assert_eq!(budget.in_use(), 1);
    drop(permit);
    assert_eq!(budget.available_permits(), 1);
}

#[test]
fn repeated_resizes_reconcile_outstanding_debt_without_resetting_active() {
    let budget = Arc::new(Budget::new(5));
    let mut held = (0..4)
        .map(|_| budget.clone().try_acquire_owned().unwrap())
        .collect::<Vec<_>>();
    budget.set_limit(1);
    budget.set_limit(3);
    assert_eq!(budget.in_use(), 4);
    assert_eq!(budget.available_permits(), 0);
    drop(held.pop());
    assert_eq!(budget.in_use(), 3);
    assert_eq!(budget.available_permits(), 0);
    budget.set_limit(6);
    assert_eq!(budget.available_permits(), 3);
    let extra = (0..3)
        .map(|_| budget.clone().try_acquire_owned().unwrap())
        .collect::<Vec<_>>();
    assert_eq!(budget.in_use(), 6);
    budget.set_limit(0);
    drop(extra);
    drop(held);
    assert_eq!(budget.in_use(), 0);
    assert_eq!(budget.available_permits(), 0);
    budget.set_limit(2);
    assert_eq!(budget.available_permits(), 2);
}

#[tokio::test]
async fn assigned_native_waiter_rechecks_limit_before_becoming_active() {
    let budget = Arc::new(Budget::new(2));
    let first = budget.clone().try_acquire_owned().unwrap();
    let second = budget.clone().try_acquire_owned().unwrap();
    let mut waiting = Box::pin(budget.clone().acquire_owned());
    assert!(poll_once(waiting.as_mut(), Waker::noop()).is_pending());
    drop(first); // Tokio has assigned a raw token, but the future has not run.
    budget.set_limit(1);
    assert!(poll_once(waiting.as_mut(), Waker::noop()).is_pending());
    assert_eq!(budget.in_use(), 1);
    assert_eq!(budget.available_permits(), 0);
    drop(second);
    let permit = waiting.await.unwrap();
    assert_eq!(budget.in_use(), 1);
    drop(permit);
    assert_eq!(budget.available_permits(), 1);
}

#[tokio::test]
async fn cancelling_pending_and_already_assigned_waiters_refunds_native_tokens() {
    let budget = Arc::new(Budget::new(1));
    let held = budget.clone().try_acquire_owned().unwrap();
    let mut cancelled = Box::pin(budget.clone().acquire_owned());
    let mut assigned = Box::pin(budget.clone().acquire_owned());
    let mut surviving = Box::pin(budget.clone().acquire_owned());
    assert!(poll_once(cancelled.as_mut(), Waker::noop()).is_pending());
    assert!(poll_once(assigned.as_mut(), Waker::noop()).is_pending());
    assert!(poll_once(surviving.as_mut(), Waker::noop()).is_pending());
    drop(cancelled);
    drop(held);
    drop(assigned);
    let permit = surviving.await.unwrap();
    assert_eq!(budget.in_use(), 1);
    drop(permit);
    assert_eq!(budget.available_permits(), 1);
}

#[tokio::test]
async fn assigned_waiter_cancel_during_shrink_does_not_lose_or_mint_capacity() {
    let budget = Arc::new(Budget::new(2));
    let first = budget.clone().try_acquire_owned().unwrap();
    let second = budget.clone().try_acquire_owned().unwrap();
    let mut cancelled = Box::pin(budget.clone().acquire_owned());
    let mut surviving = Box::pin(budget.clone().acquire_owned());
    assert!(poll_once(cancelled.as_mut(), Waker::noop()).is_pending());
    assert!(poll_once(surviving.as_mut(), Waker::noop()).is_pending());
    drop(first);
    budget.set_limit(0);
    drop(cancelled);
    assert!(poll_once(surviving.as_mut(), Waker::noop()).is_pending());
    drop(second);
    assert_eq!(budget.in_use(), 0);
    assert_eq!(budget.available_permits(), 0);
    budget.set_limit(1);
    let permit = surviving.await.unwrap();
    assert_eq!(budget.in_use(), 1);
    assert_eq!(budget.available_permits(), 0);
    drop(permit);
    assert_eq!(budget.available_permits(), 1);
}

#[tokio::test]
async fn native_fifo_is_preserved_and_try_acquire_does_not_steal_assigned_capacity() {
    let budget = Arc::new(Budget::new(1));
    let held = budget.clone().try_acquire_owned().unwrap();
    let mut first = Box::pin(budget.clone().acquire_owned());
    let mut second = Box::pin(budget.clone().acquire_owned());
    assert!(poll_once(first.as_mut(), Waker::noop()).is_pending());
    assert!(poll_once(second.as_mut(), Waker::noop()).is_pending());
    drop(held);
    assert!(matches!(
        budget.clone().try_acquire_owned(),
        Err(TryAcquireError::NoPermits)
    ));
    assert!(poll_once(second.as_mut(), Waker::noop()).is_pending());
    let first_permit = first.await.unwrap();
    assert!(poll_once(second.as_mut(), Waker::noop()).is_pending());
    drop(first_permit);
    let second_permit = second.await.unwrap();
    drop(second_permit);
    assert_eq!(budget.available_permits(), 1);
}

struct ReentrantWake {
    budget: Weak<Budget>,
    unlocked: AtomicBool,
    wakes: AtomicUsize,
}
impl Wake for ReentrantWake {
    fn wake(self: Arc<Self>) {
        self.wake_by_ref();
    }
    fn wake_by_ref(self: &Arc<Self>) {
        self.wakes.fetch_add(1, Ordering::Relaxed);
        if let Some(budget) = self.budget.upgrade() {
            // Detect locking regressions without deadlocking the test itself.
            let unlocked = match budget.state.try_lock() {
                Ok(guard) => {
                    drop(guard);
                    true
                }
                Err(_) => false,
            };
            self.unlocked.fetch_and(unlocked, Ordering::Relaxed);
            if unlocked {
                let _ = budget.limit();
                let _ = budget.in_use();
                let _ = budget.available_permits();
            }
        }
    }
}

#[tokio::test]
async fn expansion_drop_and_close_wake_only_after_releasing_budget_state_lock() {
    let budget = Arc::new(Budget::new(0));
    let probe = Arc::new(ReentrantWake {
        budget: Arc::downgrade(&budget),
        unlocked: AtomicBool::new(true),
        wakes: AtomicUsize::new(0),
    });
    let waker = Waker::from(probe.clone());
    let mut first = Box::pin(budget.clone().acquire_owned());
    assert!(poll_once(first.as_mut(), &waker).is_pending());
    budget.set_limit(1);
    let held = first.await.unwrap();
    let mut second = Box::pin(budget.clone().acquire_owned());
    assert!(poll_once(second.as_mut(), &waker).is_pending());
    drop(held);
    let held = second.await.unwrap();
    let mut closed = Box::pin(budget.clone().acquire_owned());
    assert!(poll_once(closed.as_mut(), &waker).is_pending());
    budget.close();
    assert_eq!(closed.await.unwrap_err(), AcquireError);
    drop(held);
    assert!(probe.unlocked.load(Ordering::Relaxed));
    assert!(probe.wakes.load(Ordering::Relaxed) >= 3);
}

#[tokio::test]
async fn closing_rejects_assigned_waiters_and_new_acquisitions_without_revoking_active() {
    let budget = Arc::new(Budget::new(1));
    let held = budget.clone().try_acquire_owned().unwrap();
    let mut waiting = Box::pin(budget.clone().acquire_owned());
    assert!(poll_once(waiting.as_mut(), Waker::noop()).is_pending());
    drop(held);
    budget.close();
    budget.close();
    assert!(budget.is_closed());
    assert_eq!(waiting.await.unwrap_err(), AcquireError);
    assert!(matches!(
        budget.clone().try_acquire_owned(),
        Err(TryAcquireError::Closed)
    ));
    assert_eq!(
        budget.clone().acquire_owned().await.unwrap_err(),
        AcquireError
    );
    assert_eq!(budget.in_use(), 0);
    let another = Arc::new(Budget::new(1));
    let held = another.clone().try_acquire_owned().unwrap();
    another.close();
    assert_eq!(another.in_use(), 1);
    drop(held);
    assert_eq!(another.in_use(), 0);
}

#[test]
fn concurrent_grow_shrink_and_raii_release_preserve_capacity_accounting() {
    let budget = Arc::new(Budget::new(1));
    let start = Arc::new(Barrier::new(3));
    std::thread::scope(|scope| {
        for worker in 0..2 {
            let budget = budget.clone();
            let start = start.clone();
            scope.spawn(move || {
                start.wait();
                for round in 0..512 {
                    budget.set_limit((round + worker) % 8);
                    if let Ok(permit) = budget.clone().try_acquire_owned() {
                        drop(permit);
                    }
                }
            });
        }
        start.wait();
    });
    budget.set_limit(7);
    assert_eq!(budget.in_use(), 0);
    assert_eq!(budget.available_permits(), 7);
    let held = (0..7)
        .map(|_| budget.clone().try_acquire_owned().unwrap())
        .collect::<Vec<_>>();
    assert!(matches!(
        budget.clone().try_acquire_owned(),
        Err(TryAcquireError::NoPermits)
    ));
    drop(held);
    assert_eq!(budget.available_permits(), 7);
}
