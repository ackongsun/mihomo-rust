//! Process-owned, resizable single-permit admission using Tokio's FIFO waiters.
//!
//! Shrinking changes admission immediately without revoking existing permits.
//! A permit returned to the caller is already admitted, even if its work has not
//! started. Native permits assigned to an unpolled waiter must still pass the
//! current limit check before becoming admitted work.

use std::fmt;
use std::sync::{Arc, Mutex, MutexGuard};

use tokio::sync::{OwnedSemaphorePermit, Semaphore, TryAcquireError};

#[derive(Debug)]
struct State {
    limit: usize,
    active: usize,
    // All native tokens not yet forgotten, including assigned waiters and
    // tokens being added/released outside the lock. total > limit is shrink debt.
    total: usize,
    closed: bool,
}

/// One shared admission budget for all owners, including retired generations.
#[derive(Debug)]
pub struct Budget {
    semaphore: Arc<Semaphore>,
    state: Mutex<State>,
}

/// An admitted unit of work. Dropping it releases capacity or pays shrink debt.
#[derive(Debug)]
pub struct Permit {
    budget: Arc<Budget>,
    raw: Option<OwnedSemaphorePermit>,
}

/// The shared budget has been closed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AcquireError;

impl fmt::Display for AcquireError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("budget is closed")
    }
}

impl std::error::Error for AcquireError {}

impl Budget {
    /// Create a budget; zero disables new admission until a later expansion.
    ///
    /// Panics if `limit` exceeds [`Semaphore::MAX_PERMITS`].
    pub fn new(limit: usize) -> Self {
        Self {
            semaphore: Arc::new(Semaphore::new(limit)),
            state: Mutex::new(State {
                limit,
                active: 0,
                total: limit,
                closed: false,
            }),
        }
    }

    pub fn limit(&self) -> usize {
        self.lock().limit
    }

    pub fn in_use(&self) -> usize {
        self.lock().active
    }

    /// Available tokens within the limit, excluding tokens assigned to waiters.
    /// A closed budget still rejects acquisitions regardless of this count.
    pub fn available_permits(&self) -> usize {
        let state = self.lock();
        self.semaphore
            .available_permits()
            .min(state.limit.saturating_sub(state.active))
    }

    pub fn is_closed(&self) -> bool {
        self.lock().closed
    }

    /// Reject new admission and wake pending acquisitions without revoking work.
    pub fn close(&self) {
        self.lock().closed = true;
        // Tokio wakes custom wakers synchronously; never wake under our lock.
        self.semaphore.close();
    }

    /// Apply an already validated limit without waiting for existing work.
    ///
    /// Panics if `limit` exceeds [`Semaphore::MAX_PERMITS`]. Closing is permanent;
    /// changing the limit does not reopen a closed budget.
    pub fn set_limit(&self, limit: usize) {
        assert!(
            limit <= Semaphore::MAX_PERMITS,
            "budget limit exceeds Semaphore::MAX_PERMITS"
        );
        let add = {
            let mut state = self.lock();
            state.limit = limit;
            if limit > state.total {
                let add = limit - state.total;
                state.total = limit;
                add
            } else {
                // This does not wake. Assigned/held/in-transit tokens remain
                // accounted for and will pay the remaining debt on return.
                let forgotten = self.semaphore.forget_permits(state.total - limit);
                state.total -= forgotten;
                0
            }
        };
        if add != 0 {
            self.semaphore.add_permits(add);
        }
    }

    pub async fn acquire_owned(self: Arc<Self>) -> Result<Permit, AcquireError> {
        loop {
            let raw = self
                .semaphore
                .clone()
                .acquire_owned()
                .await
                .map_err(|_| AcquireError)?;
            let admitted = {
                let mut state = self.lock();
                if state.closed {
                    Err(AcquireError)
                } else if state.active < state.limit {
                    state.active += 1;
                    Ok(true)
                } else {
                    // This raw token was assigned before/during shrink but
                    // never admitted. total >= active + 1 > limit here.
                    state.total -= 1;
                    Ok(false)
                }
            };
            match admitted {
                Ok(true) => {
                    return Ok(Permit {
                        budget: self,
                        raw: Some(raw),
                    });
                }
                Ok(false) => raw.forget(),
                Err(error) => {
                    drop(raw);
                    return Err(error);
                }
            }
        }
    }

    pub fn try_acquire_owned(self: Arc<Self>) -> Result<Permit, TryAcquireError> {
        let raw = {
            let mut state = self.lock();
            if state.closed {
                return Err(TryAcquireError::Closed);
            }
            if state.active >= state.limit {
                return Err(TryAcquireError::NoPermits);
            }
            let raw = self.semaphore.clone().try_acquire_owned()?;
            state.active += 1;
            raw
        };
        Ok(Permit {
            budget: self,
            raw: Some(raw),
        })
    }

    fn lock(&self) -> MutexGuard<'_, State> {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

impl Drop for Permit {
    fn drop(&mut self) {
        let raw = self.raw.take().expect("permit owns one native token");
        let forget = {
            let mut state = self.budget.lock();
            state.active -= 1;
            if state.total > state.limit {
                state.total -= 1;
                true
            } else {
                false
            }
        };
        if forget {
            raw.forget();
        } else {
            // Releasing may immediately invoke a caller-supplied waker.
            drop(raw);
        }
    }
}

#[cfg(test)]
mod tests;
