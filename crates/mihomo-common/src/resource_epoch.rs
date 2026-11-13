//! Serialize persistent writes with runtime publication. The publication lock
//! is separate from the short lock used to pin a runtime generation.
use std::fmt;
use std::io;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, Weak};

struct Identity {
    active: AtomicBool,
    published: AtomicBool,
}

/// An opaque write capability belonging to one runtime generation. Clones
/// share its identity; candidates share the fence but cannot write yet.
#[derive(Clone)]
pub struct ResourceEpoch {
    current: Arc<Mutex<Weak<Identity>>>,
    identity: Arc<Identity>,
    writes_blocked: Arc<AtomicBool>,
}

impl fmt::Debug for ResourceEpoch {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ResourceEpoch")
            .finish_non_exhaustive()
    }
}

impl ResourceEpoch {
    pub fn active() -> Self {
        let identity = Arc::new(Identity {
            active: AtomicBool::new(true),
            published: AtomicBool::new(true),
        });
        Self {
            current: Arc::new(Mutex::new(Arc::downgrade(&identity))),
            identity,
            writes_blocked: Arc::new(AtomicBool::new(false)),
        }
    }

    pub fn candidate(&self) -> Self {
        Self {
            current: self.current.clone(),
            writes_blocked: self.writes_blocked.clone(),
            identity: Arc::new(Identity {
                active: AtomicBool::new(false),
                published: AtomicBool::new(false),
            }),
        }
    }

    /// A nonblocking hint for preparation. Actual writes must still use
    /// with_current, which checks identity again while holding the fence.
    pub fn is_current(&self) -> io::Result<bool> {
        if self.writes_blocked.load(Ordering::Acquire) {
            return Err(unavailable());
        }
        Ok(self.identity.active.load(Ordering::Acquire))
    }

    /// Fail closed after a cache rollback cannot restore its predecessor.
    /// Call inside the publication/write fence; this never reacquires it.
    /// Existing snapshots and flows remain usable, but all persistent writers
    /// and later publications require operator recovery and a fresh runtime.
    pub fn block_writes(&self) {
        self.writes_blocked.store(true, Ordering::Release);
    }

    /// A preparation hint distinguishing an unpublished candidate from a
    /// retired owner. The coordinator must serialize setup with publication.
    pub fn is_unpublished(&self) -> bool {
        !self.identity.published.load(Ordering::Acquire)
    }

    /// Live mutable resources may only be inherited by owners whose writes
    /// and publication use the same fence. A shared connection registry alone
    /// does not establish that relationship.
    pub fn shares_fence(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.current, &other.current)
    }

    /// Run a complete write/publication operation on a blocking worker. A
    /// retired or unpublished capability never invokes the callback.
    /// Callbacks must not recursively acquire this same fence.
    pub fn with_current<T>(&self, write: impl FnOnce() -> io::Result<T>) -> io::Result<T> {
        let current = self.current.lock().map_err(|_| unavailable())?;
        if self.writes_blocked.load(Ordering::Acquire) {
            return Err(unavailable());
        }
        if !current.ptr_eq(&Arc::downgrade(&self.identity)) {
            return Err(io::Error::new(
                io::ErrorKind::Interrupted,
                "runtime resource owner is not current",
            ));
        }
        write()
    }

    /// Wait for earlier writes, then perform a short runtime publication.
    /// Failed commits leave both capabilities unchanged and allow retry. This
    /// is not a multi-file transaction and does not undo callback side effects.
    pub fn publish_after<T, E>(
        &self,
        commit: impl FnOnce() -> Result<T, E>,
    ) -> io::Result<Result<T, E>> {
        let mut current = self.current.lock().map_err(|_| unavailable())?;
        if self.writes_blocked.load(Ordering::Acquire) {
            return Err(unavailable());
        }
        if self.identity.published.load(Ordering::Relaxed) {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                "runtime resource owner was already published",
            ));
        }
        let result = commit();
        if result.is_ok() {
            if let Some(previous) = current.upgrade() {
                previous.active.store(false, Ordering::Release);
            }
            self.identity.published.store(true, Ordering::Relaxed);
            self.identity.active.store(true, Ordering::Release);
            *current = Arc::downgrade(&self.identity);
        }
        Ok(result)
    }
}

fn unavailable() -> io::Error {
    io::Error::other("runtime resource publication is unavailable")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::mpsc;
    use std::time::Duration;

    #[test]
    fn unpublished_and_retired_capabilities_never_run_a_write_callback() {
        let initial = ResourceEpoch::active();
        let candidate = initial.candidate();
        assert!(!initial.is_unpublished());
        assert!(candidate.is_unpublished());
        assert!(initial.shares_fence(&candidate));
        assert!(!initial.shares_fence(&ResourceEpoch::active()));
        assert!(!candidate.is_current().unwrap());
        assert_eq!(
            candidate
                .with_current::<()>(|| panic!("unpublished write ran"))
                .unwrap_err()
                .kind(),
            io::ErrorKind::Interrupted
        );
        candidate
            .publish_after(|| Ok::<_, ()>(()))
            .unwrap()
            .unwrap();
        assert!(!initial.is_current().unwrap());
        assert!(candidate.is_current().unwrap());
        assert!(!initial.is_unpublished());
        assert!(!candidate.is_unpublished());
        assert_eq!(
            initial
                .with_current::<()>(|| panic!("retired write ran"))
                .unwrap_err()
                .kind(),
            io::ErrorKind::Interrupted
        );
        assert_eq!(candidate.with_current(|| Ok(42)).unwrap(), 42);
    }

    #[test]
    fn rejected_publication_keeps_old_writes_and_does_not_consume_the_candidate() {
        let initial = ResourceEpoch::active();
        let candidate = initial.candidate();
        assert_eq!(
            candidate.publish_after(|| Err::<(), _>("stale")).unwrap(),
            Err("stale")
        );
        assert!(initial.with_current(|| Ok(())).is_ok());
        assert!(!candidate.is_current().unwrap());
        candidate
            .publish_after(|| Ok::<_, ()>(()))
            .unwrap()
            .unwrap();
        assert!(candidate.with_current(|| Ok(())).is_ok());
    }

    #[test]
    fn old_and_already_current_owners_cannot_be_republished() {
        let initial = ResourceEpoch::active();
        assert_eq!(
            initial
                .publish_after::<(), ()>(|| panic!("current republished"))
                .unwrap_err()
                .kind(),
            io::ErrorKind::AlreadyExists
        );
        let candidate = initial.candidate();
        candidate
            .publish_after(|| Ok::<_, ()>(()))
            .unwrap()
            .unwrap();
        assert_eq!(
            initial
                .publish_after::<(), ()>(|| panic!("old republished"))
                .unwrap_err()
                .kind(),
            io::ErrorKind::AlreadyExists
        );
    }

    #[test]
    fn a_write_already_inside_the_fence_finishes_before_publication() {
        let initial = ResourceEpoch::active();
        let candidate = initial.candidate();
        let (entered, inside) = mpsc::channel();
        let (release, released) = mpsc::channel();
        let (committed, observed) = mpsc::channel();
        std::thread::scope(|scope| {
            let writer = initial.clone();
            scope.spawn(move || {
                writer
                    .with_current(|| {
                        entered.send(()).unwrap();
                        released.recv_timeout(Duration::from_secs(3)).unwrap();
                        Ok(())
                    })
                    .unwrap()
            });
            inside.recv_timeout(Duration::from_secs(3)).unwrap();
            scope.spawn(|| {
                candidate
                    .publish_after(|| {
                        committed.send(()).unwrap();
                        Ok::<_, ()>(())
                    })
                    .unwrap()
                    .unwrap()
            });
            assert!(observed.recv_timeout(Duration::from_millis(30)).is_err());
            // Preparation hints do not wait behind file IO.
            assert!(!candidate.is_current().unwrap());
            release.send(()).unwrap();
            observed.recv_timeout(Duration::from_secs(3)).unwrap();
        });
        assert!(candidate.is_current().unwrap());
        assert!(!initial.is_current().unwrap());
    }

    #[test]
    fn independent_runtime_owners_do_not_retire_each_other() {
        let first = ResourceEpoch::active();
        let second = ResourceEpoch::active();
        first
            .candidate()
            .publish_after(|| Ok::<_, ()>(()))
            .unwrap()
            .unwrap();
        assert!(!first.is_current().unwrap());
        assert!(second.with_current(|| Ok(())).is_ok());
    }
}
