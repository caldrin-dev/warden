//! Ends the process when work that everything else waits for stops moving.
//!
//! A connection to the database can die without an error, and sqlx then waits for its
//! answer for good. Nothing inside the process can tell which connection it is, so it ends
//! and its supervisor starts it again, as when the whole database is lost.

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use tokio::sync::{Mutex, OwnedMutexGuard, TryLockError, watch};

use super::Requests;
use crate::limit::Limit;

/// Longest watched work may go without moving, in milliseconds. More than any one step takes
/// on a database that still answers. The longest is a change that ends access: 15 s to
/// begin, 10 s for a statement, 2 s for each audit entry and 32 s for the commit, and all of
/// that once more without the log. A change under the lock is one transaction like that
/// and some short reads. Neither the secret backend nor GitHub is asked under it.
pub(crate) static STUCK_AFTER_MS: Limit = Limit::new(180_000);

/// How many checks in a row must find the same step under way. Checks are counted, and not
/// the time, so that a process that was frozen or a computer that slept counts as one.
const CHECKS: u32 = 36;

/// Work that one task at a time does.
pub(super) struct Work {
    what: &'static str,
    /// Odd while the work is under way. Every change is a sign of progress.
    step: AtomicU64,
}

impl Work {
    pub(super) const fn new(what: &'static str) -> Self {
        Self {
            what,
            step: AtomicU64::new(0),
        }
    }

    /// The work is under way until the result is dropped.
    pub(super) fn begin(self: &Arc<Self>) -> UnderWay {
        self.step.fetch_add(1, Ordering::Relaxed);
        UnderWay(Arc::clone(self))
    }

    /// Whoever does the work, if anyone, got further.
    pub(super) fn moved(&self) {
        self.step.fetch_add(2, Ordering::Relaxed);
    }

    /// The step under way.
    pub(super) fn step(&self) -> Option<u64> {
        Some(self.step.load(Ordering::Relaxed)).filter(|step| step % 2 == 1)
    }
}

pub(super) struct UnderWay(Arc<Work>);

impl UnderWay {
    pub(super) fn moved(&self) {
        self.0.moved();
    }
}

impl Drop for UnderWay {
    fn drop(&mut self) {
        self.0.step.fetch_add(1, Ordering::Relaxed);
    }
}

/// A lock that is watched for as long as someone holds it. Waiting for it is not holding it.
#[derive(Clone)]
pub(super) struct WatchedLock {
    lock: Arc<Mutex<()>>,
    pub(super) work: Arc<Work>,
}

/// The lock is held while this lives.
pub(super) struct Held {
    /// Dropped first, so before anyone else holds the lock.
    pub(super) work: UnderWay,
    _lock: OwnedMutexGuard<()>,
}

impl WatchedLock {
    pub(super) fn new(what: &'static str) -> Self {
        Self {
            lock: Arc::default(),
            work: Arc::new(Work::new(what)),
        }
    }

    pub(super) async fn lock(&self) -> Held {
        self.held(Arc::clone(&self.lock).lock_owned().await)
    }

    pub(super) fn try_lock(&self) -> Result<Held, TryLockError> {
        Ok(self.held(Arc::clone(&self.lock).try_lock_owned()?))
    }

    fn held(&self, lock: OwnedMutexGuard<()>) -> Held {
        Held {
            work: self.work.begin(),
            _lock: lock,
        }
    }
}

/// What the first of `works` to be stuck is.
async fn stuck(works: [&Work; 3]) -> &'static str {
    let mut seen = works.map(|work| (work, None, 0));
    loop {
        tokio::time::sleep(Duration::from_millis(STUCK_AFTER_MS.get()) / CHECKS).await;
        for (work, last, checks) in &mut seen {
            let step = work.step();
            if step.is_none() || step != *last {
                (*last, *checks) = (step, 0);
                continue;
            }
            *checks += 1;
            if *checks == CHECKS {
                return work.what;
            }
        }
    }
}

impl Requests {
    /// Whoever holds the lock on changes, or sweeps, got further: for work that both do and
    /// that has no fixed length.
    pub(super) fn moved(&self) {
        self.sweeping.moved();
        self.recorded_change.work.moved();
    }

    /// Call `give_up`, which ends the process, once the sweep, a change that gives access or
    /// the writing of the waiting entries is stuck. Returns when `stop` changes: a stop has
    /// a time limit of its own.
    pub async fn watch(&self, mut stop: watch::Receiver<bool>, give_up: impl FnOnce()) {
        let works = [
            &*self.sweeping,
            &*self.recorded_change.work,
            &*self.entry_writer.work,
        ];
        tokio::select! {
            what = stuck(works) => {
                tracing::error!(
                    stuck = what,
                    "no progress for {} s: a connection to the database may have died; exiting, to be started again",
                    Duration::from_millis(STUCK_AFTER_MS.get()).as_secs()
                );
                give_up();
            }
            _ = stop.changed() => {}
        }
    }
}

#[cfg(test)]
#[cfg(feature = "testkit")]
mod tests;
