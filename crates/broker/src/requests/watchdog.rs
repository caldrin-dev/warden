//! Ends the process when work that everything else waits for stops moving.
//!
//! A connection to the database can die without an error, and sqlx then waits for its
//! answer for good. Nothing inside the process can tell which connection it is, so it ends
//! and its supervisor starts it again, as when the whole database is lost.

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use tokio::sync::{Mutex, OwnedMutexGuard, TryLockError, watch};
use tokio::task::JoinHandle;

use super::Requests;
use super::expiry::sweep_loop;
use crate::limit::Limit;

/// Longest watched work may go without moving, in milliseconds.
///
/// Far above any work on a database that answers, and not a sum of its limits. A statement
/// waits 30 s at most for a connection, and `PostgreSQL` ends it after 30 s, or after 10 s
/// of waiting for a lock (`store::open_serving`). A transaction begins within 15 s, and its
/// last statement and commit take 42 s at most. Work makes a few of these without a sign of
/// progress, or many that take milliseconds each, so nearly all of them would have to take
/// all of their time, and still succeed. Neither the secret backend nor GitHub is asked
/// under the lock.
///
/// One case can exceed it: `PostgreSQL` does not end a commit that waits for a synchronous
/// standby. While none answers, nothing can be written, and a restart does not help.
pub(crate) static STUCK_AFTER_MS: Limit = Limit::new(600_000);

/// How many checks in a row must find the same step under way. Checks are counted, and not
/// the time, so that a process that was frozen or a computer that slept counts as one.
const CHECKS: u32 = 60;

/// Longest the exit waits for what is held in memory to be written, which gives up by
/// itself a little earlier: after [`super::revocation::WRITE_WAIT`].
const FLUSH_WAIT: Duration = Duration::from_secs(3);

/// Have `flush` run for [`FLUSH_WAIT`] at most. It cannot keep the process from ending, not
/// even by a panic.
async fn before_exit(flush: impl Future<Output = ()> + Send + 'static) {
    match tokio::time::timeout(FLUSH_WAIT, tokio::spawn(flush)).await {
        Ok(Ok(())) => {}
        Ok(Err(error)) => tracing::error!(%error, "writing what was held in memory broke off"),
        Err(_) => tracing::error!("what was held in memory was not written in time"),
    }
}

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
        UnderWay {
            work: Arc::clone(self),
            stays_after_panic: false,
        }
    }

    /// As [`Work::begin`], for work that nobody takes up again after a panic: it then stays
    /// under way, and never moves.
    pub(super) fn begin_or_break_off(self: &Arc<Self>) -> UnderWay {
        let mut under_way = self.begin();
        under_way.stays_after_panic = true;
        under_way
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

pub(super) struct UnderWay {
    work: Arc<Work>,
    stays_after_panic: bool,
}

impl UnderWay {
    pub(super) fn moved(&self) {
        self.work.moved();
    }

    /// Wait for `turn`, which others have before this work. Each of them has limits of its
    /// own, but there can be many, so the work does not count as under way meanwhile.
    pub(super) async fn wait_for<T>(&self, turn: impl Future<Output = T>) -> T {
        self.work.step.fetch_add(1, Ordering::Relaxed);
        let _waiting = Waiting(&self.work);
        turn.await
    }
}

impl Drop for UnderWay {
    fn drop(&mut self) {
        if self.stays_after_panic && std::thread::panicking() {
            return;
        }
        self.work.step.fetch_add(1, Ordering::Relaxed);
    }
}

/// The work is under way again, at the step where it was, once this is dropped.
struct Waiting<'a>(&'a Work);

impl Drop for Waiting<'_> {
    fn drop(&mut self) {
        self.0.step.fetch_sub(1, Ordering::Relaxed);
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
            // It ends after a panic too: the lock is free again then.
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

    /// Sweep every `every` until `stop` changes, on the task that this returns. `exit`,
    /// which ends the process, is called once the sweep, a change that gives access or the
    /// writing of the waiting entries is stuck.
    pub fn start_sweeping(
        &self,
        every: Duration,
        stop: &watch::Receiver<bool>,
        exit: impl FnOnce() + Send + 'static,
    ) -> JoinHandle<()> {
        let (watched, stop_watching) = (self.clone(), stop.clone());
        tokio::spawn(async move { watched.watch(stop_watching, exit).await });
        tokio::spawn(sweep_loop(self.clone(), every, stop.clone()))
    }

    /// Call `give_up`, which ends the process, once the sweep, a change that gives access or
    /// the writing of the waiting entries is stuck. What is held in memory is written first,
    /// if that works within [`FLUSH_WAIT`]. Returns when `stop` changes: a stop has a time
    /// limit of its own.
    async fn watch(&self, mut stop: watch::Receiver<bool>, give_up: impl FnOnce()) {
        let works = [
            &*self.sweeping,
            &*self.recorded_change.work,
            &*self.entry_writer.work,
        ];
        let what = tokio::select! {
            what = stuck(works) => what,
            _ = stop.changed() => return,
        };
        tracing::error!(
            stuck = what,
            "no progress for {} s: a connection to the database may have died; exiting, to be started again",
            Duration::from_millis(STUCK_AFTER_MS.get()).as_secs()
        );
        let this = self.clone();
        before_exit(async move { this.flush_held_at_shutdown().await }).await;
        give_up();
    }
}

#[cfg(test)]
#[cfg(feature = "testkit")]
mod tests;
