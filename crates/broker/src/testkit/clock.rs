//! A clock for tests that only moves when told to.

use std::sync::atomic::{AtomicBool, AtomicI64, Ordering};

use crate::requests::Clock;

/// A clock that only moves when told to.
#[derive(Debug)]
pub struct ManualClock(AtomicI64, AtomicBool);

impl ManualClock {
    /// A clock reading `now` (Unix seconds).
    #[must_use]
    pub const fn new(now: i64) -> Self {
        Self(AtomicI64::new(now), AtomicBool::new(false))
    }

    /// Follow wall time when an external issuer and a signed CLI use real clocks.
    pub fn follow_system(&self) {
        self.1.store(true, Ordering::SeqCst);
    }

    /// Move the clock forward by `secs`.
    pub fn advance(&self, secs: i64) {
        self.0.fetch_add(secs, Ordering::SeqCst);
    }

    /// Set the clock to `now`.
    pub fn set(&self, now: i64) {
        self.0.store(now, Ordering::SeqCst);
    }
}

impl Clock for ManualClock {
    fn now(&self) -> i64 {
        if self.1.load(Ordering::SeqCst) {
            return crate::requests::SystemClock.now();
        }
        self.0.load(Ordering::SeqCst)
    }
}
