//! The time, and what happens while the system clock cannot give it.
//!
//! An unusable clock reads as [`FAR_FUTURE`], so everything has expired. That lasts
//! only until the clock is repaired, which leaves two things to get right:
//!
//! - Whatever ends access goes by [`over_by`], as nothing may be left alone for
//!   having expired: it would be live again after the repair.
//! - Nothing may be dated by it, as that would never expire after the repair.
//!   [`require_usable_clock`](crate::identity::require_usable_clock) refuses whatever
//!   gives access before it begins, and the audit log takes no entry, which
//!   whatever gives access writes first.

use std::time::{SystemTime, UNIX_EPOCH};

/// What callers are told while the clock is unusable.
pub(crate) const CLOCK_WRONG: &str = "the server's clock is wrong: until it is set right, access \
                                      can be ended but not requested, approved or used";

/// Source of the current time, Unix seconds.
pub trait Clock: Send + Sync {
    /// Now, Unix seconds.
    fn now(&self) -> i64;

    /// Now, or `None` while the clock is unusable. Everything has then expired, but
    /// only until the clock is repaired: whatever would outlast that, such as
    /// deleting what has expired, asks here and waits.
    fn usable_now(&self) -> Option<i64> {
        Some(self.now()).filter(|now| *now < FAR_FUTURE)
    }
}

/// 9999-12-31T23:59:59Z: later than any end the broker stores, and still a date that
/// can be shown and added to.
pub const FAR_FUTURE: i64 = 253_402_300_799;

/// The most grants the owner is shown while the clock is unusable: every grant that ran
/// out by itself then looks live.
pub(crate) const LISTED_BY_WRONG_CLOCK: u32 = 100;

/// Whether `time` came from an unusable clock, so is no time to show or compare with.
pub(crate) const fn is_unusable(time: i64) -> bool {
    time >= FAR_FUTURE
}

/// The time by which whatever ends access, at `now`, takes a grant or a request to be
/// over already and leaves it alone. By an unusable clock, none is. The owner's lists
/// of what can be ended go by it too.
pub(crate) const fn over_by(now: i64) -> i64 {
    if is_unusable(now) { i64::MIN } else { now }
}

/// `time` in Unix seconds. A time that cannot be one, such as a clock before 1970,
/// gives [`FAR_FUTURE`]: everything has then expired, instead of nothing.
fn unix_secs(time: SystemTime) -> i64 {
    time.duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|d| i64::try_from(d.as_secs()).ok())
        .map_or(FAR_FUTURE, |secs| secs.min(FAR_FUTURE))
}

/// The system clock.
#[derive(Debug, Clone, Copy, Default)]
pub struct SystemClock;

impl Clock for SystemClock {
    fn now(&self) -> i64 {
        unix_secs(SystemTime::now())
    }
}

#[cfg(test)]
mod tests {
    use std::time::{Duration, UNIX_EPOCH};

    use super::unix_secs;

    /// An unusable clock must not keep anything alive: every end is in the past.
    #[test]
    fn a_time_before_the_epoch_is_past_every_expiry() {
        let year = 365 * 86_400;
        assert_eq!(unix_secs(UNIX_EPOCH + Duration::from_secs(5)), 5);
        let broken = unix_secs(UNIX_EPOCH - Duration::from_secs(1));
        assert!(broken > 1_800_000_000 + 1000 * year, "{broken}");
        // Callers add windows to the time.
        assert!(broken.checked_add(1000 * year).is_some());
    }
}
