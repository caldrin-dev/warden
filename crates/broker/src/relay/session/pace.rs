//! How often something may come: a burst at once, and then one at a time.

use std::time::Duration;

use tokio::time::Instant;

/// How often connections that do not log in may come: `burst` at once, and then one
/// more every `every`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Pace {
    /// How many may come at once, after a quiet while: at least 1.
    pub burst: u32,
    /// How long it takes until one more may come.
    pub every: Duration,
}

/// What of a [`Pace`]'s burst is spent.
#[derive(Debug, Default)]
pub(super) struct Spent {
    /// When the whole burst is available again; `None` or a time past means it is.
    whole_at: Option<Instant>,
    /// Whether [`Spent::first_held`] was told since the burst was last whole.
    held: bool,
}

impl Spent {
    /// Whether the whole burst is available at `now`.
    pub(super) fn is_whole(&self, now: Instant) -> bool {
        self.whole_at.is_none_or(|at| at <= now)
    }

    /// How long from `now` until one more may come: zero if one may now.
    pub(super) fn wait(&self, pace: Pace, now: Instant) -> Duration {
        (self.from(now) + pace.every).saturating_duration_since(now + pace.every * pace.burst)
    }

    /// One comes at `now`.
    pub(super) fn spend(&mut self, pace: Pace, now: Instant) {
        if self.is_whole(now) {
            self.held = false;
        }
        self.whole_at = Some(self.from(now) + pace.every);
    }

    /// One that came does not count after all.
    pub(super) fn give_back(&mut self, pace: Pace) {
        self.whole_at = self.whole_at.and_then(|at| at.checked_sub(pace.every));
    }

    /// The pace holds one back. True for the first since the burst was whole, so that it
    /// can be logged once and not for each.
    pub(super) const fn first_held(&mut self) -> bool {
        !std::mem::replace(&mut self.held, true)
    }

    fn from(&self, now: Instant) -> Instant {
        self.whole_at.map_or(now, |at| at.max(now))
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use tokio::time::Instant;

    use super::{Pace, Spent};

    #[test]
    fn holding_back_is_told_once_until_the_burst_is_whole_again() {
        let pace = Pace {
            burst: 2,
            every: Duration::from_secs(1),
        };
        let start = Instant::now();
        let at = |secs| start + Duration::from_secs(secs);
        let mut spent = Spent::default();
        spent.spend(pace, at(0));
        spent.spend(pace, at(0));
        assert_eq!(spent.wait(pace, at(0)), Duration::from_secs(1));
        assert!(spent.first_held());
        assert!(!spent.first_held());
        // One gets through, and one at once after a pause too short for the whole burst.
        spent.spend(pace, at(1));
        assert!(!spent.first_held());
        assert_eq!(spent.wait(pace, at(2)), Duration::ZERO);
        spent.spend(pace, at(2));
        assert!(!spent.first_held());

        assert!(spent.is_whole(at(10)));
        spent.spend(pace, at(10));
        spent.spend(pace, at(10));
        assert!(spent.first_held());
        assert!(!spent.first_held());
    }
}
