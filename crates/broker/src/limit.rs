//! A fixed limit that a test can lower for a while, so that it reaches it soon. Only the
//! `testkit` feature builds that part, which no release has: there, this is a constant.

#[cfg(feature = "testkit")]
use std::sync::atomic::{AtomicU64, Ordering};

pub(crate) struct Limit {
    value: u64,
    /// What a test set instead, or [`NOT_LOWERED`].
    #[cfg(feature = "testkit")]
    lowered: AtomicU64,
}

#[cfg(feature = "testkit")]
const NOT_LOWERED: u64 = u64::MAX;

impl Limit {
    pub(crate) const fn new(value: u64) -> Self {
        Self {
            value,
            #[cfg(feature = "testkit")]
            lowered: AtomicU64::new(NOT_LOWERED),
        }
    }

    pub(crate) fn get(&self) -> u64 {
        #[cfg(feature = "testkit")]
        {
            let lowered = self.lowered.load(Ordering::Relaxed);
            if lowered != NOT_LOWERED {
                return lowered;
            }
        }
        self.value
    }

    /// Have the whole process use `value` until the result is dropped, and then what it used
    /// before. nextest gives each test a process of its own.
    #[cfg(feature = "testkit")]
    pub(crate) fn lower(&'static self, value: u64) -> Lowered {
        assert!(value < self.value, "{value} is not lower");
        let before = self.lowered.swap(value, Ordering::Relaxed);
        Lowered {
            limit: self,
            before,
        }
    }
}

/// A limit is lowered while this lives.
#[cfg(feature = "testkit")]
#[must_use = "the limit is as before once this is dropped"]
pub struct Lowered {
    limit: &'static Limit,
    /// What another one that is not dropped yet had set, or [`NOT_LOWERED`].
    before: u64,
}

#[cfg(feature = "testkit")]
impl Drop for Lowered {
    fn drop(&mut self) {
        self.limit.lowered.store(self.before, Ordering::Relaxed);
    }
}

#[cfg(test)]
mod tests {
    use super::Limit;

    #[test]
    fn a_limit_is_lowered_only_until_the_test_lets_go_of_it() {
        static LIMIT: Limit = Limit::new(10);
        assert_eq!(LIMIT.get(), 10);
        let lowered = LIMIT.lower(3);
        assert_eq!(LIMIT.get(), 3);
        // A helper that lowers it for itself leaves it as its caller had it.
        let again = LIMIT.lower(2);
        assert_eq!(LIMIT.get(), 2);
        drop(again);
        assert_eq!(LIMIT.get(), 3);
        drop(lowered);
        assert_eq!(LIMIT.get(), 10);
    }
}
