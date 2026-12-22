//! One answer read from the secret backend, kept in memory for a short time, so that
//! agents cannot make the broker read secrets as often as they like. Only for showing
//! something: whatever decides or uses access reads the backend itself.

use std::fmt;
use std::ops::Range;
use std::sync::{Mutex, MutexGuard, PoisonError};

use crate::requests::Clock;

/// How long a whole answer is given again, in seconds from the start of its read.
const WHOLE_SECS: i64 = 60;

/// How long any answer is given again at least, in seconds from the end of its read.
const AFTER_READ_SECS: i64 = 5;

/// The last answer read, the same for whoever asks.
pub(crate) struct Kept<T> {
    /// Held while reading, so that concurrent calls make one read.
    reading: tokio::sync::Mutex<()>,
    last: Mutex<Last<T>>,
}

struct Last<T> {
    /// The answer, and the times at which it is given.
    answer: Option<(Range<i64>, T)>,
    /// How often this was forgotten. What a read finds is dropped if that happened
    /// while it ran: it may have found what has been replaced since.
    forgotten: u64,
}

impl<T> Default for Kept<T> {
    fn default() -> Self {
        Self {
            reading: tokio::sync::Mutex::default(),
            last: Mutex::new(Last {
                answer: None,
                forgotten: 0,
            }),
        }
    }
}

impl<T> fmt::Debug for Kept<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Kept").finish_non_exhaustive()
    }
}

impl<T: Clone> Kept<T> {
    /// The answer kept, or what `read` finds: kept for [`AFTER_READ_SECS`] from the end of
    /// the read, so that the calls that waited for a slow one get what it found, and, if
    /// `whole` says that nothing is missing, for [`WHOLE_SECS`] from its start if that
    /// ends later. Nothing is kept by an unusable clock, which may stand still.
    ///
    /// Run it on a task of its own, so that a caller that hangs up does not lose what
    /// the read finds and cause another.
    pub(crate) async fn get_or_read(
        &self,
        clock: &dyn Clock,
        whole: impl FnOnce(&T) -> bool,
        read: impl Future<Output = T>,
    ) -> T {
        let _reading = self.reading.lock().await;
        let began = clock.usable_now();
        let forgotten = {
            let last = self.last();
            if let Some((given, answer)) = &last.answer
                && began.is_some_and(|now| given.contains(&now))
            {
                return answer.clone();
            }
            last.forgotten
        };
        let answer = read.await;
        let after_read = clock
            .usable_now()
            .map(|ended| ended..ended.saturating_add(AFTER_READ_SECS));
        let given = if whole(&answer) {
            began.zip(after_read).map(|(began, after_read)| {
                began..after_read.end.max(began.saturating_add(WHOLE_SECS))
            })
        } else {
            after_read
        };
        let mut last = self.last();
        if last.forgotten == forgotten {
            last.answer = given.map(|given| (given, answer.clone()));
        }
        drop(last);
        answer
    }

    /// Have the next call read again. Does not wait for a read that is running.
    pub(crate) fn forget(&self) {
        let mut last = self.last();
        last.answer = None;
        last.forgotten = last.forgotten.wrapping_add(1);
    }

    fn last(&self) -> MutexGuard<'_, Last<T>> {
        // Each step under the lock leaves the answer whole.
        self.last.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicI64, AtomicU32, Ordering};

    use super::Kept;
    use crate::requests::{Clock, FAR_FUTURE};

    const NOW: i64 = 1_800_000_000;

    struct TestClock(AtomicI64);

    impl TestClock {
        fn set(&self, now: i64) {
            self.0.store(now, Ordering::SeqCst);
        }
    }

    impl Clock for TestClock {
        fn now(&self) -> i64 {
            self.0.load(Ordering::SeqCst)
        }
    }

    /// Something to read that answers how often it was read, and moves the clock by
    /// `takes` while it is.
    struct Source {
        clock: TestClock,
        kept: Kept<u32>,
        reads: AtomicU32,
    }

    impl Source {
        fn new() -> Self {
            Self {
                clock: TestClock(AtomicI64::new(NOW)),
                kept: Kept::default(),
                reads: AtomicU32::new(0),
            }
        }

        async fn ask(&self, whole: bool, takes: i64) -> u32 {
            let read = async {
                // Lets a concurrent call run, which must wait.
                tokio::task::yield_now().await;
                self.clock.0.fetch_add(takes, Ordering::SeqCst);
                self.reads.fetch_add(1, Ordering::SeqCst) + 1
            };
            self.kept.get_or_read(&self.clock, |_| whole, read).await
        }
    }

    #[tokio::test]
    async fn a_whole_answer_ends_a_minute_after_its_read_began() {
        let source = Source::new();
        assert_eq!(source.ask(true, 10).await, 1);
        source.clock.set(NOW + 59);
        assert_eq!(source.ask(true, 0).await, 1);
        source.clock.set(NOW + 60);
        assert_eq!(source.ask(true, 0).await, 2);
        // Nor is it given after the clock went back.
        source.clock.set(NOW);
        assert_eq!(source.ask(true, 0).await, 3);
    }

    /// Else each caller that waited for a read of a minute would read again, in turn.
    #[tokio::test]
    async fn a_whole_answer_that_took_long_is_kept_five_seconds_after_its_read() {
        for takes in [56, 60, 90] {
            let source = Source::new();
            let answers = tokio::join!(source.ask(true, takes), source.ask(true, takes));
            assert_eq!(answers, (1, 1), "{takes}");
            source.clock.set(NOW + takes + 4);
            assert_eq!(source.ask(true, 0).await, 1, "{takes}");
            source.clock.set(NOW + takes + 5);
            assert_eq!(source.ask(true, 0).await, 2, "{takes}");
        }
    }

    #[tokio::test]
    async fn an_incomplete_answer_ends_five_seconds_after_its_read_did() {
        let source = Source::new();
        assert_eq!(source.ask(false, 30).await, 1);
        source.clock.set(NOW + 34);
        assert_eq!(source.ask(false, 0).await, 1);
        source.clock.set(NOW + 35);
        assert_eq!(source.ask(false, 0).await, 2);
    }

    #[tokio::test]
    async fn concurrent_calls_make_one_read() {
        let source = Source::new();
        let answers = tokio::join!(
            source.ask(true, 0),
            source.ask(true, 0),
            source.ask(true, 0)
        );
        assert_eq!(answers, (1, 1, 1));
    }

    #[tokio::test]
    async fn an_answer_read_while_it_was_forgotten_is_not_kept() {
        let source = Source::new();
        let forgetting = async { source.kept.forget() };
        let (first, ()) = tokio::join!(source.ask(true, 0), forgetting);
        assert_eq!(first, 1);
        assert_eq!(source.ask(true, 0).await, 2);
        source.kept.forget();
        assert_eq!(source.ask(true, 0).await, 3);
    }

    /// It may stand still, and the answer would then never end.
    #[tokio::test]
    async fn an_unusable_clock_keeps_nothing() {
        let source = Source::new();
        source.clock.set(FAR_FUTURE);
        for whole in [true, false] {
            let first = source.ask(whole, 0).await;
            assert_eq!(source.ask(whole, 0).await, first + 1);
        }
    }
}
