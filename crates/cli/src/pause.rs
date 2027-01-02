//! The pauses between two looks at something. A test has each end soon, by a variable that
//! only the `testkit` feature reads, which no release has: there, a pause is a constant.

use std::time::Duration;

/// How many milliseconds every longer pause takes instead.
#[cfg(feature = "testkit")]
const SHORTENED: &str = "WARDEN_TEST_PAUSE_MS";

pub(crate) struct Pause(Duration);

impl Pause {
    pub(crate) const fn new(length: Duration) -> Self {
        Self(length)
    }

    pub(crate) fn length(&self) -> Duration {
        #[cfg(feature = "testkit")]
        if let Ok(shortened) = std::env::var(SHORTENED)
            && let Ok(shortened) = shortened.parse()
        {
            return self.0.min(Duration::from_millis(shortened));
        }
        self.0
    }
}
