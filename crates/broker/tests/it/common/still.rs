//! A clock that only the test moves, for what tokio's time measures.

use std::sync::mpsc;

/// The clock stands still until this is dropped: only `tokio::time::advance` moves it, so the
/// time that a test takes adds nothing to what it measures. No timeout ends meanwhile.
#[must_use = "the clock runs again once this is dropped"]
pub(crate) struct StillClock {
    _held: mpsc::Sender<()>,
}

impl StillClock {
    pub(crate) fn new() -> Self {
        let (held, released) = mpsc::channel::<()>();
        // A paused clock does not advance by itself while a blocking task runs. This one
        // runs until the sender is dropped.
        tokio::task::spawn_blocking(move || released.recv());
        tokio::time::pause();
        Self { _held: held }
    }
}

impl Drop for StillClock {
    fn drop(&mut self) {
        tokio::time::resume();
    }
}
