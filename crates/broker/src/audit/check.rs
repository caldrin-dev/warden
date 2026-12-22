//! Looking at the log between entries, so that a cut is found without one.

use std::sync::Arc;

use super::{AuditError, AuditLog, FileLock, Head, State, join_error, read_since};

impl AuditError {
    /// Whether the log is refused because it is not the one warden wrote: it was cut,
    /// replaced or changed. The others say that it could not be read or written, which
    /// says nothing of what it holds.
    #[must_use]
    pub const fn is_refusal(&self) -> bool {
        matches!(
            self,
            Self::Malformed { .. }
                | Self::BrokenChain { .. }
                | Self::SeqGap { .. }
                | Self::PrefixChanged { .. }
                | Self::Replaced
                | Self::KnownEntryMissing { .. }
                | Self::UnreadableLastLine { .. }
        )
    }
}

impl AuditLog {
    /// Check the log as each append does before it writes, and write nothing. A log
    /// that a failed write left unusable is checked too: it may also have been cut.
    ///
    /// # Errors
    /// What an append would be refused for, or why the log could not be checked.
    pub(crate) async fn check(&self) -> Result<(), AuditError> {
        let mut state = Arc::clone(&self.state).lock_owned().await;
        // On its own task, as an append: dropping this future must not lose the state.
        tokio::spawn(async move {
            state.ask_known().await;
            let (mut state, read) = tokio::task::spawn_blocking(move || {
                let read = check_blocking(&state);
                (state, read)
            })
            .await
            .map_err(join_error)?;
            // Together: once the log is known to hold the database's entry, only this
            // later position is looked for.
            state.head = read?;
            state.holds_known = true;
            Ok(())
        })
        .await
        .map_err(join_error)?
    }
}

/// The position after the last complete line, if the log is still the one known here.
fn check_blocking(state: &State) -> Result<Head, AuditError> {
    let _lock = FileLock::acquire_within(&state.file, state.lock_wait)?;
    read_since(state).map(|(head, _)| head)
}
