//! Looking at the log between entries, so that a cut is found without one.

use std::sync::Arc;

use super::known::Missed;
use super::{AuditError, AuditLog, FileLock, Head, State, join_error, read_since};
use crate::private_files::PrivateFileError;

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
                | Self::Private(
                    PrivateFileError::SymbolicLink { .. } | PrivateFileError::NotRegular { .. }
                )
        )
    }
}

impl AuditLog {
    /// Check the log as each append does before it writes, and write nothing. A log
    /// that a failed write left unusable is checked too, as it may also have been cut,
    /// and otherwise reported as [`AuditError::Poisoned`]: a full disk shows only when
    /// something is written.
    ///
    /// # Errors
    /// What an append would be refused for, or why the log could not be checked.
    pub(crate) async fn check(&self) -> Result<(), AuditError> {
        let mut state = Arc::clone(&self.state).lock_owned().await;
        // On its own task, as an append: dropping this future must not lose the state.
        tokio::spawn(async move {
            state.ask_known().await;
            let (mut state, read) = tokio::task::spawn_blocking(move || {
                let mut missed = state.missed.take();
                let read = check_blocking(&state, &mut missed);
                state.missed = missed;
                (state, read)
            })
            .await
            .map_err(join_error)?;
            // Together: once the log is known to hold the database's entry, only this
            // later position is looked for.
            state.head = read?;
            state.holds_known = true;
            if state.poisoned {
                return Err(AuditError::Poisoned);
            }
            Ok(())
        })
        .await
        .map_err(join_error)?
    }

    /// Keep the log busy until the result is dropped, as a write to a disk that no
    /// longer answers does. Only the `testkit` feature builds it.
    #[cfg(feature = "testkit")]
    pub async fn hold(&self) -> impl Send + use<> {
        Arc::clone(&self.state).lock_owned().await
    }
}

/// The position after the last complete line, if the log is still the one known here.
fn check_blocking(state: &State, missed: &mut Option<Missed>) -> Result<Head, AuditError> {
    let _lock = FileLock::acquire_within(&state.file, state.lock_wait)?;
    read_since(state, missed).map(|(head, _)| head)
}

#[cfg(test)]
mod tests {
    use std::fs::{File, OpenOptions};
    use std::io::Write as _;
    use std::os::unix::fs::symlink;
    use std::path::{Path, PathBuf};
    use std::time::Duration;

    use sqlx::SqlitePool;
    use warden_broker_proto::Id;

    use super::{AuditError, AuditLog};
    use crate::audit::AuditEvent;
    use crate::store;

    fn event() -> AuditEvent {
        AuditEvent::Denied { id: Id::random() }
    }

    /// A log of three entries that the database knows.
    async fn three_entries(dir: &Path) -> (AuditLog, SqlitePool, PathBuf) {
        let pool = store::open(&dir.join("warden.db")).await.unwrap();
        let path = dir.join("audit.jsonl");
        let log = AuditLog::open_with_database(&path, &pool).await.unwrap();
        for _ in 0..3 {
            log.append(event()).await.unwrap();
        }
        (log, pool, path)
    }

    /// The hash of the entry on `line`.
    fn hash_of(line: &str) -> String {
        let entry: serde_json::Value = serde_json::from_str(line).unwrap();
        entry["hash"].as_str().unwrap().to_owned()
    }

    async fn make_known(pool: &SqlitePool, seq: i64, hash: &str) {
        sqlx::query("UPDATE audit_head SET seq = ?, hash = ?")
            .bind(seq)
            .bind(hash)
            .execute(pool)
            .await
            .unwrap();
    }

    /// Write `content` over the file from its start, keeping its length.
    fn overwrite(path: &Path, content: &str) -> File {
        let mut file = OpenOptions::new().write(true).open(path).unwrap();
        file.write_all(content.as_bytes()).unwrap();
        file
    }

    /// Only a write finds a full disk, and nothing is written to look for one.
    #[tokio::test]
    async fn a_failed_write_is_remembered_and_is_no_refusal() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("audit.jsonl");
        let log = AuditLog::unwritable(&path);
        log.check().await.unwrap();
        log.append(event()).await.unwrap_err();
        let found = log.check().await.unwrap_err();
        assert!(matches!(found, AuditError::Poisoned), "{found:?}");
        assert!(!found.is_refusal());
        // Such a log can be cut too, which is worse.
        std::fs::remove_file(&path).unwrap();
        assert!(log.check().await.unwrap_err().is_refusal());
    }

    #[tokio::test]
    async fn anything_but_a_file_in_place_of_the_log_is_a_refusal() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("audit.jsonl");
        let elsewhere = dir.path().join("moved.jsonl");
        let log = AuditLog::open(&path).await.unwrap();
        log.append(event()).await.unwrap();
        std::fs::rename(&path, &elsewhere).unwrap();
        // To the file itself, to nothing, and to itself.
        for target in [&elsewhere, &dir.path().join("gone"), &path] {
            symlink(target, &path).unwrap();
            let running = log.check().await.unwrap_err();
            assert!(running.is_refusal(), "{target:?}: {running:?}");
            let Err(starting) = AuditLog::open(&path).await else {
                panic!("{target:?} was opened");
            };
            assert!(starting.is_refusal(), "{target:?}: {starting:?}");
            std::fs::remove_file(&path).unwrap();
        }
        std::fs::create_dir(&path).unwrap();
        assert!(log.check().await.unwrap_err().is_refusal());
        let Err(starting) = AuditLog::open(&path).await else {
            panic!("a directory was opened");
        };
        assert!(starting.is_refusal(), "{starting:?}");
    }

    /// Reading a whole log at each check would hold up every entry meanwhile.
    #[tokio::test]
    async fn a_search_that_failed_is_not_repeated_until_something_changes() {
        let dir = tempfile::tempdir().unwrap();
        let (log, pool, path) = three_entries(dir.path()).await;
        let whole = std::fs::read_to_string(&path).unwrap();
        let first = hash_of(whole.lines().next().unwrap());
        make_known(&pool, 1, &first).await;
        overwrite(&path, &whole.replacen("denied", "secret", 1));
        let written = std::fs::metadata(&path).unwrap().modified().unwrap();
        log.check().await.unwrap_err();

        // As it was, dated as if nothing had changed: only a search could tell.
        overwrite(&path, &whole).set_modified(written).unwrap();
        for _ in 0..2 {
            let found = log.check().await.unwrap_err();
            assert!(
                matches!(found, AuditError::KnownEntryMissing { .. }),
                "{found:?}"
            );
        }
        log.append(event()).await.unwrap_err();

        let later = written + Duration::from_secs(1);
        overwrite(&path, &whole).set_modified(later).unwrap();
        log.check().await.unwrap();
        log.append(event()).await.unwrap();
    }

    /// Every entry after the last one known here was just read, so an entry with a
    /// later number, or with that number and another hash, is in no earlier part.
    #[tokio::test]
    async fn an_entry_that_cannot_be_earlier_in_the_log_is_not_searched_for() {
        let dir = tempfile::tempdir().unwrap();
        let (log, pool, _) = three_entries(dir.path()).await;
        for (seq, is_searched) in [(9, false), (3, false), (2, true)] {
            make_known(&pool, seq, "another").await;
            let found = log.check().await.unwrap_err();
            assert!(
                matches!(found, AuditError::KnownEntryMissing { .. }),
                "{found:?}"
            );
            assert_eq!(log.state.lock().await.missed.is_some(), is_searched);
        }
    }

    /// Another entry to look for is another search.
    #[tokio::test]
    async fn a_failed_search_says_nothing_of_another_entry() {
        let dir = tempfile::tempdir().unwrap();
        let (log, pool, path) = three_entries(dir.path()).await;
        make_known(&pool, 2, "another").await;
        log.check().await.unwrap_err();
        let whole = std::fs::read_to_string(&path).unwrap();
        make_known(&pool, 2, &hash_of(whole.lines().nth(1).unwrap())).await;
        log.check().await.unwrap();
    }
}
