//! Reading the audit log from a test, and making it refuse entries.
//!
//! The `wait_for_*` helpers wait for entries the broker writes after its HTTP response,
//! so a test never misses a late one.

use std::time::Duration;

use serde_json::Value;
use sqlx::{PgPool, Postgres, Transaction};

pub use crate::limit::Lowered;
use crate::test_wait;

/// The audit log of `pool` as JSON lines, each ending in `\n`, as one string.
///
/// # Panics
/// If the log cannot be read.
pub async fn audit_text(pool: &PgPool) -> String {
    let lines: Vec<String> = sqlx::query_scalar("SELECT line FROM audit_entries ORDER BY seq")
        .fetch_all(pool)
        .await
        .expect("read the audit log");
    lines.into_iter().map(|line| line + "\n").collect()
}

/// The audit log's lines, parsed. Each value is the whole line:
/// the entry's `event` is under `"event"`.
///
/// # Panics
/// If the log cannot be read or a line is not JSON.
pub async fn audit_entries(pool: &PgPool) -> Vec<Value> {
    audit_text(pool)
        .await
        .lines()
        .map(|line| serde_json::from_str(line).unwrap_or_else(|e| panic!("audit line {line}: {e}")))
        .collect()
}

/// The `event` of every entry whose `event.type` is `kind`, oldest first.
///
/// # Panics
/// As [`audit_entries`].
pub async fn audit_events(pool: &PgPool, kind: &str) -> Vec<Value> {
    audit_entries(pool)
        .await
        .into_iter()
        .map(|entry| entry["event"].clone())
        .filter(|event| event["type"] == kind)
        .collect()
}

/// Wait until the log holds entries for which `found` is true, and return all entries
/// at that moment.
///
/// # Panics
/// After [`test_wait::HANG`], naming `what`.
pub async fn wait_for_audit(
    pool: &PgPool,
    what: &str,
    mut found: impl FnMut(&[Value]) -> bool,
) -> Vec<Value> {
    test_wait::within_hang(what, async {
        loop {
            let entries = audit_entries(pool).await;
            if found(&entries) {
                return entries;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
}

/// Wait until the log holds at least `count` entries of type `kind`, and
/// return their events, oldest first.
///
/// # Panics
/// After [`test_wait::HANG`].
pub async fn wait_for_audit_kind(pool: &PgPool, kind: &str, count: usize) -> Vec<Value> {
    let is_kind = |entry: &&Value| entry["event"]["type"] == kind;
    let what = format!("{count} audit entries of type {kind}");
    wait_for_audit(pool, &what, |entries| {
        entries.iter().filter(is_kind).count() >= count
    })
    .await;
    audit_events(pool, kind).await
}

/// Make the log refuse every entry, as one that lost its last entry does, until
/// [`repair_audit_log`]. Only the entry recorded as the last one changes, so the log works
/// again at once then, unless all of it was checked meanwhile: that refusal stays until
/// the next check of the whole log.
///
/// # Panics
/// If the database cannot be changed.
pub async fn break_audit_log(pool: &PgPool) {
    sqlx::query(
        "INSERT INTO audit_head (id, seq, hash) VALUES (1, 1, repeat('0', 64)) \
         ON CONFLICT (id) DO UPDATE SET seq = audit_head.seq + 1",
    )
    .execute(pool)
    .await
    .expect("break the audit log");
}

/// Undo one [`break_audit_log`].
///
/// # Panics
/// If the database cannot be changed, or the log was not broken.
pub async fn repair_audit_log(pool: &PgPool) {
    let repaired = sqlx::query("UPDATE audit_head SET seq = seq - 1 WHERE seq > 0")
        .execute(pool)
        .await
        .expect("repair the audit log");
    assert_eq!(repaired.rows_affected(), 1, "the audit log was not broken");
}

/// Have each writer that starts from now on give up on the write lock after a tenth of a
/// second instead of 5 s, until the result is dropped. Call this once another writer holds
/// the lock ([`hold_write_lock`]), and drop the result after that one has let go: only those
/// that cannot get it have the short limit then, so a machine that is slow fails no other.
pub fn give_up_on_the_lock_soon() -> Lowered {
    crate::requests::LOCK_TIMEOUT_MS.lower(100)
}

/// Have storing and reading what the owner was told of the log give up on a database that
/// hangs after 50 ms instead of 2 s, until the result is dropped. The owner is told all the
/// same.
pub fn give_up_on_the_notices_soon() -> Lowered {
    crate::audit::DATABASE_WAIT_MS.lower(50)
}

/// Have `most` entries about what already happened wait in the database instead of 1000, until
/// the result is dropped.
pub fn let_fewer_entries_wait(most: u64) -> Lowered {
    crate::audit::MAX_WAITING.lower(most)
}

/// Have the broker look every `ms` milliseconds, instead of 200, whether a call that it is sending may
/// go on, until the result is dropped. Each look reads the database, and many calls can be sent at
/// once.
pub fn look_at_calls_every(ms: u64) -> Lowered {
    let ms = std::env::var("LAB_LOOK").map_or(ms, |n| n.parse().unwrap());
    crate::operation::LOOK_AGAIN_MS.lower(ms)
}

/// What `ended` gives. That waits until the broker finds that calls which it is sending may not go on,
/// for which it looks every 200 ms: that time passes at once, and again every 50 ms, as a look that
/// was under way before can have found nothing.
///
/// # Panics
/// On a runtime with several threads, whose time cannot be moved.
pub async fn looking_again<T>(ended: impl Future<Output = T>) -> T {
    let mut ended = std::pin::pin!(ended);
    loop {
        let next_look = Duration::from_millis(crate::operation::LOOK_AGAIN_MS.get());
        test_wait::pass(next_look).await;
        tokio::select! {
            given = &mut ended => return given,
            () = tokio::time::sleep(Duration::from_millis(50)) => {}
        }
    }
}

/// Let an agent make `most` token calls a minute that the device cache may answer or that name no
/// permissions, instead of 600, until the result is dropped. Call this before the broker is made.
pub fn allow_fewer_token_calls(most: u64) -> Lowered {
    crate::requests::TOKEN_CALLS.lower(most)
}

/// Hold the write lock of the database, as another writer does, until the result is
/// dropped: an append waits for it, and gives up after 5 s.
///
/// # Panics
/// If the lock cannot be taken.
pub async fn hold_write_lock(pool: &PgPool) -> Transaction<'static, Postgres> {
    let mut tx = pool.begin().await.expect("start a transaction");
    crate::requests::lock_writes(&mut tx)
        .await
        .expect("take the write lock");
    tx
}
