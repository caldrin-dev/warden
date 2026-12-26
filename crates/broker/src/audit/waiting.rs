//! Storing an entry in `unwritten_audit`, where it waits for the log.
//!
//! An entry of a change that ends access is always stored, and so is one that a trigger of the
//! database stores. Entries about what already happened come from agents, as refusals do,
//! and for as long as the log takes nothing: past [`MAX_WAITING`] of them one more entry
//! counts the rest. Otherwise they could fill the disk, and then no revocation commits.

use std::collections::BTreeSet;
use std::sync::{Mutex, MutexGuard, PoisonError};

use sqlx::{PgConnection, Row as _};

use super::late::when;
use super::{AuditError, AuditEvent, AuditLog};
use crate::limit::Limit;

/// The most entries about what already happened that wait in the database. Those past it are
/// only counted.
pub(crate) static MAX_WAITING: Limit = Limit::new(1000);

/// Whether an entry that waits in the database can be left out when many do.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Keep {
    /// Never: it says how access ended, or how many entries were left out.
    Always,
    /// Past [`MAX_WAITING`]. It gives nothing, and the server's log has it.
    UpToLimit,
}

/// The entry that stands for `count` others, the first of them of the time `since`, which
/// were left out while `what` did not take them.
pub(super) fn summary(count: u64, since: i64, what: &str) -> AuditEvent {
    AuditEvent::Error {
        context: "audit".to_owned(),
        message: format!(
            "{count} entries since {} were not kept while the {what} did not take them; only the \
             server's log has them",
            when(since).trim_start_matches("at ")
        ),
    }
}

/// Store `event`, of a change of `now`, to wait for the log. Returns the row that holds or
/// counts it. The transaction on `conn` must hold the write lock.
pub(super) async fn store_waiting(
    conn: &mut PgConnection,
    event: &AuditEvent,
    now: i64,
    keep: Keep,
) -> Result<i64, AuditError> {
    if keep == Keep::Always {
        // Without naming `counted`, which stays NULL: a change that ends access stores its
        // entry on a database that lacks migration 0009 too.
        return Ok(sqlx::query_scalar(
            "INSERT INTO unwritten_audit (event, took_effect_at) VALUES ($1, $2) RETURNING id",
        )
        .bind(serde_json::to_string(event)?)
        .bind(now)
        .fetch_one(conn)
        .await?);
    }
    let waiting: i64 = sqlx::query_scalar("SELECT count(*) FROM unwritten_audit WHERE counted = 0")
        .fetch_one(&mut *conn)
        .await?;
    if waiting.unsigned_abs() < MAX_WAITING.get() {
        return insert(conn, event, now, 0).await;
    }
    // A summary counts only what came after the entries before it.
    let last = sqlx::query(
        "SELECT id, counted, took_effect_at FROM unwritten_audit WHERE counted IS NOT NULL \
         ORDER BY id DESC LIMIT 1",
    )
    .fetch_one(&mut *conn)
    .await?;
    let counted: i64 = last.try_get("counted")?;
    if counted == 0 {
        return insert(conn, &summary(1, now, "audit log"), now, 1).await;
    }
    let (id, since): (i64, i64) = (last.try_get("id")?, last.try_get("took_effect_at")?);
    let count = counted.saturating_add(1);
    let event = summary(count.unsigned_abs(), since, "audit log");
    sqlx::query("UPDATE unwritten_audit SET counted = $1, event = $2 WHERE id = $3")
        .bind(count)
        .bind(serde_json::to_string(&event)?)
        .bind(id)
        .execute(conn)
        .await?;
    Ok(id)
}

async fn insert(
    conn: &mut PgConnection,
    event: &AuditEvent,
    now: i64,
    counted: i64,
) -> Result<i64, AuditError> {
    Ok(sqlx::query_scalar(
        "INSERT INTO unwritten_audit (event, took_effect_at, counted) VALUES ($1, $2, $3) \
         RETURNING id",
    )
    .bind(serde_json::to_string(event)?)
    .bind(now)
    .bind(counted)
    .fetch_one(conn)
    .await?)
}

/// Remove the row `id`. `None` if it is gone. Otherwise the entry to write if it is a
/// summary, which can have counted more since it was read.
pub(super) async fn remove(
    conn: &mut PgConnection,
    id: i64,
) -> Result<Option<Option<AuditEvent>>, AuditError> {
    let removed = sqlx::query(
        "DELETE FROM unwritten_audit WHERE id = $1 RETURNING event, counted > 0 AS is_summary",
    )
    .bind(id)
    .fetch_optional(conn)
    .await?;
    let Some(row) = removed else { return Ok(None) };
    if row.try_get::<Option<bool>, _>("is_summary")? != Some(true) {
        return Ok(Some(None));
    }
    Ok(Some(Some(serde_json::from_str(row.try_get("event")?)?)))
}

/// Which rows of `unwritten_audit` need no line in the server's log any more, so that an entry
/// has one however often a sweep finds it waiting. Rows get their numbers under the write lock,
/// so they appear in order.
#[derive(Default)]
pub(crate) struct Logged(Mutex<LoggedRows>);

#[derive(Default)]
struct LoggedRows {
    /// The last row that a sweep looked at.
    up_to: i64,
    /// Those after it whose entry whoever stored it logs.
    later: BTreeSet<i64>,
}

impl Logged {
    fn rows(&self) -> MutexGuard<'_, LoggedRows> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The caller logs the entry of `row` itself. Call this before the commit that stores it,
    /// so that no sweep finds it first.
    pub(super) fn add(&self, row: i64) {
        let mut rows = self.rows();
        if row > rows.up_to {
            rows.later.insert(row);
        }
    }

    /// Undo [`Logged::add`] for `stored`, whose commit was not confirmed: the caller does not
    /// say that they wait.
    pub(super) fn forget(&self, stored: &[i64]) {
        self.rows().later.retain(|row| !stored.contains(row));
    }

    /// A sweep looks at `row`, the first after the last one it looked at. Whether to log its
    /// entry.
    fn is_new(&self, row: i64) -> bool {
        let mut rows = self.rows();
        if row <= rows.up_to {
            return false;
        }
        rows.up_to = row;
        let is_logged = rows.later.contains(&row);
        rows.later.retain(|later| *later > row);
        !is_logged
    }
}

/// How many rows are in memory at once.
const READ_AT_ONCE: i64 = 100;

impl AuditLog {
    pub(super) fn logged(&self) -> &Logged {
        &self.logged
    }

    /// Give each entry that waits in the database to the server's log, unless this server did
    /// so already: a trigger, a command or an earlier server stored it.
    ///
    /// # Errors
    /// The database failed. The next call goes on from there.
    pub(crate) async fn log_new_waiting(&self) -> Result<(), sqlx::Error> {
        loop {
            let looked_at = self.logged.rows().up_to;
            let rows = sqlx::query(
                "SELECT id, event, took_effect_at FROM unwritten_audit WHERE id > $1 \
                 ORDER BY id LIMIT $2",
            )
            .bind(looked_at)
            .bind(READ_AT_ONCE)
            .fetch_all(&self.pool)
            .await?;
            if rows.is_empty() {
                return Ok(());
            }
            for row in &rows {
                let id: i64 = row.try_get("id")?;
                let (event, since): (&str, i64) =
                    (row.try_get("event")?, row.try_get("took_effect_at")?);
                if !self.logged.is_new(id) {
                    continue;
                }
                match serde_json::from_str(event) {
                    Ok(event) => log_waiting(&event, since),
                    // Its error can quote the entry.
                    Err(_) => {
                        tracing::error!(target: "audit", id, took_effect_at = since, "an entry that waits in the database cannot be read back by this version");
                    }
                }
            }
        }
    }
}

/// Give `event`, which waits in the database, to the server's log. A sweep only says how many
/// wait.
pub(crate) fn log_waiting(event: &AuditEvent, took_effect_at: i64) {
    tracing::error!(target: "audit", ?event, took_effect_at, "this took effect, and its audit entry waits in the database for the log");
}
