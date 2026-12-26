//! How a state change is made: on its own task, in a write transaction that
//! [`begin`] opens.
//!
//! A change that must not happen without its entry commits the entry first, with
//! [`record`], in a transaction of its own, and only then opens the change's. Never the
//! other way round: an append takes the write lock too, so one made while its caller has
//! a write transaction open waits for that caller, until it gives up after 5 s. If it
//! then cannot apply, [`note_if_not_applied`] says so on the record. A change that
//! ends access does not depend on the log: see [`super::revocation`].

use std::fmt::Display;
use std::time::Duration;

use sqlx::{PgConnection, PgPool, Postgres, Transaction};

use super::RequestError;
use crate::audit::{AuditError, AuditEvent, AuditLog, bounded_text};
use crate::background::Background;

/// Write `events`, which come before `transition` is applied. Call this with no
/// write transaction open. If a later entry fails, the record says `transition`
/// did not take effect.
///
/// # Errors
/// The audit failure: the caller must not apply the change.
pub(crate) async fn record(
    audit: &AuditLog,
    events: Vec<AuditEvent>,
    transition: &str,
) -> Result<(), AuditError> {
    let mut recorded = false;
    for event in events {
        if let Err(e) = audit.append(event).await {
            if recorded {
                record_not_committed(audit, transition, &e.to_string()).await;
            }
            return Err(e);
        }
        recorded = true;
    }
    Ok(())
}

/// Say on the record that `transition`, already recorded, did not take effect if
/// `applied` is an error. Call this with its transaction closed.
pub(crate) async fn note_if_not_applied<T, E: Display>(
    audit: &AuditLog,
    applied: &Result<T, E>,
    transition: &str,
) {
    if let Err(e) = applied {
        record_not_committed(audit, transition, &e.to_string()).await;
    }
}

async fn record_not_committed(audit: &AuditLog, transition: &str, cause: &str) {
    let event = AuditEvent::Error {
        context: "commit".to_owned(),
        message: bounded_text(format!("{transition} did not take effect: {cause}")),
    };
    if let Err(e) = audit.append(event).await {
        tracing::error!(transition, error = %e, "could not record an uncommitted transition");
    }
}

/// Run `work`, a state transition or a read whose answer is kept, to completion on
/// its own task among those of `background`, so neither dropping the caller (for example
/// a disconnected HTTP client) nor a clean stop of the broker ends it halfway.
pub(crate) async fn detached<T>(
    background: &Background,
    work: impl Future<Output = Result<T, RequestError>> + Send + 'static,
) -> Result<T, RequestError>
where
    T: Send + 'static,
{
    background
        .spawn(work)
        .await
        .map_err(|_| RequestError::Internal("detached task failed"))?
}

/// Start a write transaction that takes the write lock up front, so
/// concurrent writers queue. Waiting over 5 s for a connection or for any lock is an
/// error, so that a writer that is stuck does not hang the others.
pub(crate) async fn begin(pool: &PgPool) -> Result<Transaction<'static, Postgres>, sqlx::Error> {
    let mut tx = tokio::time::timeout(LOCK_WAIT, pool.begin())
        .await
        .map_err(|_| sqlx::Error::PoolTimedOut)??;
    lock_writes(&mut tx).await?;
    Ok(tx)
}

/// How long a write transaction waits for a connection, and then for any lock.
pub(crate) const LOCK_WAIT: Duration = Duration::from_secs(5);

/// Take the write lock in the transaction on `conn`, as [`begin`] does. The database ends
/// the wait for this lock, and for any later one, after [`LOCK_WAIT`].
pub(crate) async fn lock_writes(conn: &mut PgConnection) -> Result<(), sqlx::Error> {
    sqlx::raw_sql(
        "SET LOCAL lock_timeout = '5s'; \
         SELECT pg_advisory_xact_lock(hashtextextended(current_schema(), 0))",
    )
    .execute(conn)
    .await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use warden_broker_proto::Id;

    use super::{AuditError, AuditEvent, AuditLog, note_if_not_applied, record};

    fn denied(id: &Id) -> AuditEvent {
        AuditEvent::Denied { id: id.clone() }
    }

    #[tokio::test]
    async fn a_recorded_change_that_cannot_apply_says_so() {
        let dir = tempfile::tempdir().unwrap();
        let pool = crate::store::open(&dir.path().join("warden.db"))
            .await
            .unwrap();
        let audit = AuditLog::open(&pool).await.unwrap();
        let id = Id::random();
        let transition = format!("denial of request {id}");
        record(&audit, vec![denied(&id)], &transition)
            .await
            .unwrap();
        let applied: Result<(), &str> = Err("the database refused it");
        note_if_not_applied(&audit, &applied, &transition).await;

        let text = crate::testkit::audit_text(&pool).await;
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines.len(), 2, "{text}");
        assert!(lines[0].contains(r#""type":"denied""#));
        assert!(lines[1].contains(r#""context":"commit""#), "{text}");
        assert!(
            lines[1].contains(&format!("denial of request {id} did not take effect")),
            "{text}"
        );
        assert_eq!(crate::audit::verify(&pool).await.unwrap().seq, 2);
    }

    #[tokio::test]
    async fn a_change_that_applied_adds_nothing_to_the_record() {
        let dir = tempfile::tempdir().unwrap();
        let pool = crate::store::open(&dir.path().join("warden.db"))
            .await
            .unwrap();
        let audit = AuditLog::open(&pool).await.unwrap();
        let applied: Result<(), &str> = Ok(());
        note_if_not_applied(&audit, &applied, "a change").await;
        assert_eq!(crate::audit::verify(&pool).await.unwrap().seq, 0);
    }

    #[tokio::test]
    async fn an_entry_that_cannot_be_written_is_an_error() {
        let dir = tempfile::tempdir().unwrap();
        let pool = crate::store::open(&dir.path().join("warden.db"))
            .await
            .unwrap();
        let audit = AuditLog::open(&pool).await.unwrap();
        // A log that lacks its last entry refuses every append.
        crate::testkit::break_audit_log(&pool).await;
        let got = record(&audit, vec![denied(&Id::random())], "a change").await;
        assert!(
            matches!(got, Err(AuditError::KnownEntryMissing { .. })),
            "{got:?}"
        );
    }
}
