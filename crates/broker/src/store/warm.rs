//! The database sessions of a broker that ended, for the next one of the same test. A session that the
//! server has just started plans every statement anew, which takes longer than what most scenes do.

use std::sync::Mutex;

use sqlx::{PgConnection, PgPool};

use super::Deployment;

/// The sessions that wait for a broker, with the schema of their deployment. The one used last is
/// at the end.
static KEPT: Mutex<Vec<(String, PgConnection)>> = Mutex::new(Vec::new());

/// What `DISCARD ALL` does after the end of an open transaction, except that the statements stay
/// prepared and their plans cached, which `PostgreSQL` checks again once a table of theirs changed. So
/// nothing that a broker began, set, locked, listens to or created for its session is left for the
/// next one.
const RESET: &str = "ROLLBACK; CLOSE ALL; SET SESSION AUTHORIZATION DEFAULT; RESET ALL; UNLISTEN *;
    SELECT pg_catalog.pg_advisory_unlock_all(); DISCARD TEMP; DISCARD SEQUENCES";

/// Take the idle sessions out of `pool`, which is about to close. One that is still used closes
/// with it.
///
/// # Panics
/// If another thread panicked while it held them.
pub(crate) fn keep(pool: &PgPool, deployment: &Deployment) {
    if std::env::var_os("LAB_COLD").is_some() { return; }
    let mut kept = KEPT.lock().expect("kept sessions poisoned");
    while let Some(session) = pool.try_acquire() {
        kept.push((deployment.schema().to_owned(), session.detach()));
    }
}

/// Put a kept session of `deployment` in the place of `new`, if there is one.
pub(super) async fn take(new: &mut PgConnection, deployment: &Deployment) -> sqlx::Result<()> {
    let kept = {
        let mut kept = KEPT.lock().expect("kept sessions poisoned");
        let ours = kept.iter().rposition(|(of, _)| of == deployment.schema());
        ours.map(|at| kept.remove(at).1)
    };
    if let Some(mut kept) = kept {
        sqlx::raw_sql(RESET).execute(&mut kept).await?;
        *new = kept;
    }
    Ok(())
}
