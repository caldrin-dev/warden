//! `standalone start-over`: delete the deployment in use and begin a new one in the same
//! database, as its owner. Only the audit log is taken over, so nothing else has to be listed to
//! be forgotten.
//!
//! It is two transactions, as an update is, and for the same reason: see [`super::prepare`]. The
//! first takes every right of the service's role and changes nothing else. The second looks for
//! other roles again, starts over and lets the role in.

use std::fmt;

use anyhow::{Context as _, Result, anyhow, bail, ensure};
use serde::{Deserialize, Serialize};
use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
use sqlx::{Connection as _, PgConnection};
use warden_broker_proto::Id;

use super::next_run::{self, SaysAll, also, ways_back};
use super::prepare::{
    Look, UNCHANGED, begin, check_others, check_server, connect_as_the_only_run,
    connect_as_the_owner, keep_out, others, rights,
};
use super::{
    AdministratorChanged, Found, RoleName, check_same_administrator, found,
    search_no_schema_of_users,
};
use crate::audit::{Appended, AuditError, AuditEvent, StartedOver, check_log, move_log};
use crate::requests::{Clock, SystemClock, lock_writes};
use crate::standalone::administrator::{Administrator, Operation, Word};
use crate::store::migrations::{CATALOG, MIGRATIONS, STATE_VERSION, make_state, use_schema};
use crate::store::{Deployment, claim_stopped};

/// What a deployment holds that starting over forgets.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Forgotten {
    /// Approver devices that were not removed.
    pub phones: u64,
    /// Agents that were not revoked.
    pub agents: u64,
    /// Automatic rules that were not deleted.
    pub rules: u64,
    /// Grants that were live at that moment.
    pub grants: u64,
}

impl fmt::Display for Forgotten {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let counted = |count: u64, what: &str| {
            let plural = if count == 1 { "" } else { "s" };
            format!("{count} {what}{plural}")
        };
        write!(
            f,
            "{}, {}, {} and {}",
            counted(self.phones, "phone"),
            counted(self.agents, "agent"),
            counted(self.rules, "rule"),
            counted(self.grants, "live grant")
        )
    }
}

/// The deployment in use, what [`start_over`] would forget of it, and who the database says may
/// do that. `also_forget` is that of [`start_over`]. Changes nothing, and may run beside the
/// service.
///
/// # Errors
/// Somebody else can have made the database's socket, this is not run by the owner of the
/// database, the database is not one of this mode and version, another role owns something of
/// warden's there, it knows `also_forget`, or it cannot be read.
pub async fn what_is_forgotten(
    also_forget: Option<&Id>,
) -> Result<(Deployment, Forgotten, Administrator)> {
    read_what_is_forgotten(also_forget)
        .await
        .map_err(|error| next_run::of_start_over(&error, None))
}

/// The administrator is the last that it reads, so an error comes before that.
async fn read_what_is_forgotten(
    also_forget: Option<&Id>,
) -> Result<(Deployment, Forgotten, Administrator)> {
    let mut conn = connect_as_the_owner().await?;
    let mut tx = begin(&mut conn).await?;
    check_server(&mut tx).await?;
    others::check_warden_is_the_owners(&mut tx).await?;
    let deployment = in_use(&mut tx).await?;
    if let Some(lost) = also_forget {
        check_unknown(&mut tx, lost).await?;
    }
    let forgotten = count(&mut tx, &deployment).await?;
    let administrator = super::administrator(&mut tx).await?;
    tx.rollback().await?;
    conn.close().await?;
    Ok((deployment, forgotten, administrator))
}

/// Delete the deployment `confirmed`, which must be the one in use, and begin a new one with its
/// audit log. `role` gets its rights on the new one. `word` is that of the root helper, where the
/// database was prepared with the key of one. Returns the new deployment, and what the old one
/// held.
///
/// `also_forget` is a deployment that this database does not know, as its own database is lost. It
/// counts as started over from then on, so that the service deletes its keys. Then `word` must be
/// about that one.
///
/// # Errors
/// Nothing was changed: somebody else can have made the database's socket, another deployment is
/// in use, this database knows `also_forget`, `word` does not allow it, the service or another role
/// uses the database, another role left code there or can add any, `role` could change the audit
/// log or the stored administrator, or the log does not verify. Or, where the error says so,
/// nothing was deleted, but `role` has no right left and may not connect until this or
/// `prepare-database` succeeds. The error proposes neither where the stored administrator changed
/// meanwhile. Or the last commit was not confirmed, and the error says that it is not known what
/// became of it.
pub async fn start_over(
    confirmed: &Id,
    role: &RoleName,
    word: Option<&Word>,
    also_forget: Option<&Id>,
) -> Result<(Deployment, Forgotten)> {
    start_over_with(confirmed, role, word, also_forget, &SystemClock).await
}

/// [`start_over`], where `clock` says how old the word is.
pub(crate) async fn start_over_with(
    confirmed: &Id,
    role: &RoleName,
    word: Option<&Word>,
    also_forget: Option<&Id>,
    clock: &impl Clock,
) -> Result<(Deployment, Forgotten)> {
    let not_read = |error: anyhow::Error| next_run::of_start_over(&error, None);
    let mut conn = connect_as_the_only_run().await.map_err(not_read)?;
    let mut tx = begin(&mut conn)
        .await
        .context(UNCHANGED)
        .map_err(not_read)?;
    let mut seen = None;
    let asked = Asked {
        confirmed,
        word,
        also_forget,
    };
    let shut = shut_out(&mut tx, &asked, role, clock, &mut seen)
        .await
        .context(UNCHANGED);
    let (old, administrator) =
        shut.map_err(|error| next_run::of_start_over(&error, seen.as_ref()))?;
    let ways_back = |error: Option<&anyhow::Error>| {
        ways_back(error, confirmed, also_forget, role, &administrator)
    };
    tx.commit().await.map_err(|error| {
        anyhow!(
            "the database did not confirm that it took the rights of the role {role}: {error}. \
             Nothing was deleted, but the role may be kept out of the database. {}",
            ways_back(None)
        )
    })?;

    let kept_out = |error: anyhow::Error| {
        let said = anyhow!(
            "{error:#}. Nothing was deleted: the deployment {confirmed} is still in use, but the \
             role {role} is kept out of the database"
        );
        if error.is::<AdministratorChanged>() {
            // Either command would go on with who is stored now.
            said
        } else {
            anyhow!("{said}. {}", ways_back(Some(&error)))
        }
    };
    let mut tx = begin(&mut conn).await.map_err(kept_out)?;
    let (new, forgotten, appended) = replace(&mut tx, &old, also_forget, role, &administrator)
        .await
        .map_err(kept_out)?;
    tx.commit().await.map_err(|error| {
        anyhow!(
            "the database did not confirm the last step, so it is not known whether warden was \
             started over: {error}. `warden-server standalone start-over --service-role {role}{}`, \
             without `--confirm`, shows the deployment in use. If it shows another one, warden \
             was started over: start the service now, as the old keys stay on the disk until it \
             runs, and revoke the 1Password token if there was one. If it shows {confirmed}, \
             nothing was deleted, and the role {role} has no rights. {}",
            also(also_forget),
            ways_back(None)
        )
    })?;
    appended.log();
    // It is done, whatever becomes of the connection.
    if let Err(error) = conn.close().await {
        tracing::warn!(%error, "closing the connection to the database failed");
    }
    Ok((new, forgotten))
}

/// What the caller of [`start_over`] gives.
struct Asked<'a> {
    confirmed: &'a Id,
    word: Option<&'a Word>,
    also_forget: Option<&'a Id>,
}

/// The first transaction. Once it is committed, `role` has no right on the database and cannot
/// connect to it. What can be refused is refused here, where nothing was changed yet.
///
/// Until then any role can still use a right that this takes, and add a function or an operator to
/// the state schema. So no statement here looks a name up in it: this transaction never has it on
/// its search path, and opens no pool, which would.
///
/// Returns the deployment, and the stored administrator, by whom `word` was good. That one is in
/// `seen` as soon as it is read.
async fn shut_out(
    conn: &mut PgConnection,
    asked: &Asked<'_>,
    role: &RoleName,
    clock: &impl Clock,
    seen: &mut Option<Administrator>,
) -> Result<(Deployment, Administrator)> {
    let confirmed = asked.confirmed;
    check_server(&mut *conn).await?;
    rights::check_role(&mut *conn, role).await?;
    others::check_warden_is_the_owners(&mut *conn).await?;
    let old = in_use(&mut *conn).await?;
    ensure!(
        old.id() == confirmed,
        "the deployment in use is {}, and not {confirmed}",
        old.id()
    );
    let administrator = super::administrator(&mut *conn).await?;
    *seen = Some(administrator.clone());
    if let Some(lost) = asked.also_forget {
        check_unknown(&mut *conn, lost).await?;
    }
    let about = asked.also_forget.unwrap_or(old.id());
    let operation = Operation::StartOver(about.clone());
    administrator.check(asked.word, &operation, old.id(), clock.now())?;
    keep_out(&mut *conn, &old, role).await?;
    // As `lock_writes` does, which reads the schema off the search path.
    sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended($1, 0))")
        .bind(old.schema())
        .execute(&mut *conn)
        .await
        .context("waiting until nothing else writes to the deployment")?;
    check_log(conn, &old)
        .await
        .map_err(|error| unchecked(&error))?;
    Ok((old, administrator))
}

/// That the database does not have the deployment `lost`, in use or started over. To read the table
/// can run code of its owner, so this comes after the check that it is nobody else's.
async fn check_unknown(conn: &mut PgConnection, lost: &Id) -> Result<()> {
    let is_known: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT FROM warden_standalone.deployments WHERE id = $1)",
    )
    .bind(lost.as_str())
    .fetch_one(conn)
    .await?;
    ensure!(
        !is_known,
        "the database knows the deployment {lost}, so its keys need no `--also-forget`: leave \
         that out, or give the ID that the service's log names"
    );
    Ok(())
}

/// Why starting over is refused where the check of the log ended with `error`.
fn unchecked(error: &AuditError) -> anyhow::Error {
    if error.is_refusal() {
        anyhow!(
            "the audit log, which starting over keeps, does not verify: {error}. \
             `warden-server audit accept` keeps the damaged log and starts a new one: run it \
             first"
        )
    } else {
        anyhow!("the audit log, which starting over keeps, could not be checked: {error}")
    }
}

/// The deployment in use, of this program's version.
async fn in_use(conn: &mut PgConnection) -> Result<Deployment> {
    match found(conn, STATE_VERSION).await? {
        Found::Current(deployment) => Ok(deployment),
        Found::Older(_) => {
            bail!("an earlier version of warden made this database, so it has to be updated first")
        }
        Found::Newer => {
            bail!("a later version of warden made this database: use that version, or a newer one")
        }
        Found::NotPrepared => bail!(SaysAll(
            "the database is empty, so there is no deployment to start over: make one with \
             `warden-server standalone prepare-database`, where `--administrator` says who may \
             start over later"
        )),
        Found::Refused(why) => bail!("the database cannot be used: {why}"),
    }
}

/// What `deployment` holds now. This names each table with its schema, so the search path need
/// not have it.
async fn count(conn: &mut PgConnection, deployment: &Deployment) -> Result<Forgotten> {
    let schema = deployment.schema();
    let counts: (i64, i64, i64, i64) = sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "SELECT (SELECT count(*) FROM {schema}.approver_devices WHERE removed_at IS NULL), \
             (SELECT count(*) FROM {schema}.agents WHERE revoked_at IS NULL), \
             (SELECT count(*) FROM {schema}.automatic_rules WHERE state <> 'deleted'), \
             (SELECT count(*) FROM {schema}.grants WHERE revoked_at IS NULL AND not_after > $1)"
    )))
    .bind(SystemClock.now())
    .fetch_one(conn)
    .await
    .context("counting what would be forgotten")?;
    let (phones, agents, rules, grants) = counts;
    Ok(Forgotten {
        phones: phones.unsigned_abs(),
        agents: agents.unsigned_abs(),
        rules: rules.unsigned_abs(),
        grants: grants.unsigned_abs(),
    })
}

/// The second transaction, after [`shut_out`]: put a new deployment in the place of `old`, and let
/// `role` in. Nothing may come between its end and the commit, which makes it so.
///
/// No other role has a right to add anything by then, so once [`check_others`] found no code of
/// one, the state schema may be on the search path. Until then a role with a right given by hand
/// could have changed who the administrator is. The word was good by `administrator`, so it still
/// is if that one is still stored. Its age is not looked at again: the waits must not make a good
/// word too old.
async fn replace(
    conn: &mut PgConnection,
    old: &Deployment,
    also_forget: Option<&Id>,
    role: &RoleName,
    administrator: &Administrator,
) -> Result<(Deployment, Forgotten, Appended)> {
    check_others(&mut *conn, old, role, Look::Second).await?;
    check_same_administrator(&mut *conn, administrator).await?;
    ensure!(
        found(&mut *conn, STATE_VERSION).await? == Found::Current(old.clone()),
        "the deployment in use is no longer as it was a moment ago"
    );
    use_schema(&mut *conn, old).await?;
    ensure!(
        claim_stopped(&mut *conn).await?,
        "another session holds the place of the service: stop it"
    );
    lock_writes(&mut *conn).await?;
    let forgotten = count(&mut *conn, old).await?;

    search_no_schema_of_users(&mut *conn).await?;
    sqlx::raw_sql("DROP SCHEMA warden_catalog CASCADE")
        .execute(&mut *conn)
        .await?;
    for file in CATALOG {
        sqlx::raw_sql(file)
            .execute(&mut *conn)
            .await
            .context("making an empty policy catalog")?;
    }
    let new = Deployment::standalone(Id::random());
    make_state(&mut *conn, &new, &MIGRATIONS, STATE_VERSION)
        .await
        .context("making the new deployment")?;

    use_schema(&mut *conn, old).await?;
    let event = AuditEvent::StartedOver(StartedOver {
        deployment: old.id().clone(),
        forgotten,
        by_helper: matches!(administrator, Administrator::Helper(_)),
        also_forgotten: also_forget.cloned(),
    });
    // The log is moved on `conn` alone. This pool never connected, and refuses whatever asks it to.
    let closed = PgPoolOptions::new().connect_lazy_with(PgConnectOptions::new_without_pgpass());
    closed.close().await;
    let appended = move_log(&closed, &mut *conn, old, &new, &event)
        .await
        .context("moving the audit log")?;

    search_no_schema_of_users(&mut *conn).await?;
    let now = SystemClock.now();
    sqlx::query("UPDATE warden_standalone.deployments SET started_over_at = $1 WHERE id = $2")
        .bind(now)
        .bind(old.id().as_str())
        .execute(&mut *conn)
        .await?;
    sqlx::query("INSERT INTO warden_standalone.deployments (id, made_at) VALUES ($1, $2)")
        .bind(new.id().as_str())
        .bind(now)
        .execute(&mut *conn)
        .await?;
    if let Some(lost) = also_forget {
        // Nothing says when that one was made.
        sqlx::query(
            "INSERT INTO warden_standalone.deployments (id, made_at, started_over_at) \
             VALUES ($1, $2, $2)",
        )
        .bind(lost.as_str())
        .bind(now)
        .execute(&mut *conn)
        .await?;
    }
    // The schema's name is a fixed prefix and an ID, so it needs no quoting.
    sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
        "DROP SCHEMA {} CASCADE",
        old.schema()
    )))
    .execute(&mut *conn)
    .await
    .context("deleting the old deployment")?;
    ensure!(
        found(&mut *conn, STATE_VERSION).await? == Found::Current(new.clone()),
        "the new deployment is not found as it was made"
    );
    rights::set_grants(&mut *conn, &new, role).await?;
    rights::check_settled(conn, &new, role, administrator).await?;
    Ok((new, forgotten, appended))
}

#[cfg(test)]
mod tests {
    use super::unchecked;
    use crate::audit::AuditError;

    /// `audit accept` gives up a log, so nothing names it where the log may be whole.
    #[test]
    fn only_a_log_that_does_not_verify_is_one_to_accept() {
        let said = unchecked(&AuditError::BrokenChain { seq: 2 }).to_string();
        assert!(said.contains("does not verify"), "{said}");
        assert!(said.contains("audit accept"), "{said}");
        for error in [
            AuditError::Late,
            AuditError::LockTimeout,
            AuditError::Database(sqlx::Error::PoolTimedOut),
        ] {
            let said = unchecked(&error).to_string();
            assert!(said.contains("could not be checked"), "{said}");
            assert!(said.contains(&error.to_string()), "{said}");
            assert!(!said.contains("audit accept"), "{said}");
        }
    }
}
