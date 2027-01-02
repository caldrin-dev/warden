//! Removing a trusted app, or one of its roles. It ends access, so it needs no passkey, and works
//! whatever state the clock and the audit log are in.

use sqlx::PgPool;
use warden_broker_proto::operation::Principal;
use warden_broker_proto::{AppName, AppRole, Id};

use super::super::launches::{OfApp, end_launches_of_app};
use super::super::revocation::{commit_ending, end_access};
use super::super::{AuditOutcome, RequestError, Requests, StoredEntries, begin, detached, parse};
use crate::audit::{AuditEvent, Log, TrustedAppRemoved};

/// Which app to remove, or to take a role from. An ID can look like a name.
#[derive(Clone, Copy)]
enum Which<'a> {
    Id(&'a Id),
    Name(&'a AppName),
}

/// What a removal ended.
struct Removed {
    app: AppName,
    /// Its audit entries, those that wait in the database.
    entries: StoredEntries,
    /// How the ledger names the app.
    who: Principal,
    /// What this ended of its launches and calls.
    ended: OfApp,
}

/// Remove `role` of the app `which` at `now`, or the app with all of them, in one transaction with
/// its entry to `log`. If the app can be no launcher then, the same transaction ends its launches
/// and their calls. A role that is over by itself can be removed too, and stays expired: a
/// clock that was wrong may have ended it too early.
///
/// # Errors
/// [`RequestError::NotFound`] if no such app is trusted, or it does not have the role; storage
/// failures and a stored app that cannot be read. Nothing changes then.
async fn remove_to(
    log: Log,
    pool: &PgPool,
    which: Which<'_>,
    role: Option<AppRole>,
    now: i64,
) -> Result<Removed, RequestError> {
    let (id, name) = match which {
        Which::Id(id) => (Some(id.as_str()), None),
        Which::Name(name) => (None, Some(name.as_str())),
    };
    let mut tx = begin(pool).await?;
    let row = sqlx::query(
        "SELECT id, name FROM trusted_apps WHERE (id = $1 OR name = $2) AND removed_at IS NULL",
    )
    .bind(id)
    .bind(name)
    .fetch_optional(&mut *tx)
    .await?
    .ok_or(RequestError::NotFound)?;
    let app_id: Id = parse(&row, "id")?;
    let app: AppName = parse(&row, "name")?;
    let removal = match role {
        Some(role) => sqlx::query(
            "UPDATE trusted_app_roles SET removed_at = $1
             WHERE app_id = $2 AND role = $3 AND removed_at IS NULL",
        )
        .bind(now)
        .bind(app_id.as_str())
        .bind(role.as_str()),
        // Its roles end with it: see `given_roles`.
        None => sqlx::query(
            "UPDATE trusted_apps SET removed_at = $1 WHERE id = $2 AND removed_at IS NULL",
        )
        .bind(now)
        .bind(app_id.as_str()),
    };
    if removal.execute(&mut *tx).await?.rows_affected() == 0 {
        return Err(RequestError::NotFound);
    }
    let who = Principal::Launcher(app_id.clone());
    let mut ended = match role {
        None | Some(AppRole::Launcher) => end_launches_of_app(&mut tx, &who, now).await?,
        Some(AppRole::ApprovalScreen) => OfApp::default(),
    };
    let mut events = vec![AuditEvent::TrustedAppRemoved(TrustedAppRemoved {
        app_id,
        app: app.clone(),
        role,
    })];
    events.append(&mut ended.events);
    let entries = commit_ending(&log, tx, events, now).await?;
    Ok(Removed {
        app,
        entries,
        who,
        ended,
    })
}

/// Remove `role` of the app `name` at `now`, or the app with all of them, and end its launches if it
/// can be no launcher then. Without the audit log:
/// the entry waits in the database, and the caller then writes it with
/// [`write_entries`](crate::requests::write_entries). A running server looks at the app again on
/// its next call.
///
/// # Errors
/// [`RequestError::NotFound`] if no such app is trusted, or it does not have the role; storage
/// failures. Nothing changes then.
pub async fn remove_app(
    pool: &PgPool,
    name: &AppName,
    role: Option<AppRole>,
    now: i64,
) -> Result<StoredEntries, RequestError> {
    let removed = remove_to(Log::Waiting, pool, Which::Name(name), role, now).await?;
    Ok(removed.entries)
}

impl Requests {
    /// Remove `role` of the app `id`, or the app with all of them. The owner is told if the entry
    /// cannot be written.
    ///
    /// # Errors
    /// Those of [`remove_app`].
    pub(crate) async fn remove_app(
        &self,
        id: &Id,
        role: Option<AppRole>,
    ) -> Result<AuditOutcome, RequestError> {
        let this = self.clone();
        let id = id.clone();
        detached(&self.background, async move {
            let Removed {
                app,
                entries,
                who,
                ended,
            } = end_access(&this.audit, |log| {
                remove_to(log, &this.pool, Which::Id(&id), role, this.clock.now())
            })
            .await?;
            for launch in &ended.launches {
                this.forget_launch(&who, &launch.generation, &launch.cancelled);
            }
            for request in &ended.cancelled {
                this.publish_ended(request);
            }
            let outcome = this.settle_entries(&entries).await;
            if outcome == AuditOutcome::Missing {
                this.tell_owner_unaudited(match role {
                    Some(role) => format!("Removing {} of the app {app}", role.noun()),
                    None => format!("Removing the app {app}"),
                });
            }
            Ok(outcome)
        })
        .await
    }
}
