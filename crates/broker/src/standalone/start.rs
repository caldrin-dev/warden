//! The service of this mode, from its start to its stop. It answers on the control socket from
//! the beginning, and says there what keeps it from running.

use std::path::Path;
use std::pin::pin;
use std::time::Duration;

use anyhow::Result;
use sqlx::PgPool;
use tokio::sync::{oneshot, watch};
use tokio::time::timeout;

use super::control::router;
use super::socket::ControlListener;
use super::state::{Reason, ServiceState};
use crate::audit::{AuditError, AuditLog};
use crate::config::Standalone;
use crate::doctor::audit_log_rights;
use crate::lease::{AnotherBroker, BrokerLease, settle_wait};
use crate::limit::Limit;
use crate::policy::local::files::Refusal;
use crate::serve::{ServeLimits, serve};
use crate::store::standalone::next_run::of_faults;
use crate::store::standalone::prepare::check_own_way_to_log;
use crate::store::standalone::{Found, directory, look};
use crate::store::{Deployment, MissingMigration, WrongDatabase, open_serving};

/// How long the service waits before it tries the steps again.
pub(crate) static RETRY_MS: Limit = Limit::new(5000);

/// How long one step on the database may take. Only the check of the whole audit log has no such
/// limit, as the log can have any size: there each statement has one.
const LOOK_TAKES: Duration = Duration::from_secs(10);

/// Why a step that took longer than that did not pass.
const LATE: &str = "the database did not answer in time";

/// How long the requests under way may delay a stop.
const STOP_TAKES: Duration = Duration::from_secs(5);

/// The whole service: bind the socket, go through the steps, answer until `stop`. `lost` is called
/// when the lease is lost. It must end the process.
///
/// # Errors
/// The control socket is in use or cannot be made safe. Nothing else ends the service but a lost
/// lease, as whoever asks on the socket gets the reason there.
pub async fn run(settings: Standalone, lost: fn(), stop: impl Future<Output = ()>) -> Result<()> {
    let listener = ControlListener::bind(&settings.control_socket)?;
    tracing::info!("the control socket answers");
    // Nothing was tried yet, so the database was not reached either.
    let (state, service) = watch::channel(ServiceState::kept_by(Reason::DatabaseUnreachable));
    let (audit, opened) = watch::channel(None);
    // Before the server, so that it is dropped after it: the lease is not free while the socket
    // still says that this service runs.
    let mut steps = pin!(async {
        let _held = start(settings.database_uid, lost, &state, &audit).await;
        // It stays up with what it reports, also when it is refused.
        std::future::pending::<()>().await;
    });
    let (end, ended) = oneshot::channel::<()>();
    let mut server = pin!(serve(
        "control socket",
        listener,
        router(service, opened),
        ServeLimits::CONTROL,
        async {
            let _ = ended.await;
        },
    ));
    tokio::select! {
        () = &mut steps => {}
        () = &mut server => return Ok(()),
        () = stop => {}
    }
    tracing::info!("shutdown requested");
    drop(end);
    // A caller that does not read its answer would otherwise keep the service from stopping.
    if timeout(STOP_TAKES, server).await.is_err() {
        tracing::warn!("requests on the control socket did not finish in time; exiting");
    }
    Ok(())
}

/// What keeps the service from running, and more of it for the log. That names no path, user or
/// database, with one exception: what the service's role can do that it must not, or lacks, names
/// the role and the relations. Without them nobody could correct it, and the sentence of
/// [`Reason::DatabaseRefused`] says that the log says why. As long as the cause is the same, so is
/// the text.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Kept {
    by: Reason,
    why: String,
}

impl Kept {
    fn unreachable(why: impl Into<String>) -> Self {
        Self {
            by: Reason::DatabaseUnreachable,
            why: why.into(),
        }
    }

    fn refused(why: impl Into<String>) -> Self {
        Self {
            by: Reason::DatabaseRefused,
            why: why.into(),
        }
    }
}

/// What the service holds for as long as it runs.
type Held = (AuditLog, PgPool, BrokerLease);

/// Go through the steps until all have passed, or one is refused, and report each state. `audit`
/// gets the audit log while it is open. Gives what the service then holds, or nothing if it was
/// refused.
async fn start(
    database_uid: u32,
    lost: fn(),
    state: &watch::Sender<ServiceState>,
    audit: &watch::Sender<Option<AuditLog>>,
) -> Option<Held> {
    let mut logged = None;
    loop {
        let kept = match go_through_steps(database_uid, lost, audit).await {
            Ok(held) => {
                tracing::info!("running");
                state.send_replace(ServiceState::Running);
                return Some(held);
            }
            Err(kept) => kept,
        };
        if changed(&mut logged, &kept) {
            tracing::warn!(
                reason = kept.by.code(),
                why = kept.why,
                "{}",
                kept.by.says()
            );
        }
        state.send_replace(ServiceState::kept_by(kept.by));
        if !kept.by.can_pass() {
            return None;
        }
        tokio::time::sleep(Duration::from_millis(RETRY_MS.get())).await;
    }
}

/// Every step, once. Where one does not pass, nothing that an earlier one took is still held.
async fn go_through_steps(
    database_uid: u32,
    lost: fn(),
    audit: &watch::Sender<Option<AuditLog>>,
) -> Result<Held, Kept> {
    let deployment = check_database(database_uid).await?;
    let (pool, lease) = claim(&deployment, lost, async || {}).await?;
    match open_log(&deployment, &pool, audit).await {
        Ok(log) => Ok((log, pool, lease)),
        Err(kept) => {
            audit.send_replace(None);
            close(&pool).await;
            drop(lease);
            Err(kept)
        }
    }
}

/// Close `pool`. A database that does not answer holds it up only for a while.
async fn close(pool: &PgPool) {
    if timeout(LOOK_TAKES, pool.close()).await.is_err() {
        tracing::warn!("the connections to the database did not close in time");
    }
}

/// Whether `now` has another reason than the last one, or another cause of the same reason. It then
/// replaces the last one. So the log has one line for each change, not one for each try, and never
/// ends with a cause that is over.
fn changed(last: &mut Option<Kept>, now: &Kept) -> bool {
    if last.as_ref() == Some(now) {
        return false;
    }
    *last = Some(now.clone());
    true
}

/// Check the directory of the database's socket, then look at the database. Nothing connects
/// before the directory was found to be safe.
async fn check_database(uid: u32) -> Result<Deployment, Kept> {
    let host = std::env::var_os("PGHOST").unwrap_or_default();
    let checked = tokio::task::spawn_blocking(move || directory::check(Path::new(&host), uid));
    match checked.await {
        Ok(Ok(())) => {}
        Ok(Err(refusal)) => {
            return Err(Kept {
                by: match refusal {
                    // It may come with the database.
                    Refusal::Missing => Reason::DatabaseUnreachable,
                    // One that cannot be looked at is not known to be safe.
                    Refusal::Rule(_) | Refusal::Io(_) => Reason::DatabaseRefused,
                },
                why: format!("the directory of the database's socket: {refusal}"),
            });
        }
        Err(_) => {
            return Err(Kept::unreachable(
                "the directory of the database's socket was not checked",
            ));
        }
    }
    found(look()).await
}

/// What `look` says of the database. One that cannot be read counts as one that is not reached:
/// an update takes the rights of the service's role while it runs.
async fn found(look: impl Future<Output = Result<Found>>) -> Result<Deployment, Kept> {
    let (by, why) = match timeout(LOOK_TAKES, look).await {
        Ok(Ok(Found::Current(deployment))) => return Ok(deployment),
        Ok(Ok(Found::NotPrepared)) => (Reason::DatabaseNotPrepared, String::new()),
        Ok(Ok(Found::Older(_))) => (Reason::DatabaseOlder, String::new()),
        Ok(Ok(Found::Newer)) => (Reason::DatabaseNewer, String::new()),
        Ok(Ok(Found::Refused(why))) => (Reason::DatabaseRefused, why.to_owned()),
        Ok(Err(error)) => (Reason::DatabaseUnreachable, without_names(&error)),
        Err(_) => (Reason::DatabaseUnreachable, LATE.to_owned()),
    };
    Err(Kept { by, why })
}

/// Open the pool of `deployment`, take the lease, and look again: a migration may have run in
/// between, and none can while the lease is held. `between` runs just before the lease is taken,
/// for a test. The error is what to report, and then neither is held.
async fn claim(
    deployment: &Deployment,
    lost: fn(),
    between: impl AsyncFnOnce(),
) -> Result<(PgPool, BrokerLease), Kept> {
    let pool = match timeout(LOOK_TAKES, open_serving(deployment)).await {
        Ok(Ok(pool)) => pool,
        Ok(Err(error)) => return Err(look_again(deployment, not_opened(&error)).await),
        Err(_) => return Err(look_again(deployment, LATE.to_owned()).await),
    };
    between().await;
    match take_lease(deployment, &pool, lost).await {
        Ok(lease) => Ok((pool, lease)),
        Err(kept) => {
            close(&pool).await;
            Err(kept)
        }
    }
}

/// Take the lease of `deployment`, and see that it is still the one in use, at this version.
async fn take_lease(
    deployment: &Deployment,
    pool: &PgPool,
    lost: fn(),
) -> Result<BrokerLease, Kept> {
    // To claim it includes the wait for an earlier service to end.
    let takes = settle_wait() + LOOK_TAKES;
    let lease = match timeout(takes, BrokerLease::claim(pool, lost)).await {
        Ok(Ok(lease)) => lease,
        Ok(Err(error)) if error.is::<AnotherBroker>() => {
            return Err(Kept {
                by: Reason::AnotherService,
                why: String::new(),
            });
        }
        Ok(Err(error)) => return Err(look_again(deployment, without_names(&error)).await),
        Err(_) => return Err(look_again(deployment, LATE.to_owned()).await),
    };
    is_still(deployment).await?;
    Ok(lease)
}

/// That the database still has `deployment` in use, at this program's version.
async fn is_still(deployment: &Deployment) -> Result<(), Kept> {
    if found(look()).await? == *deployment {
        Ok(())
    } else {
        Err(Kept::unreachable(
            "another deployment came into use while the service started",
        ))
    }
}

/// What keeps the service from running after a step on `deployment` failed for `why`. That can be
/// a migration that has just run, which a new connection does not say, so the database is asked.
async fn look_again(deployment: &Deployment, why: String) -> Kept {
    match is_still(deployment).await {
        Ok(()) => Kept::unreachable(why),
        Err(kept) => kept,
    }
}

/// Open the audit log of `deployment`, tell `audit`, and check that the log verifies and that the
/// service's role can add to it and not change it. The check of the whole log can take long, so the
/// rights are looked at after it.
async fn open_log(
    deployment: &Deployment,
    pool: &PgPool,
    audit: &watch::Sender<Option<AuditLog>>,
) -> Result<AuditLog, Kept> {
    let log = AuditLog::open(pool).await.map_err(|error| Kept {
        by: Reason::AuditUnreadable,
        why: match error {
            AuditError::Database(error) => database_error(&error),
            other => other.to_string(),
        },
    })?;
    audit.send_replace(Some(log.clone()));
    log.refuse_if_broken().map_err(|error| Kept {
        by: Reason::AuditRefused,
        why: error.to_string(),
    })?;
    match timeout(LOOK_TAKES, audit_log_rights(deployment)).await {
        Ok(Ok(faults)) if faults.is_empty() => {}
        Ok(Ok(faults)) => return Err(Kept::refused(of_faults(&faults).to_string())),
        // What the server said can name the role.
        Ok(Err(_)) => {
            return Err(Kept::unreachable(
                "the rights of the service's role could not be read",
            ));
        }
        Err(_) => return Err(Kept::unreachable(LATE)),
    }
    match timeout(LOOK_TAKES, check_own_way_to_log(deployment)).await {
        Ok(Ok(())) => Ok(log),
        Ok(Err(error)) => Err(match error.downcast_ref::<sqlx::Error>() {
            Some(error) => Kept::unreachable(database_error(error)),
            None => Kept::refused(format!("{error:#}")),
        }),
        Err(_) => Err(Kept::unreachable(LATE)),
    }
}

/// `error` of `open_serving`, without names. Its own errors name the deployment and say what the
/// owner of a hosted database does.
fn not_opened(error: &anyhow::Error) -> String {
    if error.is::<WrongDatabase>() || error.is::<MissingMigration>() {
        "the database changed while the service opened it".to_owned()
    } else {
        without_names(error)
    }
}

/// `error` of a step on the database, without names.
fn without_names(error: &anyhow::Error) -> String {
    error.downcast_ref::<sqlx::Error>().map_or_else(
        // One of warden's own, about the variables of the database or the lease.
        || error.to_string(),
        database_error,
    )
}

/// `error` without what the server or the system says in it: that can name a user, a database or
/// a path.
fn database_error(error: &sqlx::Error) -> String {
    match error {
        sqlx::Error::Io(error) => error.kind().to_string(),
        sqlx::Error::Database(error) => format!(
            "the database refused with code {}",
            error.code().unwrap_or_default()
        ),
        _ => "the connection to the database failed".to_owned(),
    }
}

#[cfg(test)]
mod tests;
