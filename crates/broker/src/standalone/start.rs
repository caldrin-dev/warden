//! The service of this mode, from its start to its stop. It answers on the control socket from
//! the beginning, and says there what keeps it from running.

use std::path::Path;
use std::pin::pin;
use std::time::Duration;

use anyhow::{Result, anyhow};
use sqlx::PgPool;
use tokio::sync::{oneshot, watch};
use tokio::time::{sleep, timeout};

use super::control::{Opened, SetupSource, router};
use super::keys::{self, Announced, KeysError, Remedy};
use super::mark;
use super::socket::ControlListener;
use super::state::{Reason, ServiceState};
use crate::audit::{AuditError, AuditEvent, AuditLog, StartRefused};
use crate::config::Standalone;
use crate::doctor::audit_log_rights;
use crate::lease::{AnotherBroker, BrokerLease, settle_wait};
use crate::limit::Limit;
use crate::policy::local::files::Refusal;
use crate::serve::{ServeLimits, serve};
use crate::store::standalone::next_run::{
    of_faults, of_keys_that_may_be_copied, of_keys_to_correct, of_lost_keys,
    of_missing_state_directory, of_restored, of_unknown_keys,
};
use crate::store::standalone::prepare::check_own_way_to_log;
use crate::store::standalone::{Found, directory, look};
use crate::store::{Deployment, MissingMigration, WrongDatabase, open_serving};

/// How long the service waits before it tries the steps again, and while it runs, before it looks
/// at its log and its mark again.
pub(crate) static RETRY_MS: Limit = Limit::new(5000);

/// How long one step on the database may take. Only the check of the whole audit log has no such
/// limit, as the log can have any size: there each statement has one.
const LOOK_TAKES: Duration = Duration::from_secs(10);

/// Why a step that took longer than that did not pass.
const LATE: &str = "the database did not answer in time";

/// How long the requests under way may delay a stop.
const STOP_TAKES: Duration = Duration::from_secs(5);

/// How long the entry that says why a running service ends may delay that.
const LAST_ENTRY_TAKES: Duration = Duration::from_secs(1);

/// The whole service: bind the socket, go through the steps, answer until `stop`. `lost` is called
/// when the lease is lost. It must end the process.
///
/// # Errors
/// The control socket is in use or cannot be made safe. Or the service ran, and found that its
/// database does not hold the mark, or has another log that does not verify, or that it cannot use
/// its mark any more: then it ends at once, and the next start says why on the socket. Nothing else
/// ends it but a lost lease, as whoever asks on the socket gets the reason there.
pub async fn run(settings: Standalone, lost: fn(), stop: impl Future<Output = ()>) -> Result<()> {
    let listener = ControlListener::bind(&settings.control_socket)?;
    tracing::info!("the control socket answers");
    // Nothing was tried yet, so the database was not reached either.
    let (state, service) = watch::channel(ServiceState::kept_by(Reason::DatabaseUnreachable));
    let (open, opened) = watch::channel(None);
    // Before the server, so that it is dropped after it: the lease is not free while the socket
    // still says that this service runs.
    let mut steps = pin!(async {
        let (uid, state_dir) = (settings.database_uid, &settings.state_dir);
        let Some(held) = start(uid, state_dir, lost, &state, &open).await else {
            // It stays up with what it reports.
            return std::future::pending().await;
        };
        let kept = keep_watch(&held, state_dir, &open).await;
        tracing::error!(
            reason = kept.by.code(),
            why = kept.why,
            "the service ends: {}",
            kept.by.says()
        );
        state.send_replace(ServiceState::kept_by(kept.by));
        open.send_replace(None);
        record_refusal(&held.log, &kept, LAST_ENTRY_TAKES).await;
        (held, kept)
    });
    let (end, ended) = oneshot::channel::<()>();
    let mut server = Box::pin(serve(
        "control socket",
        listener,
        router(service, opened),
        ServeLimits::CONTROL,
        async {
            let _ = ended.await;
        },
    ));
    tokio::select! {
        (held, kept) = &mut steps => {
            drop(server);
            drop(held);
            return Err(anyhow!("the service ended, for {}: {}", kept.by.code(), kept.by.says()));
        }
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
/// database, with two exceptions, as nobody could correct these without the names, and the
/// sentences of their reasons say that the log says why:
///
/// - what the service's role can do that it must not, or lacks, names the role and the relations;
/// - keys of a deployment that the database does not know name that deployment by its ID.
///
/// As long as the cause is the same, so is the text.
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

impl From<AuditError> for Kept {
    fn from(error: AuditError) -> Self {
        // An append can be what finds that the log does not verify.
        let by = if error.is_refusal() {
            Reason::AuditRefused
        } else {
            Reason::AuditUnreadable
        };
        Self {
            by,
            why: audit_error(&error),
        }
    }
}

impl From<KeysError> for Kept {
    fn from(error: KeysError) -> Self {
        let (by, why) = match error {
            KeysError::Database(error) => return Self::unreachable(database_error(&error)),
            KeysError::Audit(error) => return error.into(),
            KeysError::Refused(fault) => (
                Reason::KeysRefused,
                match fault.remedy() {
                    Remedy::Correct => of_keys_to_correct(&error),
                    Remedy::MayBeCopied => of_keys_that_may_be_copied(&error),
                    Remedy::BringBack => of_missing_state_directory(&error),
                },
            ),
            KeysError::Restored => (Reason::DatabaseRestored, of_restored(&error)),
            KeysError::Lost(_) => (Reason::KeysRefused, of_lost_keys(&error)),
            KeysError::Unknown(ref id) => (Reason::KeysRefused, of_unknown_keys(&error, id)),
            KeysError::Files(_) => (Reason::StateUnwritable, error.to_string()),
        };
        Self { by, why }
    }
}

/// What the service holds for as long as it runs.
struct Held {
    log: AuditLog,
    pool: PgPool,
    deployment: Deployment,
    _lease: BrokerLease,
}

/// Look at the log and at the mark of a running service again and again. `open` gets whether the
/// log takes entries. Gives why the service must end, once it may not go on with its database or
/// without its mark. What can pass is logged when it begins.
async fn keep_watch(held: &Held, state_dir: &Path, open: &watch::Sender<Option<Opened>>) -> Kept {
    let mut took_entries = true;
    let mut logged = None;
    loop {
        sleep(Duration::from_millis(RETRY_MS.get())).await;
        let broken = match timeout(LOOK_TAKES, held.log.check_takes_entries()).await {
            Ok(Ok(())) => None,
            Ok(Err(error)) => Some(audit_error(&error)),
            Err(_) => Some(LATE.to_owned()),
        };
        if broken.is_none() != took_entries {
            took_entries = broken.is_none();
            if let Some(why) = broken {
                tracing::error!(why, "the audit log takes no entries");
            } else {
                tracing::info!("the audit log takes entries again");
            }
            open.send_modify(|opened| {
                if let Some(opened) = opened {
                    opened.takes_entries = took_entries;
                }
            });
        }
        let Err(error) = mark::advance(state_dir, &held.deployment, &held.pool).await else {
            if logged.take().is_some() {
                tracing::info!("the mark says again how far the audit log has come");
            }
            continue;
        };
        // A log is refused here only if its first entry is not the mark's and does not verify.
        let kept = Kept::from(error);
        if !kept.by.can_pass() {
            return kept;
        }
        if changed(&mut logged, &kept) {
            tracing::warn!(
                reason = kept.by.code(),
                why = kept.why,
                "the mark was not moved on, and is tried again"
            );
        }
    }
}

/// Go through the steps until all have passed, or one is refused, and report each state. `open`
/// gets what is open. Gives what the service then holds, or nothing if it was refused.
async fn start(
    database_uid: u32,
    state_dir: &Path,
    lost: fn(),
    state: &watch::Sender<ServiceState>,
    open: &watch::Sender<Option<Opened>>,
) -> Option<Held> {
    let mut logged = None;
    let mut announced = Announced::default();
    loop {
        let tried = go_through_steps(database_uid, state_dir, lost, open, &mut announced);
        let kept = match tried.await {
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
        sleep(Duration::from_millis(RETRY_MS.get())).await;
    }
}

/// Every step, once. Where one does not pass, nothing that an earlier one took is still held.
/// `announced` is that of [`keys::open`], for all tries of this process.
async fn go_through_steps(
    database_uid: u32,
    state_dir: &Path,
    lost: fn(),
    open: &watch::Sender<Option<Opened>>,
    announced: &mut Announced,
) -> Result<Held, Kept> {
    let taken = async {
        let deployment = check_database(database_uid).await?;
        let (pool, lease) = claim(&deployment, lost, async || {}).await?;
        Ok((deployment, pool, lease))
    };
    let (deployment, pool, lease) = match taken.await {
        Ok(taken) => taken,
        Err(kept) => return Err(lost_if_it_had_one(kept, state_dir).await),
    };
    let opened = async {
        let log = open_log(&deployment, &pool, open).await?;
        let keys = keys::open(state_dir, &deployment, &pool, &log, announced).await?;
        Ok((log, keys))
    };
    match opened.await {
        Ok((log, keys)) => {
            let source = SetupSource {
                pool: pool.clone(),
                receipt: keys.receipt_fingerprint().to_owned(),
            };
            open.send_modify(|opened| {
                if let Some(opened) = opened {
                    opened.setup = Some(source);
                }
            });
            Ok(Held {
                log,
                pool,
                deployment,
                _lease: lease,
            })
        }
        Err(kept) => {
            let log = open.borrow().as_ref().map(|opened| opened.log.clone());
            if let Some(log) = log {
                record_refusal(&log, &kept, LOOK_TAKES).await;
            }
            open.send_replace(None);
            close(&pool).await;
            drop(lease);
            Err(kept)
        }
    }
}

/// `kept`, or that the database is lost: it is not prepared, and the service has keys, which it
/// only ever makes for a database.
async fn lost_if_it_had_one(kept: Kept, state_dir: &Path) -> Kept {
    if kept.by != Reason::DatabaseNotPrepared {
        return kept;
    }
    match keys::are_there(state_dir).await {
        Ok(false) => kept,
        Ok(true) => Kept {
            by: Reason::DatabaseLost,
            ..kept
        },
        Err(error) => error.into(),
    }
}

/// Put in `log` that the start is refused, if `kept` is for good. What waits is tried again every
/// few seconds, and an entry for each try would fill the log. One that does not verify gets no
/// entry. A log that takes none keeps nothing from being refused, nor does one that takes longer
/// than `takes`.
async fn record_refusal(log: &AuditLog, kept: &Kept, takes: Duration) {
    if kept.by.can_pass() {
        return;
    }
    let why = if kept.by == Reason::AuditRefused {
        "it does not verify".to_owned()
    } else {
        let refused = AuditEvent::StartRefused(StartRefused {
            reason: kept.by.code().to_owned(),
        });
        match timeout(takes, log.append(refused)).await {
            Ok(Ok(())) => return,
            Ok(Err(error)) => audit_error(&error),
            Err(_) => LATE.to_owned(),
        }
    };
    tracing::warn!(why, "the audit log has no entry of this refusal");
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

/// Open the audit log of `deployment`, tell `open`, and check that the log verifies and that the
/// service's role can add to it and not change it. The check of the whole log can take long, so the
/// rights are looked at after it.
async fn open_log(
    deployment: &Deployment,
    pool: &PgPool,
    open: &watch::Sender<Option<Opened>>,
) -> Result<AuditLog, Kept> {
    let log = AuditLog::open(pool).await?;
    let verifies = log.refuse_if_broken();
    open.send_replace(Some(Opened {
        log: log.clone(),
        takes_entries: verifies.is_ok(),
        setup: None,
    }));
    verifies?;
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

/// `error` of the audit log, without names.
fn audit_error(error: &AuditError) -> String {
    match error {
        AuditError::Database(error) => database_error(error),
        // It repeats what the server said of an entry that it did not take.
        AuditError::Unwritable(_) => "the database did not take the last entry".to_owned(),
        other => other.to_string(),
    }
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
