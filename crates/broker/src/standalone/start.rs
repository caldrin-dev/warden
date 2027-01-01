//! The service of this mode, from its start to its stop. It answers on the control socket from
//! the beginning, and says there what keeps it from running.

use std::path::Path;
use std::pin::pin;
use std::time::Duration;

use anyhow::Result;
use tokio::sync::{oneshot, watch};
use tokio::time::timeout;

use super::control::router;
use super::socket::ControlListener;
use super::state::{Reason, ServiceState};
use crate::config::Standalone;
use crate::limit::Limit;
use crate::policy::local::files::Refusal;
use crate::serve::{ServeLimits, serve};
use crate::store::standalone::{Found, directory, look};

/// How long the service waits before it tries the steps again.
pub(crate) static RETRY_MS: Limit = Limit::new(5000);

/// How long one look at the database may take.
const LOOK_TAKES: Duration = Duration::from_secs(10);

/// How long the requests under way may delay a stop.
const STOP_TAKES: Duration = Duration::from_secs(5);

/// The whole service: bind the socket, go through the steps, answer until `stop`.
///
/// # Errors
/// The control socket is in use or cannot be made safe. Nothing else ends the service, as
/// whoever asks on the socket gets the reason there.
pub async fn run(settings: Standalone, stop: impl Future<Output = ()>) -> Result<()> {
    let listener = ControlListener::bind(&settings.control_socket)?;
    tracing::info!("the control socket answers");
    // Nothing was tried yet, so the database was not reached either.
    let (state, service) = watch::channel(ServiceState::kept_by(Reason::DatabaseUnreachable));
    let (end, ended) = oneshot::channel::<()>();
    let mut server = pin!(serve(
        "control socket",
        listener,
        router(service),
        ServeLimits::CONTROL,
        async {
            let _ = ended.await;
        },
    ));
    let steps = async {
        start(settings.database_uid, &state).await;
        // It stays up with what it reports, also when it is refused.
        std::future::pending::<()>().await;
    };
    tokio::select! {
        () = steps => {}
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

/// What keeps the service from running, and more of it for the log: no path, user or database.
struct Kept {
    by: Reason,
    why: String,
}

/// Go through the steps until all have passed, or one is refused, and report each state.
async fn start(database_uid: u32, state: &watch::Sender<ServiceState>) {
    let mut last = None;
    loop {
        let Err(kept) = check_database(database_uid).await else {
            break;
        };
        if changed(&mut last, kept.by) {
            tracing::warn!(
                reason = kept.by.code(),
                why = kept.why,
                "{}",
                kept.by.says()
            );
        }
        state.send_replace(ServiceState::kept_by(kept.by));
        if !kept.by.can_pass() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(RETRY_MS.get())).await;
    }
    tracing::info!("running");
    state.send_replace(ServiceState::Running);
}

/// Whether `now` is another reason than the last one, which it then replaces. So the log has one
/// line for each change, not one for each try.
fn changed(last: &mut Option<Reason>, now: Reason) -> bool {
    last.replace(now) != Some(now)
}

/// Check the directory of the database's socket, then look at the database. Nothing connects
/// before the directory was found to be safe.
async fn check_database(uid: u32) -> Result<(), Kept> {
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
            return Err(Kept {
                by: Reason::DatabaseUnreachable,
                why: "the directory of the database's socket was not checked".to_owned(),
            });
        }
    }
    found(look()).await
}

/// What `look` says of the database. One that cannot be read counts as one that is not reached:
/// an update takes the rights of the service's role while it runs.
async fn found(look: impl Future<Output = Result<Found>>) -> Result<(), Kept> {
    let (by, why) = match timeout(LOOK_TAKES, look).await {
        Ok(Ok(Found::Current(_))) => return Ok(()),
        Ok(Ok(Found::NotPrepared)) => (Reason::DatabaseNotPrepared, String::new()),
        Ok(Ok(Found::Older(_))) => (Reason::DatabaseOlder, String::new()),
        Ok(Ok(Found::Newer)) => (Reason::DatabaseNewer, String::new()),
        Ok(Ok(Found::Refused(why))) => (Reason::DatabaseRefused, why.to_owned()),
        Ok(Err(error)) => (Reason::DatabaseUnreachable, without_names(&error)),
        Err(_) => (
            Reason::DatabaseUnreachable,
            "the database did not answer in time".to_owned(),
        ),
    };
    Err(Kept { by, why })
}

/// `error` of a look at the database, without what the server or the system says in it: that can
/// name a user, a database or a path.
fn without_names(error: &anyhow::Error) -> String {
    match error.downcast_ref::<sqlx::Error>() {
        Some(sqlx::Error::Io(error)) => error.kind().to_string(),
        Some(sqlx::Error::Database(error)) => format!(
            "the database refused with code {}",
            error.code().unwrap_or_default()
        ),
        Some(_) => "the connection to the database failed".to_owned(),
        // One of warden's own, about the variables of the database.
        None => error.to_string(),
    }
}

#[cfg(test)]
mod tests;
