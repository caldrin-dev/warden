//! Steps shared by `warden-server`'s operator commands.

use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context as _, Result, bail};
use sqlx::SqlitePool;

use crate::audit::{AuditError, AuditLog, Standing};
use crate::private_files;
use crate::requests::{
    self, AuditOutcome, Clock, Next, NotStarted, StoredEntries, SystemClock, Teller, Trouble,
};

/// Longest a revocation command waits to open the audit log, which verifies
/// all of it.
const AUDIT_OPEN_WAIT: Duration = Duration::from_secs(30);

/// Open the audit log at `path`, which must hold the last entry `pool` knows.
///
/// # Errors
/// The log cannot be opened, does not verify or does not hold that entry.
pub async fn open_audit(path: &Path, pool: &SqlitePool) -> Result<AuditLog> {
    AuditLog::open_with_database(path, pool)
        .await
        .with_context(|| format!("opening audit log {}", path.display()))
}

/// [`open_audit`] for the server, which does not start without its log, nor if someone
/// else can replace the files in the log's directory. The owner is told first, through
/// `teller`: at once if the log was cut, replaced or changed, and once it has lasted some
/// minutes, over several starts, if it could not be opened for another reason. That is
/// once a day at most, however often the server is started.
///
/// If the database cannot store that, this waits with `pause`, for an hour at most,
/// before it opens the log again or returns: a supervisor would otherwise start a server
/// that tells the owner each time.
///
/// # Errors
/// As for [`open_audit`], or the directory cannot be used.
pub async fn open_audit_or_tell(
    path: &Path,
    pool: &SqlitePool,
    teller: Teller<'_>,
    pause: impl AsyncFn(Duration),
) -> Result<AuditLog> {
    let mut not_started = NotStarted::new(pool, teller);
    loop {
        let e = match open_audit_for_server(path, pool).await {
            Ok(audit) => return Ok(audit),
            Err(e) => e,
        };
        let trouble = e
            .downcast_ref::<AuditError>()
            .map_or(Trouble::Unavailable, Trouble::from);
        match not_started.note(trouble).await {
            Next::Exit => return Err(e),
            Next::ExitAfter(wait) => {
                tracing::error!(
                    error = %format_args!("{e:#}"),
                    minutes = wait.as_secs() / 60,
                    "warden does not start. The database cannot store that the owner was told, \
                     so warden waits before it exits, or each restart would tell them again. \
                     Restart it once this is repaired"
                );
                pause(wait).await;
                return Err(e);
            }
            Next::RetryAfter(wait) => {
                tracing::error!(
                    error = %format_args!("{e:#}"),
                    seconds = wait.as_secs(),
                    "the audit log cannot be opened, nor the database written; trying again"
                );
                pause(wait).await;
            }
        }
    }
}

async fn open_audit_for_server(path: &Path, pool: &SqlitePool) -> Result<AuditLog> {
    private_files::check_directories(&[path]).await?;
    open_audit(path, pool).await
}

/// `warden-server audit accept`: take the log at `path` although it does not hold
/// the last entry `pool` knows. Without that entry's number as `last_entry`, only say
/// what is missing.
///
/// # Errors
/// Nothing was accepted, for the reason given.
pub async fn accept_audit(path: &Path, pool: &SqlitePool, last_entry: Option<u64>) -> Result<()> {
    let standing = AuditLog::standing(path, pool).await.with_context(|| {
        format!(
            "checking {}: a log that does not verify cannot be accepted, so move it away, keep \
             it and run this again",
            path.display()
        )
    })?;
    let (known, entries) = match standing {
        Standing::NothingKnown => {
            println!("the database knows no audit entry yet: nothing to accept");
            return Ok(());
        }
        Standing::Holds(known) => {
            println!(
                "the audit log holds entry {}, the last one the database knows: nothing to accept",
                known.seq
            );
            return Ok(());
        }
        Standing::Missing { known, entries } => (known, entries),
    };
    match entries {
        Some(n) => eprintln!("the audit log {} has {n} entries.", path.display()),
        None => eprintln!("there is no audit log at {}.", path.display()),
    }
    eprintln!(
        "entry {} (hash {}), the last one the database knows, is not in it. If you archived the \
         log, the archive must hold that entry. If the log was cut, the entries after its last \
         one, up to that number at least, are lost from it.",
        known.seq, known.hash
    );
    match last_entry {
        Some(n) if n == known.seq => {}
        Some(n) => bail!(
            "nothing changed: the last entry the database knows is {}, not {n}",
            known.seq
        ),
        None => bail!(
            "nothing changed. To go on without what is missing, stop warden and run \
             `warden-server audit accept --last-entry {}`",
            known.seq
        ),
    }
    AuditLog::accept(path, pool, &known)
        .await
        .with_context(|| format!("accepting {}", path.display()))?;
    println!("audit log accepted: it now has an entry naming the missing one");
    Ok(())
}

/// Write `entries`, those of a revocation of `subject` (such as `agent build-agent`)
/// that has taken effect to the audit log at `audit_path`. If that fails, print
/// what is missing, as an operator command has no server log, and end the
/// process with status 1. A running server writes those entries once the log
/// works.
pub async fn record_revocation(
    pool: &SqlitePool,
    audit_path: Result<std::path::PathBuf>,
    entries: &StoredEntries,
    subject: &str,
) {
    let open = async { open_audit(&audit_path?, pool).await };
    let cause = match tokio::time::timeout(AUDIT_OPEN_WAIT, open).await {
        Ok(Ok(audit)) => {
            let clock: Arc<dyn Clock> = Arc::new(SystemClock);
            let written = requests::write_entries(pool, &Arc::new(audit), entries, &clock).await;
            if let Some(stuck) = &written.stuck {
                eprintln!("warning: an earlier entry cannot be written to the audit log: {stuck}");
            }
            if written.outcome == AuditOutcome::Recorded {
                return;
            }
            written
                .cause
                .unwrap_or_else(|| "entries are still waiting".to_owned())
        }
        Ok(Err(e)) => format!("{e:#}"),
        Err(_) => format!("opening it took over {} s", AUDIT_OPEN_WAIT.as_secs()),
    };
    eprintln!("error: {subject} is revoked, but this is NOT in the audit log: {cause}");
    match requests::unwritten_entries(pool).await {
        Ok(entries) => {
            eprintln!("these entries are waiting in the database for the log to work:");
            for entry in entries {
                match serde_json::to_string(&entry) {
                    Ok(line) => eprintln!("{line}"),
                    Err(e) => eprintln!("(an entry cannot be shown: {e})"),
                }
            }
        }
        Err(e) => eprintln!("the waiting entries cannot be read: {e}"),
    }
    // Not by returning: the runtime waits for blocking work when it shuts down,
    // so an audit volume that has stalled would keep this process from ending.
    std::process::exit(1);
}
