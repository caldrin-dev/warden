//! Steps shared by `warden-server`'s operator commands.

use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context as _, Result};
use sqlx::SqlitePool;

use crate::audit::AuditLog;
use crate::requests::{self, AuditOutcome, Clock, SystemClock};

/// Longest a revocation command waits to open the audit log, which verifies
/// all of it.
const AUDIT_OPEN_WAIT: Duration = Duration::from_secs(30);

/// Open the audit log at `path`.
///
/// # Errors
/// The log cannot be opened or does not verify.
pub async fn open_audit(path: &Path) -> Result<AuditLog> {
    AuditLog::open(path)
        .await
        .with_context(|| format!("opening audit log {}", path.display()))
}

/// Write the entries of a revocation of `subject` (such as `agent build-agent`)
/// that has taken effect to the audit log at `audit_path`. If that fails, print
/// what is missing, as an operator command has no server log, and end the
/// process with status 1. A running server writes those entries once the log
/// works.
pub async fn record_revocation(
    pool: &SqlitePool,
    audit_path: Result<std::path::PathBuf>,
    subject: &str,
) {
    let open = async { open_audit(&audit_path?).await };
    let cause = match tokio::time::timeout(AUDIT_OPEN_WAIT, open).await {
        Ok(Ok(audit)) => {
            let clock: Arc<dyn Clock> = Arc::new(SystemClock);
            let written = requests::write_entries(pool, &Arc::new(audit), &clock).await;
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
