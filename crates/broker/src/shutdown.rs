//! Serving until the broker is told to stop, and a clean stop: what is under way is
//! finished first, within one time limit.

use std::time::Duration;

use anyhow::Result;
use tokio::sync::watch;
use tokio::task::JoinHandle;
use tokio::time::{Instant, timeout_at};

use crate::requests::Requests;

/// How long in-flight requests (long polls) and the work under way (notices, calls whose
/// agent left) may delay a stop, all together. The refusal counts then have 2 seconds to
/// reach the audit log, so a stop fits in the 15 seconds that `docs/deployment.md` gives
/// the container.
const SHUTDOWN_GRACE: Duration = Duration::from_secs(10);

/// Run `servers` until they end or `requested` does. Then tell everything that watches
/// `stop`, and wait 10 seconds at most for the servers, for `sweeper` and for the work of
/// `requests` under way.
///
/// # Errors
/// That of `servers`, once the rest has stopped.
pub async fn serve_until<T>(
    requested: impl Future<Output = ()>,
    stop: &watch::Sender<bool>,
    servers: impl Future<Output = Result<T>>,
    sweeper: JoinHandle<()>,
    requests: &Requests,
) -> Result<()> {
    let mut servers = Box::pin(servers);
    let ended = tokio::select! {
        result = &mut servers => Some(result),
        () = requested => None,
    };
    // One limit for all that follows. Nothing listens for another request to stop, so it
    // does not shorten this.
    let deadline = Instant::now() + SHUTDOWN_GRACE;
    // A send error means every receiver is gone, which is a stop anyway.
    let _ = stop.send(true);
    let served = if let Some(result) = ended {
        result.map(drop)
    } else {
        tracing::info!("shutdown requested");
        // At the deadline this drops the servers, which closes the connections still open.
        if let Ok(result) = timeout_at(deadline, servers).await {
            result.map(drop)
        } else {
            tracing::warn!("in-flight requests did not finish in time; exiting");
            Ok(())
        }
    };
    match timeout_at(deadline, sweeper).await {
        Ok(Ok(())) => {}
        Ok(Err(e)) => tracing::error!(error = %e, "sweeper task failed"),
        Err(_) => tracing::warn!("the sweep under way did not finish in time; exiting"),
    }
    requests.finish_at_shutdown(deadline).await;
    served
}
