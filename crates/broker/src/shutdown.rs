//! Serving until the broker is told to stop, and a clean stop: what is under way is
//! finished first, within one time limit.

use std::time::Duration;

use anyhow::Result;
use tokio::runtime::Runtime;
use tokio::sync::watch;
use tokio::task::JoinHandle;
use tokio::time::{Instant, timeout_at};

use crate::requests::Requests;
use crate::requests::revocation::WRITE_WAIT;

/// How long in-flight requests (long polls) and the work under way (notices, calls whose
/// agent left) may delay a stop, all together. The audit log then has [`WRITE_WAIT`] for
/// the refusal counts and for an entry nobody waits for.
const SHUTDOWN_GRACE: Duration = Duration::from_secs(10);

/// How long [`end_runtime`] waits for blocking threads.
const BLOCKING_GRACE: Duration = Duration::from_secs(2);

// A stop fits in the 15 seconds that `docs/deployment.md` gives the container.
const _: () =
    assert!(SHUTDOWN_GRACE.as_secs() + WRITE_WAIT.as_secs() + BLOCKING_GRACE.as_secs() < 15);

/// End the runtime of a server that has stopped, waiting 2 seconds at most for its
/// blocking threads, which nothing can interrupt. Dropping the runtime has no limit: the
/// lookup of a name, left by a notification that was given up, would hold up the exit for
/// as long as the DNS server does not answer.
pub fn end_runtime(runtime: Runtime) {
    runtime.shutdown_timeout(BLOCKING_GRACE);
}

/// Run `servers` until they end or `requested` does. Then tell everything that watches
/// `stop`, and wait 10 seconds at most for the servers, for `sweeper` and for the work of
/// `requests` under way.
///
/// # Errors
/// That of `servers`, once the rest has stopped. It is logged at once.
pub async fn serve_until<T>(
    requested: impl Future<Output = ()>,
    stop: &watch::Sender<bool>,
    servers: impl Future<Output = Result<T>>,
    sweeper: JoinHandle<()>,
    requests: &Requests,
) -> Result<()> {
    let mut servers = Box::pin(async {
        let ended = servers.await.map(drop);
        ended.inspect_err(|e| tracing::error!(error = %format_args!("{e:#}"), "a server failed"))
    });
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
        result
    } else {
        tracing::info!("shutdown requested");
        // At the deadline this drops the servers, which closes the connections still open.
        if let Ok(result) = timeout_at(deadline, servers).await {
            result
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

#[cfg(test)]
mod tests {
    use std::future::{pending, ready};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::mpsc;

    use anyhow::anyhow;
    use tokio::time::sleep;

    use super::*;
    use crate::test_wait::HANG;
    use crate::testkit::TestBroker;

    /// A broker, with the clock stopped once it is open: its database answers from
    /// another thread, which a stopped clock does not wait for.
    async fn broker() -> TestBroker {
        let broker = TestBroker::new().await;
        tokio::time::pause();
        broker
    }

    /// Check that `since` was `expected` ago. The timer's resolution is a millisecond.
    fn assert_took(since: Instant, expected: Duration) {
        let took = since.elapsed();
        let late = took.checked_sub(expected);
        assert!(
            late.is_some_and(|late| late <= Duration::from_millis(5)),
            "took {took:?}, not {expected:?}"
        );
    }

    #[test]
    fn a_blocking_thread_that_does_not_end_cannot_hold_up_the_exit() {
        let runtime = Runtime::new().unwrap();
        let (_never, held) = mpsc::channel::<()>();
        let (start, started) = mpsc::channel();
        drop(runtime.spawn_blocking(move || {
            start.send(()).unwrap();
            // Until `_never` is dropped, at the end of this test.
            let _ = held.recv();
        }));
        started.recv_timeout(HANG).unwrap();
        let (end, ended) = mpsc::channel();
        std::thread::spawn(move || {
            end_runtime(runtime);
            end.send(()).unwrap();
        });
        ended
            .recv_timeout(HANG)
            .expect("the exit waits for the thread");
    }

    #[tokio::test]
    async fn a_sweep_that_does_not_end_holds_up_a_stop_until_the_deadline_only() {
        let broker = broker().await;
        let (stop, _watching) = watch::channel(false);
        let start = Instant::now();
        let sweeper = tokio::spawn(pending());
        let requests = &broker.state().requests;
        serve_until(ready(()), &stop, async { Ok(()) }, sweeper, requests)
            .await
            .unwrap();
        assert_took(start, SHUTDOWN_GRACE);
    }

    #[tokio::test]
    async fn a_failed_server_ends_the_rest_which_finishes_before_the_error_is_returned() {
        let broker = broker().await;
        let requests = &broker.state().requests;
        let (stop, mut stopping) = watch::channel(false);
        let finished = Arc::new(AtomicBool::new(false));
        let done = Arc::clone(&finished);
        let start = Instant::now();
        drop(requests.background().spawn(async move {
            stopping.changed().await.unwrap();
            sleep(Duration::from_secs(3)).await;
            done.store(true, Ordering::SeqCst);
        }));
        let failed = async { Result::<()>::Err(anyhow!("lost the port")) };
        let sweeper = tokio::spawn(async {});
        let served = serve_until(pending(), &stop, failed, sweeper, requests).await;
        assert_eq!(served.unwrap_err().to_string(), "lost the port");
        assert!(finished.load(Ordering::SeqCst));
        assert_took(start, Duration::from_secs(3));
    }

    #[tokio::test]
    async fn the_servers_the_sweep_and_the_work_under_way_share_one_deadline() {
        let broker = broker().await;
        let requests = &broker.state().requests;
        let (stop, _watching) = watch::channel(false);
        let start = Instant::now();
        drop(requests.background().spawn(pending::<()>()));
        let servers = async {
            sleep(Duration::from_secs(4)).await;
            Ok(())
        };
        let sweeper = tokio::spawn(sleep(Duration::from_secs(8)));
        serve_until(ready(()), &stop, servers, sweeper, requests)
            .await
            .unwrap();
        assert_took(start, SHUTDOWN_GRACE);
    }

    #[tokio::test]
    async fn servers_that_do_not_end_leave_time_for_nothing_else() {
        let broker = broker().await;
        let requests = &broker.state().requests;
        let (stop, _watching) = watch::channel(false);
        let start = Instant::now();
        drop(requests.background().spawn(pending::<()>()));
        let sweeper = tokio::spawn(pending());
        serve_until(ready(()), &stop, pending::<Result<()>>(), sweeper, requests)
            .await
            .unwrap();
        assert_took(start, SHUTDOWN_GRACE);
    }
}
