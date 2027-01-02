//! Serving until the broker is told to stop, and a clean stop: what is under way is
//! finished first, within one time limit.

use std::time::Duration;

use anyhow::Result;
use sqlx::PgPool;
use tokio::runtime::Runtime;
use tokio::sync::watch;
use tokio::task::JoinHandle;
use tokio::time::{Instant, timeout_at};

use crate::limit::Limit;
use crate::requests::Requests;
use crate::requests::revocation::WRITE_WAIT;

/// How long in-flight requests (long polls) and the work under way (notices, calls whose
/// agent left) may delay a stop, all together. The audit log then has [`WRITE_WAIT`] for
/// the refusal counts and for an entry nobody waits for.
const SHUTDOWN_GRACE: Duration = Duration::from_secs(10);

/// How long [`run_server`] waits for blocking threads.
const BLOCKING_GRACE: Duration = Duration::from_secs(2);

/// [`BLOCKING_GRACE`] in milliseconds. A test whose thread does not end lowers it.
static BLOCKING_GRACE_MS: Limit = Limit::new(BLOCKING_GRACE.as_secs() * 1000);

/// How long closing the database may take when all before it took its full time. Otherwise
/// it also has what they left.
const CLOSE_GRACE: Duration = Duration::from_millis(500);

// A stop fits in the 15 seconds that `docs/deployment.md` gives the container.
const _: () = assert!(
    SHUTDOWN_GRACE.as_millis()
        + WRITE_WAIT.as_millis()
        + CLOSE_GRACE.as_millis()
        + BLOCKING_GRACE.as_millis()
        < 15_000
);

/// How [`serve_until`] ended.
pub struct Stopped {
    /// The error of the servers, if they failed.
    pub served: Result<()>,
    /// When the database must be closed for the stop to fit in its time.
    close_by: Instant,
}

impl Stopped {
    /// Close PostgreSQL sessions after the last in-flight request and audit write.
    ///
    /// # Errors
    /// That of the servers, once the database is closed.
    pub async fn close(self, pool: &PgPool) -> Result<()> {
        if timeout_at(self.close_by, pool.close()).await.is_err() {
            tracing::warn!("the database was not closed in time; exiting");
        }
        self.served
    }
}

/// Run `server` on `runtime` to its end, then end the runtime, also when `server` panics.
/// This waits 2 seconds at most for blocking threads, which nothing can interrupt. Dropping
/// the runtime has no limit: the lookup of a name, left by a notification that was given
/// up, would hold up the exit for as long as the DNS server does not answer.
///
/// # Panics
/// When `server` does, once the runtime has ended.
pub fn run_server<T>(runtime: Runtime, server: impl Future<Output = T>) -> T {
    let ending = EndsInTime(Some(runtime));
    let runtime = ending.0.as_ref();
    #[expect(
        clippy::expect_used,
        reason = "the runtime is there until `ending` is dropped, after this use"
    )]
    let runtime = runtime.expect("only its drop takes the runtime");
    runtime.block_on(server)
}

/// Ends the runtime within [`BLOCKING_GRACE`] when dropped.
struct EndsInTime(Option<Runtime>);

impl Drop for EndsInTime {
    fn drop(&mut self) {
        if let Some(runtime) = self.0.take() {
            runtime.shutdown_timeout(Duration::from_millis(BLOCKING_GRACE_MS.get()));
        }
    }
}

/// Run `servers` until they end or `requested` does. Then tell everything that watches
/// `stop`, and wait 10 seconds at most for the servers, for `sweeper` and for the work of
/// `requests` under way. An error of `servers` is logged at once, and returned once the
/// rest has stopped.
pub async fn serve_until<T>(
    requested: impl Future<Output = ()>,
    stop: &watch::Sender<bool>,
    servers: impl Future<Output = Result<T>>,
    sweeper: JoinHandle<()>,
    requests: &Requests,
) -> Stopped {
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
    Stopped {
        served,
        close_by: deadline + WRITE_WAIT + CLOSE_GRACE,
    }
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

    /// Run `server` with a blocking thread that does not end, and return how it ended.
    fn run_beside_a_stuck_thread(
        server: impl Future<Output = ()> + Send + 'static,
    ) -> std::thread::Result<()> {
        let _sooner = BLOCKING_GRACE_MS.lower(50);
        let runtime = Runtime::new().unwrap();
        let (_never, held) = mpsc::channel::<()>();
        let (start, started) = mpsc::channel();
        drop(runtime.spawn_blocking(move || {
            start.send(()).unwrap();
            // Until `_never` is dropped, when this returns.
            let _ = held.recv();
        }));
        started.recv_timeout(HANG).unwrap();
        let (end, ended) = mpsc::channel();
        std::thread::spawn(move || {
            let run = std::panic::AssertUnwindSafe(|| run_server(runtime, server));
            end.send(std::panic::catch_unwind(run)).unwrap();
        });
        ended
            .recv_timeout(HANG)
            .expect("the exit waits for the thread")
    }

    #[test]
    fn a_blocking_thread_that_does_not_end_cannot_hold_up_the_exit() {
        run_beside_a_stuck_thread(async {}).unwrap();
    }

    #[test]
    fn nor_can_it_when_the_server_panics() {
        let ended = run_beside_a_stuck_thread(async { panic!("the server broke off") });
        assert!(ended.is_err(), "the panic goes on");
    }

    #[tokio::test]
    async fn a_sweep_that_does_not_end_holds_up_a_stop_until_the_deadline_only() {
        let broker = broker().await;
        let (stop, _watching) = watch::channel(false);
        let start = Instant::now();
        let sweeper = tokio::spawn(pending());
        let requests = &broker.state().requests;
        let stopped = serve_until(ready(()), &stop, async { Ok(()) }, sweeper, requests).await;
        stopped.served.unwrap();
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
        let stopped = serve_until(pending(), &stop, failed, sweeper, requests).await;
        assert_eq!(stopped.served.unwrap_err().to_string(), "lost the port");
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
        let stopped = serve_until(ready(()), &stop, servers, sweeper, requests).await;
        stopped.served.unwrap();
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
        let servers = pending::<Result<()>>();
        let stopped = serve_until(ready(()), &stop, servers, sweeper, requests).await;
        stopped.served.unwrap();
        assert_took(start, SHUTDOWN_GRACE);
    }

    #[tokio::test]
    async fn a_database_that_does_not_close_holds_up_a_stop_for_the_time_left_only() {
        let broker = TestBroker::new().await;
        let pool = &broker.state().pool;
        let in_use = pool.acquire().await.unwrap();
        // Only now: a stopped clock does not wait for the database to give the connection.
        tokio::time::pause();
        let start = Instant::now();
        let stopped = Stopped {
            served: Err(anyhow!("lost the port")),
            close_by: start + Duration::from_secs(7),
        };
        let error = stopped.close(pool).await.unwrap_err();
        assert_eq!(error.to_string(), "lost the port");
        assert_took(start, Duration::from_secs(7));
        drop(in_use);
    }
}
