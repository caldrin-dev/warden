//! One broker per deployment: a session of the database holds a lock for as long as the
//! broker runs.
//!
//! PostgreSQL frees the lock when that session ends, which the broker that held it only
//! learns from a ping. So the next one waits before it goes on.

use std::time::Duration;

use anyhow::{Context as _, Result, ensure};
use sqlx::{Connection as _, PgConnection, PgPool};
use tokio::time::Instant;

use crate::limit::Limit;

/// How long after a ping that was answered was sent the next one is sent.
const PING_EVERY: Duration = Duration::from_secs(1);

/// [`PING_EVERY`] in milliseconds, for the time between two. A test that starts a server lowers it.
pub(crate) static PING_MS: Limit = Limit::new(PING_EVERY.as_secs() * 1000);

/// How long that next ping may take, or less if the one before took more than [`PING_EVERY`].
const PING_LIMIT: Duration = Duration::from_secs(3);

/// How long a broker that got the lock waits before it goes on: see [`settle`].
const SETTLE: Duration = Duration::from_secs(5);

const _: () = assert!(
    SETTLE.as_secs() > PING_EVERY.as_secs() + PING_LIMIT.as_secs(),
    "an earlier broker could still run"
);

/// [`SETTLE`] in milliseconds. A test that starts a server lowers it.
pub(crate) static SETTLE_MS: Limit = Limit::new(SETTLE.as_secs() * 1000);

/// How long a standby waits before it checks again what it found not ready, in milliseconds.
pub(crate) static STANDBY_RETRY_MS: Limit = Limit::new(5_000);

/// How long a standby waits before it reads its role again, in milliseconds.
pub(crate) static STANDBY_ROLE_MS: Limit = Limit::new(250);

/// How long a standby waits before it checks again what it found not ready.
#[must_use]
pub fn standby_retry() -> Duration {
    Duration::from_millis(STANDBY_RETRY_MS.get())
}

/// How long a standby waits before it reads again whether it is to take over. Until it does,
/// nobody serves.
#[must_use]
pub fn standby_role_wait() -> Duration {
    Duration::from_millis(STANDBY_ROLE_MS.get())
}

/// Another broker holds the lock.
#[derive(Debug, thiserror::Error)]
#[error("another broker owns this deployment")]
pub(crate) struct AnotherBroker;

/// The session that holds the lock.
trait Session {
    /// Whether the database answers it.
    fn answers(&mut self) -> impl Future<Output = bool> + Send;
}

impl Session for PgConnection {
    async fn answers(&mut self) -> bool {
        self.ping().await.is_ok()
    }
}

/// The right to be the broker of a deployment, until this is dropped.
pub struct BrokerLease {
    monitor: tokio::task::JoinHandle<()>,
}

impl Drop for BrokerLease {
    fn drop(&mut self) {
        self.monitor.abort();
    }
}

impl BrokerLease {
    /// Become the broker of the deployment that `pool` is connected to.
    ///
    /// `lost` is called once the session that holds the lock is gone. It must end the process
    /// at once: another broker may start, while calls of this one are still under way.
    ///
    /// # Errors
    /// Another broker runs, or the session was lost meanwhile.
    pub async fn claim(pool: &PgPool, lost: impl FnOnce() + Send + 'static) -> Result<Self> {
        Self::monitor(take_lock(pool).await?, lost).await
    }

    /// Wait in PostgreSQL for the outgoing broker's session to close on promotion.
    /// The same loss and settlement rules apply as for [`Self::claim`].
    ///
    /// # Errors
    /// The session cannot identify this deployment or cannot acquire and keep the lock.
    pub async fn handover(pool: &PgPool, lost: impl FnOnce() + Send + 'static) -> Result<Self> {
        let mut session = pool.acquire().await?.detach();
        // Bounded even for a pool without a statement timeout. Detaching keeps
        // the session settings and advisory lock out of the pool.
        sqlx::query("SET lock_timeout = '25s'")
            .execute(&mut session)
            .await?;
        sqlx::query(
            "SELECT pg_advisory_lock(hashtextextended(current_schema(), 1)) \
             WHERE to_regclass('broker_identity') IS NOT NULL",
        )
        .fetch_one(&mut session)
        .await
        .context("waiting for the outgoing broker of this deployment")?;
        Self::monitor(session, lost).await
    }

    async fn monitor(
        mut session: PgConnection,
        lost: impl FnOnce() + Send + 'static,
    ) -> Result<Self> {
        let held_at = settle(&mut session).await?;
        Ok(Self {
            monitor: tokio::spawn(async move {
                watch(session, held_at).await;
                lost();
            }),
        })
    }
}

/// A session of its own that holds the lock. It is not the pool's any more, which would
/// replace one that broke.
async fn take_lock(pool: &PgPool) -> Result<PgConnection> {
    let mut session = pool.acquire().await?.detach();
    // The lock is named after the schema. A new connection that does not find the deployment
    // has none of warden's, so it would take a lock that no other broker looks at.
    let held: Option<bool> = sqlx::query_scalar(
        "SELECT CASE WHEN to_regclass('broker_identity') IS NOT NULL \
         THEN pg_try_advisory_lock(hashtextextended(current_schema(), 1)) END",
    )
    .fetch_one(&mut session)
    .await?;
    let held = held.context(
        "a new connection no longer finds this deployment in the database that PGHOST and \
         PGDATABASE name",
    )?;
    ensure!(held, AnotherBroker);
    Ok(session)
}

/// How long whoever takes the lock waits for an earlier broker that lost it to end: see
/// [`settle`].
pub(crate) fn settle_wait() -> Duration {
    Duration::from_millis(SETTLE_MS.get())
}

/// Wait until an earlier broker that lost the lock has ended, then check that `session` still
/// holds it. Returns a moment at which it did.
///
/// The wait is longer than the longest such a broker goes on without the lock, which is
/// [`PING_EVERY`] and [`PING_LIMIT`] together: see [`watch`]. It leaves a second to end the
/// process in.
async fn settle(session: &mut impl Session) -> Result<Instant> {
    let wait = settle_wait();
    tracing::info!(
        seconds = wait.as_secs_f64(),
        "this broker owns the deployment; it waits for an earlier one to end"
    );
    tokio::time::sleep(wait).await;
    let asked = Instant::now();
    ensure!(
        matches!(
            tokio::time::timeout(PING_LIMIT, session.answers()).await,
            Ok(true)
        ),
        "lost the database session that owns this deployment"
    );
    Ok(asked)
}

/// Return once `session`, which held the lock at `held_at`, may have lost it.
///
/// **That is at most 4 s after the database freed the lock.** An answer shows that the lock was
/// held when its ping was sent, and no more: the answer can take seconds to arrive, and the
/// lock can be freed meanwhile. So the time runs from when the last ping that was answered was
/// sent, not from its answer. The lock was freed after that moment, and this returns 4 s after
/// it unless a later ping is answered, which moves both on.
async fn watch(mut session: impl Session, mut held_at: Instant) {
    loop {
        tokio::time::sleep_until(held_at + Duration::from_millis(PING_MS.get())).await;
        let asked = Instant::now();
        let limit = held_at + PING_EVERY + PING_LIMIT;
        if !matches!(
            tokio::time::timeout_at(limit, session.answers()).await,
            Ok(true)
        ) {
            return;
        }
        held_at = asked;
    }
}

#[cfg(test)]
mod tests {
    use futures_util::future::join_all;

    use super::*;
    use crate::testkit::wait::within_hang;
    use crate::testkit::{hold_all, new_database};

    /// A session that the database ends at `ended`, without the broker being told. An
    /// answer takes `delay` to arrive.
    struct Fake {
        ended: Instant,
        delay: Duration,
    }

    impl Session for Fake {
        async fn answers(&mut self) -> bool {
            if Instant::now() >= self.ended {
                std::future::pending::<()>().await;
            }
            tokio::time::sleep(self.delay).await;
            true
        }
    }

    fn millis(ms: u64) -> Duration {
        Duration::from_millis(ms)
    }

    #[tokio::test(start_paused = true)]
    async fn an_earlier_broker_has_ended_before_the_next_goes_on() {
        // Whatever ping is under way when the lock is freed, however late its answer is.
        let scenes = (0..3000).step_by(100).map(millis).flat_map(|delay| {
            (0..9000)
                .step_by(100)
                .map(move |ends_after| (delay, millis(ends_after)))
        });
        // All at once, as each step of the clock has a cost, most of all on macOS.
        let start = Instant::now();
        let watched = scenes.map(async |(delay, ends_after)| {
            let ended = start + ends_after;
            watch(Fake { ended, delay }, start).await;
            let outlived = Instant::now().saturating_duration_since(ended);
            assert!(
                outlived <= PING_EVERY + PING_LIMIT,
                "{outlived:?} without the lock: answers take {delay:?}, freed after \
                 {ends_after:?}"
            );
        });
        assert_eq!(join_all(watched).await.len(), 2700);
    }

    #[tokio::test(start_paused = true)]
    async fn a_broker_whose_database_is_slow_goes_on() {
        let session = Fake {
            ended: Instant::now() + Duration::from_hours(1),
            delay: millis(1900),
        };
        let watched = watch(session, Instant::now());
        let ended = tokio::time::timeout(Duration::from_mins(50), watched).await;
        assert!(ended.is_err(), "it gave up on a session it still had");
    }

    #[tokio::test(start_paused = true)]
    async fn a_new_broker_waits_and_then_checks_that_it_still_has_the_lock() {
        let start = Instant::now();
        let mut session = Fake {
            ended: start + Duration::from_hours(1),
            delay: millis(200),
        };
        let held_at = settle(&mut session).await.unwrap();
        assert_eq!(held_at - start, Duration::from_secs(5));
        assert_eq!(start.elapsed(), millis(5200));

        let start = Instant::now();
        let mut lost = Fake {
            ended: start + Duration::from_secs(4),
            delay: millis(200),
        };
        let error = settle(&mut lost).await.unwrap_err();
        assert!(error.to_string().contains("lost the database session"));
        assert_eq!(start.elapsed(), Duration::from_secs(8));
    }

    /// End the session `pid` and wait until it has.
    async fn terminate(pool: &PgPool, pid: i32) {
        sqlx::raw_sql(sqlx::AssertSqlSafe(crate::store::fixture::end_sessions(
            &format!("pid = {pid}"),
        )))
        .execute(pool)
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn a_second_broker_is_refused_and_a_broken_session_is_not_replaced() {
        let dir = tempfile::tempdir().unwrap();
        let pool = new_database(&dir.path().join("warden.db")).await;
        let settle_ms = 50;
        let _sooner = SETTLE_MS.lower(settle_ms);
        let _often = PING_MS.lower(20);
        let (tell, told) = tokio::sync::oneshot::channel();
        let before = Instant::now();
        let lease = BrokerLease::claim(&pool, || tell.send(()).unwrap())
            .await
            .unwrap();
        assert!(before.elapsed() >= millis(settle_ms), "it did not wait");
        let second = BrokerLease::claim(&pool, || ()).await.err().unwrap();
        assert!(
            second.to_string().contains("another broker owns"),
            "{second}"
        );

        let holder: i32 = sqlx::query_scalar(
            "SELECT pid FROM pg_locks WHERE locktype='advisory' AND granted \
             AND ((classid::bigint << 32) | objid::bigint) = \
                 hashtextextended(current_schema(), 1)",
        )
        .fetch_one(&pool)
        .await
        .unwrap();
        terminate(&pool, holder).await;
        within_hang("the end of the broker", told).await.unwrap();
        drop(lease);

        // A server's pool, whose first connection found the deployment. A new one finds
        // another, so it sees no schema of warden's, and would take a lock that no broker
        // looks at.
        let named = crate::store::fixture::deployment(dir.path().join("warden.db"));
        let opened = crate::store::open_serving(&named).await.unwrap();
        let checked = hold_all(&opened).await;
        assert!(!checked.is_empty());
        sqlx::query("UPDATE broker_identity SET deployment = repeat('0', 32)")
            .execute(&pool)
            .await
            .unwrap();
        let refused = take_lock(&opened).await.unwrap_err();
        assert!(refused.to_string().contains("no longer finds"), "{refused}");
        drop(checked);

        // The lock is free again. This session is lost before the check.
        let mut session = take_lock(&pool).await.unwrap();
        let pid = sqlx::query_scalar("SELECT pg_backend_pid()")
            .fetch_one(&mut session)
            .await
            .unwrap();
        terminate(&pool, pid).await;
        let error = settle(&mut session).await.unwrap_err();
        assert!(
            error.to_string().contains("lost the database session"),
            "{error}"
        );
    }
}
