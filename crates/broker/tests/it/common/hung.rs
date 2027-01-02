//! An audit log whose appends hang in the database itself, as on a disk that has stalled.
//! Unlike `AuditLog::stall_appends`, this goes through the real append: it holds the write
//! lock until the database ends it: by the limit that warden sets, or sooner where a test ends
//! it with [`HungLog::end_one`]. That limit is checked either way.

use std::time::Duration;

use sqlx::{PgPool, Postgres, Transaction};
use warden_broker::audit::AuditLog;
use warden_broker::testkit::wait::within_hang;

/// How long a writer waits for the write lock, in milliseconds.
const LOCK_WAIT_MS: i64 = 5_000;

/// The real limit on a statement of an append, in milliseconds.
const APPEND_LIMIT_MS: i64 = 2_000;

/// How long a statement may take on a log that hangs, for the appends that no test waits for: a
/// slow one can end before it gets as far as its insert.
const SHORT_STATEMENT: Duration = Duration::from_millis(15);

/// The real limit on a statement, which is shorter for one of an append.
pub(crate) const USUAL_STATEMENT: Duration = Duration::from_secs(30);

/// Whether a writer waits for the write lock.
const IS_LOCK_AWAITED: &str = "SELECT EXISTS (SELECT 1 FROM pg_locks, \
       (SELECT hashtextextended(current_schema(), 0) AS key) k \
     WHERE locktype = 'advisory' AND NOT granted AND objsubid = 1 \
       AND ((classid::bigint << 32) | objid::bigint) = k.key)";

/// End the statement of the writer that has the write lock, as its limit would.
const CANCEL_HOLDER: &str = "SELECT pg_cancel_backend(pid) FROM pg_locks, \
       (SELECT hashtextextended(current_schema(), 0) AS key) k \
     WHERE locktype = 'advisory' AND granted AND objsubid = 1 \
       AND database = (SELECT oid FROM pg_database WHERE datname = current_database()) \
       AND ((classid::bigint << 32) | objid::bigint) = k.key";

/// Whether a writer waits for the write lock now.
pub(crate) async fn is_lock_awaited(pool: &PgPool) -> bool {
    sqlx::query_scalar(IS_LOCK_AWAITED)
        .fetch_one(pool)
        .await
        .unwrap()
}

/// Wait until a writer waits for the write lock, which another holds.
pub(crate) async fn until_lock_awaited(pool: &PgPool) {
    within_hang("a writer waiting for the write lock", async {
        while !is_lock_awaited(pool).await {
            tokio::task::yield_now().await;
        }
    })
    .await;
}

/// Whether a writer has the write lock.
pub(crate) async fn is_lock_held(pool: &PgPool) -> bool {
    let is_free = "SELECT pg_try_advisory_xact_lock(hashtextextended(current_schema(), 0))";
    !sqlx::query_scalar::<_, bool>(is_free)
        .fetch_one(pool)
        .await
        .unwrap()
}

/// Each insert into the log hangs until this is let go.
pub(crate) struct HungLog {
    pool: PgPool,
    holder: Transaction<'static, Postgres>,
}

impl HungLog {
    pub(crate) async fn new(pool: &PgPool) -> Self {
        // What a sequence counts stays when the transaction of the append is rolled back.
        // The function polls, so that the limit on waiting for a lock does not end it.
        sqlx::raw_sql(
            "CREATE SEQUENCE hung_appends MINVALUE 0;
             CREATE SEQUENCE longest_append MINVALUE 0;
             SELECT nextval('hung_appends'), nextval('longest_append');
             CREATE FUNCTION hang_append() RETURNS trigger LANGUAGE plpgsql AS $$
             DECLARE
                 allowed BIGINT := (SELECT setting::bigint FROM pg_settings
                                    WHERE name = 'statement_timeout');
             BEGIN
                 IF allowed = 0 THEN
                     allowed := 2147483647;
                 END IF;
                 PERFORM setval('longest_append',
                     greatest(allowed, (SELECT last_value FROM longest_append)));
                 PERFORM nextval('hung_appends');
                 WHILE NOT pg_try_advisory_xact_lock_shared(
                     hashtextextended(current_schema(), 7)) LOOP
                     PERFORM pg_sleep(0.01);
                 END LOOP;
                 RETURN NEW;
             END $$;
             CREATE TRIGGER hang_append BEFORE INSERT ON audit_entries
                 FOR EACH ROW EXECUTE FUNCTION hang_append()",
        )
        .execute(pool)
        .await
        .unwrap();
        let mut holder = pool.begin().await.unwrap();
        sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended(current_schema(), 7))")
            .execute(&mut *holder)
            .await
            .unwrap();
        Self {
            pool: pool.clone(),
            holder,
        }
    }

    /// Wait until `count` appends have got as far as their insert, and hung there.
    pub(crate) async fn until_hung(&self, count: i64) {
        within_hang("an append reaching the database", async {
            while self.count().await < count {
                tokio::task::yield_now().await;
            }
        })
        .await;
    }

    /// How many appends have hung so far.
    pub(crate) async fn count(&self) -> i64 {
        sqlx::query_scalar("SELECT last_value FROM hung_appends")
            .fetch_one(&self.pool)
            .await
            .unwrap()
    }

    /// End the append that hangs now, in the way that its limit would.
    pub(crate) async fn end_one(&self) {
        let ended: Vec<bool> = sqlx::query_scalar(CANCEL_HOLDER)
            .fetch_all(&self.pool)
            .await
            .unwrap();
        assert_eq!(ended, [true], "one append hangs with the write lock");
    }

    /// Have `ending` meet the one append that hangs now, and has the write lock: end that
    /// append once `ending` is seen waiting for the lock.
    pub(crate) async fn end_one_before<T>(&self, ending: impl Future<Output = T>) -> T {
        let before = self.count().await;
        assert!(
            !is_lock_awaited(&self.pool).await,
            "only the ending is to wait"
        );
        let meeting = async {
            until_lock_awaited(&self.pool).await;
            assert_eq!(self.count().await, before, "one append hangs");
            self.end_one().await;
        };
        tokio::join!(ending, meeting).0
    }

    /// End the append that hangs now, the last one that a test waits for. Those after it, such
    /// as the next try to write what waits, hang for a short time only.
    pub(crate) async fn end_last(&self, audit: &AuditLog) {
        // An append reads its limit once it has the write lock.
        audit.set_statement_wait(SHORT_STATEMENT);
        self.end_one().await;
    }

    /// [`Self::end_one_before`], for an `ending` that appends to the log in its own transaction:
    /// that append hangs too, and is the last that a test waits for.
    pub(crate) async fn end_both_before<T>(
        &self,
        audit: &AuditLog,
        ending: impl Future<Output = T>,
    ) -> T {
        let own = self.count().await + 1;
        let own_append = async {
            self.until_hung(own).await;
            self.end_last(audit).await;
        };
        tokio::join!(self.end_one_before(ending), own_append).0
    }

    /// Let the appends through from now on. The database would have ended each that hung by the
    /// real limit, or sooner. That limit is so short that a writer gets the lock although two
    /// before it hang for all of theirs.
    pub(crate) async fn let_go(self) {
        let longest: i64 = sqlx::query_scalar("SELECT last_value FROM longest_append")
            .fetch_one(&self.pool)
            .await
            .unwrap();
        assert_eq!(longest, APPEND_LIMIT_MS, "the longest limit of an append");
        assert!(2 * longest < LOCK_WAIT_MS);
        self.holder.rollback().await.unwrap();
    }
}
