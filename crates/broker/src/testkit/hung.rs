//! Commits that reach the database and hang there, as while a standby does not answer.

use std::time::Duration;

use sqlx::{AssertSqlSafe, PgPool};

use crate::test_wait;

/// Each transaction that adds a row to a table hangs in its commit, until it is let go. The
/// database then makes the commit, whether or not anyone still waits for it.
pub struct HungCommits {
    pool: PgPool,
}

impl HungCommits {
    /// Have the transactions that add a row to `table` hang.
    ///
    /// # Panics
    /// If the database cannot be changed.
    pub async fn new(pool: &PgPool, table: &str) -> Self {
        Self::only(pool, table, "").await
    }

    /// Have those hang that add a row to `table` for which `when`, the `WHEN` clause of a
    /// trigger, holds.
    ///
    /// # Panics
    /// As for [`HungCommits::new`].
    pub async fn only(pool: &PgPool, table: &str, when: &str) -> Self {
        // What a sequence holds is seen by others at once, and stays after a rollback. A
        // transaction hangs once, however many rows it adds.
        let sql = format!(
            "CREATE SEQUENCE hung_commits MINVALUE 0;
             CREATE SEQUENCE commits_let_go MINVALUE 0;
             SELECT nextval('hung_commits'), nextval('commits_let_go');
             CREATE FUNCTION hang_commit() RETURNS trigger LANGUAGE plpgsql AS $$
             DECLARE
                 place BIGINT;
             BEGIN
                 IF current_setting('test.has_hung', true) = 'yes' THEN
                     RETURN NULL;
                 END IF;
                 PERFORM set_config('test.has_hung', 'yes', true);
                 place := nextval('hung_commits');
                 WHILE (SELECT last_value FROM commits_let_go) < place LOOP
                     PERFORM pg_sleep(0.01);
                 END LOOP;
                 RETURN NULL;
             END $$;
             CREATE CONSTRAINT TRIGGER hang_commit AFTER INSERT ON {table}
                 DEFERRABLE INITIALLY DEFERRED FOR EACH ROW {when}
                 EXECUTE FUNCTION hang_commit()"
        );
        sqlx::raw_sql(AssertSqlSafe(sql))
            .execute(pool)
            .await
            .expect("have commits hang");
        Self { pool: pool.clone() }
    }

    /// Wait until `count` commits have reached the database and hung.
    ///
    /// # Panics
    /// After [`test_wait::HANG`].
    pub async fn until_hung(&self, count: i64) {
        test_wait::within_hang("a commit reaching the database", async {
            while sqlx::query_scalar::<_, i64>("SELECT last_value FROM hung_commits")
                .fetch_one(&self.pool)
                .await
                .expect("count the hung commits")
                < count
            {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await;
    }

    /// Let the first `count` commits through.
    ///
    /// # Panics
    /// If the database cannot be changed.
    pub async fn let_go(&self, count: i64) {
        sqlx::query("SELECT setval('commits_let_go', $1)")
            .bind(count)
            .execute(&self.pool)
            .await
            .expect("let commits go");
    }

    /// Let through every commit that hangs, and have no later one hang.
    ///
    /// # Panics
    /// If the database cannot be changed.
    pub async fn end(self) {
        self.let_go(i64::MAX).await;
    }

    /// For each commit that hangs, let `wait` pass at once, and then the commit through. So
    /// whoever waits for one no longer than `wait` has given up on it by then, and whoever
    /// waits for longer is told that it was made. This goes on in the background.
    pub fn outlast(self, wait: Duration) {
        tokio::spawn(async move {
            for count in 1..i64::MAX {
                self.until_hung(count).await;
                test_wait::pass(wait).await;
                self.let_go(count).await;
            }
        });
    }
}
