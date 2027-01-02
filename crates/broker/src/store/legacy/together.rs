//! Opening a database that another process opens at the same moment, as a command does
//! while the server starts for the first time or after an upgrade: neither fails, and
//! each migration is applied once.

use std::time::{Duration, Instant};

use sqlx::SqlitePool;
use sqlx::migrate::{MigrateError, Migrator};

use super::{has_table, sqlite_error_kind};

const SQLITE_BUSY: i32 = 5;
/// How long after the first try to connect another may begin: as long as `SQLite` itself
/// waits for a lock, by sqlx's default.
const CONNECT_PATIENCE: Duration = Duration::from_secs(5);
const CONNECT_AGAIN: Duration = Duration::from_millis(10);

/// Connect with `connect`, again for a while if the database is locked.
///
/// `SQLite` waits for most locks itself, but not for the one that puts a new database in
/// WAL mode: when two connections do that at once, one fails without waiting. A try that
/// did wait has used up the time, so there is no other.
pub(super) async fn connect<F>(connect: impl Fn() -> F) -> Result<SqlitePool, sqlx::Error>
where
    F: Future<Output = Result<SqlitePool, sqlx::Error>>,
{
    let began = Instant::now();
    loop {
        match connect().await {
            Err(e)
                if sqlite_error_kind(&e) == Some(SQLITE_BUSY)
                    && began.elapsed() < CONNECT_PATIENCE =>
            {
                tokio::time::sleep(CONNECT_AGAIN).await;
            }
            done => return done,
        }
    }
}

/// Apply the `migrations` that the database lacks, all of them or none.
///
/// sqlx takes no lock for `SQLite`, so two processes that open a database at once would
/// both apply the same ones, and one would fail. This takes `SQLite`'s own write lock
/// before sqlx reads which were applied, and keeps it until the last one is: the other
/// process waits for it as for any write, up to the busy timeout, and then finds nothing
/// to do. Unlike a lock file, it leaves nothing behind and works wherever the database
/// does. Unlike trying again after a failure, it cannot mistake a real one for a race.
pub(super) async fn migrate(migrations: &Migrator, pool: &SqlitePool) -> Result<(), MigrateError> {
    if !lacks_any(migrations, pool).await? {
        // Writes nothing, so it needs no lock. It refuses the database of a later version.
        let mut connection = pool.acquire().await?;
        return migrations.run_direct(None, &mut *connection, false).await;
    }
    let mut transaction = pool.begin_with("BEGIN IMMEDIATE").await?;
    // What `run` calls: every migration, none only marked as applied. With `run` itself,
    // the compiler cannot tell that this future is `Send`.
    migrations
        .run_direct(None, &mut *transaction, false)
        .await?;
    Ok(transaction.commit().await?)
}

/// Whether one of the `migrations` was not applied to the database yet.
async fn lacks_any(migrations: &Migrator, pool: &SqlitePool) -> Result<bool, sqlx::Error> {
    if !has_table(pool, "_sqlx_migrations").await? {
        return Ok(true);
    }
    let applied: Vec<i64> = sqlx::query_scalar("SELECT version FROM _sqlx_migrations")
        .fetch_all(pool)
        .await?;
    Ok(migrations.iter().any(|m| !applied.contains(&m.version)))
}

#[cfg(test)]
mod tests {
    use std::cell::Cell;
    use std::path::Path;
    use std::sync::{Arc, OnceLock};

    use sqlx::migrate::{Migration, MigrationType};
    use sqlx::sqlite::{SqliteConnectOptions, SqliteJournalMode, SqliteSynchronous};
    use sqlx::{Connection as _, SqlSafeStr as _, SqliteConnection};
    use tokio::sync::Barrier;
    use tokio::task::JoinSet;

    use super::*;
    use crate::store::legacy::{MIGRATIONS, may_open_later, open};

    fn new_file(path: &Path) -> SqliteConnectOptions {
        SqliteConnectOptions::new()
            .filename(path)
            .create_if_missing(true)
    }

    async fn applied(pool: &SqlitePool) -> Vec<i64> {
        sqlx::query_scalar("SELECT version FROM _sqlx_migrations ORDER BY version")
            .fetch_all(pool)
            .await
            .unwrap()
    }

    /// Another process has the write lock at the first try, and is done by the second.
    #[tokio::test]
    async fn a_new_database_that_another_is_setting_up_is_connected_to() {
        let dir = tempfile::tempdir().unwrap();
        let options = new_file(&dir.path().join("warden.db"));
        let mut other = SqliteConnection::connect_with(&options).await.unwrap();
        sqlx::query("BEGIN IMMEDIATE")
            .execute(&mut other)
            .await
            .unwrap();
        let other = Cell::new(Some(other));
        let tries = Cell::new(0);
        connect(|| async {
            tries.set(tries.get() + 1);
            if tries.get() == 2 {
                other.take().unwrap().close().await?;
            }
            SqlitePool::connect_with(options.clone().journal_mode(SqliteJournalMode::Wal)).await
        })
        .await
        .unwrap();
        assert_eq!(tries.get(), 2);
    }

    /// Another process opens the database while this one is between two migrations, which
    /// the second migration arranges by calling back: neither fails, once the other waits.
    #[tokio::test]
    async fn another_process_cannot_migrate_at_the_same_time() {
        let migration = |version, sql: &'static str| {
            let simple = MigrationType::Simple;
            Migration::new(version, "test".into(), simple, sql.into_sql_str(), false)
        };
        let migrations = Arc::new(Migrator::with_migrations(vec![
            migration(1, "CREATE TABLE one (id INTEGER)"),
            migration(
                2,
                "SELECT 'a' < 'b' COLLATE meanwhile; CREATE TABLE two (id INTEGER)",
            ),
        ]));
        let dir = tempfile::tempdir().unwrap();
        let options = new_file(&dir.path().join("warden.db"))
            .journal_mode(SqliteJournalMode::Wal)
            // The locks are the same, and no commit waits for the disk.
            .synchronous(SqliteSynchronous::Off);
        // It does not wait, as it runs inside the first one's migration.
        let other = options
            .clone()
            .busy_timeout(Duration::ZERO)
            .collation("meanwhile", str::cmp);

        let meanwhile = Arc::new(OnceLock::new());
        let first = options.collation("meanwhile", {
            let (meanwhile, migrations) = (Arc::clone(&meanwhile), Arc::clone(&migrations));
            let other = other.clone();
            move |a, b| {
                meanwhile.get_or_init(|| {
                    let runtime = tokio::runtime::Builder::new_current_thread()
                        .enable_all()
                        .build()
                        .unwrap();
                    runtime.block_on(async {
                        let pool = SqlitePool::connect_with(other.clone()).await.unwrap();
                        let migrated = migrate(&migrations, &pool).await;
                        pool.close().await;
                        migrated.map_err(anyhow::Error::new)
                    })
                });
                a.cmp(b)
            }
        });
        let pool = SqlitePool::connect_with(first).await.unwrap();
        migrate(&migrations, &pool).await.unwrap();

        let refused = meanwhile.get().unwrap().as_ref().unwrap_err();
        assert!(
            format!("{refused:#}").contains("database is locked"),
            "{refused:#}"
        );
        assert!(may_open_later(refused));
        let other = SqlitePool::connect_with(other).await.unwrap();
        migrate(&migrations, &other).await.unwrap();
        assert_eq!(applied(&other).await, [1, 2]);
    }

    /// `migrate` runs them all in one transaction, also a file marked `-- no-transaction`.
    /// Such a file could turn foreign keys off to rebuild a table: `SQLite` ignores that in
    /// a transaction, and dropping the old table could then delete rows of others.
    #[test]
    fn every_migration_can_run_in_a_transaction() {
        for m in MIGRATIONS.iter() {
            assert!(!m.no_tx, "migration {} is marked no-transaction", m.version);
        }
    }

    /// Of a new database, and of one that lacks some migrations.
    #[tokio::test(flavor = "multi_thread", worker_threads = 8)]
    async fn opening_a_database_many_times_at_once_migrates_it_once() {
        let all: Vec<i64> = MIGRATIONS.iter().map(|m| m.version).collect();
        for before in [None, Some(all[all.len() / 2])] {
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join("warden.db");
            if let Some(before) = before {
                let options = new_file(&path).journal_mode(SqliteJournalMode::Wal);
                let old = SqlitePool::connect_with(options).await.unwrap();
                MIGRATIONS.run_to(before, &old).await.unwrap();
                old.close().await;
            }
            let together = Arc::new(Barrier::new(8));
            let mut openings = JoinSet::new();
            for _ in 0..8 {
                let (path, together) = (path.clone(), Arc::clone(&together));
                openings.spawn(async move {
                    together.wait().await;
                    open(&path).await
                });
            }
            for opened in openings.join_all().await {
                assert_eq!(applied(&opened.unwrap()).await, all, "{before:?}");
            }
        }
    }
}
