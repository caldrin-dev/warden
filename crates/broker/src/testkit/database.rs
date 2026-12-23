//! A new database without the disk writes of its migrations.

use std::io::Write as _;
use std::os::unix::fs::OpenOptionsExt as _;
use std::path::Path;

use sqlx::sqlite::SqliteConnectOptions;
use sqlx::{ConnectOptions as _, Connection as _, SqlitePool};
use tokio::sync::OnceCell;

use crate::store;

/// A database with every migration applied and no rows, as its file holds it.
static MIGRATED: OnceCell<Vec<u8>> = OnceCell::const_new();

/// Open a new database at `path`, as [`store::open`] leaves one.
///
/// On a new file, `store::open` commits each migration to disk by itself. When
/// all the tests run at once, those commits wait for one another and take most
/// of the time of a short test. Here the same migrations run once per process, in
/// memory, and each database starts as a copy of the result. `store::open` then
/// opens it as it opens any database that is up to date.
///
/// # Panics
/// If there is a file at `path`, or the database cannot be made or opened.
pub async fn new_database(path: &Path) -> SqlitePool {
    let migrated = MIGRATED.get_or_init(migrate_in_memory).await;
    std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .and_then(|mut file| file.write_all(migrated))
        .expect("write the new database");
    store::open(path).await.expect("open database")
}

/// Leave a new database at `path` for a program to open, as a server that has
/// started once does. Unlike [`new_database`], it needs no runtime, and it may be
/// called from inside one.
///
/// # Panics
/// As for [`new_database`].
pub fn create_database(path: &Path) {
    std::thread::scope(|scope| {
        scope.spawn(|| {
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("start a runtime")
                .block_on(async { new_database(path).await.close().await });
        });
    });
}

async fn migrate_in_memory() -> Vec<u8> {
    let mut database = SqliteConnectOptions::new()
        .in_memory(true)
        .foreign_keys(true)
        .connect()
        .await
        .expect("open a database in memory");
    store::MIGRATIONS
        .run(&mut database)
        .await
        .expect("apply the migrations");
    let migrated = database
        .serialize(None)
        .await
        .expect("copy the database")
        .to_vec();
    database.close().await.expect("close the database");
    migrated
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Everything the file defines, and the migrations it says were applied.
    async fn contents(pool: &SqlitePool) -> (Vec<(String, String, Option<String>)>, Vec<i64>) {
        let schema = sqlx::query_as("SELECT type, name, sql FROM sqlite_master ORDER BY rowid")
            .fetch_all(pool)
            .await
            .unwrap();
        let applied = sqlx::query_scalar("SELECT version FROM _sqlx_migrations ORDER BY version")
            .fetch_all(pool)
            .await
            .unwrap();
        (schema, applied)
    }

    /// Tests built on the copy would otherwise prove nothing of a real database.
    #[tokio::test]
    async fn a_copy_is_what_the_server_would_have_made() {
        let dir = tempfile::tempdir().unwrap();
        let made = store::open(&dir.path().join("made.db")).await.unwrap();
        let copied = new_database(&dir.path().join("copied.db")).await;
        let expected = contents(&made).await;
        assert!(!expected.0.is_empty() && !expected.1.is_empty());
        assert_eq!(contents(&copied).await, expected);
        for setting in ["journal_mode", "synchronous", "foreign_keys", "page_size"] {
            let read = |pool: SqlitePool| async move {
                let sql = sqlx::AssertSqlSafe(format!(
                    "SELECT CAST({setting} AS TEXT) FROM pragma_{setting}"
                ));
                sqlx::query_scalar::<_, String>(sql)
                    .fetch_one(&pool)
                    .await
                    .unwrap()
            };
            assert_eq!(
                read(copied.clone()).await,
                read(made.clone()).await,
                "{setting}"
            );
        }
    }
}
