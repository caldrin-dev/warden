//! `SQLite` pool setup and schema migrations.

use std::path::Path;

use anyhow::{Context, Result};
use sqlx::SqlitePool;
use sqlx::migrate::{MigrateError, Migrator};
use sqlx::sqlite::{SqliteConnectOptions, SqliteJournalMode, SqlitePoolOptions};

use crate::private_files::{self, PrivateFileError};

mod together;

/// Every migration, in order.
pub(crate) static MIGRATIONS: Migrator = sqlx::migrate!("./migrations");

/// What to do about a database with a migration that this version does not have.
const LATER_VERSION: &str = "a later version of warden has used this database: run that version, \
                             or restore the whole data directory from the backup made before the \
                             upgrade";

/// Open (creating if missing) the database at `path` in WAL mode with foreign
/// keys enforced, and apply all pending migrations. The database and the files
/// `SQLite` keeps next to it are private to this process's user.
///
/// # Errors
///
/// Fails if the database cannot be made private or opened, or a migration
/// cannot be applied.
pub async fn open(path: &Path) -> Result<SqlitePool> {
    open_prepared(path, private_files::prepare_database).await
}

/// [`open`], but only if there is a database at `path`: an empty file is none.
///
/// # Errors
/// As for [`open`], or there is no database.
pub async fn open_existing(path: &Path) -> Result<SqlitePool> {
    open_prepared(path, private_files::prepare_existing_database).await
}

/// Whether the database that [`open`] could not open for the reason `e` may open later
/// without a change to warden or its settings: once there is room on the disk, say, or
/// the file is unlocked, readable or replaced. A migration that failed for such a reason
/// was rolled back.
pub(crate) fn may_open_later(e: &anyhow::Error) -> bool {
    if let Some(e) = e.downcast_ref::<PrivateFileError>() {
        return !matches!(
            e,
            PrivateFileError::SymbolicLink { .. } | PrivateFileError::NotRegular { .. }
        );
    }
    let e = match e.downcast_ref::<MigrateError>() {
        Some(MigrateError::Execute(e) | MigrateError::ExecuteMigration(e, _)) => Some(e),
        // Such as the database of a later version.
        Some(_) => None,
        None => e.downcast_ref::<sqlx::Error>(),
    };
    match e {
        Some(sqlx::Error::Io(_) | sqlx::Error::PoolTimedOut) => true,
        // Busy, locked, read-only, I/O, corrupt, full, cannot open, the WAL locking protocol
        // (lost to other connections that kept racing), not a database.
        Some(e) => matches!(
            sqlite_error_kind(e),
            Some(5 | 6 | 8 | 10 | 11 | 13 | 14 | 15 | 26)
        ),
        None => false,
    }
}

/// The primary result code of an error from `SQLite`: the low byte of its code.
fn sqlite_error_kind(e: &sqlx::Error) -> Option<i32> {
    let code = e.as_database_error()?.code()?.parse::<i32>().ok()?;
    Some(code & 0xff)
}

async fn open_prepared(
    path: &Path,
    prepare: fn(&Path) -> Result<(), PrivateFileError>,
) -> Result<SqlitePool> {
    let owned = path.to_owned();
    tokio::task::spawn_blocking(move || prepare(&owned))
        .await
        .context("preparing the database file")??;
    let options = SqliteConnectOptions::new()
        .filename(path)
        // The file is there, unless it was moved away since.
        .create_if_missing(false)
        .journal_mode(SqliteJournalMode::Wal)
        .foreign_keys(true);
    let pool = together::connect(|| SqlitePool::connect_with(options.clone()))
        .await
        .with_context(|| format!("opening database {}", path.display()))?;
    together::migrate(&MIGRATIONS, &pool).await.map_err(|e| {
        let later = matches!(e, MigrateError::VersionMissing(_));
        let e = anyhow::Error::new(e).context("applying database migrations");
        if later { e.context(LATER_VERSION) } else { e }
    })?;
    Ok(pool)
}

/// Open the existing database at `path` without changing it: no migration runs.
///
/// # Errors
/// The database cannot be opened.
pub(crate) async fn open_read_only(path: &Path) -> Result<SqlitePool, sqlx::Error> {
    let options = SqliteConnectOptions::new()
        .filename(path)
        .create_if_missing(false)
        .read_only(true);
    SqlitePoolOptions::new()
        .max_connections(1)
        .connect_with(options)
        .await
}

/// Whether the database has the table `name`, which one opened with
/// [`open_read_only`] may predate.
///
/// # Errors
/// The database cannot be read.
pub(crate) async fn has_table(pool: &SqlitePool, name: &str) -> Result<bool, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?)",
    )
    .bind(name)
    .fetch_one(pool)
    .await
}

#[cfg(test)]
mod tests {
    use std::borrow::Cow;

    use sqlx::Row as _;

    use super::*;

    /// What `SQLite` failed with, by its code alone.
    #[derive(Debug, thiserror::Error)]
    #[error("SQLite code {0}")]
    struct Code(&'static str);

    impl sqlx::error::DatabaseError for Code {
        fn message(&self) -> &'static str {
            self.0
        }

        fn code(&self) -> Option<Cow<'_, str>> {
            Some(self.0.into())
        }

        fn as_error(&self) -> &(dyn std::error::Error + Send + Sync + 'static) {
            self
        }

        fn as_error_mut(&mut self) -> &mut (dyn std::error::Error + Send + Sync + 'static) {
            self
        }

        fn into_error(self: Box<Self>) -> Box<dyn std::error::Error + Send + Sync + 'static> {
            self
        }

        fn kind(&self) -> sqlx::error::ErrorKind {
            sqlx::error::ErrorKind::Other
        }
    }

    /// The WAL locking race passes by itself. A plain SQL error does not.
    #[test]
    fn a_locking_protocol_failure_is_waited_on() {
        let failed = |code| anyhow::Error::new(sqlx::Error::Database(Box::new(Code(code))));
        assert!(may_open_later(&failed("15")));
        assert!(!may_open_later(&failed("1")));
    }

    /// A database at the schema before migration 0003, holding requests and
    /// a grant, then migrated to the current one.
    async fn migrated_from_before_0003(dir: &tempfile::TempDir) -> SqlitePool {
        let options = SqliteConnectOptions::new()
            .filename(dir.path().join("warden.db"))
            .create_if_missing(true)
            .foreign_keys(true);
        let pool = SqlitePoolOptions::new()
            .connect_with(options)
            .await
            .unwrap();

        let mut old = sqlx::migrate!("./migrations");
        old.migrations = Cow::Owned(
            old.migrations
                .iter()
                .filter(|m| m.version < 3)
                .cloned()
                .collect(),
        );
        old.run(&pool).await.unwrap();

        sqlx::query("INSERT INTO agents (name, key_hash, created_at) VALUES ('bot', 'h', 1)")
            .execute(&pool)
            .await
            .unwrap();
        // Explicit, non-consecutive rowids: the rebuild must keep them.
        for (rowid, id, status, dedupe) in [
            (7, "r1", "approved", "k1"),
            (3, "r2", "pending", "k2"),
            (11, "r3", "denied", "k2"),
        ] {
            sqlx::query(
                "INSERT INTO requests (rowid, id, agent, fingerprint, dedupe_key, body, \
                 approval_token_hash, status, error, created_at, expires_at, decided_at) \
                 VALUES (?4, ?1, 'bot', 'fp', ?3, '{}', 'tok-' || ?1, ?2, 'err-' || ?1, 10, 610, 20)",
            )
            .bind(id)
            .bind(status)
            .bind(dedupe)
            .bind(rowid)
            .execute(&pool)
            .await
            .unwrap();
        }
        sqlx::query(
            "INSERT INTO grants (rowid, id, request_id, agent, window_secs, not_before, \
             not_after, revoked_at, view) VALUES (5, 'g1', 'r1', 'bot', 900, 10, 910, 30, '{}')",
        )
        .execute(&pool)
        .await
        .unwrap();

        together::migrate(&MIGRATIONS, &pool).await.unwrap();
        pool
    }

    /// Migration 0003 rebuilds `requests` to widen its status CHECK; rows
    /// written under the old schema (with a grant pointing at one) survive
    /// with their rowids and columns, and the indexes and foreign keys still
    /// work.
    #[tokio::test]
    async fn request_cancelled_migration_keeps_rows_indexes_and_grants() {
        let dir = tempfile::tempdir().unwrap();
        let pool = migrated_from_before_0003(&dir).await;

        let rows = sqlx::query("SELECT rowid, id, status FROM requests ORDER BY rowid")
            .fetch_all(&pool)
            .await
            .unwrap();
        let rows: Vec<(i64, String, String)> = rows
            .iter()
            .map(|r| (r.get("rowid"), r.get("id"), r.get("status")))
            .collect();
        let row = |rowid, id: &str, status: &str| (rowid, id.to_owned(), status.to_owned());
        assert_eq!(
            rows,
            [
                row(3, "r2", "pending"),
                row(7, "r1", "approved"),
                row(11, "r3", "denied"),
            ]
        );
        let intact: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM requests WHERE error = 'err-' || id \
             AND created_at = 10 AND expires_at = 610 AND decided_at = 20",
        )
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(intact, 3);
        let grant = sqlx::query("SELECT rowid, request_id, revoked_at FROM grants")
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(grant.get::<i64, _>("rowid"), 5);
        assert_eq!(grant.get::<String, _>("request_id"), "r1");
        assert_eq!(grant.get::<i64, _>("revoked_at"), 30);
        let violations = sqlx::query("PRAGMA foreign_key_check")
            .fetch_all(&pool)
            .await
            .unwrap();
        assert!(violations.is_empty());

        let indexes: Vec<String> = sqlx::query_scalar(
            "SELECT name FROM sqlite_master WHERE type = 'index' AND tbl_name = 'requests' \
             AND name NOT LIKE 'sqlite_%' ORDER BY name",
        )
        .fetch_all(&pool)
        .await
        .unwrap();
        assert_eq!(
            indexes,
            [
                "one_pending",
                "requests_agent_created_at",
                "requests_created_at",
                "requests_history_recent",
            ]
        );
        let grant_indexes: Vec<String> = sqlx::query_scalar(
            "SELECT name FROM sqlite_master WHERE type = 'index' AND tbl_name = 'grants' \
             AND name NOT LIKE 'sqlite_%'",
        )
        .fetch_all(&pool)
        .await
        .unwrap();
        assert_eq!(grant_indexes, ["grants_not_after"]);
    }

    /// After migration 0003 the new status is accepted, the old ones still
    /// are, unknown ones are not, and one pending request per key holds.
    #[tokio::test]
    async fn request_cancelled_migration_widens_the_status_check() {
        let dir = tempfile::tempdir().unwrap();
        let pool = migrated_from_before_0003(&dir).await;
        // The pending uniqueness still holds, the new status is accepted, the
        // old statuses still are, and unknown ones are not.
        let insert = |id: &'static str, status: &'static str| {
            let pool = pool.clone();
            async move {
                sqlx::query(
                    "INSERT INTO requests (id, agent, fingerprint, dedupe_key, body, \
                     approval_token_hash, status, created_at, expires_at) \
                     VALUES (?1, 'bot', 'fp', 'k2', '{}', 'tok-' || ?1, ?2, 10, 610)",
                )
                .bind(id)
                .bind(status)
                .execute(&pool)
                .await
            }
        };
        assert!(insert("r4", "pending").await.is_err());
        assert!(insert("r5", "cancelled").await.is_ok());
        assert!(insert("r6", "bogus").await.is_err());
    }

    /// Migration 0004 backfills `passkeys.counter` from the counter inside
    /// the stored credential; a credential without one starts at 0.
    #[tokio::test]
    async fn passkey_counter_migration_backfills_from_the_credential() {
        let dir = tempfile::tempdir().unwrap();
        let options = SqliteConnectOptions::new()
            .filename(dir.path().join("warden.db"))
            .create_if_missing(true);
        let pool = SqlitePoolOptions::new()
            .connect_with(options)
            .await
            .unwrap();
        let mut old = sqlx::migrate!("./migrations");
        old.migrations = Cow::Owned(
            old.migrations
                .iter()
                .filter(|m| m.version < 4)
                .cloned()
                .collect(),
        );
        old.run(&pool).await.unwrap();
        for (id, credential) in [
            ("p1", r#"{"cred":{"cred_id":"x","counter":7}}"#),
            ("p2", r#"{"cred":{"cred_id":"x","counter":0}}"#),
            ("p3", r#"{"cred":{"cred_id":"x"}}"#),
        ] {
            sqlx::query(
                "INSERT INTO passkeys (id, label, credential, created_at) VALUES (?, 'l', ?, 1)",
            )
            .bind(id)
            .bind(credential)
            .execute(&pool)
            .await
            .unwrap();
        }

        together::migrate(&MIGRATIONS, &pool).await.unwrap();

        let counters: Vec<(String, i64)> =
            sqlx::query("SELECT id, counter FROM passkeys ORDER BY id")
                .fetch_all(&pool)
                .await
                .unwrap()
                .iter()
                .map(|r| (r.get("id"), r.get("counter")))
                .collect();
        assert_eq!(
            counters,
            [("p1".into(), 7), ("p2".into(), 0), ("p3".into(), 0)]
        );
    }

    /// A database at the schema before migration 0005, holding agents,
    /// requests and a grant, then migrated to the current one.
    async fn migrated_from_before_0005(dir: &tempfile::TempDir) -> SqlitePool {
        let options = SqliteConnectOptions::new()
            .filename(dir.path().join("warden.db"))
            .create_if_missing(true)
            .foreign_keys(true);
        let pool = SqlitePoolOptions::new()
            .connect_with(options)
            .await
            .unwrap();
        let mut old = sqlx::migrate!("./migrations");
        old.migrations = Cow::Owned(
            old.migrations
                .iter()
                .filter(|m| m.version < 5)
                .cloned()
                .collect(),
        );
        old.run(&pool).await.unwrap();
        // Explicit, non-consecutive rowids: the rebuild must keep them.
        for (rowid, name, hash, revoked_at) in [
            (9, "alpha", "hash-a", None),
            (2, "beta", "hash-b", Some(77_i64)),
        ] {
            sqlx::query(
                "INSERT INTO agents (rowid, name, key_hash, created_at, revoked_at) \
                 VALUES (?, ?, ?, 5, ?)",
            )
            .bind(rowid)
            .bind(name)
            .bind(hash)
            .bind(revoked_at)
            .execute(&pool)
            .await
            .unwrap();
        }
        for (rowid, id, status, dedupe) in [(7, "r1", "approved", "k1"), (3, "r2", "pending", "k2")]
        {
            sqlx::query(
                "INSERT INTO requests (rowid, id, agent, fingerprint, dedupe_key, body, \
                 approval_token_hash, status, error, created_at, expires_at, decided_at) \
                 VALUES (?4, ?1, 'alpha', 'fp', ?3, '{}', 'tok-' || ?1, ?2, 'err-' || ?1, 10, 610, 20)",
            )
            .bind(id)
            .bind(status)
            .bind(dedupe)
            .bind(rowid)
            .execute(&pool)
            .await
            .unwrap();
        }
        sqlx::query(
            "INSERT INTO grants (rowid, id, request_id, agent, window_secs, not_before, \
             not_after, revoked_at, view) VALUES (5, 'g1', 'r1', 'alpha', 900, 10, 910, 30, '{}')",
        )
        .execute(&pool)
        .await
        .unwrap();

        together::migrate(&MIGRATIONS, &pool).await.unwrap();
        pool
    }

    /// Migration 0005 rebuilds `agents` (and, below it, `requests` and `grants`):
    /// rows written under the old schema keep their columns and rowids and
    /// become bearer agents, and the references and indexes still work.
    #[tokio::test]
    async fn agent_public_keys_migration_keeps_rows_and_references() {
        let dir = tempfile::tempdir().unwrap();
        let pool = migrated_from_before_0005(&dir).await;
        let agents: Vec<String> = sqlx::query(
            "SELECT rowid, name, key_hash, auth_kind, revoked_at, public_key, key_fingerprint \
             FROM agents ORDER BY rowid",
        )
        .fetch_all(&pool)
        .await
        .unwrap()
        .iter()
        .map(|r| {
            format!(
                "{}:{}:{}:{}:{:?}:{:?}:{:?}",
                r.get::<i64, _>("rowid"),
                r.get::<String, _>("name"),
                r.get::<String, _>("key_hash"),
                r.get::<String, _>("auth_kind"),
                r.get::<Option<i64>, _>("revoked_at"),
                r.get::<Option<String>, _>("public_key"),
                r.get::<Option<String>, _>("key_fingerprint"),
            )
        })
        .collect();
        assert_eq!(
            agents,
            [
                "2:beta:hash-b:bearer:Some(77):None:None",
                "9:alpha:hash-a:bearer:None:None:None"
            ]
        );
        let rowids: Vec<(i64, String)> =
            sqlx::query("SELECT rowid, id FROM requests ORDER BY rowid")
                .fetch_all(&pool)
                .await
                .unwrap()
                .iter()
                .map(|r| (r.get("rowid"), r.get("id")))
                .collect();
        assert_eq!(rowids, [(3, "r2".to_owned()), (7, "r1".to_owned())]);
        let grant = sqlx::query("SELECT rowid, request_id, revoked_at FROM grants")
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(grant.get::<i64, _>("rowid"), 5);
        assert_eq!(grant.get::<String, _>("request_id"), "r1");
        assert_eq!(grant.get::<i64, _>("revoked_at"), 30);
        assert!(
            sqlx::query("PRAGMA foreign_key_check")
                .fetch_all(&pool)
                .await
                .unwrap()
                .is_empty()
        );
        // Requests still need an existing agent, and the indexes came back.
        assert!(
            sqlx::query(
                "INSERT INTO requests (id, agent, fingerprint, dedupe_key, body, \
                 approval_token_hash, status, created_at, expires_at) \
                 VALUES ('r9', 'nobody', 'fp', 'k9', '{}', 'tok-9', 'pending', 1, 2)",
            )
            .execute(&pool)
            .await
            .is_err()
        );
        let indexes: Vec<String> = sqlx::query_scalar(
            "SELECT name FROM sqlite_master WHERE type = 'index' AND name NOT LIKE 'sqlite_%' \
             ORDER BY name",
        )
        .fetch_all(&pool)
        .await
        .unwrap();
        assert_eq!(
            indexes,
            [
                "agent_nonces_expires_at",
                "agents_key_fingerprint",
                "automatic_checks_recent",
                "automatic_decisions_rule",
                "automatic_grant_rule",
                "automatic_rule_slot",
                "grants_not_after",
                "native_budget",
                "native_created",
                "native_expiry",
                "native_generation",
                "native_list",
                "one_pending",
                "request_limit_history_recent",
                "requests_agent_created_at",
                "requests_created_at",
                "requests_history_recent",
            ]
        );
    }

    /// After migration 0005 bearer rows need a key hash and no key, key rows the
    /// reverse, and the kind is one of the two.
    #[tokio::test]
    async fn agent_public_keys_migration_adds_the_auth_checks() {
        let dir = tempfile::tempdir().unwrap();
        let pool = migrated_from_before_0005(&dir).await;
        // The checks: bearer rows need a key hash and no key; key rows the
        // reverse; the kind is one of the two.
        let insert = |name: &'static str,
                      kind: &'static str,
                      hash: Option<&'static str>,
                      key: Option<&'static str>| {
            let pool = pool.clone();
            async move {
                sqlx::query(
                    "INSERT INTO agents (name, auth_kind, key_hash, public_key, key_fingerprint, \
                     created_at) VALUES (?, ?, ?, ?, ?, 1)",
                )
                .bind(name)
                .bind(kind)
                .bind(hash)
                .bind(key)
                .bind(key.map(|_| format!("SHA256:{name}")))
                .execute(&pool)
                .await
            }
        };
        assert!(insert("c1", "bearer", Some("h1"), None).await.is_ok());
        assert!(
            insert("c2", "ssh-key", None, Some("ssh-ed25519 AAAA"))
                .await
                .is_ok()
        );
        assert!(insert("c3", "bearer", None, None).await.is_err());
        assert!(insert("c4", "bearer", Some("h4"), Some("k")).await.is_err());
        assert!(
            insert("c5", "ssh-key", Some("h5"), Some("k"))
                .await
                .is_err()
        );
        assert!(insert("c6", "ssh-key", None, None).await.is_err());
        assert!(insert("c7", "other", Some("h7"), None).await.is_err());
    }

    /// Migration 0005 creates the nonce table, unique per agent and nonce.
    #[tokio::test]
    async fn agent_nonces_are_unique_per_agent() {
        let dir = tempfile::tempdir().unwrap();
        let pool = migrated_from_before_0005(&dir).await;
        // The nonce table: unique per agent and nonce.
        let nonce = |agent: &'static str, nonce: &'static str| {
            let pool = pool.clone();
            async move {
                sqlx::query(
                    "INSERT INTO agent_nonces (agent, nonce, expires_at) VALUES (?, ?, 100)",
                )
                .bind(agent)
                .bind(nonce)
                .execute(&pool)
                .await
            }
        };
        assert!(nonce("alpha", "n1").await.is_ok());
        assert!(nonce("alpha", "n1").await.is_err());
        assert!(nonce("beta", "n1").await.is_ok());
    }

    /// Migration 0020 settles the publishes claimed before it, whose outcome was not kept.
    /// One claimed after it has none until it is stored.
    #[tokio::test]
    async fn publish_outcome_migration_settles_the_earlier_publishes_only() {
        let dir = tempfile::tempdir().unwrap();
        let options = SqliteConnectOptions::new()
            .filename(dir.path().join("warden.db"))
            .create_if_missing(true)
            .foreign_keys(false);
        let pool = SqlitePoolOptions::new()
            .connect_with(options)
            .await
            .unwrap();
        let mut old = sqlx::migrate!("./migrations");
        old.migrations = Cow::Owned(
            old.migrations
                .iter()
                .filter(|m| m.version < 20)
                .cloned()
                .collect(),
        );
        old.run(&pool).await.unwrap();
        for (grant, claimed_at) in [("before", Some(7_i64)), ("open", None)] {
            sqlx::query("INSERT INTO release_steps (grant_id, publish_claimed_at) VALUES (?, ?)")
                .bind(grant)
                .bind(claimed_at)
                .execute(&pool)
                .await
                .unwrap();
        }

        together::migrate(&MIGRATIONS, &pool).await.unwrap();
        sqlx::query("UPDATE release_steps SET publish_claimed_at = 9 WHERE grant_id = 'open'")
            .execute(&pool)
            .await
            .unwrap();

        let rows: Vec<(String, Option<i64>, Option<String>)> = sqlx::query(
            "SELECT grant_id, publish_outcome_at, publish_untold FROM release_steps \
             ORDER BY grant_id",
        )
        .fetch_all(&pool)
        .await
        .unwrap()
        .iter()
        .map(|r| {
            (
                r.get("grant_id"),
                r.get("publish_outcome_at"),
                r.get("publish_untold"),
            )
        })
        .collect();
        assert_eq!(
            rows,
            [
                ("before".into(), Some(7), None),
                ("open".into(), None, None)
            ]
        );
    }
}
