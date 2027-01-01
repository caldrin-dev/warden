//! Databases for tests. A test names one by a path: a file there holds the deployment, so that
//! a second broker, or the real binary, can be started on the same database.

use std::path::Path;
use std::sync::{Mutex, PoisonError};

use anyhow::Result;
use sqlx::PgPool;
use sqlx::postgres::PgConnectOptions;

use super::migrations::{MIGRATIONS, Migration, STATE_VERSION};
use super::standalone::RoleName;
use super::standalone::prepare::{Prepared, prepare_with};
use super::{Deployment, open_existing};

static CHOSEN: Mutex<Option<PgConnectOptions>> = Mutex::new(None);

/// From now on this process connects with `options`: another database, or another role.
/// nextest gives each test a process of its own.
pub fn connect_with(options: PgConnectOptions) {
    *CHOSEN.lock().unwrap_or_else(PoisonError::into_inner) = Some(options);
}

/// What [`connect_with`] last set.
pub(super) fn chosen() -> Option<PgConnectOptions> {
    CHOSEN
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .clone()
}

/// `standalone prepare-database` by a later program: `sql` is its one migration more, to the
/// version after this program's.
///
/// # Errors
/// As [`prepare`](super::standalone::prepare::prepare).
pub async fn prepare_with_next(role: &RoleName, sql: &'static str) -> Result<Prepared> {
    // A test stops its broker before it updates, so there is none to wait for.
    #[cfg(feature = "testkit")]
    let _sooner = crate::lease::SETTLE_MS.lower(0);
    let to = STATE_VERSION + 1;
    let mut migrations = MIGRATIONS.to_vec();
    migrations.push(Migration {
        name: "the_next_migration.sql",
        sql,
        makes: Some(to),
    });
    prepare_with(role, &migrations, to).await
}

/// Until the result is dropped, `standalone prepare-database` in this process refuses at once
/// while a session of another role is there, and does not wait for it to end. For a test that
/// holds one.
#[cfg(feature = "testkit")]
pub fn wait_for_no_session() -> crate::limit::Lowered {
    super::standalone::prepare::SESSIONS_END_MS.lower(0)
}

/// Until the result is dropped, a command in this process does not wait for a service that was
/// just stopped to settle. For a test that ran none, or has seen it end.
#[cfg(feature = "testkit")]
pub fn wait_for_no_service() -> crate::limit::Lowered {
    crate::lease::SETTLE_MS.lower(0)
}

/// Initialize a database and write its deployment to `path`.
///
/// # Errors
/// The database cannot be initialized, or the file cannot be written.
pub async fn initialize(path: &Path) -> Result<PgPool> {
    // No broker ran on a new database, so what a test does to it waits for none to end.
    #[cfg(feature = "testkit")]
    std::mem::forget(crate::lease::SETTLE_MS.lower(0));
    let (pool, deployment) = super::initialize().await?;
    tokio::fs::write(path, deployment.to_string()).await?;
    Ok(pool)
}

/// Open the database that `path` names, initialized if there is no file.
///
/// # Errors
/// As [`initialize`] and [`open_existing`].
pub async fn open(path: &Path) -> Result<PgPool> {
    if path.try_exists()? {
        open_existing(&deployment(path)).await
    } else {
        initialize(path).await
    }
}

/// The value of `WARDEN_DEPLOYMENT` for a program that uses the database `path` names.
///
/// # Panics
/// As [`deployment`].
#[must_use]
pub fn setting(path: impl AsRef<Path>) -> String {
    deployment(path).to_string()
}

/// The deployment that `path` names, or without a file one that no database has.
///
/// # Panics
/// If the file holds something else.
#[must_use]
pub fn deployment(path: impl AsRef<Path>) -> Deployment {
    std::fs::read_to_string(path).map_or_else(
        |_| Deployment::random(),
        |value| Deployment::parse(&value).expect("a test's deployment"),
    )
}
