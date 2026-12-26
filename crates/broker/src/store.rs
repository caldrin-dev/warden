//! PostgreSQL broker state. The private local file identifies a specific deployment.
//! A missing, replaced or partially imported database never gets initialized by a reader.
use anyhow::{Context as _, Result, ensure};
use sqlx::postgres::{PgConnectOptions, PgPoolOptions, PgSslMode};
use sqlx::{ConnectOptions as _, PgPool};
use std::path::Path;
use warden_broker_proto::Id;

use crate::limit::Limit;
use crate::private_files;

#[cfg(test)]
mod legacy;
#[cfg(test)]
#[cfg(feature = "testkit")]
mod tests;

/// Longest a statement of the server waits for a lock, in milliseconds. Twice what a write
/// transaction waits (`requests::LOCK_WAIT`), so that a change under way ends first, and
/// far less than the watchdog allows.
static SERVING_LOCK_MS: Limit = Limit::new(10_000);

/// Longest a statement of the server runs, in milliseconds: as long as warden waits for a
/// short read of the audit log. The slowest is a page of the history, which takes far less.
static SERVING_STATEMENT_MS: Limit = Limit::new(30_000);

/// Who uses the connections of a pool.
#[derive(Clone, Copy, PartialEq, Eq)]
enum For {
    /// A command that changes nothing.
    Reading,
    /// A command, which may take as long as it needs.
    Command,
    /// The server: a database that is alive answers it within [`SERVING_STATEMENT_MS`], so
    /// only a connection that died stays silent.
    Serving,
}

const BASELINE: &str = include_str!("../postgres/0001_state.sql");

/// Use one explicit destination for the broker and offline catalog commands.
/// Network connections must authenticate the server even if the environment
/// would otherwise allow fallback to a plaintext connection.
pub(crate) async fn connection_options() -> Result<PgConnectOptions> {
    let host = std::env::var("PGHOST").context("missing PostgreSQL host or socket")?;
    ensure!(
        !host.is_empty()
            && !host.contains(',')
            && std::env::var_os("PGHOSTADDR").is_none()
            && std::env::var_os("PGSERVICE").is_none(),
        "set one explicit PGHOST without PGHOSTADDR or PGSERVICE"
    );
    let options = PgConnectOptions::new().disable_statement_logging();
    if Path::new(&host).is_absolute() {
        return Ok(options.socket(host).ssl_mode(PgSslMode::Disable));
    }
    let root = std::env::var("PGSSLROOTCERT").context("missing PostgreSQL CA certificate")?;
    ensure!(
        Path::new(&root).is_absolute() && !host.contains('/') && !host.starts_with('@'),
        "network PostgreSQL requires a host and absolute PGSSLROOTCERT"
    );
    let pem = tokio::fs::read_to_string(root)
        .await
        .context("reading PostgreSQL CA bundle")?;
    crate::check_ca_pem(&pem).map_err(|reason| anyhow::anyhow!("PostgreSQL CA bundle {reason}"))?;
    Ok(options
        .host(&host)
        .ssl_root_cert_from_pem(pem.into_bytes())
        .ssl_mode(PgSslMode::VerifyFull))
}

async fn connect(schema: &str, used: For, expected: Option<String>) -> Result<PgPool> {
    let options = connection_options().await?;
    let search_path = format!("{schema},pg_catalog,pg_temp");
    let pool = PgPoolOptions::new().max_connections(8)
        .after_connect(move |conn,_|{
            let path = search_path.clone();
            let deployment = expected.clone();
            Box::pin(async move {
                sqlx::query("SELECT pg_catalog.set_config('search_path',$1,false), pg_catalog.set_config('default_transaction_read_only',$2,false), pg_catalog.set_config('default_transaction_isolation','read committed',false)")
                    .bind(path).bind(if used == For::Reading {"on"} else {"off"}).execute(&mut *conn).await?;
                if used == For::Serving {
                    sqlx::query("SELECT pg_catalog.set_config('statement_timeout',$1,false), pg_catalog.set_config('lock_timeout',$2,false)")
                        .bind(SERVING_STATEMENT_MS.get().to_string()).bind(SERVING_LOCK_MS.get().to_string())
                        .execute(&mut *conn).await?;
                }
                // What a commit allows happens after it, so it has to be on disk by then.
                // A stricter setting of the server stays.
                sqlx::query("SELECT pg_catalog.set_config('synchronous_commit','on',false)
                    WHERE pg_catalog.current_setting('synchronous_commit') <> 'remote_apply'")
                    .execute(&mut *conn).await?;
                if let Some(id) = deployment {
                    // An unrecognized connection must never resolve a broker table, even
                    // when the pool reconnects after startup. Refuse through lookup errors
                    // rather than retrying a mismatched deployment as a transient outage.
                    sqlx::query("SELECT pg_catalog.set_config('search_path','pg_catalog,pg_temp',false)
                        WHERE NOT EXISTS (SELECT 1 FROM broker_identity WHERE version=1 AND deployment=$1)")
                        .bind(id).execute(&mut *conn).await?;
                }
                Ok(())
            })
        }).connect_with(options).await?;
    Ok(pool)
}

async fn existing(path: &Path, used: For) -> Result<PgPool> {
    let file = path.to_owned();
    let marker = tokio::task::spawn_blocking(move || -> Result<String> {
        if used != For::Reading {
            private_files::prepare_existing_database(&file)?;
        }
        let info = std::fs::symlink_metadata(&file)?;
        ensure!(info.is_file(), "invalid database marker");
        if info.len() > 80 {
            return Err(std::io::Error::from(std::io::ErrorKind::InvalidData).into());
        }
        Ok(std::fs::read_to_string(&file)?)
    })
    .await??;
    let (schema, id) = marker
        .trim()
        .split_once(':')
        .context("invalid database marker")?;
    let id = Id::try_from(id.to_owned())?;
    ensure!(
        schema == "warden" || schema == format!("warden_{id}"),
        "invalid database schema"
    );
    let pool = connect(schema, used, Some(id.to_string())).await?;
    let identity: String =
        sqlx::query_scalar("SELECT deployment FROM broker_identity WHERE version = 1")
            .fetch_one(&pool)
            .await?;
    ensure!(identity == id.as_str(), "database deployment mismatch");
    Ok(pool)
}

/// Initialize a fresh private schema and a local deployment marker.
///
/// # Errors
/// Fails if another installation occupies this path or the database cannot be initialized.
pub async fn initialize(path: &Path) -> Result<PgPool> {
    use std::io::Write as _;
    use std::os::unix::fs::OpenOptionsExt as _;
    let id = Id::random();
    let schema = format!("warden_{id}");
    let pool = connect(&schema, For::Command, None).await?;
    let mut tx = pool.begin().await?;
    // The identifier consists only of a fixed prefix and 32 random lowercase hex digits.
    sqlx::query(sqlx::AssertSqlSafe(format!("CREATE SCHEMA {schema}")))
        .execute(&mut *tx)
        .await?;
    let baseline = BASELINE.replace(
        "pg_catalog, warden, pg_temp",
        &format!("pg_catalog, {schema}, pg_temp"),
    );
    sqlx::raw_sql(sqlx::AssertSqlSafe(baseline))
        .execute(&mut *tx)
        .await?;
    sqlx::raw_sql(include_str!("../postgres/0003_operations.sql"))
        .execute(&mut *tx)
        .await?;
    sqlx::raw_sql(include_str!("../postgres/0004_launches.sql"))
        .execute(&mut *tx)
        .await?;
    sqlx::raw_sql(include_str!("../postgres/0005_review_limits.sql"))
        .execute(&mut *tx)
        .await?;
    sqlx::raw_sql(include_str!("../postgres/0006_workflows.sql"))
        .execute(&mut *tx)
        .await?;
    sqlx::raw_sql(include_str!("../postgres/0007_proxy_rules.sql"))
        .execute(&mut *tx)
        .await?;
    sqlx::raw_sql(include_str!("../postgres/0008_audit_entries.sql"))
        .execute(&mut *tx)
        .await?;
    sqlx::raw_sql(include_str!("../postgres/0009_audit_cutover.sql"))
        .execute(&mut *tx)
        .await?;
    sqlx::query("INSERT INTO broker_run_time (id,secs) VALUES(1,0)")
        .execute(&mut *tx)
        .await?;
    sqlx::query("INSERT INTO broker_identity (version,deployment) VALUES(1,$1)")
        .bind(id.as_str())
        .execute(&mut *tx)
        .await?;
    let marker = path.to_owned();
    tokio::task::spawn_blocking(move || -> Result<()> {
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&marker)?;
        writeln!(file, "{schema}:{id}")?;
        file.sync_all()?;
        private_files::sync_parent(&marker)?;
        Ok(())
    })
    .await??;
    tx.commit().await?;
    Ok(pool)
}

/// Open an existing deployment. Test fixtures may initialize a new schema.
///
/// # Errors
/// Missing, inconsistent or unavailable deployments are refused.
pub async fn open(path: &Path) -> Result<PgPool> {
    if cfg!(any(test, feature = "testkit")) && !path.try_exists()? {
        return initialize(path).await;
    }
    open_existing(path).await
}

/// Open the deployment named by this private marker.
///
/// # Errors
/// The marker must identify an existing initialized database.
pub async fn open_existing(path: &Path) -> Result<PgPool> {
    existing(path, For::Command).await
}

pub(crate) async fn open_read_only(path: &Path) -> Result<PgPool> {
    existing(path, For::Reading).await
}

/// A migration that the owner of the schema has not applied. Only those that existing
/// installations lack when they upgrade to the log in the database are looked for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum MissingMigration {
    /// There is no table for the audit log.
    #[error(
        "the database lacks migration 0008: its audit log does not exist. With warden stopped, apply \
         crates/broker/postgres/0008_audit_entries.sql and its grants as the owner of the \
         schema: see \"Audit log\" in docs/postgres.md"
    )]
    AuditEntries,
    /// Entries cannot wait for the log as the broker stores and moves them. A change that
    /// only ends access still stores its entry, which then waits until this is applied.
    #[error(
        "the database lacks migration 0009. With warden stopped, import the old audit log if \
         that is not done, then apply crates/broker/postgres/0009_audit_cutover.sql as the \
         owner of the schema: see \"Migration 0009\" in docs/postgres.md"
    )]
    AuditCutover,
}

/// The first migration that the database `pool` lacks. This reads the catalog, so a missing
/// grant is not taken for a missing table.
pub(crate) async fn missing_migration(
    pool: &PgPool,
) -> Result<Option<MissingMigration>, sqlx::Error> {
    let (has_entries, has_cutover): (bool, bool) = sqlx::query_as(
        "SELECT to_regclass(quote_ident(current_schema()) || '.audit_entries') IS NOT NULL, \
         EXISTS (SELECT 1 FROM pg_attribute WHERE attname = 'counted' AND NOT attisdropped \
             AND attrelid = to_regclass(quote_ident(current_schema()) || '.unwritten_audit'))",
    )
    .fetch_one(pool)
    .await?;
    Ok(if !has_entries {
        Some(MissingMigration::AuditEntries)
    } else if !has_cutover {
        Some(MissingMigration::AuditCutover)
    } else {
        None
    })
}

/// [`open_existing`], for the commands that give access or change it. A command that only
/// reads or ends access uses [`open_existing`], so that no migration can stop it.
///
/// # Errors
/// Also [`MissingMigration`].
pub async fn open_migrated(path: &Path) -> Result<PgPool> {
    migrated(open_existing(path).await?).await
}

/// [`open_migrated`], for the server: its statements have the limits of [`For::Serving`].
///
/// # Errors
/// As for [`open_migrated`].
pub(crate) async fn open_serving(path: &Path) -> Result<PgPool> {
    migrated(existing(path, For::Serving).await?).await
}

async fn migrated(pool: PgPool) -> Result<PgPool> {
    match missing_migration(&pool).await? {
        None => Ok(pool),
        Some(missing) => Err(missing.into()),
    }
}

/// Open the deployment named by this private marker for a command that needs its audit log
/// but not migration 0009: those on the log itself, which come before it, and the removal of
/// a passkey.
///
/// # Errors
/// Also [`MissingMigration::AuditEntries`].
pub async fn open_audit_log(path: &Path, read_only: bool) -> Result<PgPool> {
    let used = if read_only {
        For::Reading
    } else {
        For::Command
    };
    let pool = existing(path, used).await?;
    match missing_migration(&pool).await? {
        Some(missing @ MissingMigration::AuditEntries) => Err(missing.into()),
        None | Some(MissingMigration::AuditCutover) => Ok(pool),
    }
}

/// Take, until the transaction on `conn` ends, the lock that a broker holds for as long as
/// it runs. `false` if one is running.
pub(crate) async fn claim_stopped(conn: &mut sqlx::PgConnection) -> Result<bool, sqlx::Error> {
    sqlx::query_scalar("SELECT pg_try_advisory_xact_lock(hashtextextended(current_schema(),1))")
        .fetch_one(conn)
        .await
}

pub(crate) async fn has_table(pool: &PgPool, name: &str) -> Result<bool, sqlx::Error> {
    sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM information_schema.tables WHERE table_schema=current_schema() AND table_name=$1)")
        .bind(name).fetch_one(pool).await
}

pub(crate) fn may_open_later(e: &anyhow::Error) -> bool {
    matches!(
        e.downcast_ref::<private_files::PrivateFileError>(),
        Some(private_files::PrivateFileError::NoDatabase { .. })
    ) || e.downcast_ref::<std::io::Error>().is_some_and(|error| {
        matches!(
            error.kind(),
            std::io::ErrorKind::InvalidData | std::io::ErrorKind::NotFound
        )
    }) || matches!(
        e.downcast_ref::<sqlx::Error>(),
        Some(sqlx::Error::Io(_) | sqlx::Error::PoolTimedOut)
    )
}
