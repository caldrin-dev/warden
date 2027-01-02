//! PostgreSQL broker state. A setting identifies the deployment, and its database holds the
//! same id. A missing, replaced or partially imported database never gets initialized by a
//! reader.
use anyhow::{Context as _, Result, ensure};
use sqlx::pool::PoolConnection;
use sqlx::postgres::{PgConnectOptions, PgPoolOptions, PgSslMode};
use sqlx::{ConnectOptions as _, PgExecutor, PgPool, Postgres};
use std::path::Path;
use warden_broker_proto::signing::Audience;

use crate::limit::Limit;

mod deployment;
#[cfg(any(test, feature = "testkit"))]
#[expect(clippy::expect_used, reason = "test helpers: a panic fails the test")]
pub mod fixture;
#[cfg(test)]
mod legacy;
mod migrations;
pub mod standalone;
#[cfg(test)]
#[cfg(feature = "testkit")]
mod tests;
#[cfg(feature = "testkit")]
#[expect(clippy::expect_used, reason = "test helpers: a panic fails the test")]
pub(crate) mod warm;

pub(crate) use deployment::STANDALONE_DATABASE;
pub use deployment::{DEPLOYMENT, Deployment, WrongDatabase};
#[cfg(any(test, feature = "testkit"))]
pub use fixture::open;
pub(crate) use migrations::{CATALOG, use_schema};
use migrations::{MIGRATIONS, STATE_VERSION, make_state};

/// Longest a statement of the server waits for a lock, in milliseconds. Twice what a write
/// transaction waits (`requests::LOCK_WAIT`), so that a change under way ends first, and
/// far less than the watchdog allows.
static SERVING_LOCK_MS: Limit = Limit::new(10_000);

/// Longest a statement of the server runs, in milliseconds: as long as warden waits for a
/// short read of the audit log. The slowest is a page of the history, which takes far less.
static SERVING_STATEMENT_MS: Limit = Limit::new(30_000);

/// Most connections of the server, or of a command that changes something.
const SESSIONS: u32 = 8;

#[cfg(feature = "testkit")]
tokio::task_local! {
    /// What a test has instead of [`SESSIONS`] in what it runs within this. Each connection plans
    /// every statement for itself, which takes longer than what most tests do.
    pub(crate) static FEWER_SESSIONS: u32;
}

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

/// Use one explicit destination for the broker and offline catalog commands.
/// Network connections must authenticate the server even if the environment
/// would otherwise allow fallback to a plaintext connection.
pub(crate) async fn connection_options() -> Result<PgConnectOptions> {
    #[cfg(any(test, feature = "testkit"))]
    if let Some(options) = fixture::chosen() {
        return Ok(options.disable_statement_logging());
    }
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

/// Whether the schema named $1 has the table that identifies a deployment. This reads the
/// catalog, so it gives no error where the schema does not exist.
const HAS_IDENTITY: &str = "SELECT EXISTS (SELECT FROM pg_catalog.pg_class c
    JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
    WHERE n.nspname = $1 AND c.relname = 'broker_identity')";

/// Connect to `deployment`, whose id every connection finds in the database first, unless it
/// is `new`.
async fn connect(deployment: &Deployment, used: For, new: bool) -> Result<PgPool> {
    let options = connection_options().await?;
    let expected = deployment.clone();
    // SQLx returns a connection asynchronously. Even sequential reads can
    // otherwise start a second connection while the first is being returned.
    let sessions = if used == For::Reading { 1 } else { SESSIONS };
    #[cfg(feature = "testkit")]
    let sessions = FEWER_SESSIONS
        .try_with(|fewer| sessions.min(*fewer))
        .unwrap_or(sessions);
    let pool = PgPoolOptions::new().max_connections(sessions)
        .after_connect(move |conn,_|{
            let expected = expected.clone();
            Box::pin(async move {
                #[cfg(feature = "testkit")]
                if used != For::Reading {
                    warm::take(conn, &expected).await?;
                }
                let path = format!("{},pg_catalog,pg_temp", expected.schema());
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
                if new {
                    return Ok(());
                }
                let exists: bool = sqlx::query_scalar(HAS_IDENTITY)
                    .bind(expected.schema()).fetch_one(&mut *conn).await?;
                // Migration 0009 makes version 2 of version 1, 0010 version 3 of that, 0011
                // version 4, 0012 version 5, 0014 version 6, 0015 version 7, 0016 version 8, 0017
                // version 9, 0018 version 10, 0019 version 11, 0020 version 12, 0021 version 13,
                // 0022 version 14, 0023 version 15, 0025 version 16, 0026 version 17, 0027
                // version 18, 0028 version 19 and 0029 version 20. Some commands run before them:
                // `missing_migration` stops the others.
                let ours = exists && sqlx::query_scalar(
                    "SELECT EXISTS (SELECT 1 FROM broker_identity WHERE version BETWEEN 1 AND $2 AND deployment=$1)")
                    .bind(expected.id().as_str()).bind(STATE_VERSION).fetch_one(&mut *conn).await?;
                if !ours {
                    // An unrecognized connection must never resolve a broker table, even
                    // when the pool reconnects after startup. Refuse through lookup errors
                    // rather than retrying a mismatched deployment as a transient outage.
                    sqlx::query("SELECT pg_catalog.set_config('search_path','pg_catalog,pg_temp',false)")
                        .execute(&mut *conn).await?;
                }
                Ok(())
            })
        }).connect_with(options).await?;
    Ok(pool)
}

/// Give `conn` back to its pool, and wait until the pool has it. If it is only dropped, a task
/// gives it back later, and whoever asks for a connection right away opens a second one.
async fn give_back(mut conn: PoolConnection<Postgres>) {
    conn.return_to_pool().await;
}

async fn existing(deployment: &Deployment, used: For) -> Result<PgPool> {
    let pool = connect(deployment, used, false).await?;
    // Both questions on one connection: see `connect` for what a second one would open.
    let mut conn = pool.acquire().await?;
    if !deployment.is_standalone() && standalone::is_standalone(&mut conn).await? {
        // Closing waits for every connection that is in use.
        drop(conn);
        pool.close().await;
        return Err(WrongDatabase::Standalone(deployment.clone()).into());
    }
    // Any other connection has no schema of warden's on its search path.
    let (ours, exists): (bool, bool) = sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "SELECT current_schema() = $1, ({HAS_IDENTITY})"
    )))
    .bind(deployment.schema())
    .fetch_one(&mut *conn)
    .await?;
    if ours {
        give_back(conn).await;
        return Ok(pool);
    }
    drop(conn);
    pool.close().await;
    Err(if exists {
        WrongDatabase::Another(deployment.clone())
    } else {
        WrongDatabase::Missing(deployment.clone())
    }
    .into())
}

/// Initialize a fresh private schema, with an audience of its own. The deployment returned
/// is the only way to it.
///
/// # Errors
/// Fails if the database cannot be initialized.
pub async fn initialize() -> Result<(PgPool, Deployment)> {
    let deployment = Deployment::random();
    let pool = connect(&deployment, For::Command, true).await?;
    let mut tx = pool.begin().await?;
    if standalone::is_standalone(&mut tx).await? {
        return Err(WrongDatabase::Standalone(deployment).into());
    }
    make_state(&mut tx, &deployment, &MIGRATIONS, STATE_VERSION).await?;
    tx.commit().await?;
    Ok((pool, deployment))
}

/// Open the initialized database of `deployment`.
///
/// # Errors
/// [`WrongDatabase`] if the database that the `PG*` variables name is not the deployment's,
/// or why it cannot be reached.
pub async fn open_existing(deployment: &Deployment) -> Result<PgPool> {
    existing(deployment, For::Command).await
}

pub(crate) async fn open_read_only(deployment: &Deployment) -> Result<PgPool> {
    existing(deployment, For::Reading).await
}

/// The broker's audience: a random identifier that signed agent requests name, so that a
/// request signed for one broker is refused by every other. `GET /v1/info` publishes it and
/// clients pin it at login, so it never changes.
///
/// # Errors
/// The database has none, or it cannot be read.
pub async fn audience(pool: &PgPool) -> Result<Audience> {
    let stored: Option<String> = sqlx::query_scalar("SELECT audience FROM broker_identity")
        .fetch_one(pool)
        .await
        .context("reading the broker's audience")?;
    let stored = stored.context(
        "the database has no audience, as an earlier version initialized it and never started \
         on it. If there is an audience file, which WARDEN_AUDIENCE_PATH named and which was \
         /data/audience by default, store its content in broker_identity.audience as the owner of \
         the schema. Otherwise start over with `warden-server init-database`",
    )?;
    Audience::try_from(stored)
        .ok()
        .context("the audience in the database is not one")
}

/// Whether the deployment was approved for `catalog`. `false` before its first start, which
/// pins the catalog with [`pin_catalog`].
///
/// # Errors
/// It was approved for another one, or that cannot be read.
pub async fn is_catalog_pinned(pool: &PgPool, catalog: &str) -> Result<bool> {
    let (pinned, imported): (Option<String>, bool) =
        sqlx::query_as("SELECT catalog, current_schema() = 'warden' FROM broker_identity")
            .fetch_one(pool)
            .await
            .context("reading the approved catalog")?;
    let Some(pinned) = pinned else {
        // The offline importer stores the approved one.
        ensure!(!imported, "the imported database has no approved catalog");
        return Ok(false);
    };
    ensure!(
        pinned == catalog,
        "this deployment is approved for another catalog. Correct WARDEN_SECRET_BACKEND or \
             WARDEN_CATALOG_REVISION, or change the approved catalog with `warden-server \
             stage-catalog`"
    );
    Ok(true)
}

/// Approve the deployment for `catalog`, at its first start.
///
/// # Errors
/// It is approved for one already, or the database cannot be written.
pub async fn pin_catalog(pool: &PgPool, catalog: &str) -> Result<()> {
    let pinned = sqlx::query(
        "UPDATE broker_identity SET catalog = $1 \
         WHERE catalog IS NULL AND current_schema() <> 'warden'",
    )
    .bind(catalog)
    .execute(pool)
    .await
    .context("storing the approved catalog")?;
    ensure!(
        pinned.rows_affected() == 1,
        "deployment changed during initialization"
    );
    Ok(())
}

/// Whether `e` says that the database does not have the deployment.
pub(crate) fn is_missing(e: &anyhow::Error) -> bool {
    matches!(
        e.downcast_ref::<WrongDatabase>(),
        Some(WrongDatabase::Missing(_))
    )
}

/// A migration that the owner of the schema has not applied. Only those from 0008 on are
/// looked for: every installation that can upgrade has the earlier ones.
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
    /// The tables of requests and operations are those of 0.36.0, or not all of 0010 is there.
    #[error(
        "the database lacks migration 0010. With warden stopped, apply \
         crates/broker/postgres/0010_one_approval_path.sql as the owner of the schema: see \
         \"{}\" in docs/upgrading.md",
        self.upgrade_section()
    )]
    OneApprovalPath,
    /// The table of requests is that of 0.37.0, which knows no requests made together.
    #[error(
        "the database lacks migration 0011. With warden stopped, apply \
         crates/broker/postgres/0011_request_sets.sql as the owner of the schema: see \
         \"{}\" in docs/upgrading.md",
        self.upgrade_section()
    )]
    RequestSets,
    /// The table of operations is that of 0.38.0, which cannot say that a call was never sent.
    #[error(
        "the database lacks migration 0012. With warden stopped, apply \
         crates/broker/postgres/0012_operation_not_sent.sql as the owner of the schema: see \
         \"{}\" in docs/upgrading.md",
        self.upgrade_section()
    )]
    OperationNotSent,
    /// The policy catalog is that of 0.38.0, which knows neither an issuer nor a tailnet.
    #[error(
        "the database lacks migration 0013. With warden stopped, apply \
         crates/broker/postgres/0013_federation_kinds.sql as the owner of the schema: see \
         \"{}\" in docs/upgrading.md",
        self.upgrade_section()
    )]
    FederationKinds,
    /// There are no tables for the apps that the owner trusts.
    #[error(
        "the database lacks migration 0014. With warden stopped, apply \
         crates/broker/postgres/0014_approvers.sql and its grants as the owner of the schema: \
         see \"{}\" in docs/upgrading.md",
        self.upgrade_section()
    )]
    Approvers,
    /// There is no table for the Tailscale identities of calls.
    #[error(
        "the database lacks migration 0015. With warden stopped, apply \
         crates/broker/postgres/0015_tailscale_children.sql and its grant as the owner of the \
         schema: see \"{}\" in docs/upgrading.md",
        self.upgrade_section()
    )]
    TailscaleChildren,
    /// There is no table for approver devices.
    #[error(
        "the database lacks migration 0016. With warden stopped, apply \
         crates/broker/postgres/0016_approver_devices.sql and its grant as the owner of the \
         schema: see \"{}\" in docs/upgrading.md",
        self.upgrade_section()
    )]
    ApproverDevices,
    /// A rule and a call cannot say that an approver device stands behind them.
    #[error(
        "the database lacks migration 0017. With warden stopped, apply \
         crates/broker/postgres/0017_approvals_by_device.sql as the owner of the schema: see \
         \"{}\" in docs/upgrading.md",
        self.upgrade_section()
    )]
    ApprovalsByDevice,
    /// The policy of launchers knows only agents, no trusted app.
    #[error(
        "the database lacks migration 0018. With warden stopped, apply \
         crates/broker/postgres/0018_launcher_enrolment.sql as the owner of the schema: see \
         \"{}\" in docs/upgrading.md",
        self.upgrade_section()
    )]
    LauncherEnrolment,
    /// The ledger knows only the launches of agents, none of a trusted app.
    #[error(
        "the database lacks migration 0019. With warden stopped, apply \
         crates/broker/postgres/0019_app_launches.sql as the owner of the schema: see \"{}\" in \
         docs/upgrading.md",
        self.upgrade_section()
    )]
    AppLaunches,
    /// A request can only be of an agent, not a call of a trusted app.
    #[error(
        "the database lacks migration 0020. With warden stopped, apply \
         crates/broker/postgres/0020_launch_calls.sql as the owner of the schema: see \"{}\" in \
         docs/upgrading.md",
        self.upgrade_section()
    )]
    LaunchCalls,
    /// The uses of a trusted app's calls are not counted.
    #[error(
        "the database lacks migration 0021. With warden stopped, apply \
         crates/broker/postgres/0021_launch_call_uses.sql as the owner of the schema: see \"{}\" \
         in docs/upgrading.md",
        self.upgrade_section()
    )]
    LaunchCallUses,
    /// An automatic rule can only be of an agent, not for the calls of a trusted app.
    #[error(
        "the database lacks migration 0022. With warden stopped, apply \
         crates/broker/postgres/0022_launcher_rules.sql as the owner of the schema: see \"{}\" \
         in docs/upgrading.md",
        self.upgrade_section()
    )]
    LauncherRules,
    /// No recovery for Cloudflare tokens.
    #[error("the database lacks migration 0023. With warden stopped, apply crates/broker/postgres/0023_cloudflare_tokens.sql as the owner of the schema. See \"{}\" in docs/upgrading.md",self.upgrade_section())]
    CloudflareTokens,
    /// Nothing says that the command behind a call of a trusted app stopped waiting.
    #[error(
        "the database lacks migration 0025. With warden stopped, apply \
         crates/broker/postgres/0025_left_calls.sql as the owner of the schema: see \"{}\" \
         in docs/upgrading.md",
        self.upgrade_section()
    )]
    LeftCalls,
    /// No table for what the approval screen of a launcher is told of its calls.
    #[error(
        "the database lacks migration 0026. With warden stopped, apply \
         crates/broker/postgres/0026_launch_asks.sql as the owner of the schema: see \"{}\" \
         in docs/upgrading.md",
        self.upgrade_section()
    )]
    LaunchAsks,
    /// No index finds the earlier requests of a release, whatever their status.
    #[error(
        "the database lacks migration 0027. With warden stopped, apply \
         crates/broker/postgres/0027_dedupe_key_index.sql as the owner of the schema: see \"{}\" \
         in docs/upgrading.md",
        self.upgrade_section()
    )]
    DedupeKeyIndex,
    /// The launch of an agent cannot have a credential.
    #[error(
        "the database lacks migration 0028. With warden stopped, apply \
         crates/broker/postgres/0028_agent_launch_credentials.sql as the owner of the schema: see \
         \"{}\" in docs/upgrading.md",
        self.upgrade_section()
    )]
    AgentLaunchCredentials,
    /// The owner cannot set the request limits in the database.
    #[error(
        "the database lacks migration 0029. With warden stopped, apply \
         crates/broker/postgres/0029_request_limits.sql as the owner of the schema: see \"{}\" \
         in docs/upgrading.md",
        self.upgrade_section()
    )]
    RequestLimits,
}

impl MissingMigration {
    /// The section of `docs/upgrading.md` whose steps apply it.
    pub(crate) fn upgrade_section(self) -> &'static str {
        match self {
            Self::AuditEntries | Self::AuditCutover => "The audit log moves to PostgreSQL",
            Self::OneApprovalPath => "Upgrading from 0.36.0",
            Self::RequestSets => "Upgrading from 0.37.0",
            Self::OperationNotSent
            | Self::FederationKinds
            | Self::Approvers
            | Self::TailscaleChildren
            | Self::ApproverDevices
            | Self::ApprovalsByDevice
            | Self::LauncherEnrolment
            | Self::AppLaunches
            | Self::LaunchCalls => "Upgrading from 0.38.0",
            Self::LaunchCallUses => "Upgrading from 0.39.0",
            Self::LauncherRules | Self::CloudflareTokens => "Upgrading from 0.41.0",
            Self::LeftCalls | Self::LaunchAsks => "Upgrading from 0.44.0",
            Self::DedupeKeyIndex | Self::AgentLaunchCredentials => "Upgrading from 0.45.0",
            Self::RequestLimits => "Upgrading from 0.46.0",
        }
    }
}

/// The first migration that the database `db` lacks. This reads the catalog, so a missing grant
/// is not taken for a missing table. From 0010 on it reads the version, which each changes last.
/// Only 0013 leaves it: for that one it reads which kinds the policy catalog takes, if there is a
/// catalog. It reads them from the row it found: `pg_get_constraintdef` looks the constraint up
/// again, and has nothing to say of one that 0024 replaced since this statement began.
pub(crate) async fn missing_migration(
    db: impl PgExecutor<'_>,
) -> Result<Option<MissingMigration>, sqlx::Error> {
    let (has_entries, has_cutover, version, has_kinds): (bool, bool, Option<i64>, bool) =
        sqlx::query_as(
            "SELECT to_regclass(quote_ident(current_schema()) || '.audit_entries') IS NOT NULL, \
             EXISTS (SELECT 1 FROM pg_attribute WHERE attname = 'counted' AND NOT attisdropped \
                 AND attrelid = to_regclass(quote_ident(current_schema()) || '.unwritten_audit')), \
             (SELECT max(version)::bigint FROM broker_identity), \
             NOT EXISTS (SELECT 1 FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace \
                 WHERE n.nspname = 'warden_catalog' AND c.relname = 'entries' \
                 AND NOT EXISTS (SELECT 1 FROM pg_constraint k WHERE k.conrelid = c.oid \
                     AND k.conname = 'entries_kind_check' \
                     AND strpos(pg_get_expr(k.conbin, k.conrelid), '''warden:issuer''') > 0))",
        )
        .fetch_one(db)
        .await?;
    Ok(if !has_entries {
        Some(MissingMigration::AuditEntries)
    } else if !has_cutover {
        Some(MissingMigration::AuditCutover)
    } else {
        match version {
            None | Some(..=2) => Some(MissingMigration::OneApprovalPath),
            Some(3) => Some(MissingMigration::RequestSets),
            Some(4) => Some(MissingMigration::OperationNotSent),
            Some(5..) if !has_kinds => Some(MissingMigration::FederationKinds),
            Some(5) => Some(MissingMigration::Approvers),
            Some(6) => Some(MissingMigration::TailscaleChildren),
            Some(7) => Some(MissingMigration::ApproverDevices),
            Some(8) => Some(MissingMigration::ApprovalsByDevice),
            Some(9) => Some(MissingMigration::LauncherEnrolment),
            Some(10) => Some(MissingMigration::AppLaunches),
            Some(11) => Some(MissingMigration::LaunchCalls),
            Some(12) => Some(MissingMigration::LaunchCallUses),
            Some(13) => Some(MissingMigration::LauncherRules),
            Some(14) => Some(MissingMigration::CloudflareTokens),
            Some(15) => Some(MissingMigration::LeftCalls),
            Some(16) => Some(MissingMigration::LaunchAsks),
            Some(17) => Some(MissingMigration::DedupeKeyIndex),
            Some(18) => Some(MissingMigration::AgentLaunchCredentials),
            Some(19) => Some(MissingMigration::RequestLimits),
            Some(STATE_VERSION..) => None,
        }
    })
}

/// [`open_existing`], for the commands that give access or change it. A command that only
/// reads or ends access uses [`open_existing`], so that no migration can stop it.
///
/// # Errors
/// Also [`MissingMigration`].
pub async fn open_migrated(deployment: &Deployment) -> Result<PgPool> {
    migrated(open_existing(deployment).await?).await
}

/// [`open_migrated`], for the server: its statements have the limits of [`For::Serving`].
///
/// # Errors
/// As for [`open_migrated`].
pub(crate) async fn open_serving(deployment: &Deployment) -> Result<PgPool> {
    migrated(existing(deployment, For::Serving).await?).await
}

/// A standby checks the same migration requirements without changing any state.
///
/// # Errors
/// The deployment is unavailable, mismatched or missing a migration.
pub async fn open_standby(deployment: &Deployment) -> Result<PgPool> {
    migrated(open_read_only(deployment).await?).await
}

async fn migrated(pool: PgPool) -> Result<PgPool> {
    let mut conn = pool.acquire().await?;
    if let Some(missing) = missing_migration(&mut *conn).await? {
        return Err(missing.into());
    }
    check_request_limits(&mut *conn).await?;
    give_back(conn).await;
    Ok(pool)
}

/// Check the service role can read exactly one row. The table constrains the fields.
pub(crate) async fn check_request_limits(db: impl PgExecutor<'_>) -> Result<()> {
    let valid: bool =
        sqlx::query_scalar("SELECT count(*) = 1 AND bool_and(singleton) FROM request_limits")
            .fetch_one(db)
            .await
            .context("reading request_limits as the broker")?;
    ensure!(valid, "request_limits must contain exactly one row");
    Ok(())
}

/// [`open_existing`], for the commands that only list or remove approver devices. They need their
/// table and nothing else of a later migration.
///
/// # Errors
/// Also the first [`MissingMigration`], if there is no such table.
pub async fn open_approver_devices(deployment: &Deployment) -> Result<PgPool> {
    let pool = open_existing(deployment).await?;
    let has_table: bool = sqlx::query_scalar(
        "SELECT to_regclass(quote_ident(current_schema()) || '.approver_devices') IS NOT NULL",
    )
    .fetch_one(&pool)
    .await?;
    if has_table {
        Ok(pool)
    } else {
        migrated(pool).await
    }
}

/// Whether a rule can name the approver device that saved it, which 0017 brings. Before it, no
/// approver device could save one.
///
/// # Errors
/// Storage failures.
pub async fn rules_name_devices(pool: &PgPool) -> Result<bool, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM pg_attribute \
             WHERE attname = 'approver_device_id' AND NOT attisdropped AND attrelid = \
                 to_regclass(quote_ident(current_schema()) || '.automatic_rule_versions'))",
    )
    .fetch_one(pool)
    .await
}

/// [`open_existing`], for a command that needs the audit log but no later migration: those on
/// the log itself, which come before it, and the removal of a passkey.
///
/// # Errors
/// Also [`MissingMigration::AuditEntries`].
pub async fn open_audit_log(deployment: &Deployment, read_only: bool) -> Result<PgPool> {
    let used = if read_only {
        For::Reading
    } else {
        For::Command
    };
    let pool = existing(deployment, used).await?;
    let mut conn = pool.acquire().await?;
    let missing = missing_migration(&mut *conn).await?;
    give_back(conn).await;
    match missing {
        Some(missing @ MissingMigration::AuditEntries) => Err(missing.into()),
        None
        | Some(
            MissingMigration::AuditCutover
            | MissingMigration::OneApprovalPath
            | MissingMigration::RequestSets
            | MissingMigration::OperationNotSent
            | MissingMigration::FederationKinds
            | MissingMigration::Approvers
            | MissingMigration::TailscaleChildren
            | MissingMigration::ApproverDevices
            | MissingMigration::ApprovalsByDevice
            | MissingMigration::LauncherEnrolment
            | MissingMigration::AppLaunches
            | MissingMigration::LaunchCalls
            | MissingMigration::LaunchCallUses
            | MissingMigration::LauncherRules
            | MissingMigration::CloudflareTokens
            | MissingMigration::LeftCalls
            | MissingMigration::LaunchAsks
            | MissingMigration::DedupeKeyIndex
            | MissingMigration::AgentLaunchCredentials
            | MissingMigration::RequestLimits,
        ) => Ok(pool),
    }
}

/// Take, until the transaction on `conn` ends, the lock that a broker holds for as long as
/// it runs, and wait as a new broker does until an earlier one that lost it has ended.
/// `false`, at once, if one is running.
///
/// The transaction may then be idle for any time. If it was cut meanwhile, and the lock with
/// it, its next statement fails.
pub(crate) async fn claim_stopped(conn: &mut sqlx::PgConnection) -> Result<bool, sqlx::Error> {
    let is_stopped: bool = sqlx::query_scalar(
        "SELECT pg_try_advisory_xact_lock(hashtextextended(current_schema(),1))",
    )
    .fetch_one(&mut *conn)
    .await?;
    if is_stopped {
        sqlx::raw_sql("SET LOCAL idle_in_transaction_session_timeout = 0")
            .execute(conn)
            .await?;
        tokio::time::sleep(crate::lease::settle_wait()).await;
    }
    Ok(is_stopped)
}

pub(crate) async fn has_table(pool: &PgPool, name: &str) -> Result<bool, sqlx::Error> {
    sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM information_schema.tables WHERE table_schema=current_schema() AND table_name=$1)")
        .bind(name).fetch_one(pool).await
}

pub(crate) fn may_open_later(e: &anyhow::Error) -> bool {
    is_missing(e)
        || e.downcast_ref::<std::io::Error>().is_some_and(|error| {
            matches!(
                error.kind(),
                std::io::ErrorKind::InvalidData | std::io::ErrorKind::NotFound
            )
        })
        || matches!(
            e.downcast_ref::<sqlx::Error>(),
            Some(sqlx::Error::Io(_) | sqlx::Error::PoolTimedOut)
        )
}
