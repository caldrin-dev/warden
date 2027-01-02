//! `standalone prepare-database`: the one command that makes a database of this mode, or
//! updates one, and sets the grants of the service's role, as the owner of the database.
//!
//! A new database, and the grants alone, are one transaction. An update is two: the first takes
//! every right of the service's role, its right to connect too, and the second migrates and
//! gives them again. So no other role can add code meanwhile that would run as the owner.
//! Either way the command succeeds only after one last look at what the role can do, which
//! nothing that began before can still change.

use std::path::Path;
use std::time::Duration;

use anyhow::{Context as _, Result, anyhow, bail, ensure};
use sqlx::{ConnectOptions as _, Connection as _, PgConnection, Postgres, Transaction};
use tokio::time::Instant;
use warden_broker_proto::Id;

use super::next_run::{self, InDoubt, SaysAll};
use super::{
    AdministratorChanged, Found, LAYOUT_VERSION, RoleName, check_same_administrator, directory,
    found,
};
use crate::limit::Limit;
use crate::requests::{Clock as _, SystemClock};
use crate::standalone::administrator::Administrator;
use crate::store::migrations::{
    CATALOG, MIGRATIONS, Migration, STATE_VERSION, make_state, use_schema,
};
use crate::store::{Deployment, claim_stopped, connection_options};

pub(super) mod others;
pub(super) mod rights;

#[cfg(feature = "testkit")]
pub(crate) use others::{LOOK_MS, SESSIONS_END_MS};

const LAYOUT: &str = include_str!("../../../postgres/standalone/0001_layout.sql");

/// How long a run waits for another one at a time: see [`be_the_only_run`].
pub(crate) static RUN_TRY_MS: Limit = Limit::new(1000);

/// How long a run waits for another one in all.
fn run_wait() -> Duration {
    #[cfg(feature = "testkit")]
    if let Some(window) = crate::store::fixture::short_run_wait() {
        return window;
    }
    Duration::from_secs(10)
}

/// How many files of the catalog's series this program has.
#[expect(
    clippy::cast_possible_truncation,
    clippy::cast_possible_wrap,
    reason = "a list of a few files"
)]
pub(super) const CATALOG_COUNT: i32 = CATALOG.len() as i32;

/// What [`prepare`] did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Prepared {
    /// It made the database.
    Made,
    /// The database was made already. Its grants were set again.
    UpToDate,
    /// An earlier program made it. It got what it lacked, and its grants were set again. Both
    /// are the same where only the policy catalog was behind.
    Migrated { from: i64, to: i64 },
}

/// Make the database of this mode if it is empty, or update it if an earlier program made it,
/// and set the grants of `role`. A new database stores `administrator`, which an existing one only
/// compares with its own.
///
/// # Errors
/// Somebody else can have made the database's socket, the server or `role` does not meet what the
/// mode needs, the database holds something else,
/// or code that another role could have made, or was made by a later program, it is new and there
/// is no `administrator`, or stores another one, it needs an update while the service or another
/// role uses it, `role` could change the audit log or the stored administrator in a way that the
/// server can tell, or the database cannot be changed. Then nothing was changed, but for two cases,
/// which the error tells. Where an update fails once it has begun, `role` has no right left, and may not connect, until
/// this or the earlier program prepares the database again. And where the last look at the rights
/// fails on a new database, or with the grants alone, they are set, but `role` may be able to do
/// more. Either can also be because the stored administrator changed while this ran.
pub async fn prepare(role: &RoleName, administrator: Option<&Administrator>) -> Result<Prepared> {
    prepare_with(role, administrator, &MIGRATIONS, STATE_VERSION).await
}

/// [`prepare`] with the list of migrations and the version it leads to.
pub(crate) async fn prepare_with(
    role: &RoleName,
    administrator: Option<&Administrator>,
    migrations: &[Migration],
    to: i64,
) -> Result<Prepared> {
    let mut run = Run::default();
    let done = prepare_noting(role, administrator, migrations, to, &mut run).await;
    done.map_err(|error| {
        let kept_out = run.keeps_out.then_some(role);
        next_run::of_prepare(&error, run.seen.as_ref(), kept_out)
    })
}

/// How far a run got, for what its error says about the next one.
#[derive(Default)]
struct Run {
    /// The administrator that the database stored when the run first read it, or that a new one
    /// gets.
    seen: Option<Administrator>,
    /// An update took the rights of the service's role, and did not give them back.
    keeps_out: bool,
}

/// Refuse, before anything connects, a directory of the database's socket in which somebody else
/// can have put it. The commands of the owner run as the user of the database, so the directory is
/// their own.
fn check_directory() -> Result<()> {
    let path = std::env::var_os("PGHOST").context("missing PostgreSQL host or socket")?;
    let user = rustix::process::geteuid().as_raw();
    directory::check(Path::new(&path), user).map_err(|refusal| {
        anyhow!(
            "nothing was changed, as the socket directory that PGHOST names is not one that only \
             the user who runs this can write to: {refusal}"
        )
    })
}

async fn prepare_noting(
    role: &RoleName,
    administrator: Option<&Administrator>,
    migrations: &[Migration],
    to: i64,
    run: &mut Run,
) -> Result<Prepared> {
    let mut conn = connect_as_the_only_run().await?;
    let mut tx = begin(&mut conn).await?;
    check_server(&mut tx).await?;
    rights::check_role(&mut tx, role).await?;
    others::check_warden_is_the_owners(&mut tx)
        .await
        .context(UNCHANGED)?;
    let (deployment, administrator, prepared) = match found(&mut tx, to).await? {
        Found::NotPrepared => {
            let administrator = administrator.context(SaysAll(
                "nothing was changed: a new database needs `--administrator`, which says who may \
                 start over. Name the public key of the root helper of the Warden app, or `root` \
                 where there is none",
            ))?;
            run.seen = Some(administrator.clone());
            let made = make(&mut tx, migrations, to, administrator).await?;
            (made, administrator.clone(), Prepared::Made)
        }
        Found::Current(deployment) => {
            let stored = check_choice(&mut tx, administrator)
                .await
                .context(UNCHANGED)?;
            run.seen = Some(stored.clone());
            (deployment, stored, Prepared::UpToDate)
        }
        Found::Older(deployment) => {
            let stored = check_choice(&mut tx, administrator)
                .await
                .context(UNCHANGED)?;
            run.seen = Some(stored.clone());
            keep_out(&mut tx, &deployment, role)
                .await
                .context(UNCHANGED)?;
            tx.commit().await?;
            run.keeps_out = true;
            let prepared = update(&mut conn, &deployment, role, &stored, migrations, to).await?;
            run.keeps_out = false;
            conn.close().await?;
            return Ok(prepared);
        }
        Found::Newer => bail!(
            "nothing was changed, as a later version of warden made this database: run this \
             with that version, or with a newer one"
        ),
        Found::Refused(why) => bail!(
            "nothing was changed, as the database cannot be prepared: {why}. Name an empty \
             database, which holds nothing else, with PGHOST and PGDATABASE"
        ),
    };
    set_only_grants(&mut tx, &deployment, role)
        .await
        .context(UNCHANGED)?;
    tx.commit().await?;
    // The service may run beside this, so its role is not kept out. What begins from here on
    // has the rights that were just committed.
    let mut tx = begin(&mut conn).await?;
    rights::check_settled(&mut tx, &deployment, role, &administrator)
        .await
        .map_err(|error| {
            if error.is::<AdministratorChanged>() {
                return error.context("the grants are set, but the database is not to be used");
            }
            error.context(format!(
                "the grants are set, but the role {role} may be able to do more"
            ))
        })?;
    tx.rollback().await?;
    conn.close().await?;
    Ok(prepared)
}

/// The stored administrator, which is `given` if the caller named one. Nothing changes the
/// stored one: whoever could become root would name `root`, and then need no helper.
async fn check_choice(
    conn: &mut PgConnection,
    given: Option<&Administrator>,
) -> Result<Administrator> {
    let stored = super::administrator(conn).await?;
    ensure!(
        given.is_none_or(|given| *given == stored),
        SaysAll(
            "the database stores another administrator than `--administrator` names, and no \
             command changes that. If it was prepared with the one that you name, another role \
             changed it since: restore the database from a backup. If the key of the root helper \
             is lost, run `warden-server audit export`, then make a new database"
        )
    );
    Ok(stored)
}

/// Connect as the owner of the database, through a directory that only its user can write to.
pub(super) async fn connect_as_the_owner() -> Result<PgConnection> {
    check_directory()?;
    Ok(connection_options().await?.connect().await?)
}

/// [`connect_as_the_owner`], for a run that no other one runs beside.
pub(super) async fn connect_as_the_only_run() -> Result<PgConnection> {
    let mut conn = connect_as_the_owner().await?;
    be_the_only_run(&mut conn).await?;
    Ok(conn)
}

/// Hold, until the session on `conn` ends, the lock that `prepare-database` and `start-over`
/// share: no other run comes between the transactions of this one. Each try is a short
/// transaction, as the run that holds the lock waits for the open ones of the owner to end.
async fn be_the_only_run(conn: &mut PgConnection) -> Result<()> {
    take_the_run(conn).await.context(
        "nothing was changed, as another run of `prepare-database` or `start-over` may hold the \
         database: let it end",
    )
}

async fn take_the_run(conn: &mut PgConnection) -> Result<()> {
    let timeout = format!("SET LOCAL lock_timeout = '{}ms'", RUN_TRY_MS.get());
    let end = Instant::now() + run_wait();
    loop {
        let mut tx = begin(&mut *conn).await?;
        sqlx::raw_sql(sqlx::AssertSqlSafe(timeout.as_str()))
            .execute(&mut *tx)
            .await?;
        let tried =
            sqlx::query("SELECT pg_advisory_lock(hashtextextended('warden_standalone', 0))")
                .execute(&mut *tx)
                .await;
        // The lock is the session's, and stays.
        tx.rollback().await?;
        match tried {
            Ok(_) => return Ok(()),
            Err(error) if Instant::now() >= end || !is_lock_timeout(&error) => {
                return Err(error.into());
            }
            Err(_) => {}
        }
    }
}

fn is_lock_timeout(error: &sqlx::Error) -> bool {
    error
        .as_database_error()
        .and_then(sqlx::error::DatabaseError::code)
        .is_some_and(|code| code == "55P03")
}

/// Begin a transaction of a command that runs as the owner of the database.
pub(super) async fn begin(conn: &mut PgConnection) -> Result<Transaction<'_, Postgres>> {
    // Read committed, so that each statement sees what others have committed by then.
    let mut tx = conn
        .begin_with("BEGIN ISOLATION LEVEL READ COMMITTED READ WRITE")
        .await?;
    // First of all, so that no function or operator of anybody's stands in for PostgreSQL's
    // own: what follows runs as the owner of the database.
    super::search_no_schema_of_users(&mut tx).await?;
    // A session that holds a lock ends this run, and what the run reports as done is kept.
    sqlx::raw_sql("SET LOCAL lock_timeout = '10s'; SET LOCAL synchronous_commit = on")
        .execute(&mut *tx)
        .await?;
    Ok(tx)
}

/// What an error that ended the first transaction begins with.
pub(super) const UNCHANGED: &str = "nothing was changed";

/// Set the grants of a database that needs no update.
async fn set_only_grants(
    conn: &mut PgConnection,
    deployment: &Deployment,
    role: &RoleName,
) -> Result<()> {
    rights::set_grants(&mut *conn, deployment, role).await?;
    rights::check_rights(conn, deployment, role).await
}

/// What the server and the database must be, and who runs this.
pub(super) async fn check_server(conn: &mut PgConnection) -> Result<()> {
    let is_recent: bool =
        sqlx::query_scalar("SELECT current_setting('server_version_num')::integer >= 160000")
            .fetch_one(&mut *conn)
            .await?;
    ensure!(is_recent, "PostgreSQL 16 or later is needed: upgrade it");
    let is_utf8: bool = sqlx::query_scalar(
        "SELECT pg_encoding_to_char(encoding) = 'UTF8' FROM pg_catalog.pg_database \
         WHERE datname = current_database()",
    )
    .fetch_one(&mut *conn)
    .await?;
    ensure!(
        is_utf8,
        "the database must have the encoding UTF-8: make one with `createdb --encoding=UTF8 \
         --locale-provider=libc --locale=C --template=template0`"
    );
    let is_c: bool = sqlx::query_scalar(
        "SELECT datlocprovider = 'c' AND datcollate = 'C' FROM pg_catalog.pg_database \
         WHERE datname = current_database()",
    )
    .fetch_one(&mut *conn)
    .await?;
    ensure!(
        is_c,
        "the database must have the C collation: make one with `createdb --encoding=UTF8 \
         --locale-provider=libc --locale=C --template=template0`"
    );
    let is_durable: bool = sqlx::query_scalar("SELECT current_setting('fsync') = 'on'")
        .fetch_one(&mut *conn)
        .await?;
    ensure!(
        is_durable,
        "the server runs with fsync off, so it can lose what it confirmed: turn fsync on"
    );
    // What this makes belongs to who runs it, and a later run by the owner must reach it: a
    // superuser or a member of the owner will not do. Anyone else who takes a right from PUBLIC
    // is only warned that nothing was taken.
    let is_owner: bool = sqlx::query_scalar(
        "SELECT d.datdba = (SELECT r.oid FROM pg_catalog.pg_roles r \
                 WHERE r.rolname = current_user) \
             AND NOT EXISTS (SELECT FROM pg_catalog.pg_namespace n WHERE n.nspname = 'public' \
                 AND NOT pg_has_role(n.nspowner, 'USAGE')) \
         FROM pg_catalog.pg_database d WHERE d.datname = current_database()",
    )
    .fetch_one(conn)
    .await?;
    ensure!(
        is_owner,
        "run this as the owner of the database itself, not as a superuser or a member of that \
         role. The owner also needs the rights of the owner of the schema public"
    );
    Ok(())
}

/// Which transaction of an update, or of a start-over, looks at the other roles.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Look {
    /// The one that takes the rights of the service's role.
    First,
    /// The one that migrates or starts over, once the first is committed.
    Second,
}

/// The first transaction of an update, and most of that of a start-over. Once it is committed,
/// `role` has no right on the database and cannot connect to it, and no other role can add
/// anything to warden's schemas.
pub(super) async fn keep_out(
    conn: &mut PgConnection,
    deployment: &Deployment,
    role: &RoleName,
) -> Result<()> {
    // As `claim_stopped` does, which the second transaction waits with.
    let is_stopped: bool =
        sqlx::query_scalar("SELECT pg_try_advisory_xact_lock(hashtextextended($1, 1))")
            .bind(deployment.schema())
            .fetch_one(&mut *conn)
            .await?;
    ensure!(
        is_stopped,
        "the service is running on the database, and has to be stopped for this: stop it"
    );
    check_others(&mut *conn, deployment, role, Look::First).await?;
    // What decides is the last look. But it refuses a way to the log or to the stored choice that
    // is not in warden's schemas too, which neither command takes away: better before anything is
    // changed.
    rights::check_what_is_kept(conn, deployment.schema(), role).await
}

/// That no other role uses the database, left code in it or can add any. Both transactions of
/// an update, and of a start-over, do all of this before they change anything else: what the
/// first finds ends the command with nothing changed, and `role` could connect until the first
/// was committed.
pub(super) async fn check_others(
    conn: &mut PgConnection,
    deployment: &Deployment,
    role: &RoleName,
    look: Look,
) -> Result<()> {
    let schemas = schemas(deployment.schema());
    others::wait_for_sessions(&mut *conn).await?;
    others::wait_until_nothing_older_can_commit(&mut *conn).await?;
    // Another role can use its right until the transaction that takes it is committed, and the
    // second does its work before that. So a right that the second finds ends it.
    if look == Look::First {
        rights::take_rights(&mut *conn, &schemas, role).await?;
    }
    others::check_rights_to_add(&mut *conn, &schemas).await?;
    let connects: bool =
        sqlx::query_scalar("SELECT has_database_privilege($1, current_database(), 'CONNECT')")
            .bind(&role.0)
            .fetch_one(&mut *conn)
            .await?;
    ensure!(
        !connects,
        InDoubt(format!(
            "the role {role} can connect to the database with a right that another role than its \
             owner gave, so it cannot be kept out while this runs. Take that right back as who \
             gave it"
        ))
    );
    // After the rights to add, so that nothing can be added once this has looked.
    others::check_code(conn, &schemas).await
}

/// That the role that connects cannot change the audit log of `deployment` or what an earlier
/// `audit accept` kept of it, nor the stored administrator, through any relation in any schema. It
/// waits for no transaction and changes nothing, so it says what holds at that moment.
///
/// # Errors
/// One that holds an `sqlx::Error` is a database that failed. Any other is a refusal.
pub(crate) async fn check_own_way_to_log(deployment: &Deployment) -> Result<()> {
    let mut conn = connection_options().await?.connect().await?;
    let mut tx = begin(&mut conn).await?;
    // The one that logged in, which it can always return to. The name is only bound and shown.
    let role = sqlx::query_scalar("SELECT session_user::text")
        .fetch_one(&mut *tx)
        .await?;
    rights::check_what_is_kept(&mut tx, deployment.schema(), &RoleName(role))
        .await
        .map_err(|error| {
            if error.is::<sqlx::Error>() {
                error
            } else {
                next_run::of_service(&error)
            }
        })?;
    tx.rollback().await?;
    conn.close().await?;
    Ok(())
}

/// The second transaction of an update, after [`keep_out`]: see that the stored administrator is
/// still `administrator`, as the first found it. Give the database of `deployment`,
/// which an earlier program made, what it lacks, which is the migrations up to the state version
/// `to` and the files of the policy catalog. Then let `role` in again.
async fn update(
    conn: &mut PgConnection,
    deployment: &Deployment,
    role: &RoleName,
    administrator: &Administrator,
    migrations: &[Migration],
    to: i64,
) -> Result<Prepared> {
    let mut tx = begin(conn).await?;
    check_others(&mut tx, deployment, role, Look::Second).await?;
    check_same_administrator(&mut tx, administrator).await?;
    let prepared = bring(&mut tx, deployment, migrations, to).await?;
    rights::set_grants(&mut tx, deployment, role).await?;
    rights::check_settled(&mut tx, deployment, role, administrator).await?;
    tx.commit().await?;
    Ok(prepared)
}

/// Apply what the database of `deployment` lacks. No service may run on it meanwhile.
async fn bring(
    conn: &mut PgConnection,
    deployment: &Deployment,
    migrations: &[Migration],
    to: i64,
) -> Result<Prepared> {
    // The migrations name their tables without a schema, and so does what takes the lease.
    use_schema(&mut *conn, deployment).await?;
    ensure!(
        claim_stopped(&mut *conn).await?,
        "another session holds the place of the service: stop it"
    );
    // Read once the lease is held, so that no service and no migration by hand changes it.
    let (from, catalog_files): (i64, i32) = sqlx::query_as(
        "SELECT i.version, l.catalog FROM broker_identity i, warden_standalone.layout l",
    )
    .fetch_one(&mut *conn)
    .await?;
    migrate(&mut *conn, migrations, from).await?;
    super::search_no_schema_of_users(&mut *conn).await?;
    let applied = usize::try_from(catalog_files)?;
    for (number, file) in (1..).zip(CATALOG).skip(applied) {
        sqlx::raw_sql(file)
            .execute(&mut *conn)
            .await
            .with_context(|| format!("applying file {number} of the policy catalog"))?;
    }
    sqlx::query("UPDATE warden_standalone.layout SET catalog = $1")
        .bind(CATALOG_COUNT)
        .execute(&mut *conn)
        .await?;
    // A migration that does not bring the version it says is not one to commit.
    ensure!(
        found(conn, to).await? == Found::Current(deployment.clone()),
        "the migrations did not bring the database to version {to}"
    );
    Ok(Prepared::Migrated { from, to })
}

/// Apply to the state schema, which is at version `from` and on the search path, each of
/// `migrations` that makes a later one.
async fn migrate(conn: &mut PgConnection, migrations: &[Migration], from: i64) -> Result<()> {
    for migration in migrations {
        if migration.makes.is_some_and(|version| version > from) {
            sqlx::raw_sql(migration.sql)
                .execute(&mut *conn)
                .await
                .with_context(|| format!("applying {}", migration.name))?;
        }
    }
    Ok(())
}

/// The catalog's schema, the state schema of a new deployment, and the schema of this mode.
async fn make(
    conn: &mut PgConnection,
    migrations: &[Migration],
    to: i64,
    administrator: &Administrator,
) -> Result<Deployment> {
    for file in CATALOG {
        sqlx::raw_sql(file).execute(&mut *conn).await?;
    }
    let deployment = Deployment::standalone(Id::random());
    make_state(&mut *conn, &deployment, migrations, to).await?;
    sqlx::raw_sql(LAYOUT).execute(&mut *conn).await?;
    sqlx::query(
        "INSERT INTO warden_standalone.layout (version, catalog, administrator) \
         VALUES ($1, $2, $3)",
    )
    .bind(LAYOUT_VERSION)
    .bind(CATALOG_COUNT)
    .bind(administrator.to_string())
    .execute(&mut *conn)
    .await?;
    sqlx::query("INSERT INTO warden_standalone.deployments (id, made_at) VALUES ($1, $2)")
        .bind(deployment.id().as_str())
        .bind(SystemClock.now())
        .execute(conn)
        .await?;
    Ok(deployment)
}

/// Warden's three schemas, where `state` is that of the deployment.
fn schemas(state: &str) -> [&str; 3] {
    [state, "warden_catalog", "warden_standalone"]
}

#[cfg(test)]
mod tests {
    /// On a schema that has its row, as an update finds one. It is rolled back.
    #[cfg(feature = "testkit")]
    #[tokio::test]
    async fn later_migrations_apply_to_a_schema_in_use_in_one_transaction() {
        use sqlx::{ConnectOptions as _, Connection as _};
        use warden_broker_proto::Id;

        use super::migrate;
        use crate::store::migrations::{MIGRATIONS, Migration, STATE_VERSION, make_state};
        use crate::store::{Deployment, connection_options};

        // No broker runs on this schema, so a migration has none to wait for.
        let migrations = MIGRATIONS.map(|migration| Migration {
            sql: Box::leak(
                migration
                    .sql
                    .replace(
                        "PERFORM pg_sleep(5) FROM broker_identity;",
                        "PERFORM pg_sleep(0) FROM broker_identity;",
                    )
                    .into_boxed_str(),
            ),
            ..migration
        });
        let from = STATE_VERSION - 2;
        let earlier: Vec<Migration> = migrations
            .into_iter()
            .filter(|migration| migration.makes.is_none_or(|version| version <= from))
            .collect();
        let mut conn = connection_options().await.unwrap().connect().await.unwrap();
        let mut tx = conn.begin().await.unwrap();
        let deployment = Deployment::standalone(Id::random());
        make_state(&mut tx, &deployment, &earlier, from)
            .await
            .unwrap();
        migrate(&mut tx, &migrations, from).await.unwrap();
        let version: i64 = sqlx::query_scalar("SELECT version FROM broker_identity")
            .fetch_one(&mut *tx)
            .await
            .unwrap();
        assert_eq!(version, STATE_VERSION);
        tx.rollback().await.unwrap();
    }
}
