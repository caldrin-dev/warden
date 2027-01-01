//! `standalone prepare-database`: the one command that makes a database of this mode, or
//! updates one, and sets the grants of the service's role, as the owner of the database.
//!
//! A new database, and the grants alone, are one transaction. An update is two: the first takes
//! every right of the service's role, its right to connect too, and the second migrates and
//! gives them again. So no other role can add code meanwhile that would run as the owner.

use anyhow::{Context as _, Result, anyhow, bail, ensure};
use sqlx::{ConnectOptions as _, Connection as _, PgConnection, Postgres, Transaction};
use warden_broker_proto::Id;

use super::{Found, LAYOUT_VERSION, RoleName, found};
use crate::requests::{Clock as _, SystemClock};
use crate::store::migrations::{
    CATALOG, MIGRATIONS, Migration, STATE_VERSION, make_state, use_schema,
};
use crate::store::{Deployment, claim_stopped, connection_options};

mod others;

#[cfg(feature = "testkit")]
pub(crate) use others::SESSIONS_END_MS;

const LAYOUT: &str = include_str!("../../../postgres/standalone/0001_layout.sql");

/// The grants of the service's role. They name the schema `warden` and the role `run_warden`,
/// as `docs/postgres.md` does.
const GRANTS: &str = include_str!("../../../postgres/standalone/grants.sql");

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
/// and set the grants of `role`.
///
/// # Errors
/// The server or `role` does not meet what the mode needs, the database holds something else,
/// or code that another role could have made, or was made by a later program, it needs an update
/// while the service or another role uses it, or it cannot be changed. Then nothing was changed,
/// but for two cases, which the error tells. Where an update fails once it has begun, `role` has
/// no right left, and may not connect, until this or the earlier program prepares the database
/// again. And where a transaction that began before the grants were set does not end, they are
/// set, but what it does is not known.
pub async fn prepare(role: &RoleName) -> Result<Prepared> {
    prepare_with(role, &MIGRATIONS, STATE_VERSION).await
}

/// [`prepare`] with the list of migrations and the version it leads to.
pub(crate) async fn prepare_with(
    role: &RoleName,
    migrations: &[Migration],
    to: i64,
) -> Result<Prepared> {
    let mut conn = connection_options().await?.connect().await?;
    let mut tx = begin(&mut conn).await?;
    // The session's, not the transaction's: no other run comes between the two of an update.
    sqlx::query("SELECT pg_advisory_lock(hashtextextended('warden_standalone', 0))")
        .execute(&mut *tx)
        .await
        .context(
            "nothing was changed, as another run of this command may hold the database: let it \
             end, then run this again",
        )?;
    check_server(&mut tx).await?;
    check_role(&mut tx, role).await?;
    others::check_warden_is_the_owners(&mut tx)
        .await
        .map_err(|error| unchanged(&error))?;
    let (deployment, prepared) = match found(&mut tx, to).await? {
        Found::NotPrepared => (make(&mut tx, migrations, to).await?, Prepared::Made),
        Found::Current(deployment) => (deployment, Prepared::UpToDate),
        Found::Older(deployment) => {
            keep_out(&mut tx, &deployment, role)
                .await
                .map_err(|error| unchanged(&error))?;
            tx.commit().await?;
            let prepared = update(&mut conn, &deployment, role, migrations, to)
                .await
                .map_err(|error| {
                    anyhow!(
                        "{error:#}. Until an update succeeds the role {role} is kept out of the \
                         database, which is otherwise as it was: run this again, or with the \
                         earlier version of warden to go back to it"
                    )
                })?;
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
    set_grants(&mut tx, &deployment, role)
        .await
        .map_err(|error| unchanged(&error))?;
    tx.commit().await?;
    settle_grants(&mut conn, &deployment, role).await.context(
        "the grants are set, but a transaction that began before could still change them",
    )?;
    conn.close().await?;
    Ok(prepared)
}

/// Begin a transaction of this command.
async fn begin(conn: &mut PgConnection) -> Result<Transaction<'_, Postgres>> {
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

/// `error`, which ended the first transaction.
fn unchanged(error: &anyhow::Error) -> anyhow::Error {
    anyhow!("nothing was changed: {error:#}")
}

/// Look at the rights again once every transaction has ended that began before they were set:
/// nobody sees a right that an open transaction gives.
async fn settle_grants(
    conn: &mut PgConnection,
    deployment: &Deployment,
    role: &RoleName,
) -> Result<()> {
    let mut tx = begin(conn).await?;
    others::wait_for_transactions(&mut tx).await?;
    check_rights(&mut tx, &schemas(deployment.schema()), role).await?;
    tx.rollback().await?;
    Ok(())
}

/// What the server and the database must be, and who runs this.
async fn check_server(conn: &mut PgConnection) -> Result<()> {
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

/// That `role` may log in and is nothing more.
async fn check_role(conn: &mut PgConnection, role: &RoleName) -> Result<()> {
    let attributes: Option<(bool, bool, bool, bool, bool, bool, bool)> = sqlx::query_as(
        "SELECT r.rolname = current_user OR r.oid = (SELECT datdba FROM pg_catalog.pg_database \
                 WHERE datname = current_database()), \
             r.rolcanlogin, r.rolsuper, r.rolcreaterole, r.rolcreatedb, r.rolreplication, \
             EXISTS (SELECT FROM pg_catalog.pg_auth_members m WHERE m.member = r.oid) \
         FROM pg_catalog.pg_roles r WHERE r.rolname = $1",
    )
    .bind(&role.0)
    .fetch_optional(conn)
    .await?;
    let Some((is_owner, logs_in, is_super, makes_roles, makes_databases, replicates, is_member)) =
        attributes
    else {
        bail!(
            "the role {role} does not exist. As a superuser, run `CREATE ROLE \"{role}\" LOGIN;`, \
             map the service's user to it, then run this again"
        );
    };
    let fault = if is_owner {
        "it is the owner of the database, or who runs this command"
    } else if !logs_in {
        "it may not log in"
    } else if is_super {
        "it is a superuser"
    } else if makes_roles {
        "it may create roles"
    } else if makes_databases {
        "it may create databases"
    } else if replicates {
        "it may replicate the server"
    } else if is_member {
        "it is a member of another role"
    } else {
        return Ok(());
    };
    bail!(
        "the role {role} cannot be the service's: {fault}. Name a role that may log in and is \
         nothing more"
    )
}

/// The first transaction of an update. Once it is committed, `role` has no right on the
/// database and cannot connect to it, and no other role can add anything to warden's schemas.
/// It refuses what the second would, so that a database that has such a thing is left as it is.
async fn keep_out(conn: &mut PgConnection, deployment: &Deployment, role: &RoleName) -> Result<()> {
    let schemas = schemas(deployment.schema());
    others::check_code(&mut *conn, &schemas).await?;
    // As `claim_stopped` does, which the second transaction waits with.
    let is_stopped: bool =
        sqlx::query_scalar("SELECT pg_try_advisory_xact_lock(hashtextextended($1, 1))")
            .bind(deployment.schema())
            .fetch_one(&mut *conn)
            .await?;
    ensure!(
        is_stopped,
        "the database needs an update and the service is running on it: stop it, then run this \
         again"
    );
    others::wait_for_sessions(&mut *conn).await?;
    take_rights(&mut *conn, &schemas, role).await?;
    others::check_rights_to_add(&mut *conn, &schemas).await?;
    let connects: bool =
        sqlx::query_scalar("SELECT has_database_privilege($1, current_database(), 'CONNECT')")
            .bind(&role.0)
            .fetch_one(conn)
            .await?;
    ensure!(
        !connects,
        "the role {role} can connect to the database with a right that another role than its \
         owner gave, so it cannot be kept out during an update. Take that right back as who \
         gave it, then run this again"
    );
    Ok(())
}

/// The second transaction of an update, after [`keep_out`]: give the database of `deployment`,
/// which an earlier program made, what it lacks, which is the migrations up to the state version
/// `to` and the files of the policy catalog. Then let `role` in again.
async fn update(
    conn: &mut PgConnection,
    deployment: &Deployment,
    role: &RoleName,
    migrations: &[Migration],
    to: i64,
) -> Result<Prepared> {
    let mut tx = begin(conn).await?;
    // A session that began before the rights were gone may have added something since the first
    // look. Once there is none left, what this look finds is all there is.
    others::wait_for_sessions(&mut tx).await?;
    others::check_code(&mut tx, &schemas(deployment.schema())).await?;
    let prepared = bring(&mut tx, deployment, migrations, to).await?;
    set_grants(&mut tx, deployment, role).await?;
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
async fn make(conn: &mut PgConnection, migrations: &[Migration], to: i64) -> Result<Deployment> {
    for file in CATALOG {
        sqlx::raw_sql(file).execute(&mut *conn).await?;
    }
    let deployment = Deployment::standalone(Id::random());
    make_state(&mut *conn, &deployment, migrations, to).await?;
    sqlx::raw_sql(LAYOUT).execute(&mut *conn).await?;
    sqlx::query("INSERT INTO warden_standalone.layout (version, catalog) VALUES ($1, $2)")
        .bind(LAYOUT_VERSION)
        .bind(CATALOG_COUNT)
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

/// Takes every right of `role` and of PUBLIC on warden's three `schemas`, on the database and on
/// the schema `public`, and what `role` granted to others with them.
async fn take_rights(conn: &mut PgConnection, schemas: &[&str; 3], role: &RoleName) -> Result<()> {
    let role = quoted(role);
    for schema in schemas {
        sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
            "REVOKE ALL ON ALL TABLES IN SCHEMA {schema} FROM PUBLIC, {role} CASCADE; \
             REVOKE ALL ON ALL SEQUENCES IN SCHEMA {schema} FROM PUBLIC, {role} CASCADE; \
             REVOKE ALL ON ALL FUNCTIONS IN SCHEMA {schema} FROM PUBLIC, {role} CASCADE; \
             REVOKE ALL ON SCHEMA {schema} FROM PUBLIC, {role} CASCADE"
        )))
        .execute(&mut *conn)
        .await?;
    }
    let database = database(&mut *conn).await?;
    sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
        "REVOKE ALL ON DATABASE {database} FROM PUBLIC, {role} CASCADE"
    )))
    .execute(&mut *conn)
    .await?;
    let has_public: bool = sqlx::query_scalar("SELECT to_regnamespace('public') IS NOT NULL")
        .fetch_one(&mut *conn)
        .await?;
    if has_public {
        sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
            "REVOKE ALL ON SCHEMA public FROM PUBLIC, {role} CASCADE"
        )))
        .execute(conn)
        .await?;
    }
    Ok(())
}

/// `role` as SQL names it: quoted, so that no name is taken for a word such as `current_user`.
/// A `RoleName` holds no quote.
fn quoted(role: &RoleName) -> String {
    format!("\"{role}\"")
}

/// The name of the database, as SQL names it.
async fn database(conn: &mut PgConnection) -> Result<String, sqlx::Error> {
    sqlx::query_scalar("SELECT quote_ident(current_database())")
        .fetch_one(conn)
        .await
}

/// Takes the rights of `role` and of PUBLIC, then grants `role` the documented ones, and refuses
/// if it can do more.
async fn set_grants(
    conn: &mut PgConnection,
    deployment: &Deployment,
    role: &RoleName,
) -> Result<()> {
    // Making a state schema leaves it on the search path, and nothing that checks the rights
    // may be looked up there.
    super::search_no_schema_of_users(&mut *conn).await?;
    let schema = deployment.schema();
    let schemas = schemas(schema);
    take_rights(&mut *conn, &schemas, role).await?;
    let name = role;
    let role = quoted(name);
    let grants = GRANTS
        .replace("run_warden", &role)
        .replace("SCHEMA warden ", &format!("SCHEMA {schema} "))
        .replace(" warden.", &format!(" {schema}."));
    sqlx::raw_sql(sqlx::AssertSqlSafe(grants))
        .execute(&mut *conn)
        .await
        .context("granting the service's role its rights")?;
    // What an earlier `audit accept` kept is part of the log.
    let archives: Vec<String> = sqlx::query_scalar(
        "SELECT quote_ident(n.nspname) || '.' || quote_ident(c.relname) \
         FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace \
         WHERE n.nspname = $1 AND c.relkind = 'r' \
             AND c.relname LIKE 'audit\\_entries\\_archive\\_%'",
    )
    .bind(schema)
    .fetch_all(&mut *conn)
    .await?;
    for archive in archives {
        sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
            "REVOKE ALL ON {archive} FROM PUBLIC, {role}"
        )))
        .execute(&mut *conn)
        .await?;
    }
    let database = database(&mut *conn).await?;
    sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
        "GRANT CONNECT ON DATABASE {database} TO {role}"
    )))
    .execute(&mut *conn)
    .await?;
    check_rights(conn, &schemas, name).await
}

/// Every object of warden's, the database and the schema `public` where `role` can still do
/// more than it was just granted: PUBLIC has a right on it, another role than the one that
/// runs this granted `role` one, or `role` owns it. The `REVOKE` of who runs this leaves what
/// another role granted, the object's owner too, and only warns.
const BEYOND_GRANTS: &str = "WITH places(name, owner, acl) AS (
    SELECT format('the schema %I', nspname), nspowner, nspacl FROM pg_catalog.pg_namespace
        WHERE nspname = ANY($1) OR nspname = 'public'
    UNION ALL
    SELECT format('%I.%I', n.nspname, c.relname), c.relowner, c.relacl
        FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
        WHERE n.nspname = ANY($1)
    UNION ALL
    SELECT format('%I.%I', n.nspname, c.relname), c.relowner, a.attacl
        FROM pg_catalog.pg_attribute a JOIN pg_catalog.pg_class c ON c.oid = a.attrelid
            JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
        WHERE n.nspname = ANY($1) AND NOT a.attisdropped
    UNION ALL
    SELECT format('the function %I.%I', n.nspname, p.proname), p.proowner,
            coalesce(p.proacl, acldefault('f', p.proowner))
        FROM pg_catalog.pg_proc p JOIN pg_catalog.pg_namespace n ON n.oid = p.pronamespace
        WHERE n.nspname = ANY($1)
    UNION ALL
    SELECT 'the database', datdba, datacl FROM pg_catalog.pg_database
        WHERE datname = current_database()
)
SELECT DISTINCT p.name FROM places p JOIN pg_catalog.pg_roles r ON r.rolname = $2
WHERE p.owner = r.oid OR EXISTS (SELECT FROM aclexplode(p.acl) a
    WHERE a.grantee = 0 OR a.grantee = r.oid AND a.grantor <>
        (SELECT c.oid FROM pg_catalog.pg_roles c WHERE c.rolname = current_user))
ORDER BY p.name";

/// That `role` can do nothing on warden's objects that the grants of [`set_grants`] do not say.
async fn check_rights(conn: &mut PgConnection, schemas: &[&str], role: &RoleName) -> Result<()> {
    let beyond: Vec<String> = sqlx::query_scalar(BEYOND_GRANTS)
        .bind(schemas)
        .bind(&role.0)
        .fetch_all(&mut *conn)
        .await?;
    ensure!(
        beyond.is_empty(),
        "the role {role} could still do more than the service may on: \
         {}. It owns that, or another role than the one that runs this granted it, to the role \
         or to PUBLIC. Take that back as who granted it, then run this again",
        beyond.join(", ")
    );
    check_audit_log(conn, schemas[0], role).await
}

/// The audit log, and what an earlier `audit accept` kept of it, where `role` has a right to
/// change or remove entries, or to add a trigger.
const AUDIT_LOG_CHANGEABLE: &str = "SELECT format('%I.%I', n.nspname, c.relname)
FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
    JOIN pg_catalog.pg_roles r ON r.rolname = $2
WHERE n.nspname = $1 AND c.relkind = 'r'
    AND (c.relname = 'audit_entries' OR c.relname LIKE 'audit\\_entries\\_archive\\_%')
    AND (has_table_privilege(r.oid, c.oid, 'UPDATE, DELETE, TRUNCATE, TRIGGER')
        OR has_any_column_privilege(r.oid, c.oid, 'UPDATE'))
ORDER BY 1";

/// Ask the server what `role` can do on the audit log, whatever gave it the right.
async fn check_audit_log(conn: &mut PgConnection, schema: &str, role: &RoleName) -> Result<()> {
    let changeable: Vec<String> = sqlx::query_scalar(AUDIT_LOG_CHANGEABLE)
        .bind(schema)
        .bind(&role.0)
        .fetch_all(conn)
        .await?;
    ensure!(
        changeable.is_empty(),
        "the role {role} could still change or remove what is in the audit log: {}. \
         Take that right back as who gave it, then run this again",
        changeable.join(", ")
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::GRANTS;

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

    #[test]
    fn the_grants_are_those_of_the_document() {
        let document = include_str!("../../../../../docs/postgres.md");
        let from = document
            .find("GRANT USAGE ON SCHEMA warden TO run_warden;")
            .unwrap();
        let (documented, _) = document[from..].split_once("```").unwrap();
        let (hosted, _) = GRANTS.split_once("-- standalone\n").unwrap();
        assert_eq!(hosted, documented);
    }
}
