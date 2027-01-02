//! What the service's role may do in the database: its rights taken, the documented ones given,
//! and the look at what it can do in the end.

use anyhow::{Context as _, Result, ensure};
use sqlx::PgConnection;

use super::super::next_run::InDoubt;
use super::super::{RoleName, check_same_administrator, search_no_schema_of_users};
use super::{others, schemas};
use crate::standalone::administrator::Administrator;
use crate::store::Deployment;

/// The grants of the service's role. They name the schema `warden` and the role `run_warden`,
/// as `docs/postgres.md` does.
const GRANTS: &str = include_str!("../../../../postgres/standalone/grants.sql");

/// That `role` may log in and is nothing more.
pub(in crate::store::standalone) async fn check_role(
    conn: &mut PgConnection,
    role: &RoleName,
) -> Result<()> {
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
        anyhow::bail!(
            "the role {role} does not exist. As a superuser, run `CREATE ROLE \"{role}\" LOGIN;`, \
             and map the service's user to it"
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
    anyhow::bail!(InDoubt(format!(
        "the role {role} cannot be the service's: {fault}. Name a role that may log in and is \
         nothing more"
    )))
}

/// What gives the role `$2` a right to pass on where others still have one from it, in the
/// schemas `$1`, in `public` and on the database. What it gave goes with such a right, and only
/// with it: if it lost its own before, what it gave stays, and nobody else can take that back.
const GAVE: &str = "WITH places(columns, what, acl) AS (
    SELECT '', format('SCHEMA %I', nspname), nspacl FROM pg_catalog.pg_namespace
        WHERE nspname = ANY($1) OR nspname = 'public'
    UNION ALL
    SELECT '', format('%s %I.%I', CASE c.relkind WHEN 'S' THEN 'SEQUENCE' ELSE 'TABLE' END,
            n.nspname, c.relname), c.relacl
        FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
        WHERE n.nspname = ANY($1)
    UNION ALL
    SELECT format(' (%I)', a.attname), format('TABLE %I.%I', n.nspname, c.relname), a.attacl
        FROM pg_catalog.pg_attribute a JOIN pg_catalog.pg_class c ON c.oid = a.attrelid
            JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
        WHERE n.nspname = ANY($1) AND NOT a.attisdropped AND a.attacl IS NOT NULL
    UNION ALL
    SELECT '', format('ROUTINE %s', p.oid::regprocedure), p.proacl
        FROM pg_catalog.pg_proc p JOIN pg_catalog.pg_namespace n ON n.oid = p.pronamespace
        WHERE n.nspname = ANY($1)
    UNION ALL
    SELECT '', format('DATABASE %I', datname), datacl FROM pg_catalog.pg_database
        WHERE datname = current_database()
)
SELECT format('GRANT ALL%s ON %s TO %I WITH GRANT OPTION', p.columns, p.what, r.rolname)
FROM places p JOIN pg_catalog.pg_roles r ON r.rolname = $2
WHERE EXISTS (SELECT FROM aclexplode(p.acl) a WHERE a.grantor = r.oid)";

/// Takes every right of `role` and of PUBLIC on warden's three `schemas`, on the database and on
/// the schema `public`, and what `role` granted to others with them.
pub(super) async fn take_rights(
    conn: &mut PgConnection,
    schemas: &[&str; 3],
    role: &RoleName,
) -> Result<()> {
    let gave: Vec<String> = sqlx::query_scalar(GAVE)
        .bind(&schemas[..])
        .bind(&role.0)
        .fetch_all(&mut *conn)
        .await?;
    for grant in gave {
        sqlx::raw_sql(sqlx::AssertSqlSafe(grant))
            .execute(&mut *conn)
            .await?;
    }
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

/// Takes the rights of `role` and of PUBLIC, then grants `role` the documented ones.
pub(in crate::store::standalone) async fn set_grants(
    conn: &mut PgConnection,
    deployment: &Deployment,
    role: &RoleName,
) -> Result<()> {
    // Making a state schema leaves it on the search path, and nothing that checks the rights
    // may be looked up there.
    search_no_schema_of_users(&mut *conn).await?;
    let schema = deployment.schema();
    take_rights(&mut *conn, &schemas(schema), role).await?;
    let role = quoted(role);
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
    .execute(conn)
    .await?;
    Ok(())
}

/// The look at what `role` is and can do, and at whether `administrator` is still the stored one,
/// that decides whether the command succeeded, once nothing that it does not see can change that.
pub(in crate::store::standalone) async fn check_settled(
    conn: &mut PgConnection,
    deployment: &Deployment,
    role: &RoleName,
    administrator: &Administrator,
) -> Result<()> {
    others::wait_until_nothing_older_can_commit(&mut *conn).await?;
    // After the wait: to take a right does not wait for a row that was changed with it.
    check_same_administrator(&mut *conn, administrator).await?;
    check_role(&mut *conn, role).await?;
    check_rights(conn, deployment, role).await
}

/// Every object of warden's, the database and the schema `public` where `role` can still do
/// more than it was just granted: PUBLIC has a right on it, another role than the one that
/// runs this granted `role` one, or `role` owns it. The `REVOKE` of who runs this leaves what
/// another role granted, the object's owner too, and only warns. And those where another role
/// could give `role` a right later.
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
        WHERE n.nspname = ANY($1) AND NOT a.attisdropped AND a.attacl IS NOT NULL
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
        LEFT JOIN pg_catalog.pg_roles g ON g.oid = a.grantee
    WHERE a.grantee = 0 OR a.grantee = r.oid AND a.grantor <>
        (SELECT c.oid FROM pg_catalog.pg_roles c WHERE c.rolname = current_user)
        OR a.is_grantable AND a.grantee <> p.owner
            AND (g.oid IS NULL OR g.rolname <> current_user AND NOT g.rolsuper))
ORDER BY p.name";

/// That `role` can do nothing on warden's objects that the grants of [`set_grants`] do not say.
pub(super) async fn check_rights(
    conn: &mut PgConnection,
    deployment: &Deployment,
    role: &RoleName,
) -> Result<()> {
    let schema = deployment.schema();
    let beyond: Vec<String> = sqlx::query_scalar(BEYOND_GRANTS)
        .bind(&schemas(schema)[..])
        .bind(&role.0)
        .fetch_all(&mut *conn)
        .await?;
    ensure!(
        beyond.is_empty(),
        InDoubt(format!(
            "the role {role} could still do more than the service may, or be given more by \
             another role, on: {}. It owns that, or another role than the one that runs this \
             granted it, to the role or to PUBLIC, or holds a right there that it may pass on. \
             Take that back as who granted it",
            beyond.join(", ")
        ))
    );
    check_what_is_kept(conn, schema, role).await
}

/// The tables of the schema `$1` that `$tables` picks, where the role `$2` has a right to change
/// or remove rows, or to add a trigger. And every relation, in any schema, through which a write
/// reaches them with the rights of another, where the role may write: a view or a rule that names
/// them, at any depth, a parent table, and a table that a foreign key of theirs follows when a row
/// there is changed or removed. `$adds` says where a right to add rows counts too.
macro_rules! changeable {
    (tables: $tables:literal, adds: $adds:literal) => {
        concat!(
            "WITH RECURSIVE leads(door, place) AS (
    SELECT w.ev_class, d.refobjid
        FROM pg_catalog.pg_depend d JOIN pg_catalog.pg_rewrite w ON w.oid = d.objid
        WHERE d.classid = 'pg_catalog.pg_rewrite'::regclass
            AND d.refclassid = 'pg_catalog.pg_class'::regclass
    UNION ALL
    SELECT inhparent, inhrelid FROM pg_catalog.pg_inherits
    UNION ALL
    SELECT confrelid, conrelid FROM pg_catalog.pg_constraint
        WHERE contype = 'f' AND (confdeltype IN ('c', 'n', 'd') OR confupdtype IN ('c', 'n', 'd'))
), kept(oid) AS (
    SELECT c.oid
        FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
        WHERE n.nspname = $1 AND c.relkind = 'r'
            AND (",
            $tables,
            ")
), doors(oid) AS (
    SELECT oid FROM kept
    UNION
    SELECT l.door FROM doors d JOIN leads l ON l.place = d.oid
)
SELECT format('%I.%I', n.nspname, c.relname)
FROM doors d JOIN pg_catalog.pg_class c ON c.oid = d.oid
    JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
    JOIN pg_catalog.pg_roles r ON r.rolname = $2
WHERE has_table_privilege(r.oid, c.oid, 'UPDATE, DELETE, TRUNCATE, TRIGGER')
    OR has_any_column_privilege(r.oid, c.oid, 'UPDATE')
    OR ",
            $adds,
            " AND has_any_column_privilege(r.oid, c.oid, 'INSERT')
ORDER BY 1"
        )
    };
}

/// The audit log, and what an earlier `audit accept` kept of it. The role adds entries.
const AUDIT_LOG_CHANGEABLE: &str = changeable!(
    tables: "c.relname = 'audit_entries' OR c.relname LIKE 'audit\\_entries\\_archive\\_%'",
    adds: "c.oid NOT IN (SELECT oid FROM kept)"
);

/// The table that stores the administrator. The role adds nothing there.
const CHOICE_CHANGEABLE: &str = changeable!(tables: "c.relname = 'layout'", adds: "true");

/// Ask the server what `role` can do on the audit log in `schema` and on the stored choice of the
/// administrator, whatever gave it the right.
pub(super) async fn check_what_is_kept(
    conn: &mut PgConnection,
    schema: &str,
    role: &RoleName,
) -> Result<()> {
    let changeable = writable(&mut *conn, AUDIT_LOG_CHANGEABLE, schema, role).await?;
    ensure!(
        changeable.is_empty(),
        InDoubt(format!(
            "the role {role} could still change or remove what is in the audit log, with a right \
             to write to {}. Take that right back as who gave it, or drop the view or table if \
             warden did not make it, without CASCADE. What warden did not make in its own schemas \
             has to go, as `prepare-database` grants rights on all that is there",
            changeable.join(", ")
        ))
    );
    let changeable = writable(conn, CHOICE_CHANGEABLE, "warden_standalone", role).await?;
    ensure!(
        changeable.is_empty(),
        InDoubt(format!(
            "the role {role} could still change who may start over, which the table \
             warden_standalone.layout stores, with a right to write to {}. Take that right back \
             as who gave it, or drop the view or table if warden did not make it, without \
             CASCADE. What warden did not make in its own schemas has to go, as \
             `prepare-database` grants rights on all that is there",
            changeable.join(", ")
        ))
    );
    Ok(())
}

/// What `query`, one of [`changeable`], finds for `role` and the tables in `schema`.
async fn writable(
    conn: &mut PgConnection,
    query: &'static str,
    schema: &str,
    role: &RoleName,
) -> Result<Vec<String>, sqlx::Error> {
    sqlx::query_scalar(query)
        .bind(schema)
        .bind(&role.0)
        .fetch_all(conn)
        .await
}

#[cfg(test)]
mod tests {
    use super::GRANTS;

    #[test]
    fn the_grants_are_those_of_the_document() {
        let document = include_str!("../../../../../../docs/postgres.md");
        let from = document
            .find("GRANT USAGE ON SCHEMA warden TO run_warden;")
            .unwrap();
        let (documented, _) = document[from..].split_once("```").unwrap();
        let (hosted, _) = GRANTS.split_once("-- standalone\n").unwrap();
        assert_eq!(hosted, documented);
    }
}
