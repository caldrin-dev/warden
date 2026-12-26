use std::path::PathBuf;

use sqlx::PgPool;
use sqlx::postgres::PgPoolOptions;
use warden_broker_proto::Id;
use warden_broker_proto::doctor::{Check, Status};

use super::{AuditTable, checks, probe, read};
use crate::audit::{AuditEvent, AuditLog};
use crate::store;
use crate::testkit::{grant_documented, service_role};

impl AuditTable {
    /// What a role with the documented grants finds.
    pub(in crate::doctor) fn documented() -> Self {
        Self {
            database: "db_warden".to_owned(),
            schema: "warden".to_owned(),
            schema_owner: "op_warden".to_owned(),
            login: "run_warden".to_owned(),
            role: "run_warden".to_owned(),
            powers: Vec::new(),
            memberships: Vec::new(),
            missing: Vec::new(),
            size: "24 kB".to_owned(),
            entries: Some(3),
        }
    }
}

/// A database with the documented service role.
struct Installation {
    dir: tempfile::TempDir,
    admin: PgPool,
    schema: String,
    role: String,
}

impl Installation {
    async fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let admin = store::open(&dir.path().join("warden.db")).await.unwrap();
        let role = service_role(&admin).await;
        let schema = sqlx::query_scalar("SELECT current_schema()::text")
            .fetch_one(&admin)
            .await
            .unwrap();
        Self {
            dir,
            admin,
            schema,
            role,
        }
    }

    fn db(&self) -> PathBuf {
        self.dir.path().join("warden.db")
    }

    /// Run `sql` as an administrator: `{t}` is the table, `{s}` its schema, `{r}` the service
    /// role and `{g}` a new role named after `case`.
    async fn run(&self, case: usize, sql: &str) {
        let group = self.group(case);
        let sql = sql
            .replace("{t}", &format!("{}.audit_entries", self.schema))
            .replace("{s}", &self.schema)
            .replace("{r}", &self.role)
            .replace("{g}", &group);
        sqlx::raw_sql(sqlx::AssertSqlSafe(sql.clone()))
            .execute(&self.admin)
            .await
            .unwrap_or_else(|e| panic!("{sql}: {e}"));
    }

    fn group(&self, case: usize) -> String {
        format!("group_{case}_{}", self.role)
    }

    /// The same with every right of the service role held by the group `{g}` of case 0, which
    /// it is a member of.
    async fn through_a_group() -> Self {
        let installation = Self::new().await;
        installation
            .run(
                0,
                "ALTER ROLE {r} RENAME TO {g}; CREATE ROLE {r} LOGIN; GRANT {g} TO {r}",
            )
            .await;
        let [access, _] = installation.judge().await;
        assert_eq!(access.status, Status::Pass, "{access:?}");
        installation
    }

    /// The two checks, made by a session of the service role.
    async fn judge(&self) -> [Check; 2] {
        let pool = self.connect().await;
        let table = read(&pool).await.unwrap();
        pool.close().await;
        checks(Ok(Some(table)))
    }

    /// Run the statements that `failed` names, then judge again, and add an entry to the log as
    /// the server does. What is still wrong, if anything.
    async fn repair(&self, case: usize, failed: &Check) -> Option<String> {
        self.run(case, repair(failed)).await;
        let [access, _] = self.judge().await;
        if access.status != Status::Pass {
            return Some(format!("{failed:?}, repaired: {access:?}"));
        }
        let pool = self.connect().await;
        let entry = AuditEvent::Denied { id: Id::random() };
        let added = match AuditLog::open(&pool).await {
            Ok(audit) => audit.append(entry).await.map_err(|e| format!("{e:?}")),
            Err(e) => Err(format!("{e:?}")),
        };
        pool.close().await;
        added
            .err()
            .map(|e| format!("{failed:?}, repaired, but no entry can be added: {e}"))
    }

    /// Connect as the server does, as the service role.
    async fn connect(&self) -> PgPool {
        let schema = self.schema.clone();
        PgPoolOptions::new()
            .max_connections(1)
            .after_connect(move |conn, _| {
                let path = format!("{schema},pg_catalog,pg_temp");
                Box::pin(async move {
                    sqlx::query("SELECT set_config('search_path', $1, false)")
                        .bind(path)
                        .execute(conn)
                        .await?;
                    Ok(())
                })
            })
            .connect_with(
                store::connection_options()
                    .await
                    .unwrap()
                    .username(&self.role),
            )
            .await
            .unwrap()
    }
}

/// The statements that a check tells an administrator to run.
fn repair(check: &Check) -> &str {
    let action = check.action.as_deref().unwrap();
    action.split('`').nth(1).unwrap()
}

#[tokio::test]
async fn the_documented_role_passes_and_the_log_is_measured() {
    let installation = Installation::new().await;
    let audit = AuditLog::open(&installation.admin).await.unwrap();
    for _ in 0..3 {
        let entry = AuditEvent::Denied { id: Id::random() };
        audit.append(entry).await.unwrap();
    }
    let [access, size] = installation.judge().await;
    assert_eq!(access.status, Status::Pass, "{access:?}");
    assert_eq!(size.status, Status::Pass, "{size:?}");
    assert!(size.detail.contains("number 3."), "{size:?}");
    assert!(size.detail.contains(" kB in the database"), "{size:?}");
}

/// Each way to change or delete an entry fails, and the statement that doctor names is enough
/// to pass again.
#[tokio::test]
async fn each_way_to_change_the_log_fails_and_its_repair_works() {
    let cases = [
        ("GRANT UPDATE ON {t} TO {r}", "it has UPDATE"),
        ("GRANT DELETE ON {t} TO {r}", "it has DELETE"),
        ("GRANT TRUNCATE ON {t} TO {r}", "it has TRUNCATE"),
        ("GRANT TRIGGER ON {t} TO {r}", "it has TRIGGER"),
        ("GRANT ALL ON {t} TO {r}", "it has DELETE"),
        ("GRANT UPDATE (line) ON {t} TO {r}", "it has UPDATE"),
        ("GRANT DELETE ON {t} TO PUBLIC", "PUBLIC has DELETE"),
        ("GRANT UPDATE (hash) ON {t} TO PUBLIC", "PUBLIC has UPDATE"),
        ("ALTER TABLE {t} OWNER TO {r}", "it owns the table"),
        // Inherited.
        (
            "GRANT UPDATE ON {t} TO {g}; GRANT {g} TO {r} WITH INHERIT TRUE, SET FALSE",
            "through its membership in {g} it has UPDATE",
        ),
        // Only after SET ROLE.
        (
            "GRANT DELETE ON {t} TO {g}; GRANT {g} TO {r} WITH INHERIT FALSE, SET TRUE",
            "through its membership in {g} it has DELETE",
        ),
        // Only after granting itself the role.
        (
            "GRANT DELETE ON {t} TO {g}; \
             GRANT {g} TO {r} WITH INHERIT FALSE, SET FALSE, ADMIN TRUE",
            "through its membership in {g} it has DELETE",
        ),
        // Through a second role.
        (
            "CREATE ROLE {g}_far; GRANT TRUNCATE ON {t} TO {g}_far; GRANT {g}_far TO {g}; \
             GRANT {g} TO {r}",
            "through its membership in {g} it has TRUNCATE",
        ),
        (
            "GRANT pg_write_all_data TO {r}",
            "through its membership in pg_write_all_data it has UPDATE",
        ),
        (
            "ALTER TABLE {t} OWNER TO {g}; GRANT {g} TO {r}",
            "through its membership in {g} it owns the table",
        ),
        (
            "ALTER SCHEMA {s} OWNER TO {g}; GRANT {g} TO {r}",
            "through its membership in {g} it owns the schema",
        ),
        (
            "ALTER ROLE {g} SUPERUSER; GRANT {g} TO {r} WITH INHERIT FALSE, SET TRUE",
            "through its membership in {g} it is a superuser",
        ),
        // What the role creates in the schema can replace a function that the owner calls.
        (
            "GRANT CREATE ON SCHEMA {s} TO {r}",
            "it has CREATE on the schema",
        ),
        (
            "GRANT ALL ON SCHEMA {s} TO PUBLIC",
            "PUBLIC has CREATE on the schema",
        ),
        (
            "GRANT CREATE ON SCHEMA {s} TO {g}; GRANT {g} TO {r}",
            "through its membership in {g} it has CREATE on the schema",
        ),
        (
            "GRANT TRIGGER ON {s}.audit_head TO {r}",
            "it has TRIGGER on audit_head",
        ),
        (
            "GRANT TRIGGER ON {s}.unwritten_audit TO PUBLIC",
            "PUBLIC has TRIGGER on unwritten_audit",
        ),
        (
            "GRANT TRIGGER ON {s}.audit_head TO {g}; GRANT {g} TO {r}",
            "through its membership in {g} it has TRIGGER on audit_head",
        ),
        // The owner of a table can create a trigger on it.
        (
            "ALTER TABLE {s}.audit_head OWNER TO {r}",
            "it owns audit_head",
        ),
    ];
    repair_each(&cases).await;
}

/// `PostgreSQL` keeps who granted a right, and a `REVOKE` takes back only one role's grants.
#[tokio::test]
async fn what_another_role_granted_is_taken_back_too() {
    repair_each(&[
        (
            "ALTER TABLE {t} OWNER TO {g}; CREATE ROLE {g}_admin; \
             GRANT {g} TO {g}_admin WITH ADMIN TRUE; GRANT {g} TO {r} GRANTED BY {g}_admin",
            "through its membership in {g} it owns the table",
        ),
        // Granted by the role to itself, and to another role.
        (
            "ALTER TABLE {t} OWNER TO {g}; CREATE ROLE {g}_other; \
             GRANT {g} TO {r} WITH INHERIT FALSE, SET FALSE, ADMIN TRUE; \
             GRANT {g} TO {r} WITH SET TRUE GRANTED BY {r}; \
             GRANT {g} TO {g}_other GRANTED BY {r}",
            "through its membership in {g} it owns the table",
        ),
        (
            "GRANT USAGE ON SCHEMA {s} TO {g}; GRANT UPDATE ON {t} TO {g} WITH GRANT OPTION; \
             SET ROLE {g}; GRANT UPDATE ON {t} TO {r}; RESET ROLE",
            "it has UPDATE",
        ),
        (
            "GRANT USAGE ON SCHEMA {s} TO {g}; \
             GRANT UPDATE (line) ON {t} TO {g} WITH GRANT OPTION; \
             SET ROLE {g}; GRANT UPDATE (line) ON {t} TO {r}; RESET ROLE",
            "it has UPDATE",
        ),
        // The role passed its right on, also to a role that gives it back.
        (
            "GRANT DELETE ON {t} TO {r} WITH GRANT OPTION; \
             SET ROLE {r}; GRANT DELETE ON {t} TO {g}; RESET ROLE; GRANT {g} TO {r}",
            "it has DELETE",
        ),
        (
            "GRANT CREATE ON SCHEMA {s} TO {r} WITH GRANT OPTION; \
             SET ROLE {r}; GRANT CREATE ON SCHEMA {s} TO {g}; RESET ROLE",
            "it has CREATE on the schema",
        ),
    ])
    .await;
}

/// Make each setup in turn, with a new role `{g}`. It must fail for the reason named, and pass
/// again after its repair.
async fn repair_each(cases: &[(&str, &str)]) {
    let installation = Installation::new().await;
    let mut wrong = Vec::new();
    for (case, (setup, reason)) in cases.iter().enumerate() {
        installation.run(case, "CREATE ROLE {g}").await;
        installation.run(case, setup).await;
        let [access, _] = installation.judge().await;
        let reason = reason.replace("{g}", &installation.group(case));
        if access.status != Status::Fail || !access.detail.contains(&reason) {
            wrong.push(format!("{setup}: {access:?}"));
            continue;
        }
        if let Some(problem) = installation.repair(case, &access).await {
            wrong.push(format!("{setup}: {problem}"));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// The group keeps the rights that the server needs: only what is too much is taken away.
#[tokio::test]
async fn a_role_with_all_its_rights_through_a_group_works_after_the_repair() {
    let installation = Installation::through_a_group().await;
    for setup in [
        "GRANT UPDATE, TRIGGER ON {t} TO {g}",
        "GRANT ALL ON SCHEMA {s} TO {g}",
        "GRANT TRIGGER ON {s}.unwritten_audit TO {g}",
        // Granted to a group of that group.
        "CREATE ROLE {g}_far; GRANT {g}_far TO {g}; GRANT DELETE ON {t} TO {g}_far",
    ] {
        installation.run(0, setup).await;
        let [access, _] = installation.judge().await;
        assert_eq!(access.status, Status::Fail, "{setup}: {access:?}");
        let action = access.action.as_deref().unwrap();
        assert!(!action.contains("is lost"), "{setup}: {action}");
        assert_eq!(installation.repair(0, &access).await, None, "{setup}");
    }
}

/// Only the end of the membership helps here, and it takes every right along.
#[tokio::test]
async fn the_end_of_a_membership_says_that_its_rights_are_lost() {
    for setup in [
        "ALTER ROLE {g} SUPERUSER",
        "GRANT pg_write_all_data TO {g}",
        "ALTER TABLE {t} OWNER TO {g}",
    ] {
        let installation = Installation::through_a_group().await;
        installation.run(0, setup).await;
        let [access, _] = installation.judge().await;
        assert_eq!(access.status, Status::Fail, "{setup}: {access:?}");
        let action = access.action.as_deref().unwrap();
        let warning = format!(
            "First give {} itself the grants under \"Isolation and provisioning\"",
            installation.role
        );
        assert!(action.starts_with(&warning), "{setup}: {action}");
        assert!(action.contains("is lost"), "{setup}: {action}");
        grant_documented(&installation.admin, &installation.role).await;
        assert_eq!(installation.repair(0, &access).await, None, "{setup}");
    }
}

#[tokio::test]
async fn each_missing_grant_fails_and_its_repair_works() {
    let installation = Installation::new().await;
    let mut wrong = Vec::new();
    for (table, privilege) in [
        ("audit_entries", "SELECT"),
        ("audit_entries", "INSERT"),
        ("audit_head", "SELECT"),
        ("audit_head", "UPDATE"),
        ("unwritten_audit", "INSERT"),
        ("unwritten_audit", "DELETE"),
    ] {
        let revoke = format!("REVOKE {privilege} ON {{s}}.{table} FROM {{r}}");
        installation.run(0, &revoke).await;
        let [access, size] = installation.judge().await;
        let reason = format!("lacks {privilege} on {table}.");
        if access.status != Status::Fail || !access.detail.contains(&reason) {
            wrong.push(format!("{revoke}: {access:?}"));
            continue;
        }
        // The size needs no grant, the count does.
        let may_count = (table, privilege) != ("audit_entries", "SELECT");
        assert_eq!(size.status == Status::Pass, may_count, "{size:?}");
        if let Some(problem) = installation.repair(0, &access).await {
            wrong.push(format!("{revoke}: {problem}"));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// A membership that gives nothing, or nothing against the log, is no failure.
#[tokio::test]
async fn a_harmless_membership_passes() {
    let installation = Installation::new().await;
    for (case, setup) in [
        "GRANT UPDATE ON {t} TO {g}; GRANT {g} TO {r} WITH INHERIT FALSE, SET FALSE",
        // Being a superuser is not inherited.
        "ALTER ROLE {g} SUPERUSER; GRANT {g} TO {r} WITH INHERIT TRUE, SET FALSE",
        // {r} has the rights of {g}, but cannot act as it to go on to the other role.
        "CREATE ROLE {g}_far; GRANT DELETE ON {t} TO {g}_far; \
         GRANT {g}_far TO {g} WITH INHERIT FALSE, SET TRUE; \
         GRANT {g} TO {r} WITH INHERIT TRUE, SET FALSE",
        "GRANT SELECT, INSERT ON {t} TO {g}; GRANT {g} TO {r}",
        // Only a superuser can make a role a member of a superuser.
        "ALTER ROLE {g} SUPERUSER; GRANT {g} TO {r} WITH INHERIT FALSE, SET FALSE, ADMIN TRUE",
    ]
    .into_iter()
    .enumerate()
    {
        installation.run(case, "CREATE ROLE {g}").await;
        installation.run(case, setup).await;
        let [access, _] = installation.judge().await;
        assert_eq!(access.status, Status::Pass, "{setup}: {access:?}");
    }
}

/// No grant restricts an administrator, so the way out is another role and no `REVOKE`.
#[tokio::test]
async fn an_administrator_is_told_to_use_another_role() {
    for (setup, reason) in [
        ("ALTER ROLE {r} SUPERUSER", "it is a superuser"),
        ("ALTER SCHEMA {s} OWNER TO {r}", "it owns the schema"),
    ] {
        let installation = Installation::new().await;
        installation.run(0, setup).await;
        let [access, _] = installation.judge().await;
        assert_eq!(access.status, Status::Fail, "{access:?}");
        assert!(access.detail.contains(reason), "{access:?}");
        let action = access.action.unwrap();
        assert!(action.contains("CREATE ROLE run_warden LOGIN;"), "{action}");
        assert!(action.contains("docs/postgres.md"), "{action}");
        assert!(!action.contains("REVOKE"), "{action}");
    }
}

/// The role that an administrator is told to make can log in where `PUBLIC` cannot connect, as
/// docs/postgres.md asks.
#[tokio::test]
async fn the_role_that_an_administrator_makes_can_connect() {
    let installation = Installation::new().await;
    installation.run(0, "ALTER ROLE {r} SUPERUSER").await;
    let [access, _] = installation.judge().await;
    let action = access.action.unwrap();
    // Not on the database that the tests share.
    let (role, database) = (installation.group(1), installation.group(2));
    for sql in [
        format!("CREATE DATABASE {database}"),
        format!("REVOKE ALL ON DATABASE {database} FROM PUBLIC"),
    ] {
        sqlx::query(sqlx::AssertSqlSafe(sql))
            .execute(&installation.admin)
            .await
            .unwrap();
    }
    let statements: Vec<&str> = action.split('`').skip(1).step_by(2).collect();
    let statements = statements
        .join(" ")
        .replace("run_warden", &role)
        .replace("DATABASE postgres ", &format!("DATABASE {database} "));
    installation.run(0, &statements).await;
    let options = store::connection_options().await.unwrap();
    let pool = PgPoolOptions::new()
        .max_connections(1)
        .connect_with(options.username(&role).database(&database))
        .await
        .unwrap_or_else(|e| panic!("{action}: {e}"));
    pool.close().await;
}

/// A login that acts as another role can still return to itself.
#[tokio::test]
async fn a_login_that_acts_as_another_role_is_judged_as_both() {
    let installation = Installation::new().await;
    installation
        .run(
            0,
            "CREATE ROLE {g}; GRANT USAGE ON SCHEMA {s} TO {g}; GRANT {g} TO {r}; \
             ALTER ROLE {r} SET role = {g}; GRANT UPDATE ON {t} TO {r}",
        )
        .await;
    let [access, _] = installation.judge().await;
    assert_eq!(access.status, Status::Fail, "{access:?}");
    assert!(access.detail.contains("it has UPDATE"), "{access:?}");
    let lacks = format!(
        "{} lacks SELECT, INSERT on audit_entries.",
        installation.group(0)
    );
    assert!(access.detail.contains(&lacks), "{access:?}");
}

#[tokio::test]
async fn what_cannot_be_judged_does_not_pass() {
    let dir = tempfile::tempdir().unwrap();
    let none = store::fixture::deployment(dir.path().join("none"));
    for check in checks(probe(&none).await) {
        assert_eq!(check.status, Status::CouldNotCheck, "{check:?}");
    }
    let installation = Installation::new().await;
    let db = store::fixture::deployment(installation.db());
    let [access, _] = checks(probe(&db).await);
    assert!(access.detail.contains("it is a superuser"), "{access:?}");
    installation.run(0, "DROP TABLE {t}").await;
    for check in checks(probe(&db).await) {
        assert_eq!(check.status, Status::CouldNotCheck, "{check:?}");
        assert!(check.detail.contains("0008"), "{check:?}");
    }
}
