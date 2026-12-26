use std::path::PathBuf;

use sqlx::PgPool;
use sqlx::postgres::PgPoolOptions;
use warden_broker_proto::Id;
use warden_broker_proto::doctor::{Check, Status};

use super::{AuditTable, checks, probe, read};
use crate::audit::{AuditEvent, AuditLog};
use crate::store;
use crate::testkit::service_role;

impl AuditTable {
    /// What a role with the documented grants finds.
    pub(in crate::doctor) fn documented() -> Self {
        Self {
            schema: "warden".to_owned(),
            schema_owner: "op_warden".to_owned(),
            login: "run_warden".to_owned(),
            role: "run_warden".to_owned(),
            powers: Vec::new(),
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

    /// The two checks, made by a session of the service role.
    async fn judge(&self) -> [Check; 2] {
        let schema = self.schema.clone();
        let pool = PgPoolOptions::new()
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
            .unwrap();
        let table = read(&pool).await.unwrap();
        pool.close().await;
        checks(Ok(Some(table)))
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
    ];
    let installation = Installation::new().await;
    let mut wrong = Vec::new();
    for (case, (setup, reason)) in cases.into_iter().enumerate() {
        installation.run(case, "CREATE ROLE {g}").await;
        installation.run(case, setup).await;
        let [access, _] = installation.judge().await;
        let reason = reason.replace("{g}", &installation.group(case));
        if access.status != Status::Fail || !access.detail.contains(&reason) {
            wrong.push(format!("{setup}: {access:?}"));
            continue;
        }
        installation.run(case, repair(&access)).await;
        let [repaired, _] = installation.judge().await;
        if repaired.status != Status::Pass {
            wrong.push(format!("{setup}, repaired: {repaired:?}"));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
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
        installation.run(0, repair(&access)).await;
        let [repaired, _] = installation.judge().await;
        if repaired.status != Status::Pass {
            wrong.push(format!("{revoke}, repaired: {repaired:?}"));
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
