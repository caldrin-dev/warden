//! `standalone prepare-database`, on a new database.

use sqlx::{ConnectOptions as _, Connection as _, PgConnection};
use warden_broker::audit::{AuditEvent, AuditLog};
use warden_broker::store::standalone::{Found, RoleName, look, prepare};
use warden_broker::store::{self, Deployment, fixture};

use super::update::prepared;
use super::{ROOT, prepare_args, run_prepare, snapshot, socket_directory};
use crate::common::own_database::{OwnDatabase, run_server};

/// The deployment that the service role finds in `database`.
async fn found(database: &OwnDatabase, role: &RoleName) -> Deployment {
    fixture::connect_with(database.options(Some(&role.to_string())));
    match look().await.unwrap() {
        Found::Current(deployment) => deployment,
        other => panic!("found {other:?}"),
    }
}

/// That the database refuses `sql` to who is connected, for lack of a right.
async fn denied(conn: &mut PgConnection, sql: String) {
    let error = sqlx::raw_sql(sqlx::AssertSqlSafe(sql.clone()))
        .execute(conn)
        .await
        .expect_err(&sql);
    let code = error
        .as_database_error()
        .and_then(sqlx::error::DatabaseError::code);
    assert_eq!(code.as_deref(), Some("42501"), "{sql}: {error}");
}

async fn log_in(database: &OwnDatabase, role: &RoleName) -> PgConnection {
    database
        .options(Some(&role.to_string()))
        .connect()
        .await
        .unwrap()
}

#[tokio::test]
async fn an_empty_database_is_prepared_and_a_second_run_changes_nothing() {
    let database = OwnDatabase::new().await;
    fixture::connect_with(database.options(None));
    assert_eq!(look().await.unwrap(), Found::NotPrepared);
    let role = database.service_role().await;

    let (code, said) = run_prepare(&database, &role.to_string());
    assert_eq!(code, Some(0), "{said}");
    assert!(said.starts_with("made"), "{said}");
    let deployment = found(&database, &role).await;
    assert!(said.contains(deployment.id().as_str()), "{said}");
    let before = snapshot(&database.pool).await;

    let (code, said) = run_prepare(&database, &role.to_string());
    assert_eq!(code, Some(0), "{said}");
    assert!(said.starts_with("up to date"), "{said}");
    assert_eq!(found(&database, &role).await, deployment);
    assert_eq!(snapshot(&database.pool).await, before);
}

#[tokio::test]
async fn the_service_role_can_do_its_work_and_no_more() {
    let database = OwnDatabase::new().await;
    let role = database.service_role().await;
    let (code, said) = run_prepare(&database, &role.to_string());
    assert_eq!(code, Some(0), "{said}");
    let deployment = found(&database, &role).await;

    let pool = store::open_existing(&deployment).await.unwrap();
    let log = AuditLog::open(&pool).await.unwrap();
    log.append(AuditEvent::AgentAdded {
        agent: "alpha".parse().unwrap(),
    })
    .await
    .unwrap();
    pool.close().await;

    let state = deployment.schema();
    let mut conn = log_in(&database, &role).await;
    for sql in [
        format!("DELETE FROM {state}.audit_entries"),
        format!("UPDATE {state}.audit_entries SET seq = seq"),
        format!("DELETE FROM {state}.approver_devices"),
        format!("UPDATE {state}.broker_identity SET audience = audience"),
        format!("UPDATE {state}.request_limits SET max_new = max_new"),
        format!("CREATE TABLE {state}.mine (x INTEGER)"),
        "CREATE TABLE public.mine (x INTEGER)".to_owned(),
        "UPDATE warden_standalone.deployments SET made_at = 0".to_owned(),
        "DELETE FROM warden_standalone.deployments".to_owned(),
        "DELETE FROM warden_standalone.service_keys".to_owned(),
        "UPDATE warden_standalone.layout SET version = version".to_owned(),
        "DELETE FROM warden_catalog.entries".to_owned(),
        format!("TRUNCATE {state}.audit_entries"),
        format!(
            "CREATE TRIGGER mine BEFORE INSERT ON {state}.audit_entries FOR EACH ROW \
             EXECUTE FUNCTION suppress_redundant_updates_trigger()"
        ),
        format!("ALTER TABLE {state}.audit_entries ADD mine INTEGER"),
        format!("DROP TABLE {state}.audit_entries"),
        "CREATE TEMPORARY TABLE mine (x INTEGER)".to_owned(),
        "CREATE SCHEMA mine".to_owned(),
    ] {
        denied(&mut conn, sql).await;
    }
    sqlx::query(
        "INSERT INTO warden_standalone.service_keys \
         SELECT id, 'receipt', 'listener', 0 FROM warden_standalone.deployments",
    )
    .execute(&mut conn)
    .await
    .unwrap();
}

#[tokio::test]
async fn nobody_else_can_connect() {
    let database = OwnDatabase::new().await;
    let role = database.service_role().await;
    let other = database.service_role().await;
    let (code, said) = run_prepare(&database, &role.to_string());
    assert_eq!(code, Some(0), "{said}");
    log_in(&database, &role).await.close().await.unwrap();
    let error = database
        .options(Some(&other.to_string()))
        .connect()
        .await
        .unwrap_err();
    assert!(error.to_string().contains("permission denied"), "{error}");
    let uses_public: bool =
        sqlx::query_scalar("SELECT has_schema_privilege($1, 'public', 'USAGE')")
            .bind(other.to_string())
            .fetch_one(&database.pool)
            .await
            .unwrap();
    assert!(!uses_public);
}

#[tokio::test]
async fn a_right_given_by_hand_is_taken_back() {
    let database = OwnDatabase::new().await;
    let role = database.service_role().await;
    let (code, said) = run_prepare(&database, &role.to_string());
    assert_eq!(code, Some(0), "{said}");
    let state = found(&database, &role).await.schema().to_owned();
    let name: String = sqlx::query_scalar("SELECT current_database()::text")
        .fetch_one(&database.pool)
        .await
        .unwrap();
    sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
        "GRANT DELETE ON {state}.audit_entries TO {role};
         CREATE TABLE {state}.audit_entries_archive_1 AS TABLE {state}.audit_entries;
         GRANT ALL ON {state}.audit_entries_archive_1 TO {role};
         GRANT CREATE ON SCHEMA public TO {role};
         GRANT CREATE ON DATABASE {name} TO {role};"
    )))
    .execute(&database.pool)
    .await
    .unwrap();

    let (code, said) = run_prepare(&database, &role.to_string());
    assert_eq!(code, Some(0), "{said}");
    let mut conn = log_in(&database, &role).await;
    for sql in [
        format!("DELETE FROM {state}.audit_entries"),
        format!("SELECT FROM {state}.audit_entries_archive_1"),
        format!("DELETE FROM {state}.audit_entries_archive_1"),
        "CREATE TABLE public.mine (x INTEGER)".to_owned(),
        "CREATE SCHEMA mine".to_owned(),
    ] {
        denied(&mut conn, sql).await;
    }
}

#[tokio::test]
async fn a_role_that_is_too_powerful_or_missing_is_refused() {
    let database = OwnDatabase::new().await;
    let owner: String = sqlx::query_scalar("SELECT current_user::text")
        .fetch_one(&database.pool)
        .await
        .unwrap();
    let before = snapshot(&database.pool).await;
    for (change, reason) in [
        ("ALTER ROLE {role} SUPERUSER", "superuser"),
        ("ALTER ROLE {role} CREATEROLE", "create roles"),
        ("ALTER ROLE {role} CREATEDB", "create databases"),
        ("ALTER ROLE {role} REPLICATION", "replicate"),
        ("GRANT {owner} TO {role}", "member"),
        ("GRANT pg_write_server_files TO {role}", "member"),
        ("ALTER ROLE {role} NOLOGIN", "may not log in"),
    ] {
        let role = database.service_role().await.to_string();
        let change = change.replace("{role}", &role).replace("{owner}", &owner);
        sqlx::raw_sql(sqlx::AssertSqlSafe(change.clone()))
            .execute(&database.pool)
            .await
            .unwrap();
        let (code, said) = run_prepare(&database, &role);
        assert_eq!(code, Some(1), "{change}: {said}");
        assert!(said.contains(reason), "{change}: {said}");
    }
    for (role, reason) in [
        (owner.as_str(), "owner"),
        ("nobody_of_that_name", "CREATE ROLE"),
    ] {
        let (code, said) = run_prepare(&database, role);
        assert_eq!(code, Some(1), "{role}: {said}");
        assert!(said.contains(reason), "{role}: {said}");
    }
    assert_eq!(snapshot(&database.pool).await, before);
}

#[tokio::test]
async fn a_database_of_another_encoding_or_collation_is_refused() {
    for (made, reason) in [
        ("ENCODING 'SQL_ASCII' LOCALE 'C'", "UTF-8"),
        // Not `POSIX`: that is the C collation, and PostgreSQL on Linux records it as `C`.
        ("ENCODING 'UTF8' LOCALE 'C.UTF-8'", "collation"),
        // ICU sorts here, whatever the locale of the C library says.
        (
            "ENCODING 'UTF8' LOCALE_PROVIDER icu ICU_LOCALE 'en' LOCALE 'C'",
            "collation",
        ),
    ] {
        let database = OwnDatabase::made_with(made).await;
        let role = database.service_role().await;
        let before = snapshot(&database.pool).await;
        let (code, said) = run_prepare(&database, &role.to_string());
        assert_eq!(code, Some(1), "{made}: {said}");
        assert!(said.contains(reason), "{made}: {said}");
        assert!(said.contains("--locale-provider=libc"), "{made}: {said}");
        assert_eq!(snapshot(&database.pool).await, before);
    }
}

#[tokio::test]
async fn a_host_that_is_not_a_socket_directory_is_refused() {
    let output = run_server(
        &[],
        &prepare_args("x"),
        &[("PGHOST", "db.example.ts.net".into())],
    );
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    let said = String::from_utf8(output.stderr).unwrap();
    assert!(said.contains("PGHOST"), "{said}");
}

/// Whoever can write to the directory can have put the socket of another server there.
#[tokio::test]
async fn a_socket_directory_that_others_can_write_is_refused() {
    let database = OwnDatabase::new().await;
    let role = database.service_role().await;
    let (_dir, open) = socket_directory(0o777);
    let before = snapshot(&database.pool).await;
    let role = role.to_string();
    let args = prepare_args(&role);
    let output = database.run(&[("PGHOST", &open)], &args);
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    let said = String::from_utf8(output.stderr).unwrap();
    assert!(said.contains("can be written by group or others"), "{said}");
    assert!(said.contains("nothing was changed"), "{said}");
    assert!(!said.contains(&open), "{said}");
    assert_eq!(snapshot(&database.pool).await, before);

    let (_dir, closed) = socket_directory(0o750);
    let output = database.run(&[("PGHOST", &closed)], &args);
    assert_eq!(output.status.code(), Some(0), "{output:?}");
}

/// Otherwise another server could answer that warden was started over, or show an ID to confirm.
#[tokio::test]
async fn starting_over_refuses_a_socket_directory_that_others_can_write() {
    let (database, role, deployment) = prepared().await;
    let before = snapshot(&database.pool).await;
    let role = role.to_string();
    let show = ["standalone", "start-over", "--service-role", &role];
    let confirm = [&show[..], &["--confirm", deployment.id().as_str()]].concat();
    let (_dir, open) = socket_directory(0o777);
    for args in [&show[..], &confirm] {
        let output = database.run(&[("PGHOST", &open)], args);
        assert_eq!(output.status.code(), Some(1), "{output:?}");
        let said = String::from_utf8(output.stderr).unwrap();
        assert!(said.contains("can be written by group or others"), "{said}");
        assert!(said.contains("nothing was changed"), "{said}");
        // What to run next is `prepare-database`, which checks the directory too.
        assert!(
            said.contains("`--administrator` and the administrator that you chose"),
            "{said}"
        );
        assert!(!said.contains(&open), "{said}");
        assert_eq!(snapshot(&database.pool).await, before);
    }

    let (_dir, closed) = socket_directory(0o750);
    let output = database.run(&[("PGHOST", &closed)], &show);
    let said = String::from_utf8(output.stderr).unwrap();
    assert!(said.contains("To start over deletes deployment"), "{said}");
    let output = database.run(&[("PGHOST", &closed)], &confirm);
    assert_eq!(output.status.code(), Some(0), "{output:?}");
}

#[tokio::test]
async fn a_database_that_is_not_this_modes_is_refused() {
    let refused = async |case: &str, database: &OwnDatabase, role: &RoleName| {
        let before = snapshot(&database.pool).await;
        let (code, said) = run_prepare(database, &role.to_string());
        assert_eq!(code, Some(1), "{case}: {said}");
        assert_eq!(snapshot(&database.pool).await, before, "{case}");
        fixture::connect_with(database.options(None));
        assert!(matches!(look().await.unwrap(), Found::Refused(_)), "{case}");
    };
    let hosted = OwnDatabase::new().await;
    let role = hosted.service_role().await;
    let made = hosted.run(&[], &["init-database"]);
    assert!(made.status.success(), "{made:?}");
    refused("hosted", &hosted, &role).await;

    let mut database = OwnDatabase::new().await;
    database
        .change("CREATE TABLE public.theirs (x INTEGER)")
        .await;
    refused("somebody's", &database, &role).await;
    database.change("DROP TABLE public.theirs").await;

    let (code, said) = run_prepare(&database, &role.to_string());
    assert_eq!(code, Some(0), "{said}");
    let deployment = found(&database, &role).await;
    let state = deployment.schema();
    // What is missing has another name for as long. A schema of that kind is no reason to refuse.
    database
        .change("CREATE SCHEMA aside; CREATE TABLE aside.theirs (x INTEGER)")
        .await;
    for (case, damage, undo) in [
        (
            "no deployment",
            "UPDATE warden_standalone.deployments SET started_over_at = 1",
            "UPDATE warden_standalone.deployments SET started_over_at = NULL",
        ),
        (
            "no schema",
            &format!("ALTER SCHEMA {state} RENAME TO aside_too"),
            &format!("ALTER SCHEMA aside_too RENAME TO {state}"),
        ),
        (
            "no catalog",
            "ALTER SCHEMA warden_catalog RENAME TO aside_too",
            "ALTER SCHEMA aside_too RENAME TO warden_catalog",
        ),
        (
            "no keys",
            "ALTER TABLE warden_standalone.service_keys SET SCHEMA aside",
            "ALTER TABLE aside.service_keys SET SCHEMA warden_standalone",
        ),
    ] {
        fixture::connect_with(database.options(None));
        let whole = look().await.unwrap();
        assert_eq!(whole, Found::Current(deployment.clone()), "{case}");
        database.change(damage).await;
        refused(case, &database, &role).await;
        database.change(undo).await;
    }
}

#[tokio::test]
async fn the_search_path_of_the_connection_places_nothing() {
    let database = OwnDatabase::new().await;
    let role = database.service_role().await;
    database.change("CREATE SCHEMA elsewhere").await;
    let options = database
        .options(None)
        .options([("search_path", "elsewhere")]);
    fixture::connect_with(options);
    prepare::prepare(&role, ROOT).await.unwrap();
    let astray: i64 = sqlx::query_scalar(
        "SELECT (SELECT count(*) FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace \
             WHERE n.nspname IN ('elsewhere', 'public')) \
         + (SELECT count(*) FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace \
             WHERE n.nspname IN ('elsewhere', 'public'))",
    )
    .fetch_one(&database.pool)
    .await
    .unwrap();
    assert_eq!(astray, 0);
    let schema = found(&database, &role).await.schema().to_owned();
    for table in ["broker_identity", "audit_entries", "requests"] {
        let there: bool = sqlx::query_scalar("SELECT to_regclass($1) IS NOT NULL")
            .bind(format!("{schema}.{table}"))
            .fetch_one(&database.pool)
            .await
            .unwrap();
        assert!(there, "{table}");
    }
}

/// Run `sql` on `database` as who the other tests are.
async fn run_sql(database: &OwnDatabase, sql: String) {
    sqlx::raw_sql(sqlx::AssertSqlSafe(sql))
        .execute(&database.pool)
        .await
        .unwrap();
}

#[tokio::test]
async fn a_right_that_public_holds_is_taken_back() {
    let database = OwnDatabase::new().await;
    let role = database.service_role().await;
    let (code, said) = run_prepare(&database, &role.to_string());
    assert_eq!(code, Some(0), "{said}");
    let state = found(&database, &role).await.schema().to_owned();
    run_sql(
        &database,
        format!(
            "CREATE TABLE {state}.audit_entries_archive_1 AS TABLE {state}.audit_entries;
             GRANT ALL ON {state}.audit_entries, {state}.audit_entries_archive_1 TO PUBLIC;
             GRANT UPDATE (seq) ON {state}.audit_entries TO PUBLIC;
             GRANT CREATE ON SCHEMA {state} TO PUBLIC;"
        ),
    )
    .await;

    let (code, said) = run_prepare(&database, &role.to_string());
    assert_eq!(code, Some(0), "{said}");
    let mut conn = log_in(&database, &role).await;
    for sql in [
        format!("DELETE FROM {state}.audit_entries"),
        format!("UPDATE {state}.audit_entries SET seq = seq"),
        format!("TRUNCATE {state}.audit_entries"),
        format!("DELETE FROM {state}.audit_entries_archive_1"),
        format!("CREATE TABLE {state}.mine (x INTEGER)"),
    ] {
        denied(&mut conn, sql).await;
    }
}

#[tokio::test]
async fn default_rights_of_public_give_the_role_nothing() {
    let database = OwnDatabase::new().await;
    let role = database.service_role().await;
    database
        .change("ALTER DEFAULT PRIVILEGES GRANT ALL ON TABLES TO PUBLIC")
        .await;
    let (code, said) = run_prepare(&database, &role.to_string());
    assert_eq!(code, Some(0), "{said}");
    let state = found(&database, &role).await.schema().to_owned();
    let mut conn = log_in(&database, &role).await;
    for sql in [
        format!("DELETE FROM {state}.audit_entries"),
        format!("TRUNCATE {state}.audit_entries"),
        "DELETE FROM warden_standalone.deployments".to_owned(),
    ] {
        denied(&mut conn, sql).await;
    }
}

/// What another role than the owner gave, the owner's `REVOKE` leaves in place.
#[tokio::test]
async fn a_right_that_cannot_be_taken_back_is_refused() {
    let database = OwnDatabase::new().await;
    let role = database.service_role().await;
    let (code, said) = run_prepare(&database, &role.to_string());
    assert_eq!(code, Some(0), "{said}");
    let state = found(&database, &role).await.schema().to_owned();
    let whole = snapshot(&database.pool).await;
    for to_public in [true, false] {
        // Nothing is left of the one before.
        assert_eq!(snapshot(&database.pool).await, whole);
        let other = database.service_role().await;
        let holder = if to_public {
            "PUBLIC".to_owned()
        } else {
            role.to_string()
        };
        run_sql(
            &database,
            format!(
                "GRANT USAGE ON SCHEMA {state} TO {other};
                 GRANT DELETE ON {state}.audit_entries TO {other} WITH GRANT OPTION;
                 SET ROLE {other};
                 GRANT DELETE ON {state}.audit_entries TO {holder};
                 RESET ROLE;"
            ),
        )
        .await;
        let before = snapshot(&database.pool).await;

        let (code, said) = run_prepare(&database, &role.to_string());
        assert_eq!(code, Some(1), "{holder}: {said}");
        assert!(said.contains("audit_entries"), "{holder}: {said}");
        assert_eq!(snapshot(&database.pool).await, before, "{holder}");
        run_sql(
            &database,
            format!(
                "REVOKE ALL ON {state}.audit_entries FROM {other} CASCADE;
                 REVOKE ALL ON SCHEMA {state} FROM {other};"
            ),
        )
        .await;
    }
}

/// Where another role owns a table and the database's owner holds a right on it, that owner's
/// `REVOKE` only warns, and what the table's owner granted stays.
#[tokio::test]
async fn a_right_on_a_table_of_another_role_is_refused() {
    let database = OwnDatabase::new().await;
    let role = database.service_role().await;
    let owner = database.service_role().await.to_string();
    let other = database.service_role().await;
    let name: String = sqlx::query_scalar("SELECT current_database()::text")
        .fetch_one(&database.pool)
        .await
        .unwrap();
    run_sql(&database, format!("ALTER DATABASE {name} OWNER TO {owner}")).await;
    let service = role.to_string();
    let args = prepare_args(&service);
    for table in ["audit_entries", "broker_identity"] {
        // The second time this sees that nothing is left of the first table's.
        let output = database.run_as(&owner, &args);
        assert_eq!(output.status.code(), Some(0), "{output:?}");
        let state = found(&database, &role).await.schema().to_owned();
        run_sql(
            &database,
            format!(
                "ALTER TABLE {state}.{table} OWNER TO {other};
                 GRANT SELECT ON {state}.{table} TO {owner};
                 GRANT UPDATE, DELETE ON {state}.{table} TO {role};"
            ),
        )
        .await;
        let before = snapshot(&database.pool).await;

        let output = database.run_as(&owner, &args);
        assert_eq!(output.status.code(), Some(1), "{table}: {output:?}");
        let said = String::from_utf8_lossy(&output.stderr);
        assert!(said.contains(table), "{table}: {said}");
        assert_eq!(snapshot(&database.pool).await, before, "{table}");
        run_sql(
            &database,
            format!("ALTER TABLE {state}.{table} OWNER TO {owner}"),
        )
        .await;
    }
}

#[tokio::test]
async fn only_the_owner_of_the_database_prepares_it() {
    let database = OwnDatabase::new().await;
    let role = database.service_role().await.to_string();
    let owner = database.service_role().await.to_string();
    let member = database.service_role().await.to_string();
    let name: String = sqlx::query_scalar("SELECT current_database()::text")
        .fetch_one(&database.pool)
        .await
        .unwrap();
    run_sql(
        &database,
        format!("ALTER DATABASE {name} OWNER TO {owner}; GRANT {owner} TO {member};"),
    )
    .await;
    let before = snapshot(&database.pool).await;
    let args = prepare_args(&role);

    // A superuser, then a member of the owner.
    let (code, said) = run_prepare(&database, &role);
    assert_eq!(code, Some(1), "{said}");
    assert!(said.contains("owner of the database"), "{said}");
    let output = database.run_as(&member, &args);
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    assert_eq!(snapshot(&database.pool).await, before);

    for expected in ["made", "up to date"] {
        let output = database.run_as(&owner, &args);
        assert_eq!(output.status.code(), Some(0), "{output:?}");
        assert!(output.stdout.starts_with(expected.as_bytes()), "{output:?}");
    }
}

#[tokio::test]
async fn a_database_without_the_schema_public_is_prepared() {
    let database = OwnDatabase::new().await;
    let role = database.service_role().await;
    database.change("DROP SCHEMA public").await;
    let (code, said) = run_prepare(&database, &role.to_string());
    assert_eq!(code, Some(0), "{said}");
}

/// Without the limit this run would wait as long as the lock is held.
#[tokio::test]
async fn a_lock_that_is_not_given_up_ends_the_run() {
    let database = OwnDatabase::new().await;
    let role = database.service_role().await;
    let mut holder = database.options(None).connect().await.unwrap();
    sqlx::query("SELECT pg_advisory_lock(hashtextextended('warden_standalone', 0))")
        .execute(&mut holder)
        .await
        .unwrap();
    let _briefly = fixture::wait_briefly_for_other_run();
    let (code, said) = run_prepare(&database, &role.to_string());
    assert_eq!(code, Some(1), "{said}");
    assert!(said.contains("lock timeout"), "{said}");
}
