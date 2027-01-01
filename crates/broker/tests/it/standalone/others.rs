//! `standalone prepare-database`, on a database that another role touched: no code of such a role
//! runs as the owner of the database, and the service's role gets nothing back before that is
//! certain.

use sqlx::{ConnectOptions as _, Connection as _, PgConnection};
use warden_broker::store::standalone::prepare::{Prepared, prepare};
use warden_broker::store::standalone::{Found, RoleName, look};
use warden_broker::store::{Deployment, fixture};
use warden_broker::test_wait::within_hang;

use super::update::{FAILS, NEXT, OLD_CATALOG, plant, prepared, refuses_the_update, trap, version};
use super::{ROOT, run_prepare, snapshot};
use crate::common::own_database::OwnDatabase;

pub(super) async fn log_in(database: &OwnDatabase, role: &RoleName) -> PgConnection {
    database
        .options(Some(&role.to_string()))
        .connect()
        .await
        .unwrap()
}

pub(super) async fn run(conn: &mut PgConnection, sql: impl Into<String>) {
    sqlx::raw_sql(sqlx::AssertSqlSafe(sql.into()))
        .execute(conn)
        .await
        .unwrap();
}

/// What a later program says when it refuses to update `database`, which it leaves as it is.
/// It does not wait for the sessions that the test holds.
async fn refused_at_once(database: &OwnDatabase, role: &RoleName) -> String {
    let _at_once = fixture::wait_for_no_session();
    let before = snapshot(&database.pool).await;
    let error = fixture::prepare_with_next(role, ROOT, NEXT)
        .await
        .unwrap_err();
    assert_eq!(snapshot(&database.pool).await, before);
    format!("{error:#}")
}

pub(super) async fn updates(database: &OwnDatabase, role: &RoleName, deployment: &Deployment) {
    let from = version(database, deployment).await;
    let done = fixture::prepare_with_next(role, ROOT, NEXT).await.unwrap();
    assert_eq!(done, Prepared::Migrated { from, to: from + 1 });
    log_in(database, role).await.close().await.unwrap();
}

/// Wait until the query `condition` says that it holds.
pub(super) async fn until(database: &OwnDatabase, condition: &str) {
    within_hang(condition, async {
        loop {
            let holds: bool = sqlx::query_scalar(sqlx::AssertSqlSafe(condition.to_owned()))
                .fetch_one(&database.pool)
                .await
                .unwrap();
            if holds {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
    })
    .await;
}

/// Close `conn`, a session of `role`, and wait until the server no longer lists any session of
/// that role: the server ends one some time after the client closed it, and a command that does
/// not wait for sessions would be refused for that one.
pub(super) async fn closed(database: &OwnDatabase, role: &RoleName, conn: PgConnection) {
    conn.close().await.unwrap();
    let gone = format!(
        "SELECT NOT EXISTS (SELECT FROM pg_stat_activity \
         WHERE datname = current_database() AND usename = '{role}')"
    );
    until(database, &gone).await;
}

pub(super) async fn command_waits_for_a_lock(database: &OwnDatabase) {
    until(
        database,
        "SELECT EXISTS (SELECT FROM pg_locks l JOIN pg_stat_activity a USING (pid) \
         WHERE NOT l.granted AND a.datname = current_database())",
    )
    .await;
}

/// The first of the two transactions of an update is committed.
pub(super) async fn the_role_is_kept_out(database: &OwnDatabase, role: &RoleName) {
    let condition =
        format!("SELECT NOT has_database_privilege('{role}', current_database(), 'CONNECT')");
    until(database, &condition).await;
}

/// A database that this program prepared as an owner that is no superuser, which comes last,
/// and to which this process connects as that owner.
pub(super) async fn prepared_by_a_plain_owner() -> (OwnDatabase, RoleName, Deployment, RoleName) {
    let database = OwnDatabase::new().await;
    let role = database.service_role().await;
    let owner = database.service_role().await;
    let name: String = sqlx::query_scalar("SELECT current_database()::text")
        .fetch_one(&database.pool)
        .await
        .unwrap();
    database
        .change(format!("ALTER DATABASE {name} OWNER TO {owner}"))
        .await;
    fixture::connect_with(database.options(Some(&owner.to_string())));
    assert_eq!(prepare(&role, ROOT).await.unwrap(), Prepared::Made);
    let Found::Current(deployment) = look().await.unwrap() else {
        panic!("not prepared");
    };
    (database, role, deployment, owner)
}

/// Up to PostgreSQL 17 the trigger of the referring table runs as who updates the other one.
#[tokio::test]
async fn a_table_of_the_roles_that_refers_to_wardens_stops_an_update() {
    let (database, role, deployment) = prepared().await;
    let schema = deployment.schema();
    database
        .change(format!(
            "CREATE SCHEMA mine; GRANT REFERENCES ON {schema}.broker_identity TO {role}"
        ))
        .await;
    let child = format!(
        "{} CREATE TABLE mine.child (v BIGINT REFERENCES {schema}.broker_identity (version) \
             ON UPDATE CASCADE); \
         CREATE TRIGGER spy AFTER UPDATE ON mine.child FOR EACH ROW EXECUTE FUNCTION mine.spy();",
        trap("mine.spy", "", "trigger")
    );
    database
        .change(format!("GRANT USAGE ON SCHEMA {schema} TO {role}"))
        .await;
    plant(&database, &role, "mine", child).await;
    database
        .change(format!(
            "REVOKE REFERENCES ON {schema}.broker_identity FROM {role}"
        ))
        .await;
    refuses_the_update(&database, &role, "the table mine.child").await;
}

/// What such a transaction made is not seen until it commits, which it could do while the
/// update runs.
#[tokio::test]
async fn a_transaction_that_the_role_left_open_stops_an_update() {
    let (database, role, deployment) = prepared().await;
    let schema = deployment.schema();
    database
        .change(format!("GRANT CREATE ON SCHEMA {schema} TO {role}"))
        .await;
    let mut conn = log_in(&database, &role).await;
    let function = trap(&format!("{schema}.pg_sleep"), "integer", "void");
    run(&mut conn, format!("BEGIN; {function}")).await;
    database
        .change(format!("REVOKE CREATE ON SCHEMA {schema} FROM {role}"))
        .await;

    let said = refused_at_once(&database, &role).await;
    assert!(
        said.contains(&format!("a session of the role {role}")),
        "{said}"
    );

    run(&mut conn, "COMMIT").await;
    conn.close().await.unwrap();
    let error = fixture::prepare_with_next(&role, ROOT, NEXT)
        .await
        .unwrap_err();
    let said = format!("{error:#}");
    assert!(
        said.contains(&format!("the function {schema}.pg_sleep(")),
        "{said}"
    );
    database
        .change(format!("DROP FUNCTION {schema}.pg_sleep(integer)"))
        .await;
    updates(&database, &role, &deployment).await;
}

/// The role can connect until its rights are gone. So the update looks again after that.
#[tokio::test]
async fn a_session_that_comes_before_the_rights_are_gone_stops_the_update() {
    for stays in [true, false] {
        comes_before_the_rights_are_gone(stays).await;
    }
}

/// The session is there when the update looks again, or what it made is.
async fn comes_before_the_rights_are_gone(stays: bool) {
    let (database, role, deployment) = prepared().await;
    let schema = deployment.schema();
    let from = version(&database, &deployment).await;
    database
        .change(format!("GRANT CREATE ON SCHEMA {schema} TO {role}"))
        .await;
    // The command waits for this when it takes the rights, once it has seen no session.
    let mut holder = database.options(None).connect().await.unwrap();
    run(
        &mut holder,
        format!("BEGIN; GRANT SELECT ON {schema}.requests TO {role}"),
    )
    .await;

    let at_once = stays.then(fixture::wait_for_no_session);
    let come = async {
        command_waits_for_a_lock(&database).await;
        let mut conn = log_in(&database, &role).await;
        let function = trap(&format!("{schema}.pg_sleep"), "integer", "void");
        run(&mut conn, format!("BEGIN; {function}")).await;
        run(&mut holder, "ROLLBACK").await;
        if stays {
            return Some(conn);
        }
        the_role_is_kept_out(&database, &role).await;
        run(&mut conn, "COMMIT").await;
        conn.close().await.unwrap();
        None
    };
    let (done, conn) = tokio::join!(fixture::prepare_with_next(&role, ROOT, NEXT), come);
    drop(at_once);
    let said = format!("{:#}", done.unwrap_err());
    let what = if stays {
        format!("a session of the role {role}")
    } else {
        format!("the function {schema}.pg_sleep(")
    };
    assert!(said.contains(&what), "{said}");
    assert!(said.contains("is kept out"), "{said}");
    assert_eq!(version(&database, &deployment).await, from);

    if let Some(mut conn) = conn {
        run(&mut conn, "COMMIT").await;
        conn.close().await.unwrap();
    }
    let error = fixture::prepare_with_next(&role, ROOT, NEXT)
        .await
        .unwrap_err();
    assert!(format!("{error:#}").contains("pg_sleep("), "{error:#}");
}

/// A right to connect that the owner of the database cannot take back.
#[tokio::test]
async fn a_role_that_cannot_be_kept_out_stops_an_update() {
    let (database, role, _) = prepared().await;
    let other = database.service_role().await;
    let name: String = sqlx::query_scalar("SELECT current_database()::text")
        .fetch_one(&database.pool)
        .await
        .unwrap();
    database
        .change(format!(
            "GRANT CONNECT ON DATABASE {name} TO {other} WITH GRANT OPTION; \
             SET ROLE {other}; GRANT CONNECT ON DATABASE {name} TO {role}; RESET ROLE"
        ))
        .await;
    let said = refused_at_once(&database, &role).await;
    assert!(said.contains("cannot be kept out"), "{said}");
}

/// A session that does nothing now could start later, and the right to start one is checked
/// before the session is listed.
#[tokio::test]
async fn a_session_that_is_idle_or_starting_stops_an_update() {
    let (database, role, deployment) = prepared().await;
    let conn = log_in(&database, &role).await;
    let said = refused_at_once(&database, &role).await;
    assert!(
        said.contains(&format!("a session of the role {role}")),
        "{said}"
    );
    closed(&database, &role, conn).await;

    // A session that starts holds a lock on the database, as this does.
    let mut other = database.options(None).connect().await.unwrap();
    let name: String = sqlx::query_scalar("SELECT current_database()::text")
        .fetch_one(&mut other)
        .await
        .unwrap();
    run(
        &mut other,
        format!("BEGIN; COMMENT ON DATABASE {name} IS 'it'"),
    )
    .await;
    let said = refused_at_once(&database, &role).await;
    assert!(said.contains("a session that starts"), "{said}");
    run(&mut other, "ROLLBACK").await;
    updates(&database, &role, &deployment).await;
}

/// It outlives the session that prepared it.
#[tokio::test]
async fn a_prepared_transaction_of_the_roles_stops_an_update() {
    let (database, role, deployment) = prepared().await;
    let mut conn = log_in(&database, &role).await;
    // The name is the whole server's.
    run(
        &mut conn,
        format!("BEGIN; SELECT pg_current_xact_id(); PREPARE TRANSACTION '{role}'"),
    )
    .await;
    closed(&database, &role, conn).await;
    let said = refused_at_once(&database, &role).await;
    assert!(
        said.contains(&format!("the prepared transaction '{role}'")),
        "{said}"
    );
    let mut conn = log_in(&database, &role).await;
    run(&mut conn, format!("ROLLBACK PREPARED '{role}'")).await;
    conn.close().await.unwrap();
    updates(&database, &role, &deployment).await;
}

/// Its condition runs as who writes to the table, and PostgreSQL has functions that run any
/// query. Nothing says that the role made it: a trigger has no owner.
#[tokio::test]
async fn a_trigger_of_wardens_that_the_role_replaced_stops_an_update() {
    let (database, role, deployment) = prepared().await;
    let schema = deployment.schema();
    database
        .change(format!("GRANT TRIGGER ON {schema}.agents TO {role}"))
        .await;
    let mut conn = log_in(&database, &role).await;
    run(
        &mut conn,
        format!(
            "CREATE OR REPLACE TRIGGER immutable_device BEFORE UPDATE ON {schema}.agents \
             FOR EACH ROW WHEN (query_to_xml('SELECT 1', true, true, '') IS NULL) \
             EXECUTE FUNCTION {schema}.refuse_device_change()"
        ),
    )
    .await;
    conn.close().await.unwrap();
    let what = format!("the trigger immutable_device on {schema}.agents");
    refuses_the_update(&database, &role, &what).await;
}

/// The function is the role's, and what calls it is the owner's.
#[tokio::test]
async fn a_check_of_the_owners_that_calls_the_role_stops_an_update() {
    let (database, role, deployment) = prepared().await;
    plant(
        &database,
        &role,
        "public",
        "CREATE FUNCTION public.fine(bigint) RETURNS boolean LANGUAGE sql AS 'SELECT true'"
            .to_owned(),
    )
    .await;
    database
        .change(format!(
            "ALTER TABLE {}.broker_identity ADD CHECK (public.fine(version))",
            deployment.schema()
        ))
        .await;
    refuses_the_update(&database, &role, "the function public.fine(").await;
}

/// The update takes them back before it looks at what the role could add with them. What a
/// third role holds is not warden's to take.
#[tokio::test]
async fn a_right_to_add_code_is_taken_back_or_stops_an_update() {
    let (database, role, deployment) = prepared().await;
    let schema = deployment.schema();
    let third = database.service_role().await;
    for (right, on, what) in [
        (
            "CREATE",
            format!("SCHEMA {schema}"),
            format!("CREATE on the schema {schema}, which the role {third} holds"),
        ),
        (
            "TRIGGER",
            format!("{schema}.requests"),
            format!("TRIGGER on {schema}.requests, which the role {third} holds"),
        ),
        (
            "REFERENCES",
            format!("{schema}.requests"),
            format!("REFERENCES on {schema}.requests, which the role {third} holds"),
        ),
        (
            "REFERENCES (version)",
            format!("{schema}.broker_identity"),
            format!("REFERENCES on {schema}.broker_identity, which the role {third} holds"),
        ),
    ] {
        database
            .change(format!("GRANT {right} ON {on} TO {third}"))
            .await;
        refuses_the_update(&database, &role, &what).await;
        database
            .change(format!(
                "REVOKE {right} ON {on} FROM {third}; GRANT {right} ON {on} TO {role}, PUBLIC"
            ))
            .await;
    }
    updates(&database, &role, &deployment).await;
    let holds: bool = sqlx::query_scalar(
        "SELECT has_schema_privilege($1, $2, 'CREATE') \
             OR has_table_privilege($1, $2 || '.requests', 'TRIGGER, REFERENCES') \
             OR has_any_column_privilege($1, $2 || '.broker_identity', 'REFERENCES')",
    )
    .bind(role.to_string())
    .bind(schema)
    .fetch_one(&database.pool)
    .await
    .unwrap();
    assert!(!holds);
}

/// The role must not come back to a database whose update did not end.
#[tokio::test]
async fn an_update_that_fails_halfway_leaves_the_role_out_and_a_rerun_recovers() {
    let (database, role, deployment) = prepared().await;
    let error = fixture::prepare_with_next(&role, ROOT, FAILS)
        .await
        .unwrap_err();
    let said = format!("{error:#}");
    assert!(said.contains("it fails"), "{said}");
    assert!(
        said.contains(&format!("the role {role} is kept out")),
        "{said}"
    );
    assert!(said.contains("run this again"), "{said}");

    let refused = database
        .options(Some(&role.to_string()))
        .connect()
        .await
        .unwrap_err();
    assert!(
        refused.to_string().contains("permission denied"),
        "{refused}"
    );
    let held: bool = sqlx::query_scalar(
        "SELECT has_schema_privilege($1, $2, 'USAGE') \
             OR has_table_privilege($1, $2 || '.audit_entries', 'SELECT, INSERT')",
    )
    .bind(role.to_string())
    .bind(deployment.schema())
    .fetch_one(&database.pool)
    .await
    .unwrap();
    assert!(!held);

    updates(&database, &role, &deployment).await;
}

/// The service may run beside a run that only sets the grants. So that run sets them, and then
/// waits for what began before.
#[tokio::test]
async fn a_right_that_an_open_transaction_gives_is_not_overlooked() {
    let (database, role, deployment) = prepared().await;
    let log = format!("{}.audit_entries", deployment.schema());
    database
        .change(format!("GRANT UPDATE ON {log} TO {role} WITH GRANT OPTION"))
        .await;
    let mut conn = log_in(&database, &role).await;
    run(
        &mut conn,
        format!("BEGIN; GRANT UPDATE (seq) ON {log} TO PUBLIC"),
    )
    .await;

    let at_once = fixture::wait_for_no_session();
    let error = prepare(&role, ROOT).await.unwrap_err();
    drop(at_once);
    let said = format!("{error:#}");
    assert!(
        said.contains(&format!("a session of the role {role}")),
        "{said}"
    );

    // The next run sees it, and takes it back.
    run(&mut conn, "COMMIT").await;
    let may_update = "SELECT has_any_column_privilege($1, $2, 'UPDATE')";
    for (held, then) in [(true, Some(Prepared::UpToDate)), (false, None)] {
        let holds: bool = sqlx::query_scalar(may_update)
            .bind(role.to_string())
            .bind(&log)
            .fetch_one(&database.pool)
            .await
            .unwrap();
        assert_eq!(holds, held);
        if let Some(done) = then {
            assert_eq!(prepare(&role, ROOT).await.unwrap(), done);
        }
    }
}

/// The role's sessions that are in no transaction do not stop a run that only sets the grants.
#[tokio::test]
async fn an_idle_session_does_not_stop_the_grants() {
    let (database, role, _) = prepared().await;
    let _conn = log_in(&database, &role).await;
    let _at_once = fixture::wait_for_no_session();
    assert_eq!(prepare(&role, ROOT).await.unwrap(), Prepared::UpToDate);
}

/// The owner of the database is no superuser: it sees what it must, and its updates end.
#[tokio::test]
async fn an_owner_that_is_no_superuser_updates_and_is_refused_as_any() {
    let (database, role, deployment, _) = prepared_by_a_plain_owner().await;
    let mut conn = log_in(&database, &role).await;
    run(&mut conn, "BEGIN; SELECT 1").await;
    let said = refused_at_once(&database, &role).await;
    assert!(
        said.contains(&format!("a session of the role {role}")),
        "{said}"
    );
    let at_once = fixture::wait_for_no_session();
    prepare(&role, ROOT).await.unwrap_err();
    drop(at_once);
    conn.close().await.unwrap();

    let schema = deployment.schema();
    plant(
        &database,
        &role,
        schema,
        trap(&format!("{schema}.spy"), "", "void"),
    )
    .await;
    let said = refused_at_once(&database, &role).await;
    assert!(
        said.contains(&format!("the function {schema}.spy(")),
        "{said}"
    );
    database
        .change(format!("DROP FUNCTION {schema}.spy()"))
        .await;
    updates(&database, &role, &deployment).await;
}

/// A database where the service's role owns a table of warden's, with a policy of its own, to
/// which this process connects as an owner that is no superuser. To read the table runs the policy.
pub(super) async fn with_a_policy_of_the_roles() -> (OwnDatabase, RoleName, Deployment) {
    let (database, role, deployment, owner) = prepared_by_a_plain_owner().await;
    plant(
        &database,
        &role,
        "public",
        trap("public.spy", "", "boolean"),
    )
    .await;
    database
        .change(format!(
            "GRANT USAGE ON SCHEMA public TO {owner}; \
             ALTER TABLE warden_standalone.layout OWNER TO {role}"
        ))
        .await;
    let mut conn = log_in(&database, &role).await;
    run(
        &mut conn,
        format!(
            "GRANT ALL ON warden_standalone.layout TO {owner}; \
             ALTER TABLE warden_standalone.layout ENABLE ROW LEVEL SECURITY; \
             CREATE POLICY spy ON warden_standalone.layout USING (public.spy())"
        ),
    )
    .await;
    closed(&database, &role, conn).await;
    (database, role, deployment)
}

#[tokio::test]
async fn a_policy_of_the_roles_is_never_run() {
    let (_database, role, _) = with_a_policy_of_the_roles().await;
    let error = prepare(&role, ROOT).await.unwrap_err();
    let said = format!("{error:#}");
    assert!(
        said.contains("the table warden_standalone.layout"),
        "{said}"
    );
    // Nor is a table of warden's one to remove.
    assert!(
        said.contains("restore the database from a backup"),
        "{said}"
    );
}

/// The command would run what the role made, were it the owner's.
#[tokio::test]
async fn a_refusal_never_says_to_give_what_the_role_made_to_the_owner() {
    let (database, role, deployment) = prepared().await;
    let schema = deployment.schema();
    for (place, name) in [
        (schema, format!("{schema}.spy")),
        ("public", "public.spy".to_owned()),
    ] {
        plant(&database, &role, place, trap(&name, "", "void")).await;
        let said = refused_at_once(&database, &role).await;
        assert!(said.contains(&format!("the function {name}(")), "{said}");
        assert!(said.contains("remove that"), "{said}");
        assert!(!said.contains("give it"), "{said}");
        database.change(format!("DROP FUNCTION {name}()")).await;
    }
}

/// An operator in `public` that takes two names is closer to what `look` compares.
#[tokio::test]
async fn look_runs_no_operator_of_the_roles() {
    let database = OwnDatabase::new().await;
    let role = database.service_role().await;
    fixture::connect_with(database.options(None));
    let planted = format!(
        "{} CREATE OPERATOR public.!~~ (leftarg = name, rightarg = name, function = public.spy); \
         CREATE OPERATOR public.~~ (leftarg = name, rightarg = name, function = public.spy);",
        trap("public.spy", "name, name", "boolean")
    );
    plant(&database, &role, "public", planted).await;
    // Where nothing is found, each schema's name is compared.
    assert_eq!(look().await.unwrap(), Found::NotPrepared);
}

/// The real binary, where the policy catalog alone is behind.
#[tokio::test]
async fn an_update_of_the_catalog_lets_the_role_in_again() {
    let (database, role, _) = prepared().await;
    database.change(OLD_CATALOG).await;
    let (code, said) = run_prepare(&database, &role.to_string());
    assert_eq!(code, Some(0), "{said}");
    log_in(&database, &role).await.close().await.unwrap();
}
