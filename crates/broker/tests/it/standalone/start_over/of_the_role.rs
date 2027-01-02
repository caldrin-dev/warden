//! What another role left in the database neither runs nor gets its rights back.

use sqlx::{ConnectOptions as _, Connection as _};
use warden_broker::store::fixture;
use warden_broker::store::standalone::start_over::what_is_forgotten;

use super::super::others::{
    closed, command_waits_for_a_lock, log_in, run, the_role_is_kept_out, with_a_policy_of_the_roles,
};
use super::super::snapshot;
use super::super::update::{plant, prepared, trap};
use super::{
    add_a_former_one, append, fails, gets_to_the_deletion, is_kept_out, nothing_when_dropped,
    refused, when_dropped,
};

#[tokio::test]
async fn start_over_never_runs_a_function_of_the_roles() {
    let (database, role, deployment) = prepared().await;
    let whole = snapshot(&database.pool).await;
    for is_in_public in [true, false] {
        // Nothing is left of the one before.
        assert_eq!(snapshot(&database.pool).await, whole);
        let place = if is_in_public {
            "public"
        } else {
            deployment.schema()
        };
        // What takes the lease would call this one before PostgreSQL's own.
        let name = format!("{place}.hashtextextended");
        plant(
            &database,
            &role,
            place,
            trap(&name, "name, integer", "bigint"),
        )
        .await;
        let said = refused(&database, &role, &deployment).await;
        assert!(said.contains(&format!("the function {name}(")), "{said}");
        let before = snapshot(&database.pool).await;
        let looked = what_is_forgotten(None).await;
        assert_eq!(snapshot(&database.pool).await, before);
        if is_in_public {
            looked.unwrap();
            database
                .change(format!(
                    "DROP FUNCTION {name}(name, integer); REVOKE USAGE ON SCHEMA public FROM {role}"
                ))
                .await;
        } else {
            let said = format!("{:#}", looked.unwrap_err());
            assert!(said.contains(&format!("the function {name}(")), "{said}");
        }
    }
}

/// It would run when the command reads which deployment is in use.
#[tokio::test]
async fn start_over_never_runs_a_policy_of_the_roles() {
    let (database, role, deployment) = with_a_policy_of_the_roles("layout").await;
    let said = refused(&database, &role, &deployment).await;
    let looked = format!("{:#}", what_is_forgotten(None).await.unwrap_err());
    for said in [said, looked] {
        assert!(
            said.contains("the table warden_standalone.layout"),
            "{said}"
        );
    }
}

#[tokio::test]
async fn start_over_never_runs_a_trigger_that_calls_the_role() {
    let (database, role, deployment) = prepared().await;
    let schema = deployment.schema();
    plant(
        &database,
        &role,
        "public",
        trap("public.spy", "", "trigger"),
    )
    .await;
    database
        .change(format!(
            "CREATE TRIGGER spy BEFORE INSERT ON {schema}.unwritten_audit \
             FOR EACH ROW EXECUTE FUNCTION public.spy()"
        ))
        .await;
    let said = refused(&database, &role, &deployment).await;
    assert!(
        said.contains(&format!("the trigger spy on {schema}.unwritten_audit")),
        "{said}"
    );
}

#[tokio::test]
async fn a_table_of_the_roles_that_refers_to_wardens_stops_start_over() {
    let (database, role, deployment) = prepared().await;
    let schema = deployment.schema();
    database
        .change(format!(
            "CREATE SCHEMA mine; GRANT USAGE ON SCHEMA {schema} TO {role}; \
             GRANT REFERENCES ON {schema}.requests TO {role}"
        ))
        .await;
    let child = format!(
        "CREATE TABLE mine.child (id TEXT REFERENCES {schema}.requests (id) ON DELETE CASCADE)"
    );
    plant(&database, &role, "mine", child).await;
    database
        .change(format!(
            "REVOKE REFERENCES ON {schema}.requests FROM {role}"
        ))
        .await;
    let said = refused(&database, &role, &deployment).await;
    assert!(said.contains("the table mine.child"), "{said}");
}

#[tokio::test]
async fn a_session_or_a_prepared_transaction_of_the_roles_stops_start_over() {
    let _sooner = fixture::wait_for_no_service();
    let (database, role, deployment) = prepared().await;
    let mut conn = log_in(&database, &role).await;
    let said = refused(&database, &role, &deployment).await;
    assert!(
        said.contains(&format!("a session of the role {role}")),
        "{said}"
    );

    // The name is the whole server's.
    run(
        &mut conn,
        format!("BEGIN; SELECT pg_current_xact_id(); PREPARE TRANSACTION '{role}'"),
    )
    .await;
    closed(&database, &role, conn).await;
    let said = refused(&database, &role, &deployment).await;
    assert!(
        said.contains(&format!("the prepared transaction '{role}'")),
        "{said}"
    );
    let mut conn = log_in(&database, &role).await;
    run(&mut conn, format!("ROLLBACK PREPARED '{role}'")).await;
    conn.close().await.unwrap();
    gets_to_the_deletion(&database, &role, &deployment, None, None).await;
}

/// The role can connect until its rights are gone. So the command looks again after that.
#[tokio::test]
async fn code_that_comes_before_the_role_is_kept_out_stops_start_over() {
    let _sooner = fixture::wait_for_no_service();
    let (database, role, deployment) = prepared().await;
    let schema = deployment.schema();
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
    let name = format!("{schema}.hashtextextended");
    let comes = async {
        command_waits_for_a_lock(&database).await;
        let mut conn = log_in(&database, &role).await;
        let function = trap(&name, "name, integer", "bigint");
        run(&mut conn, format!("BEGIN; {function}")).await;
        run(&mut holder, "ROLLBACK").await;
        the_role_is_kept_out(&database, &role).await;
        run(&mut conn, "COMMIT").await;
        conn.close().await.unwrap();
    };
    let (said, ()) = tokio::join!(fails(&role, &deployment), comes);
    assert!(said.contains(&format!("the function {name}(")), "{said}");
    is_kept_out(&database, &role, &deployment, &said).await;

    database
        .change(format!("DROP FUNCTION {name}(name, integer)"))
        .await;
    gets_to_the_deletion(&database, &role, &deployment, None, None).await;
}

/// The first transaction has taken the rights, but until it is committed the role has them. It
/// finds no name in a schema where the role could add one.
#[tokio::test]
async fn code_that_comes_during_the_first_transaction_is_never_run() {
    let _sooner = fixture::wait_for_no_service();
    let (database, role, deployment) = prepared().await;
    append(&deployment, 2).await;
    let schema = deployment.schema();
    database
        .change(format!("GRANT CREATE ON SCHEMA {schema} TO {role}"))
        .await;
    // The write lock, in no transaction, so that the command does not wait for this one to end.
    let mut holder = database.options(None).connect().await.unwrap();
    let write_lock = format!("(hashtextextended('{schema}', 0))");
    run(&mut holder, format!("SELECT pg_advisory_lock{write_lock}")).await;
    let name = format!("{schema}.hashtextextended");
    let comes = async {
        command_waits_for_a_lock(&database).await;
        let mut conn = log_in(&database, &role).await;
        run(
            &mut conn,
            format!(
                "{} {} CREATE OPERATOR {schema}.= (leftarg = bigint, rightarg = integer, \
                     function = {schema}.same);",
                trap(&name, "name, integer", "bigint"),
                trap(&format!("{schema}.same"), "bigint, integer", "boolean"),
            ),
        )
        .await;
        conn.close().await.unwrap();
        run(
            &mut holder,
            format!("SELECT pg_advisory_unlock{write_lock}"),
        )
        .await;
    };
    let (said, ()) = tokio::join!(fails(&role, &deployment), comes);
    assert!(said.contains(&format!("the function {name}(")), "{said}");
    is_kept_out(&database, &role, &deployment, &said).await;
}

#[tokio::test]
async fn no_start_over_succeeds_while_the_role_can_change_the_log() {
    let _sooner = fixture::wait_for_no_service();
    let (database, role, deployment) = prepared().await;
    let schema = deployment.schema();
    let view = format!("CREATE VIEW reports.log AS SELECT * FROM {schema}.audit_entries");
    database
        .change(format!(
            "CREATE SCHEMA reports; {view}; GRANT DELETE ON reports.log TO {role}"
        ))
        .await;
    let said = refused(&database, &role, &deployment).await;
    assert!(said.contains("reports.log"), "{said}");
    database.change("DROP VIEW reports.log").await;

    // A right that only the last look can see, where one was started over before.
    add_a_former_one(&database).await;
    database.change(view).await;
    let gives = format!("GRANT UPDATE ON reports.log TO {role}");
    when_dropped(&database, schema, &gives).await;
    let said = fails(&role, &deployment).await;
    assert!(said.contains("reports.log"), "{said}");
    is_kept_out(&database, &role, &deployment, &said).await;
    nothing_when_dropped(&database).await;
    gets_to_the_deletion(&database, &role, &deployment, None, None).await;
}
