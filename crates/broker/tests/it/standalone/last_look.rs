//! `standalone prepare-database`, where its last look at the rights decides what it reports: no
//! transaction that began before can still change them, and the service's role can write to the
//! audit log, and to the stored choice of the administrator, in no way that the server can tell.

use sqlx::{ConnectOptions as _, Connection as _, PgConnection};
use warden_broker::store::standalone::RoleName;
use warden_broker::store::standalone::prepare::{Prepared, prepare};
use warden_broker::store::{Deployment, fixture};

use super::others::{log_in, prepared_by_a_plain_owner, run, the_role_is_kept_out, updates};
use super::start_over::{fails, is_kept_out, lets_nobody_in, nothing_when_dropped, when_dropped};
use super::update::{NEXT, prepared};
use super::{ROOT, snapshot};
use crate::common::own_database::OwnDatabase;

/// Wait until the command has set the grants, which do not let `role` change `table`, and pauses
/// after it looked at what is still open: a look ends with the prepared transactions.
pub(super) async fn command_waits_for_transactions(
    database: &OwnDatabase,
    role: &RoleName,
    table: &str,
) {
    let condition = format!(
        "SELECT NOT has_table_privilege('{role}', '{table}', 'UPDATE') AND EXISTS ( \
             SELECT FROM pg_stat_activity WHERE datname = current_database() \
                 AND usename <> '{role}' AND pid <> pg_backend_pid() \
                 AND state = 'idle in transaction' AND query LIKE '%pg_prepared_xacts%')"
    );
    database.until(&condition).await;
}

async fn public_may_update(database: &OwnDatabase, log: &str) -> bool {
    sqlx::query_scalar(
        "SELECT EXISTS (SELECT FROM pg_attribute, aclexplode(attacl) \
             WHERE attrelid = $1::text::regclass AND grantee = 0)",
    )
    .bind(log)
    .fetch_one(&database.pool)
    .await
    .unwrap()
}

/// A role that may pass on a right to change the log, and a transaction of its that does.
async fn gives_a_right(database: &OwnDatabase, role: &RoleName, log: &str) -> PgConnection {
    database
        .change(format!("GRANT UPDATE ON {log} TO {role} WITH GRANT OPTION"))
        .await;
    let mut conn = log_in(database, role).await;
    run(
        &mut conn,
        format!("BEGIN; GRANT UPDATE (seq) ON {log} TO PUBLIC"),
    )
    .await;
    conn
}

/// Once prepared it is in no session, and can still commit.
#[tokio::test]
async fn a_transaction_that_is_prepared_during_the_wait_is_not_taken_for_ended() {
    let (database, role, deployment) = prepared().await;
    let log = format!("{}.audit_entries", deployment.schema());
    let mut conn = gives_a_right(&database, &role, &log).await;

    let prepares = async {
        command_waits_for_transactions(&database, &role, &log).await;
        run(&mut conn, format!("PREPARE TRANSACTION '{role}'")).await;
        fixture::wait_for_no_session()
    };
    let (done, at_once) = tokio::join!(prepare(&role, ROOT), prepares);
    drop(at_once);
    let said = format!("{:#}", done.unwrap_err());
    assert!(
        said.contains(&format!("the prepared transaction '{role}'")),
        "{said}"
    );

    // What it gave is there then, and the next run takes it back.
    run(&mut conn, format!("COMMIT PREPARED '{role}'")).await;
    assert!(public_may_update(&database, &log).await);
    assert_eq!(prepare(&role, ROOT).await.unwrap(), Prepared::UpToDate);
    assert!(!public_may_update(&database, &log).await);
}

#[tokio::test]
async fn a_prepared_transaction_stops_a_new_database() {
    let database = OwnDatabase::new().await;
    let role = database.service_role().await;
    fixture::connect_with(database.options(None));
    let mut conn = log_in(&database, &role).await;
    run(
        &mut conn,
        format!("BEGIN; SELECT pg_current_xact_id(); PREPARE TRANSACTION '{role}'"),
    )
    .await;
    let at_once = fixture::wait_for_no_session();
    let said = format!("{:#}", prepare(&role, ROOT).await.unwrap_err());
    drop(at_once);
    assert!(
        said.contains(&format!("the prepared transaction '{role}'")),
        "{said}"
    );
    run(&mut conn, format!("ROLLBACK PREPARED '{role}'")).await;
    assert_eq!(prepare(&role, ROOT).await.unwrap(), Prepared::UpToDate);
}

/// The owner is trusted, but what another session of its left open would undo what is reported.
#[tokio::test]
async fn a_transaction_that_the_owner_left_open_or_prepared_is_not_overlooked() {
    let (database, role, deployment, owner) = prepared_by_a_plain_owner().await;
    let log = format!("{}.audit_entries", deployment.schema());
    let mut conn = log_in(&database, &owner).await;
    let open = format!("BEGIN; GRANT UPDATE (seq) ON {log} TO {role}");
    for (then, what, end) in [
        (
            "SELECT 1".to_owned(),
            format!("a session of the role {owner}"),
            "ROLLBACK".to_owned(),
        ),
        (
            format!("PREPARE TRANSACTION '{role}'"),
            format!("the prepared transaction '{role}' of the role {owner}"),
            format!("ROLLBACK PREPARED '{role}'"),
        ),
    ] {
        run(&mut conn, format!("{open}; {then}")).await;
        let at_once = fixture::wait_for_no_session();
        let said = format!("{:#}", prepare(&role, ROOT).await.unwrap_err());
        assert!(said.contains(&what), "{said}");
        let before = snapshot(&database.pool).await;
        let said = format!(
            "{:#}",
            fixture::prepare_with_next(&role, ROOT, NEXT)
                .await
                .unwrap_err()
        );
        assert!(said.contains(&what), "{said}");
        assert!(said.contains("nothing was changed"), "{said}");
        assert_eq!(snapshot(&database.pool).await, before);
        drop(at_once);
        run(&mut conn, end).await;
    }
    updates(&database, &role, &deployment).await;
}

/// The session that commits a prepared transaction can begin to during the wait, and its own
/// transaction is all that shows it once the prepared one is no longer listed. No test can hold
/// it there. So this one holds any transaction that began during the wait.
#[tokio::test]
async fn a_transaction_that_began_during_the_wait_is_waited_for_too() {
    let (database, role, deployment, owner) = prepared_by_a_plain_owner().await;
    let log = format!("{}.audit_entries", deployment.schema());
    let mut first = log_in(&database, &role).await;
    run(&mut first, "BEGIN").await;
    let mut second = log_in(&database, &owner).await;
    let process: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(&mut second)
        .await
        .unwrap();

    let gives = async {
        command_waits_for_transactions(&database, &role, &log).await;
        run(
            &mut second,
            format!("BEGIN; GRANT UPDATE (seq) ON {log} TO {role}"),
        )
        .await;
        run(&mut first, "ROLLBACK").await;
        let ended: String = sqlx::query_scalar("SELECT clock_timestamp()::text")
            .fetch_one(&database.pool)
            .await
            .unwrap();
        // The command still waits well after the first one ended, or it is gone.
        let condition = format!(
            "SELECT coalesce(bool_or(state_change > '{ended}'::timestamptz + interval '20 ms' \
                     AND state = 'idle in transaction' AND query LIKE '%pg_prepared_xacts%'), \
                 true) FROM pg_stat_activity \
             WHERE datname = current_database() AND usename = '{owner}' AND pid <> {process}"
        );
        database.until(&condition).await;
        run(&mut second, "COMMIT").await;
    };
    let (done, ()) = tokio::join!(prepare(&role, ROOT), gives);
    let said = format!("{:#}", done.unwrap_err());
    assert!(said.contains("could still change"), "{said}");
    assert!(said.contains(&log), "{said}");
}

/// Each waits for the open transactions of the owner, which the others are too.
#[tokio::test]
async fn runs_at_the_same_time_do_not_stop_each_other() {
    let (_database, role, _, _) = prepared_by_a_plain_owner().await;
    let (one, two, three) = tokio::join!(
        prepare(&role, ROOT),
        prepare(&role, ROOT),
        prepare(&role, ROOT)
    );
    for done in [one, two, three] {
        assert_eq!(done.unwrap(), Prepared::UpToDate);
    }
}

/// An update, in which `role` runs `grant` once the command has looked for its sessions, and
/// commits it once the command has taken its rights.
async fn updates_while_the_role_grants(
    database: &OwnDatabase,
    role: &RoleName,
    deployment: &Deployment,
    grant: String,
) -> anyhow::Result<Prepared> {
    let mut holder = database.options(None).connect().await.unwrap();
    run(
        &mut holder,
        format!(
            "BEGIN; GRANT SELECT ON {}.requests TO {role}",
            deployment.schema()
        ),
    )
    .await;
    let grants = async {
        database.until_one_waits_for(&mut holder).await;
        let mut conn = log_in(database, role).await;
        run(&mut conn, format!("BEGIN; {grant}")).await;
        run(&mut holder, "ROLLBACK").await;
        the_role_is_kept_out(database, role).await;
        run(&mut conn, "COMMIT").await;
        conn.close().await.unwrap();
    };
    tokio::join!(fixture::prepare_with_next(role, ROOT, NEXT), grants).0
}

/// Between the two transactions of an update too: the second looks for all that the first does.
#[tokio::test]
async fn a_right_to_add_code_that_a_third_role_got_meanwhile_stops_the_update() {
    let (database, role, deployment) = prepared().await;
    let third = database.service_role().await;
    let table = format!("{}.broker_identity", deployment.schema());
    database
        .change(format!(
            "GRANT REFERENCES ON {table} TO {role} WITH GRANT OPTION"
        ))
        .await;
    let grant = format!("GRANT REFERENCES (version) ON {table} TO {third}");
    let done = updates_while_the_role_grants(&database, &role, &deployment, grant).await;
    let said = format!("{:#}", done.unwrap_err());
    assert!(
        said.contains(&format!(
            "REFERENCES on {table}, which the role {third} holds"
        )),
        "{said}"
    );
    assert!(said.contains("is kept out"), "{said}");
    // The role gave it, and the next run takes it back.
    updates(&database, &role, &deployment).await;
}

/// The role lost its own right before what it gave was there to be taken with it.
#[tokio::test]
async fn a_right_that_the_role_gave_meanwhile_is_taken_back() {
    let (database, role, deployment) = prepared().await;
    let log = format!("{}.audit_entries", deployment.schema());
    database
        .change(format!("GRANT UPDATE ON {log} TO {role} WITH GRANT OPTION"))
        .await;
    let grant = format!("GRANT UPDATE (seq) ON {log} TO PUBLIC");
    updates_while_the_role_grants(&database, &role, &deployment, grant)
        .await
        .unwrap();
    assert!(!public_may_update(&database, &log).await);
}

/// It could give the service's role a right at any time after the command ended.
#[tokio::test]
async fn a_third_role_that_may_pass_on_a_right_is_refused() {
    let (database, role, deployment) = prepared().await;
    let log = format!("{}.audit_entries", deployment.schema());
    let third = database.service_role().await;
    for (right, table) in [("DELETE", &log), ("UPDATE (seq)", &log)] {
        database
            .change(format!(
                "GRANT {right} ON {table} TO {third} WITH GRANT OPTION"
            ))
            .await;
        let before = snapshot(&database.pool).await;
        for done in [
            prepare(&role, ROOT).await,
            fixture::prepare_with_next(&role, ROOT, NEXT).await,
        ] {
            let said = format!("{:#}", done.unwrap_err());
            assert!(said.contains(&log), "{said}");
            assert!(said.contains("nothing was changed"), "{said}");
        }
        assert_eq!(snapshot(&database.pool).await, before);
        database
            .change(format!("REVOKE {right} ON {table} FROM {third}"))
            .await;
    }
    updates(&database, &role, &deployment).await;
}

/// What the role is was looked at first, and it may have changed during the wait.
#[tokio::test]
async fn a_role_that_became_a_member_of_another_during_the_wait_is_refused() {
    let (database, role, deployment) = prepared().await;
    let log = format!("{}.audit_entries", deployment.schema());
    let third = database.service_role().await;
    let mut conn = gives_a_right(&database, &role, &log).await;
    let joins = async {
        command_waits_for_transactions(&database, &role, &log).await;
        database.change(format!("GRANT {third} TO {role}")).await;
        run(&mut conn, "ROLLBACK").await;
    };
    let (done, ()) = tokio::join!(prepare(&role, ROOT), joins);
    let said = format!("{:#}", done.unwrap_err());
    assert!(said.contains("it is a member of another role"), "{said}");
}

/// The names of `doors` as a refusal lists them, up to what it says next.
fn listed(mut doors: Vec<String>) -> String {
    doors.sort();
    format!("with a right to write to {}. Take that", doors.join(", "))
}

/// Who may write to a view writes to the table under it with the rights of the view's owner.
/// A rule, a parent table and a foreign key that cascades lead to it too. Each is there at the
/// same time, and a refusal names them all.
#[tokio::test]
async fn a_relation_that_leads_to_the_audit_log_stops_the_grants_and_an_update() {
    let (database, role, deployment) = prepared().await;
    let schema = deployment.schema();
    let log = format!("{schema}.audit_entries");
    let archive = format!("{schema}.audit_entries_archive_1");
    database
        .change(format!(
            "CREATE TABLE {archive} (seq bigint); CREATE SCHEMA reports"
        ))
        .await;
    let role_name = role.to_string();
    let mut doors = Vec::new();
    for (make, right, name, holder) in [
        (
            format!("CREATE VIEW reports.log AS SELECT * FROM {log}"),
            "DELETE",
            "reports.log",
            role_name.as_str(),
        ),
        (
            format!("CREATE VIEW reports.kept AS SELECT * FROM {archive}"),
            "UPDATE (seq)",
            "reports.kept",
            &role_name,
        ),
        (
            format!(
                "CREATE VIEW reports.under AS SELECT * FROM {log}; \
                 CREATE VIEW reports.above AS SELECT * FROM reports.under"
            ),
            "INSERT",
            "reports.above",
            "PUBLIC",
        ),
        (
            format!("CREATE MATERIALIZED VIEW reports.copy AS SELECT * FROM {log}"),
            "TRUNCATE",
            "reports.copy",
            &role_name,
        ),
        (
            format!(
                "CREATE TABLE reports.door (x int); CREATE RULE through AS \
                 ON INSERT TO reports.door DO ALSO DELETE FROM {log}"
            ),
            "INSERT",
            "reports.door",
            &role_name,
        ),
        (
            format!(
                "CREATE TABLE reports.parent (seq bigint); ALTER TABLE {archive} INHERIT reports.parent"
            ),
            "DELETE",
            "reports.parent",
            &role_name,
        ),
        (
            format!(
                "CREATE TABLE reports.key (seq bigint PRIMARY KEY); ALTER TABLE {archive} \
                 ADD FOREIGN KEY (seq) REFERENCES reports.key ON DELETE CASCADE"
            ),
            "DELETE",
            "reports.key",
            &role_name,
        ),
    ] {
        database
            .change(format!("{make}; GRANT {right} ON {name} TO {holder}"))
            .await;
        doors.push(name.to_owned());
    }
    let listed = listed(doors);
    let before = snapshot(&database.pool).await;
    for done in [
        prepare(&role, ROOT).await,
        fixture::prepare_with_next(&role, ROOT, NEXT).await,
    ] {
        let said = format!("{:#}", done.unwrap_err());
        assert!(said.contains(&listed), "{said}");
        assert!(said.contains("nothing was changed"), "{said}");
    }
    assert_eq!(snapshot(&database.pool).await, before);

    // To read it is no harm.
    database
        .change(format!(
            "ALTER TABLE {archive} NO INHERIT reports.parent; DROP SCHEMA reports CASCADE; \
             CREATE SCHEMA reports; CREATE VIEW reports.log AS SELECT * FROM {log}; \
             GRANT SELECT ON reports.log TO {role}"
        ))
        .await;
    assert_eq!(prepare(&role, ROOT).await.unwrap(), Prepared::UpToDate);
    updates(&database, &role, &deployment).await;
}

/// What `prepare`, an update and a start-over say when `role` can change the stored choice, which
/// stops each of them before it changes anything.
async fn refused_for_the_choice(
    database: &OwnDatabase,
    role: &RoleName,
    deployment: &Deployment,
) -> [String; 3] {
    let before = snapshot(&database.pool).await;
    let said = [
        format!("{:#}", prepare(role, ROOT).await.unwrap_err()),
        format!(
            "{:#}",
            fixture::prepare_with_next(role, ROOT, NEXT)
                .await
                .unwrap_err()
        ),
        fails(role, deployment).await,
    ];
    assert_eq!(snapshot(&database.pool).await, before);
    said
}

/// Whoever can write to one of these can store `root`, and a later start-over then needs no word.
/// Each is there at the same time, once for the role and once for PUBLIC, and a refusal names
/// them all.
#[tokio::test]
async fn a_relation_that_leads_to_the_stored_choice_stops_every_command() {
    const LAYOUT: &str = "warden_standalone.layout";
    /// What makes the relation `{door}`, which leads to `{layout}`, and a right on it.
    const DOORS: [(&str, &str, &str); 6] = [
        (
            "one",
            "CREATE VIEW {door} AS SELECT * FROM {layout}",
            "INSERT",
        ),
        (
            "two",
            "CREATE VIEW {door} AS SELECT * FROM {layout}",
            "UPDATE (administrator)",
        ),
        (
            "above",
            "CREATE VIEW {door}_under AS SELECT * FROM {layout}; \
             CREATE VIEW {door} AS SELECT * FROM {door}_under",
            "DELETE",
        ),
        (
            "door",
            "CREATE TABLE {door} (x int); CREATE RULE through AS ON INSERT TO {door} \
             DO ALSO UPDATE {layout} SET administrator = 'root'",
            "INSERT",
        ),
        (
            "parent",
            "CREATE TABLE {door} (administrator text NOT NULL); \
             ALTER TABLE {layout} INHERIT {door}",
            "TRUNCATE",
        ),
        (
            "key",
            "CREATE TABLE {door} AS SELECT administrator FROM {layout}; \
             ALTER TABLE {door} ADD PRIMARY KEY (administrator); \
             ALTER TABLE {layout} ADD FOREIGN KEY (administrator) REFERENCES {door} \
             ON UPDATE CASCADE",
            "UPDATE",
        ),
    ];
    let _sooner = fixture::wait_for_no_service();
    let (database, role, deployment) = prepared().await;
    database.change("CREATE SCHEMA reports").await;
    let role_name = role.to_string();
    let mut doors = Vec::new();
    for (whose, holder) in [("roles", role_name.as_str()), ("everyones", "PUBLIC")] {
        for (name, make, right) in DOORS {
            let door = format!("reports.{whose}_{name}");
            let make = make.replace("{door}", &door).replace("{layout}", LAYOUT);
            database
                .change(format!("{make}; GRANT {right} ON {door} TO {holder}"))
                .await;
            doors.push(door);
        }
    }
    let listed = listed(doors);
    for said in refused_for_the_choice(&database, &role, &deployment).await {
        assert!(said.contains(&listed), "{said}");
        assert!(said.contains("who may start over"), "{said}");
        assert!(said.contains("nothing was changed"), "{said}");
    }

    // To read it is no harm.
    database
        .change(format!(
            "ALTER TABLE {LAYOUT} NO INHERIT reports.roles_parent, \
                 NO INHERIT reports.everyones_parent; \
             DROP SCHEMA reports CASCADE; CREATE SCHEMA reports; \
             CREATE VIEW reports.choice AS SELECT * FROM {LAYOUT}; \
             GRANT SELECT ON reports.choice TO {role}"
        ))
        .await;
    assert_eq!(prepare(&role, ROOT).await.unwrap(), Prepared::UpToDate);
    updates(&database, &role, &deployment).await;
}

/// The command takes back what the owner gave. These it cannot take.
#[tokio::test]
async fn a_right_on_the_stored_choice_from_another_role_stops_every_command() {
    let _sooner = fixture::wait_for_no_service();
    let (database, role, deployment) = prepared().await;
    let layout = "warden_standalone.layout";
    let third = database.service_role().await;
    for right in ["INSERT", "UPDATE (administrator)", "DELETE", "TRUNCATE"] {
        database
            .change(format!(
                "GRANT {right} ON {layout} TO {third} WITH GRANT OPTION; \
                 GRANT USAGE ON SCHEMA warden_standalone TO {third}; SET ROLE {third}; \
                 GRANT {right} ON {layout} TO {role}; RESET ROLE"
            ))
            .await;
        for said in refused_for_the_choice(&database, &role, &deployment).await {
            assert!(said.contains(layout), "{said}");
            assert!(said.contains("Take that"), "{said}");
        }
        // Now as a member of the one that has it.
        database
            .change(format!(
                "REVOKE {right} ON {layout} FROM {third} CASCADE; \
                 GRANT {right} ON {layout} TO {third}; GRANT {third} TO {role}"
            ))
            .await;
        for said in refused_for_the_choice(&database, &role, &deployment).await {
            assert!(said.contains("a member of another role"), "{said}");
        }
        database
            .change(format!(
                "REVOKE {third} FROM {role}; REVOKE {right} ON {layout} FROM {third}"
            ))
            .await;
    }
    updates(&database, &role, &deployment).await;
}

/// A right that only the last look can see, as it is given while the command runs.
#[tokio::test]
async fn a_way_to_the_stored_choice_that_opens_during_a_run_stops_it() {
    const GIVES: &str = "GRANT UPDATE ON reports.choice TO PUBLIC;
        ALTER TABLE broker_identity DROP CONSTRAINT broker_identity_version_check;
        UPDATE broker_identity SET version = version + 1;";
    let _sooner = fixture::wait_for_no_service();
    let (database, role, deployment) = prepared().await;
    let layout = "warden_standalone.layout";
    database
        .change(format!(
            "CREATE SCHEMA reports; CREATE VIEW reports.choice AS SELECT * FROM {layout}"
        ))
        .await;
    let error = fixture::prepare_with_next(&role, ROOT, GIVES)
        .await
        .unwrap_err();
    let said = format!("{error:#}");
    assert!(said.contains("to write to reports.choice."), "{said}");
    lets_nobody_in(&database, &role, &deployment, &said).await;

    assert_eq!(prepare(&role, ROOT).await.unwrap(), Prepared::UpToDate);
    let gives = format!("GRANT UPDATE ON reports.choice TO {role}");
    when_dropped(&database, deployment.schema(), &gives).await;
    let said = fails(&role, &deployment).await;
    assert!(said.contains("to write to reports.choice."), "{said}");
    is_kept_out(&database, &role, &deployment, &said).await;
    nothing_when_dropped(&database).await;

    // Beside the service, the grants are committed before the last look, which waits for `conn`.
    assert_eq!(prepare(&role, ROOT).await.unwrap(), Prepared::UpToDate);
    database
        .change(format!("GRANT UPDATE ON {layout} TO {role}"))
        .await;
    let mut conn = log_in(&database, &role).await;
    run(&mut conn, "BEGIN; SELECT pg_current_xact_id()").await;
    let opens = async {
        command_waits_for_transactions(&database, &role, layout).await;
        database.change(gives).await;
        run(&mut conn, "ROLLBACK").await;
    };
    let (done, ()) = tokio::join!(prepare(&role, ROOT), opens);
    let said = format!("{:#}", done.unwrap_err());
    assert!(said.contains("the grants are set"), "{said}");
    assert!(said.contains("to write to reports.choice."), "{said}");
}

/// The grants themselves would give the role rights on it.
#[tokio::test]
async fn a_view_of_the_log_among_wardens_tables_stops_the_grants_and_an_update() {
    let (database, role, deployment) = prepared().await;
    let schema = deployment.schema();
    let view = format!("{schema}.by_hand");
    database
        .change(format!(
            "CREATE VIEW {view} AS SELECT * FROM {schema}.audit_entries"
        ))
        .await;
    for done in [
        prepare(&role, ROOT).await,
        fixture::prepare_with_next(&role, ROOT, NEXT).await,
    ] {
        let said = format!("{:#}", done.unwrap_err());
        assert!(said.contains(&view), "{said}");
    }
    database.change(format!("DROP VIEW {view}")).await;
    updates(&database, &role, &deployment).await;
}

mod stress {
    #[test]
    fn r000() {
        super::a_transaction_that_is_prepared_during_the_wait_is_not_taken_for_ended();
    }
    #[test]
    fn r001() {
        super::a_transaction_that_is_prepared_during_the_wait_is_not_taken_for_ended();
    }
    #[test]
    fn r002() {
        super::a_transaction_that_is_prepared_during_the_wait_is_not_taken_for_ended();
    }
    #[test]
    fn r003() {
        super::a_transaction_that_is_prepared_during_the_wait_is_not_taken_for_ended();
    }
    #[test]
    fn r004() {
        super::a_transaction_that_is_prepared_during_the_wait_is_not_taken_for_ended();
    }
    #[test]
    fn r005() {
        super::a_transaction_that_is_prepared_during_the_wait_is_not_taken_for_ended();
    }
    #[test]
    fn r006() {
        super::a_transaction_that_is_prepared_during_the_wait_is_not_taken_for_ended();
    }
    #[test]
    fn r007() {
        super::a_transaction_that_is_prepared_during_the_wait_is_not_taken_for_ended();
    }
    #[test]
    fn r008() {
        super::a_transaction_that_is_prepared_during_the_wait_is_not_taken_for_ended();
    }
    #[test]
    fn r009() {
        super::a_transaction_that_is_prepared_during_the_wait_is_not_taken_for_ended();
    }
    #[test]
    fn r010() {
        super::a_transaction_that_is_prepared_during_the_wait_is_not_taken_for_ended();
    }
    #[test]
    fn r011() {
        super::a_transaction_that_is_prepared_during_the_wait_is_not_taken_for_ended();
    }
    #[test]
    fn r012() {
        super::a_transaction_that_is_prepared_during_the_wait_is_not_taken_for_ended();
    }
    #[test]
    fn r013() {
        super::a_transaction_that_is_prepared_during_the_wait_is_not_taken_for_ended();
    }
    #[test]
    fn r014() {
        super::a_transaction_that_is_prepared_during_the_wait_is_not_taken_for_ended();
    }
    #[test]
    fn r015() {
        super::a_transaction_that_is_prepared_during_the_wait_is_not_taken_for_ended();
    }
    #[test]
    fn r016() {
        super::a_transaction_that_is_prepared_during_the_wait_is_not_taken_for_ended();
    }
    #[test]
    fn r017() {
        super::a_transaction_that_is_prepared_during_the_wait_is_not_taken_for_ended();
    }
    #[test]
    fn r018() {
        super::a_transaction_that_is_prepared_during_the_wait_is_not_taken_for_ended();
    }
    #[test]
    fn r019() {
        super::a_transaction_that_is_prepared_during_the_wait_is_not_taken_for_ended();
    }
    #[test]
    fn r020() {
        super::a_transaction_that_is_prepared_during_the_wait_is_not_taken_for_ended();
    }
    #[test]
    fn r021() {
        super::a_transaction_that_is_prepared_during_the_wait_is_not_taken_for_ended();
    }
    #[test]
    fn r022() {
        super::a_transaction_that_is_prepared_during_the_wait_is_not_taken_for_ended();
    }
    #[test]
    fn r023() {
        super::a_transaction_that_is_prepared_during_the_wait_is_not_taken_for_ended();
    }
    #[test]
    fn r024() {
        super::a_transaction_that_is_prepared_during_the_wait_is_not_taken_for_ended();
    }
    #[test]
    fn r025() {
        super::a_transaction_that_is_prepared_during_the_wait_is_not_taken_for_ended();
    }
    #[test]
    fn r026() {
        super::a_transaction_that_is_prepared_during_the_wait_is_not_taken_for_ended();
    }
    #[test]
    fn r027() {
        super::a_transaction_that_is_prepared_during_the_wait_is_not_taken_for_ended();
    }
    #[test]
    fn r028() {
        super::a_transaction_that_is_prepared_during_the_wait_is_not_taken_for_ended();
    }
    #[test]
    fn r029() {
        super::a_transaction_that_is_prepared_during_the_wait_is_not_taken_for_ended();
    }
    #[test]
    fn r030() {
        super::a_transaction_that_is_prepared_during_the_wait_is_not_taken_for_ended();
    }
    #[test]
    fn r031() {
        super::a_transaction_that_is_prepared_during_the_wait_is_not_taken_for_ended();
    }
    #[test]
    fn r032() {
        super::a_transaction_that_is_prepared_during_the_wait_is_not_taken_for_ended();
    }
    #[test]
    fn r033() {
        super::a_transaction_that_is_prepared_during_the_wait_is_not_taken_for_ended();
    }
    #[test]
    fn r034() {
        super::a_transaction_that_is_prepared_during_the_wait_is_not_taken_for_ended();
    }
    #[test]
    fn r035() {
        super::a_transaction_that_is_prepared_during_the_wait_is_not_taken_for_ended();
    }
    #[test]
    fn r036() {
        super::a_transaction_that_is_prepared_during_the_wait_is_not_taken_for_ended();
    }
    #[test]
    fn r037() {
        super::a_transaction_that_is_prepared_during_the_wait_is_not_taken_for_ended();
    }
    #[test]
    fn r038() {
        super::a_transaction_that_is_prepared_during_the_wait_is_not_taken_for_ended();
    }
    #[test]
    fn r039() {
        super::a_transaction_that_is_prepared_during_the_wait_is_not_taken_for_ended();
    }
    #[test]
    fn r040() {
        super::a_transaction_that_is_prepared_during_the_wait_is_not_taken_for_ended();
    }
    #[test]
    fn r041() {
        super::a_transaction_that_is_prepared_during_the_wait_is_not_taken_for_ended();
    }
    #[test]
    fn r042() {
        super::a_transaction_that_is_prepared_during_the_wait_is_not_taken_for_ended();
    }
    #[test]
    fn r043() {
        super::a_transaction_that_is_prepared_during_the_wait_is_not_taken_for_ended();
    }
    #[test]
    fn r044() {
        super::a_transaction_that_is_prepared_during_the_wait_is_not_taken_for_ended();
    }
    #[test]
    fn r045() {
        super::a_transaction_that_is_prepared_during_the_wait_is_not_taken_for_ended();
    }
    #[test]
    fn r046() {
        super::a_transaction_that_is_prepared_during_the_wait_is_not_taken_for_ended();
    }
    #[test]
    fn r047() {
        super::a_transaction_that_is_prepared_during_the_wait_is_not_taken_for_ended();
    }
    #[test]
    fn r048() {
        super::a_transaction_that_is_prepared_during_the_wait_is_not_taken_for_ended();
    }
    #[test]
    fn r049() {
        super::a_transaction_that_is_prepared_during_the_wait_is_not_taken_for_ended();
    }
    #[test]
    fn r050() {
        super::a_transaction_that_is_prepared_during_the_wait_is_not_taken_for_ended();
    }
    #[test]
    fn r051() {
        super::a_transaction_that_is_prepared_during_the_wait_is_not_taken_for_ended();
    }
    #[test]
    fn r052() {
        super::a_transaction_that_is_prepared_during_the_wait_is_not_taken_for_ended();
    }
    #[test]
    fn r053() {
        super::a_transaction_that_is_prepared_during_the_wait_is_not_taken_for_ended();
    }
    #[test]
    fn r054() {
        super::a_transaction_that_is_prepared_during_the_wait_is_not_taken_for_ended();
    }
    #[test]
    fn r055() {
        super::a_transaction_that_is_prepared_during_the_wait_is_not_taken_for_ended();
    }
    #[test]
    fn r056() {
        super::a_transaction_that_is_prepared_during_the_wait_is_not_taken_for_ended();
    }
    #[test]
    fn r057() {
        super::a_transaction_that_is_prepared_during_the_wait_is_not_taken_for_ended();
    }
    #[test]
    fn r058() {
        super::a_transaction_that_is_prepared_during_the_wait_is_not_taken_for_ended();
    }
    #[test]
    fn r059() {
        super::a_transaction_that_is_prepared_during_the_wait_is_not_taken_for_ended();
    }
    #[test]
    fn r060() {
        super::a_transaction_that_is_prepared_during_the_wait_is_not_taken_for_ended();
    }
    #[test]
    fn r061() {
        super::a_transaction_that_is_prepared_during_the_wait_is_not_taken_for_ended();
    }
    #[test]
    fn r062() {
        super::a_transaction_that_is_prepared_during_the_wait_is_not_taken_for_ended();
    }
    #[test]
    fn r063() {
        super::a_transaction_that_is_prepared_during_the_wait_is_not_taken_for_ended();
    }
    #[test]
    fn r064() {
        super::a_transaction_that_is_prepared_during_the_wait_is_not_taken_for_ended();
    }
    #[test]
    fn r065() {
        super::a_transaction_that_is_prepared_during_the_wait_is_not_taken_for_ended();
    }
    #[test]
    fn r066() {
        super::a_transaction_that_is_prepared_during_the_wait_is_not_taken_for_ended();
    }
    #[test]
    fn r067() {
        super::a_transaction_that_is_prepared_during_the_wait_is_not_taken_for_ended();
    }
    #[test]
    fn r068() {
        super::a_transaction_that_is_prepared_during_the_wait_is_not_taken_for_ended();
    }
    #[test]
    fn r069() {
        super::a_transaction_that_is_prepared_during_the_wait_is_not_taken_for_ended();
    }
    #[test]
    fn r070() {
        super::a_transaction_that_is_prepared_during_the_wait_is_not_taken_for_ended();
    }
    #[test]
    fn r071() {
        super::a_transaction_that_is_prepared_during_the_wait_is_not_taken_for_ended();
    }
    #[test]
    fn r072() {
        super::a_transaction_that_is_prepared_during_the_wait_is_not_taken_for_ended();
    }
    #[test]
    fn r073() {
        super::a_transaction_that_is_prepared_during_the_wait_is_not_taken_for_ended();
    }
    #[test]
    fn r074() {
        super::a_transaction_that_is_prepared_during_the_wait_is_not_taken_for_ended();
    }
    #[test]
    fn r075() {
        super::a_transaction_that_is_prepared_during_the_wait_is_not_taken_for_ended();
    }
    #[test]
    fn r076() {
        super::a_transaction_that_is_prepared_during_the_wait_is_not_taken_for_ended();
    }
    #[test]
    fn r077() {
        super::a_transaction_that_is_prepared_during_the_wait_is_not_taken_for_ended();
    }
    #[test]
    fn r078() {
        super::a_transaction_that_is_prepared_during_the_wait_is_not_taken_for_ended();
    }
    #[test]
    fn r079() {
        super::a_transaction_that_is_prepared_during_the_wait_is_not_taken_for_ended();
    }
    #[test]
    fn r080() {
        super::a_transaction_that_is_prepared_during_the_wait_is_not_taken_for_ended();
    }
    #[test]
    fn r081() {
        super::a_transaction_that_is_prepared_during_the_wait_is_not_taken_for_ended();
    }
    #[test]
    fn r082() {
        super::a_transaction_that_is_prepared_during_the_wait_is_not_taken_for_ended();
    }
    #[test]
    fn r083() {
        super::a_transaction_that_is_prepared_during_the_wait_is_not_taken_for_ended();
    }
    #[test]
    fn r084() {
        super::a_transaction_that_is_prepared_during_the_wait_is_not_taken_for_ended();
    }
    #[test]
    fn r085() {
        super::a_transaction_that_is_prepared_during_the_wait_is_not_taken_for_ended();
    }
    #[test]
    fn r086() {
        super::a_transaction_that_is_prepared_during_the_wait_is_not_taken_for_ended();
    }
    #[test]
    fn r087() {
        super::a_transaction_that_is_prepared_during_the_wait_is_not_taken_for_ended();
    }
    #[test]
    fn r088() {
        super::a_transaction_that_is_prepared_during_the_wait_is_not_taken_for_ended();
    }
    #[test]
    fn r089() {
        super::a_transaction_that_is_prepared_during_the_wait_is_not_taken_for_ended();
    }
    #[test]
    fn r090() {
        super::a_transaction_that_is_prepared_during_the_wait_is_not_taken_for_ended();
    }
    #[test]
    fn r091() {
        super::a_transaction_that_is_prepared_during_the_wait_is_not_taken_for_ended();
    }
    #[test]
    fn r092() {
        super::a_transaction_that_is_prepared_during_the_wait_is_not_taken_for_ended();
    }
    #[test]
    fn r093() {
        super::a_transaction_that_is_prepared_during_the_wait_is_not_taken_for_ended();
    }
    #[test]
    fn r094() {
        super::a_transaction_that_is_prepared_during_the_wait_is_not_taken_for_ended();
    }
    #[test]
    fn r095() {
        super::a_transaction_that_is_prepared_during_the_wait_is_not_taken_for_ended();
    }
    #[test]
    fn r096() {
        super::a_transaction_that_is_prepared_during_the_wait_is_not_taken_for_ended();
    }
    #[test]
    fn r097() {
        super::a_transaction_that_is_prepared_during_the_wait_is_not_taken_for_ended();
    }
    #[test]
    fn r098() {
        super::a_transaction_that_is_prepared_during_the_wait_is_not_taken_for_ended();
    }
    #[test]
    fn r099() {
        super::a_transaction_that_is_prepared_during_the_wait_is_not_taken_for_ended();
    }
    #[test]
    fn r100() {
        super::a_transaction_that_is_prepared_during_the_wait_is_not_taken_for_ended();
    }
    #[test]
    fn r101() {
        super::a_transaction_that_is_prepared_during_the_wait_is_not_taken_for_ended();
    }
    #[test]
    fn r102() {
        super::a_transaction_that_is_prepared_during_the_wait_is_not_taken_for_ended();
    }
    #[test]
    fn r103() {
        super::a_transaction_that_is_prepared_during_the_wait_is_not_taken_for_ended();
    }
    #[test]
    fn r104() {
        super::a_transaction_that_is_prepared_during_the_wait_is_not_taken_for_ended();
    }
    #[test]
    fn r105() {
        super::a_transaction_that_is_prepared_during_the_wait_is_not_taken_for_ended();
    }
    #[test]
    fn r106() {
        super::a_transaction_that_is_prepared_during_the_wait_is_not_taken_for_ended();
    }
    #[test]
    fn r107() {
        super::a_transaction_that_is_prepared_during_the_wait_is_not_taken_for_ended();
    }
    #[test]
    fn r108() {
        super::a_transaction_that_is_prepared_during_the_wait_is_not_taken_for_ended();
    }
    #[test]
    fn r109() {
        super::a_transaction_that_is_prepared_during_the_wait_is_not_taken_for_ended();
    }
    #[test]
    fn r110() {
        super::a_transaction_that_is_prepared_during_the_wait_is_not_taken_for_ended();
    }
    #[test]
    fn r111() {
        super::a_transaction_that_is_prepared_during_the_wait_is_not_taken_for_ended();
    }
    #[test]
    fn r112() {
        super::a_transaction_that_is_prepared_during_the_wait_is_not_taken_for_ended();
    }
    #[test]
    fn r113() {
        super::a_transaction_that_is_prepared_during_the_wait_is_not_taken_for_ended();
    }
    #[test]
    fn r114() {
        super::a_transaction_that_is_prepared_during_the_wait_is_not_taken_for_ended();
    }
    #[test]
    fn r115() {
        super::a_transaction_that_is_prepared_during_the_wait_is_not_taken_for_ended();
    }
    #[test]
    fn r116() {
        super::a_transaction_that_is_prepared_during_the_wait_is_not_taken_for_ended();
    }
    #[test]
    fn r117() {
        super::a_transaction_that_is_prepared_during_the_wait_is_not_taken_for_ended();
    }
    #[test]
    fn r118() {
        super::a_transaction_that_is_prepared_during_the_wait_is_not_taken_for_ended();
    }
    #[test]
    fn r119() {
        super::a_transaction_that_is_prepared_during_the_wait_is_not_taken_for_ended();
    }
    #[test]
    fn r120() {
        super::a_transaction_that_is_prepared_during_the_wait_is_not_taken_for_ended();
    }
    #[test]
    fn r121() {
        super::a_transaction_that_is_prepared_during_the_wait_is_not_taken_for_ended();
    }
    #[test]
    fn r122() {
        super::a_transaction_that_is_prepared_during_the_wait_is_not_taken_for_ended();
    }
    #[test]
    fn r123() {
        super::a_transaction_that_is_prepared_during_the_wait_is_not_taken_for_ended();
    }
    #[test]
    fn r124() {
        super::a_transaction_that_is_prepared_during_the_wait_is_not_taken_for_ended();
    }
    #[test]
    fn r125() {
        super::a_transaction_that_is_prepared_during_the_wait_is_not_taken_for_ended();
    }
    #[test]
    fn r126() {
        super::a_transaction_that_is_prepared_during_the_wait_is_not_taken_for_ended();
    }
    #[test]
    fn r127() {
        super::a_transaction_that_is_prepared_during_the_wait_is_not_taken_for_ended();
    }
    #[test]
    fn r128() {
        super::a_transaction_that_is_prepared_during_the_wait_is_not_taken_for_ended();
    }
    #[test]
    fn r129() {
        super::a_transaction_that_is_prepared_during_the_wait_is_not_taken_for_ended();
    }
    #[test]
    fn r130() {
        super::a_transaction_that_is_prepared_during_the_wait_is_not_taken_for_ended();
    }
    #[test]
    fn r131() {
        super::a_transaction_that_is_prepared_during_the_wait_is_not_taken_for_ended();
    }
    #[test]
    fn r132() {
        super::a_transaction_that_is_prepared_during_the_wait_is_not_taken_for_ended();
    }
    #[test]
    fn r133() {
        super::a_transaction_that_is_prepared_during_the_wait_is_not_taken_for_ended();
    }
    #[test]
    fn r134() {
        super::a_transaction_that_is_prepared_during_the_wait_is_not_taken_for_ended();
    }
    #[test]
    fn r135() {
        super::a_transaction_that_is_prepared_during_the_wait_is_not_taken_for_ended();
    }
    #[test]
    fn r136() {
        super::a_transaction_that_is_prepared_during_the_wait_is_not_taken_for_ended();
    }
    #[test]
    fn r137() {
        super::a_transaction_that_is_prepared_during_the_wait_is_not_taken_for_ended();
    }
    #[test]
    fn r138() {
        super::a_transaction_that_is_prepared_during_the_wait_is_not_taken_for_ended();
    }
    #[test]
    fn r139() {
        super::a_transaction_that_is_prepared_during_the_wait_is_not_taken_for_ended();
    }
    #[test]
    fn r140() {
        super::a_transaction_that_is_prepared_during_the_wait_is_not_taken_for_ended();
    }
    #[test]
    fn r141() {
        super::a_transaction_that_is_prepared_during_the_wait_is_not_taken_for_ended();
    }
    #[test]
    fn r142() {
        super::a_transaction_that_is_prepared_during_the_wait_is_not_taken_for_ended();
    }
    #[test]
    fn r143() {
        super::a_transaction_that_is_prepared_during_the_wait_is_not_taken_for_ended();
    }
    #[test]
    fn r144() {
        super::a_transaction_that_is_prepared_during_the_wait_is_not_taken_for_ended();
    }
    #[test]
    fn r145() {
        super::a_transaction_that_is_prepared_during_the_wait_is_not_taken_for_ended();
    }
    #[test]
    fn r146() {
        super::a_transaction_that_is_prepared_during_the_wait_is_not_taken_for_ended();
    }
    #[test]
    fn r147() {
        super::a_transaction_that_is_prepared_during_the_wait_is_not_taken_for_ended();
    }
    #[test]
    fn r148() {
        super::a_transaction_that_is_prepared_during_the_wait_is_not_taken_for_ended();
    }
    #[test]
    fn r149() {
        super::a_transaction_that_is_prepared_during_the_wait_is_not_taken_for_ended();
    }
    #[test]
    fn s000() {
        super::a_transaction_that_began_during_the_wait_is_waited_for_too();
    }
    #[test]
    fn s001() {
        super::a_transaction_that_began_during_the_wait_is_waited_for_too();
    }
    #[test]
    fn s002() {
        super::a_transaction_that_began_during_the_wait_is_waited_for_too();
    }
    #[test]
    fn s003() {
        super::a_transaction_that_began_during_the_wait_is_waited_for_too();
    }
    #[test]
    fn s004() {
        super::a_transaction_that_began_during_the_wait_is_waited_for_too();
    }
    #[test]
    fn s005() {
        super::a_transaction_that_began_during_the_wait_is_waited_for_too();
    }
    #[test]
    fn s006() {
        super::a_transaction_that_began_during_the_wait_is_waited_for_too();
    }
    #[test]
    fn s007() {
        super::a_transaction_that_began_during_the_wait_is_waited_for_too();
    }
    #[test]
    fn s008() {
        super::a_transaction_that_began_during_the_wait_is_waited_for_too();
    }
    #[test]
    fn s009() {
        super::a_transaction_that_began_during_the_wait_is_waited_for_too();
    }
    #[test]
    fn s010() {
        super::a_transaction_that_began_during_the_wait_is_waited_for_too();
    }
    #[test]
    fn s011() {
        super::a_transaction_that_began_during_the_wait_is_waited_for_too();
    }
    #[test]
    fn s012() {
        super::a_transaction_that_began_during_the_wait_is_waited_for_too();
    }
    #[test]
    fn s013() {
        super::a_transaction_that_began_during_the_wait_is_waited_for_too();
    }
    #[test]
    fn s014() {
        super::a_transaction_that_began_during_the_wait_is_waited_for_too();
    }
    #[test]
    fn s015() {
        super::a_transaction_that_began_during_the_wait_is_waited_for_too();
    }
    #[test]
    fn s016() {
        super::a_transaction_that_began_during_the_wait_is_waited_for_too();
    }
    #[test]
    fn s017() {
        super::a_transaction_that_began_during_the_wait_is_waited_for_too();
    }
    #[test]
    fn s018() {
        super::a_transaction_that_began_during_the_wait_is_waited_for_too();
    }
    #[test]
    fn s019() {
        super::a_transaction_that_began_during_the_wait_is_waited_for_too();
    }
    #[test]
    fn s020() {
        super::a_transaction_that_began_during_the_wait_is_waited_for_too();
    }
    #[test]
    fn s021() {
        super::a_transaction_that_began_during_the_wait_is_waited_for_too();
    }
    #[test]
    fn s022() {
        super::a_transaction_that_began_during_the_wait_is_waited_for_too();
    }
    #[test]
    fn s023() {
        super::a_transaction_that_began_during_the_wait_is_waited_for_too();
    }
    #[test]
    fn s024() {
        super::a_transaction_that_began_during_the_wait_is_waited_for_too();
    }
    #[test]
    fn s025() {
        super::a_transaction_that_began_during_the_wait_is_waited_for_too();
    }
    #[test]
    fn s026() {
        super::a_transaction_that_began_during_the_wait_is_waited_for_too();
    }
    #[test]
    fn s027() {
        super::a_transaction_that_began_during_the_wait_is_waited_for_too();
    }
    #[test]
    fn s028() {
        super::a_transaction_that_began_during_the_wait_is_waited_for_too();
    }
    #[test]
    fn s029() {
        super::a_transaction_that_began_during_the_wait_is_waited_for_too();
    }
    #[test]
    fn s030() {
        super::a_transaction_that_began_during_the_wait_is_waited_for_too();
    }
    #[test]
    fn s031() {
        super::a_transaction_that_began_during_the_wait_is_waited_for_too();
    }
    #[test]
    fn s032() {
        super::a_transaction_that_began_during_the_wait_is_waited_for_too();
    }
    #[test]
    fn s033() {
        super::a_transaction_that_began_during_the_wait_is_waited_for_too();
    }
    #[test]
    fn s034() {
        super::a_transaction_that_began_during_the_wait_is_waited_for_too();
    }
    #[test]
    fn s035() {
        super::a_transaction_that_began_during_the_wait_is_waited_for_too();
    }
    #[test]
    fn s036() {
        super::a_transaction_that_began_during_the_wait_is_waited_for_too();
    }
    #[test]
    fn s037() {
        super::a_transaction_that_began_during_the_wait_is_waited_for_too();
    }
    #[test]
    fn s038() {
        super::a_transaction_that_began_during_the_wait_is_waited_for_too();
    }
    #[test]
    fn s039() {
        super::a_transaction_that_began_during_the_wait_is_waited_for_too();
    }
    #[test]
    fn s040() {
        super::a_transaction_that_began_during_the_wait_is_waited_for_too();
    }
    #[test]
    fn s041() {
        super::a_transaction_that_began_during_the_wait_is_waited_for_too();
    }
    #[test]
    fn s042() {
        super::a_transaction_that_began_during_the_wait_is_waited_for_too();
    }
    #[test]
    fn s043() {
        super::a_transaction_that_began_during_the_wait_is_waited_for_too();
    }
    #[test]
    fn s044() {
        super::a_transaction_that_began_during_the_wait_is_waited_for_too();
    }
    #[test]
    fn s045() {
        super::a_transaction_that_began_during_the_wait_is_waited_for_too();
    }
    #[test]
    fn s046() {
        super::a_transaction_that_began_during_the_wait_is_waited_for_too();
    }
    #[test]
    fn s047() {
        super::a_transaction_that_began_during_the_wait_is_waited_for_too();
    }
    #[test]
    fn s048() {
        super::a_transaction_that_began_during_the_wait_is_waited_for_too();
    }
    #[test]
    fn s049() {
        super::a_transaction_that_began_during_the_wait_is_waited_for_too();
    }
    #[test]
    #[should_panic]
    fn m000() {
        super::a_transaction_that_began_during_the_wait_is_waited_for_too();
    }
    #[test]
    #[should_panic]
    fn m001() {
        super::a_transaction_that_began_during_the_wait_is_waited_for_too();
    }
    #[test]
    #[should_panic]
    fn m002() {
        super::a_transaction_that_began_during_the_wait_is_waited_for_too();
    }
    #[test]
    #[should_panic]
    fn m003() {
        super::a_transaction_that_began_during_the_wait_is_waited_for_too();
    }
    #[test]
    #[should_panic]
    fn m004() {
        super::a_transaction_that_began_during_the_wait_is_waited_for_too();
    }
    #[test]
    #[should_panic]
    fn m005() {
        super::a_transaction_that_began_during_the_wait_is_waited_for_too();
    }
    #[test]
    #[should_panic]
    fn m006() {
        super::a_transaction_that_began_during_the_wait_is_waited_for_too();
    }
    #[test]
    #[should_panic]
    fn m007() {
        super::a_transaction_that_began_during_the_wait_is_waited_for_too();
    }
    #[test]
    #[should_panic]
    fn m008() {
        super::a_transaction_that_began_during_the_wait_is_waited_for_too();
    }
    #[test]
    #[should_panic]
    fn m009() {
        super::a_transaction_that_began_during_the_wait_is_waited_for_too();
    }
    #[test]
    #[should_panic]
    fn m010() {
        super::a_transaction_that_began_during_the_wait_is_waited_for_too();
    }
    #[test]
    #[should_panic]
    fn m011() {
        super::a_transaction_that_began_during_the_wait_is_waited_for_too();
    }
    #[test]
    #[should_panic]
    fn m012() {
        super::a_transaction_that_began_during_the_wait_is_waited_for_too();
    }
    #[test]
    #[should_panic]
    fn m013() {
        super::a_transaction_that_began_during_the_wait_is_waited_for_too();
    }
    #[test]
    #[should_panic]
    fn m014() {
        super::a_transaction_that_began_during_the_wait_is_waited_for_too();
    }
    #[test]
    #[should_panic]
    fn m015() {
        super::a_transaction_that_began_during_the_wait_is_waited_for_too();
    }
    #[test]
    #[should_panic]
    fn m016() {
        super::a_transaction_that_began_during_the_wait_is_waited_for_too();
    }
    #[test]
    #[should_panic]
    fn m017() {
        super::a_transaction_that_began_during_the_wait_is_waited_for_too();
    }
    #[test]
    #[should_panic]
    fn m018() {
        super::a_transaction_that_began_during_the_wait_is_waited_for_too();
    }
    #[test]
    #[should_panic]
    fn m019() {
        super::a_transaction_that_began_during_the_wait_is_waited_for_too();
    }
    #[test]
    #[should_panic]
    fn m020() {
        super::a_transaction_that_began_during_the_wait_is_waited_for_too();
    }
    #[test]
    #[should_panic]
    fn m021() {
        super::a_transaction_that_began_during_the_wait_is_waited_for_too();
    }
    #[test]
    #[should_panic]
    fn m022() {
        super::a_transaction_that_began_during_the_wait_is_waited_for_too();
    }
    #[test]
    #[should_panic]
    fn m023() {
        super::a_transaction_that_began_during_the_wait_is_waited_for_too();
    }
    #[test]
    #[should_panic]
    fn m024() {
        super::a_transaction_that_began_during_the_wait_is_waited_for_too();
    }
    #[test]
    #[should_panic]
    fn m025() {
        super::a_transaction_that_began_during_the_wait_is_waited_for_too();
    }
    #[test]
    #[should_panic]
    fn m026() {
        super::a_transaction_that_began_during_the_wait_is_waited_for_too();
    }
    #[test]
    #[should_panic]
    fn m027() {
        super::a_transaction_that_began_during_the_wait_is_waited_for_too();
    }
    #[test]
    #[should_panic]
    fn m028() {
        super::a_transaction_that_began_during_the_wait_is_waited_for_too();
    }
    #[test]
    #[should_panic]
    fn m029() {
        super::a_transaction_that_began_during_the_wait_is_waited_for_too();
    }
    #[test]
    #[should_panic]
    fn m030() {
        super::a_transaction_that_began_during_the_wait_is_waited_for_too();
    }
    #[test]
    #[should_panic]
    fn m031() {
        super::a_transaction_that_began_during_the_wait_is_waited_for_too();
    }
    #[test]
    #[should_panic]
    fn m032() {
        super::a_transaction_that_began_during_the_wait_is_waited_for_too();
    }
    #[test]
    #[should_panic]
    fn m033() {
        super::a_transaction_that_began_during_the_wait_is_waited_for_too();
    }
    #[test]
    #[should_panic]
    fn m034() {
        super::a_transaction_that_began_during_the_wait_is_waited_for_too();
    }
    #[test]
    #[should_panic]
    fn m035() {
        super::a_transaction_that_began_during_the_wait_is_waited_for_too();
    }
    #[test]
    #[should_panic]
    fn m036() {
        super::a_transaction_that_began_during_the_wait_is_waited_for_too();
    }
    #[test]
    #[should_panic]
    fn m037() {
        super::a_transaction_that_began_during_the_wait_is_waited_for_too();
    }
    #[test]
    #[should_panic]
    fn m038() {
        super::a_transaction_that_began_during_the_wait_is_waited_for_too();
    }
    #[test]
    #[should_panic]
    fn m039() {
        super::a_transaction_that_began_during_the_wait_is_waited_for_too();
    }
}
