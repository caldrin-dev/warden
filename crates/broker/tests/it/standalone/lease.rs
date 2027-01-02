//! What the service of the standalone mode holds before it reports that it runs: the lease, and an
//! audit log that verifies and that its role cannot change.

use warden_broker::store::standalone::RoleName;

use super::others::prepared_by_a_plain_owner;
use super::serve::Service;
use super::start_over::append;
use super::update::prepared;
use crate::common::own_database::OwnDatabase;

/// Start the service on `database` as `role`, and see that it is refused with a line in its log
/// that says `why` and what to run next, and that it holds nothing then.
async fn is_refused(database: &OwnDatabase, role: &RoleName, why: &str) {
    let mut service = Service::start(database, &role.to_string()).await;
    let status = service.until("refused", Some("database_refused")).await;
    assert_eq!(status["audit_log_takes_entries"], false, "{status}");
    // Not the audit entry, which has the reason too.
    let line = service.logged("reason=\"database_refused\"").await;
    for said in [why, "prepare-database", "the administrator that you chose"] {
        assert!(line.contains(said), "{said}: {line}");
    }
    database.until(NOBODY_HOLDS_THE_LEASE).await;
}

/// [`is_refused`] on one prepared database for each of `cases`: what is done to it, `why` and what
/// undoes that, after which the service runs. `{s}` is the schema of the state and `{r}` the role.
async fn each_is_refused(cases: &[(&str, &str, &str)]) {
    let (database, role, deployment) = prepared().await;
    let named = |sql: &str| {
        sql.replace("{s}", deployment.schema())
            .replace("{r}", &role.to_string())
    };
    for (sql, why, undo) in cases {
        database.change(named(sql)).await;
        is_refused(&database, &role, why).await;
        database.change(named(undo)).await;
    }
    let service = Service::start(&database, &role.to_string()).await;
    service.until("running", None).await;
}

/// No session of this database has a lock that a program took by its number.
const NOBODY_HOLDS_THE_LEASE: &str = "SELECT NOT EXISTS (SELECT FROM pg_locks l \
    JOIN pg_database d ON d.oid = l.database \
    WHERE l.locktype = 'advisory' AND d.datname = current_database())";

#[tokio::test]
async fn a_second_service_waits_for_the_first() {
    let (database, role, _) = prepared().await;
    let role = role.to_string();
    let mut first = Service::start(&database, &role).await;
    let status = first.until("running", None).await;
    assert_eq!(status["audit_log_takes_entries"], true, "{status}");
    let second = Service::start(&database, &role).await;
    let status = second.until("waiting", Some("another_service")).await;
    assert_eq!(status["audit_log_takes_entries"], false, "{status}");
    first.stop().await;
    let status = second.until("running", None).await;
    assert_eq!(status["audit_log_takes_entries"], true, "{status}");
}

#[tokio::test]
async fn a_role_with_another_right_than_it_needs_is_refused() {
    each_is_refused(&[
        (
            "GRANT DELETE ON {s}.audit_entries TO {r}",
            "has DELETE on audit_entries",
            "REVOKE DELETE ON {s}.audit_entries FROM {r}",
        ),
        (
            "GRANT TRIGGER ON warden_standalone.deployments TO {r}",
            "has TRIGGER on warden_standalone.deployments",
            "REVOKE TRIGGER ON warden_standalone.deployments FROM {r}",
        ),
        (
            "GRANT pg_write_server_files TO {r}",
            "is a member of pg_write_server_files",
            "REVOKE pg_write_server_files FROM {r}",
        ),
        (
            "REVOKE INSERT ON {s}.audit_entries FROM {r}",
            "lacks INSERT on audit_entries",
            "GRANT INSERT ON {s}.audit_entries TO {r}",
        ),
    ])
    .await;
}

#[tokio::test]
async fn the_owner_of_the_database_is_no_role_for_the_service() {
    let (database, _, _, owner) = prepared_by_a_plain_owner().await;
    is_refused(&database, &owner, "it owns").await;
}

/// What only leads to the log, to a part that `audit accept` kept, or to the stored administrator.
#[tokio::test]
async fn a_role_with_a_way_around_to_the_log_is_refused() {
    each_is_refused(&[
        (
            "CREATE SCHEMA reports; CREATE VIEW reports.log AS SELECT * FROM {s}.audit_entries; \
             GRANT UPDATE ON reports.log TO {r}",
            "reports.log",
            "DROP SCHEMA reports CASCADE",
        ),
        (
            "CREATE TABLE {s}.audit_entries_archive_1 (seq bigint); \
             GRANT DELETE ON {s}.audit_entries_archive_1 TO {r}",
            "audit_entries_archive_1",
            "DROP TABLE {s}.audit_entries_archive_1",
        ),
        (
            "CREATE SCHEMA reports; \
             CREATE VIEW reports.choice AS SELECT * FROM warden_standalone.layout; \
             GRANT UPDATE ON reports.choice TO {r}",
            "reports.choice",
            "DROP SCHEMA reports CASCADE",
        ),
    ])
    .await;
}

#[tokio::test]
async fn a_log_that_does_not_verify_is_not_ready() {
    let (database, role, deployment) = prepared().await;
    append(&deployment, 2).await;
    let role = role.to_string();
    let mut whole = Service::start(&database, &role).await;
    whole.until("running", None).await;
    whole.stop().await;

    let schema = deployment.schema();
    database
        .change(format!("DELETE FROM {schema}.audit_entries WHERE seq = 1"))
        .await;
    let service = Service::start(&database, &role).await;
    let status = service.until("refused", Some("audit_refused")).await;
    assert_eq!(status["audit_log_takes_entries"], false, "{status}");
    database.until(NOBODY_HOLDS_THE_LEASE).await;
}

#[tokio::test]
async fn a_log_that_cannot_be_read_is_waited_for() {
    let (database, role, deployment) = prepared().await;
    let (log, role) = (
        format!("{}.audit_entries", deployment.schema()),
        role.to_string(),
    );
    database
        .change(format!("REVOKE SELECT ON {log} FROM {role}"))
        .await;
    let mut service = Service::start(&database, &role).await;
    let line = service.logged("audit_unreadable").await;
    assert!(!line.contains(&role) && !line.contains(&log), "{line}");
    let status = service.until("waiting", Some("audit_unreadable")).await;
    assert_eq!(status["audit_log_takes_entries"], false, "{status}");
    database
        .change(format!("GRANT SELECT ON {log} TO {role}"))
        .await;
    service.until("running", None).await;
}

#[tokio::test]
async fn losing_the_lease_ends_the_service() {
    let (database, role, _) = prepared().await;
    let mut service = Service::start(&database, &role.to_string()).await;
    service.until("running", None).await;
    let ended: Vec<bool> = sqlx::query_scalar(
        "SELECT pg_terminate_backend(l.pid) FROM pg_locks l \
         JOIN pg_database d ON d.oid = l.database \
         WHERE l.locktype = 'advisory' AND d.datname = current_database()",
    )
    .fetch_all(&database.pool)
    .await
    .unwrap();
    assert_eq!(ended, [true]);
    assert_eq!(service.ended().await, Some(1));
}
