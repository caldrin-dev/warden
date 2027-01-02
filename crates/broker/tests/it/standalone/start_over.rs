//! `standalone start-over`: nothing of the old deployment is left but its audit log, and what
//! another role left in the database neither runs nor gets its rights back.

use sqlx::{ConnectOptions as _, Connection as _};
use warden_broker::audit::{self, AuditEvent, AuditLog};
use warden_broker::lease::BrokerLease;
use warden_broker::standalone::administrator::{Administrator, Word};
use warden_broker::store::standalone::prepare::{Prepared, prepare};
use warden_broker::store::standalone::start_over::{Forgotten, start_over, what_is_forgotten};
use warden_broker::store::standalone::{Found, RoleName, look};
use warden_broker::store::{self, Deployment, fixture};
use warden_broker_proto::Id;

use super::others::{
    closed, command_waits_for_a_lock, log_in, prepared_by_a_plain_owner, run, the_role_is_kept_out,
    with_a_policy_of_the_roles,
};
use super::update::{plant, prepared, trap, version};
use super::{ROOT, snapshot};
use crate::common::own_database::OwnDatabase;

const ONE_OF_EACH: Forgotten = Forgotten {
    phones: 1,
    agents: 1,
    rules: 1,
    grants: 1,
};

/// An entry that waits for the log.
const WAITS: &str = r#"{"type":"agent_added","agent":"waits"}"#;

/// Give `deployment` one of each that starting over counts, and one of each that ended before.
pub(super) async fn fill(database: &OwnDatabase, deployment: &Deployment) {
    let schema = deployment.schema();
    database
        .change(format!(
            "BEGIN; SET LOCAL search_path = {schema}, pg_catalog;
             INSERT INTO trusted_apps (id, name, public_key, key_fingerprint, created_at)
                 VALUES ('app', 'desk-app', 'key', 'SHA256:app', 1);
             INSERT INTO approver_devices (id, kind, label, public_key, receipt_key, app_id,
                     passkey_id, created_at, removed_at)
                 VALUES ('phone', 'phone', 'phone', decode(repeat('04', 65), 'hex'), 'receipt',
                         'app', 'passkey', 1, NULL),
                     ('removed', 'phone', 'removed', decode(repeat('05', 65), 'hex'), 'receipt',
                         'app', 'passkey', 1, 2);
             INSERT INTO agents (name, auth_kind, public_key, key_fingerprint, created_at, revoked_at)
                 VALUES ('build-agent', 'ssh-key', 'key', 'SHA256:agent', 1, NULL),
                     ('revoked', 'ssh-key', 'other', 'SHA256:other', 1, 2);
             INSERT INTO automatic_rules (id, agent, repository, extras, revision, state, generation)
                 VALUES ('rule', 'build-agent', 'example/one', '[]', 1, 'enabled', 1),
                     ('deleted', 'build-agent', 'example/two', '[]', 1, 'deleted', 1);
             INSERT INTO requests (id, agent, fingerprint, dedupe_key, body, approval_token_hash,
                     status, created_at, expires_at)
                 VALUES ('live', 'build-agent', 'f', 'a', '{{}}', 'a', 'approved', 1, 2),
                     ('over', 'build-agent', 'f', 'b', '{{}}', 'b', 'approved', 1, 2),
                     ('ended', 'build-agent', 'f', 'c', '{{}}', 'c', 'revoked', 1, 2);
             INSERT INTO grants (id, request_id, agent, window_secs, not_before, not_after,
                     revoked_at, view)
                 VALUES ('live', 'live', 'build-agent', 60, 1, 9999999999, NULL, '{{}}'),
                     ('over', 'over', 'build-agent', 60, 1, 61, NULL, '{{}}'),
                     ('ended', 'ended', 'build-agent', 60, 1, 9999999999, 2, '{{}}');
             INSERT INTO warden_catalog.entries (item_id, vault_id, kind, name, policy)
                 VALUES ('item', 'vault', 'warden:api-secret', 'home-api', '{{}}');
             UPDATE request_limits SET max_new = 70;
             INSERT INTO unwritten_audit (event, took_effect_at, counted) VALUES ('{WAITS}', 7, 0);
             COMMIT"
        ))
        .await;
}

/// Add `count` entries to the log of `deployment`.
pub(super) async fn append(deployment: &Deployment, count: usize) {
    let pool = store::open_existing(deployment).await.unwrap();
    let log = AuditLog::open(&pool).await.unwrap();
    for _ in 0..count {
        log.append(AuditEvent::AgentAdded {
            agent: "build-agent".parse().unwrap(),
        })
        .await
        .unwrap();
    }
    pool.close().await;
}

/// The whole log of `deployment`, which verifies.
async fn exported(deployment: &Deployment) -> String {
    let pool = store::open_existing(deployment).await.unwrap();
    let mut lines = Vec::new();
    audit::export(&pool, &mut lines).await.unwrap();
    audit::verify(&pool).await.unwrap();
    pool.close().await;
    String::from_utf8(lines).unwrap()
}

async fn audience(deployment: &Deployment) -> String {
    let pool = store::open_existing(deployment).await.unwrap();
    let audience = store::audience(&pool).await.unwrap();
    pool.close().await;
    audience.to_string()
}

/// What `start_over` of `deployment` is refused for. It does not wait for the sessions that the
/// test holds, and changes nothing.
async fn refused(database: &OwnDatabase, role: &RoleName, deployment: &Deployment) -> String {
    let _at_once = fixture::wait_for_no_session();
    let before = snapshot(&database.pool).await;
    let said = fails(role, deployment).await;
    assert!(said.contains("nothing was changed"), "{said}");
    assert!(!said.contains("the planted function ran"), "{said}");
    assert_eq!(snapshot(&database.pool).await, before);
    said
}

pub(super) async fn fails(role: &RoleName, deployment: &Deployment) -> String {
    let error = start_over(deployment.id(), role, None, None)
        .await
        .unwrap_err();
    format!("{error:#}")
}

/// That `said` names both commands that let `role` in again, and that `deployment` is still in
/// use, without it.
pub(super) async fn is_kept_out(
    database: &OwnDatabase,
    role: &RoleName,
    deployment: &Deployment,
    said: &str,
) {
    for part in [
        format!(
            "start-over --service-role {role} --confirm {}",
            deployment.id()
        ),
        format!("prepare-database --service-role {role}"),
    ] {
        assert!(said.contains(&part), "{said}");
    }
    lets_nobody_in(database, role, deployment, said).await;
}

/// That `said` says that `role` is kept out, and that `deployment` is still in use, without it.
pub(super) async fn lets_nobody_in(
    database: &OwnDatabase,
    role: &RoleName,
    deployment: &Deployment,
    said: &str,
) {
    assert!(
        said.contains(&format!("the role {role} is kept out")),
        "{said}"
    );
    assert!(!said.contains("the planted function ran"), "{said}");
    assert_eq!(look().await.unwrap(), Found::Current(deployment.clone()));
    let refused = database
        .options(Some(&role.to_string()))
        .connect()
        .await
        .unwrap_err();
    assert!(
        refused.to_string().contains("permission denied"),
        "{refused}"
    );
}

/// That the deployment starts over with `word`, and that the role can connect and may not change
/// the log.
pub(super) async fn starts_over(
    database: &OwnDatabase,
    role: &RoleName,
    deployment: &Deployment,
    word: Option<&Word>,
) -> Deployment {
    let (new, _) = start_over(deployment.id(), role, word, None).await.unwrap();
    assert_eq!(look().await.unwrap(), Found::Current(new.clone()));
    let mut conn = log_in(database, role).await;
    for change in [
        "UPDATE {log} SET seq = seq",
        "DELETE FROM {log}",
        "TRUNCATE {log}",
    ] {
        let change = change.replace("{log}", &format!("{}.audit_entries", new.schema()));
        let error = sqlx::raw_sql(sqlx::AssertSqlSafe(change))
            .execute(&mut conn)
            .await
            .unwrap_err();
        assert!(error.to_string().contains("permission denied"), "{error}");
    }
    conn.close().await.unwrap();
    new
}

/// Have `statement` run in the transaction that drops the schema `dropped`, once it is dropped.
pub(super) async fn when_dropped(database: &OwnDatabase, dropped: &str, statement: &str) {
    database
        .change(format!(
            "CREATE FUNCTION public.at_drop() RETURNS event_trigger LANGUAGE plpgsql AS $$ BEGIN
                 IF EXISTS (SELECT FROM pg_event_trigger_dropped_objects()
                     WHERE object_type = 'schema' AND object_name = '{dropped}') THEN
                     {statement};
                 END IF;
             END $$;
             CREATE EVENT TRIGGER at_drop ON sql_drop EXECUTE FUNCTION public.at_drop()"
        ))
        .await;
}

pub(super) async fn nothing_when_dropped(database: &OwnDatabase) {
    database
        .change("DROP EVENT TRIGGER at_drop; DROP FUNCTION public.at_drop()")
        .await;
}

#[tokio::test]
async fn starting_over_forgets_everything_but_the_log() {
    let _sooner = fixture::wait_for_no_service();
    let (database, role, old) = prepared().await;
    append(&old, 3).await;
    fill(&database, &old).await;
    let (log, old_audience) = (exported(&old).await, audience(&old).await);
    assert_eq!(
        what_is_forgotten(None).await.unwrap(),
        (old.clone(), ONE_OF_EACH, Administrator::Root)
    );

    let (new, forgotten) = start_over(old.id(), &role, None, None).await.unwrap();
    assert_eq!(forgotten, ONE_OF_EACH);
    assert_ne!(new, old);
    assert_ne!(audience(&new).await, old_audience);

    let tables: Vec<(String, String)> = sqlx::query_as(
        "SELECT n.nspname::text, c.relname::text FROM pg_class c \
             JOIN pg_namespace n ON n.oid = c.relnamespace \
         WHERE n.nspname IN ($1, 'warden_catalog') AND c.relkind IN ('r', 'p')",
    )
    .bind(new.schema())
    .fetch_all(&database.pool)
    .await
    .unwrap();
    assert!(tables.len() > 30, "{tables:?}");
    for (schema, table) in tables {
        let rows: i64 = sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
            "SELECT count(*) FROM {schema}.{table}"
        )))
        .fetch_one(&database.pool)
        .await
        .unwrap();
        let expected = match table.as_str() {
            "broker_identity" | "broker_run_time" | "audit_head" | "unwritten_audit"
            | "request_limits" => 1,
            "audit_entries" => 4,
            _ => 0,
        };
        assert_eq!(rows, expected, "{schema}.{table}");
    }
    let schema = new.schema();
    let are_defaults: bool = sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
        "SELECT (max_pending, max_new, window_secs, mint_max_new, mint_window_secs) \
             = (5, 60, 60, 10, 600) FROM {schema}.request_limits"
    )))
    .fetch_one(&database.pool)
    .await
    .unwrap();
    assert!(are_defaults);

    let schemas: Vec<String> = sqlx::query_scalar(
        "SELECT nspname::text FROM pg_namespace \
         WHERE nspname LIKE 'warden%' AND nspname <> $1 ORDER BY 1",
    )
    .bind(schema)
    .fetch_all(&database.pool)
    .await
    .unwrap();
    assert_eq!(schemas, ["warden_catalog", "warden_standalone"]);
    let deployments: Vec<(String, bool)> = sqlx::query_as(
        "SELECT id, started_over_at IS NULL FROM warden_standalone.deployments ORDER BY 2",
    )
    .fetch_all(&database.pool)
    .await
    .unwrap();
    assert_eq!(
        deployments,
        [(old.id().to_string(), false), (new.id().to_string(), true)]
    );

    let now = exported(&new).await;
    let added = now.strip_prefix(&log).unwrap();
    let added: serde_json::Value = serde_json::from_str(added).unwrap();
    assert_eq!(
        added["event"],
        serde_json::json!({
            "type": "started_over",
            "deployment": old.id(),
            "forgotten": { "phones": 1, "agents": 1, "rules": 1, "grants": 1 },
            "by_helper": false,
        })
    );
    let waiting: Vec<(String, i64, Option<i64>)> = sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "SELECT event, took_effect_at, counted FROM {schema}.unwritten_audit"
    )))
    .fetch_all(&database.pool)
    .await
    .unwrap();
    assert_eq!(waiting, [(WAITS.to_owned(), 7, Some(0))]);

    fixture::connect_with(database.options(Some(&role.to_string())));
    assert_eq!(look().await.unwrap(), Found::Current(new));
}

/// By an owner that is no superuser, which needs no more than that.
#[tokio::test]
async fn the_same_phone_and_agent_name_can_come_again() {
    let _sooner = fixture::wait_for_no_service();
    let (database, role, old, _) = prepared_by_a_plain_owner().await;
    fill(&database, &old).await;
    let new = starts_over(&database, &role, &old, None).await;
    fill(&database, &new).await;
    assert_eq!(
        what_is_forgotten(None).await.unwrap(),
        (new, ONE_OF_EACH, Administrator::Root)
    );
}

/// Entries that wait are written to the log in this order, whatever the order of their rows.
#[tokio::test]
async fn the_entries_that_wait_keep_their_order() {
    let _sooner = fixture::wait_for_no_service();
    let (database, role, old) = prepared().await;
    let table = format!("{}.unwritten_audit", old.schema());
    // The update puts the row of the first entry after that of the second.
    database
        .change(format!(
            "INSERT INTO {table} (event, took_effect_at, counted) VALUES ('{WAITS}', 1, 0); \
             INSERT INTO {table} (event, took_effect_at, counted) VALUES ('{WAITS}', 2, 0); \
             UPDATE {table} SET counted = 0 WHERE took_effect_at = 1"
        ))
        .await;
    let (new, _) = start_over(old.id(), &role, None, None).await.unwrap();
    let waiting: Vec<i64> = sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
        "SELECT took_effect_at FROM {}.unwritten_audit ORDER BY id",
        new.schema()
    )))
    .fetch_all(&database.pool)
    .await
    .unwrap();
    assert_eq!(waiting, [1, 2]);
}

/// A second run waits for the first, and gives up where that one takes too long.
#[tokio::test]
async fn a_start_over_waits_for_no_other_run_for_ever() {
    let (database, role, deployment) = prepared().await;
    // A connection of its own: the snapshot needs those of the pool.
    let mut other = database.options(None).connect().await.unwrap();
    run(
        &mut other,
        "SELECT pg_advisory_lock(hashtextextended('warden_standalone', 0))",
    )
    .await;
    let _briefly = fixture::wait_briefly_for_other_run();
    let said = refused(&database, &role, &deployment).await;
    assert!(said.contains("another run"), "{said}");
    other.close().await.unwrap();
}

/// It is refused before the role loses a right.
#[tokio::test]
async fn a_role_that_is_more_than_a_login_stops_start_over() {
    let (database, role, deployment) = prepared().await;
    database
        .change(format!("ALTER ROLE {role} CREATEROLE"))
        .await;
    let said = refused(&database, &role, &deployment).await;
    assert!(said.contains("it may create roles"), "{said}");
    log_in(&database, &role).await.close().await.unwrap();
}

#[tokio::test]
async fn without_the_right_id_nothing_changes() {
    let (database, role, deployment) = prepared().await;
    fill(&database, &deployment).await;
    let before = snapshot(&database.pool).await;
    let (id, role) = (deployment.id().to_string(), role.to_string());
    let command = ["standalone", "start-over", "--service-role", &role];

    let output = database.run(&[], &command);
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    let said = String::from_utf8(output.stderr).unwrap();
    for part in [
        "1 phone, 1 agent, 1 rule and 1 live grant",
        &format!("--confirm {id}"),
        "depends on what is deleted",
    ] {
        assert!(said.contains(part), "{said}");
    }
    assert_eq!(snapshot(&database.pool).await, before);

    let other = Id::random().to_string();
    let output = database.run(&[], &[&command[..], &["--confirm", &other]].concat());
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    let said = String::from_utf8(output.stderr).unwrap();
    assert!(said.contains("nothing was changed"), "{said}");
    assert!(said.contains(&id), "{said}");
    assert_eq!(snapshot(&database.pool).await, before);
}

#[tokio::test]
async fn it_says_what_is_left_to_do() {
    let (database, role, old) = prepared().await;
    let output = database.run(
        &[],
        &[
            "standalone",
            "start-over",
            "--service-role",
            &role.to_string(),
            "--confirm",
            old.id().as_str(),
        ],
    );
    assert_eq!(output.status.code(), Some(0), "{output:?}");
    let Found::Current(new) = look().await.unwrap() else {
        panic!("not prepared");
    };
    let result = String::from_utf8(output.stdout).unwrap();
    assert!(result.contains(new.id().as_str()), "{result}");
    let said = String::from_utf8(output.stderr).unwrap();
    for part in [
        "start the service now",
        "the old keys stay on the disk",
        "work until they end",
        "revoke the 1Password token",
    ] {
        assert!(said.contains(part), "{said}");
    }
}

#[tokio::test]
async fn it_refuses_while_a_service_runs_or_when_the_log_is_broken() {
    let _sooner = fixture::wait_for_no_service();
    let (database, role, deployment) = prepared().await;
    append(&deployment, 2).await;
    let pool = store::open_existing(&deployment).await.unwrap();
    let lease = BrokerLease::claim(&pool, || {}).await.unwrap();
    let said = refused(&database, &role, &deployment).await;
    assert!(said.contains("the service is running"), "{said}");
    drop(lease);
    pool.close().await;

    let schema = deployment.schema();
    let at = version(&database, &deployment).await;
    database
        .change(format!(
            "ALTER TABLE {schema}.broker_identity DROP CONSTRAINT broker_identity_version_check; \
             UPDATE {schema}.broker_identity SET version = {}",
            at - 1
        ))
        .await;
    let said = refused(&database, &role, &deployment).await;
    assert!(said.contains("prepare-database"), "{said}");
    let error = what_is_forgotten(None).await.unwrap_err();
    assert!(error.to_string().contains("prepare-database"), "{error:#}");
    database
        .change(format!(
            "UPDATE {schema}.broker_identity SET version = {at}"
        ))
        .await;

    database
        .change(format!("DELETE FROM {schema}.audit_entries WHERE seq = 1"))
        .await;
    let said = refused(&database, &role, &deployment).await;
    assert!(said.contains("does not verify"), "{said}");
    assert!(said.contains("audit accept"), "{said}");
    log_in(&database, &role).await.close().await.unwrap();
}

#[tokio::test]
async fn a_start_over_that_is_cut_short_leaves_the_role_out_and_a_rerun_recovers() {
    let _sooner = fixture::wait_for_no_service();
    let (database, role, deployment) = prepared().await;
    append(&deployment, 2).await;
    fill(&database, &deployment).await;
    let before = snapshot(&database.pool).await;
    when_dropped(
        &database,
        deployment.schema(),
        "RAISE EXCEPTION 'cut short'",
    )
    .await;

    let said = fails(&role, &deployment).await;
    assert!(said.contains("cut short"), "{said}");
    is_kept_out(&database, &role, &deployment, &said).await;
    assert_eq!(prepare(&role, ROOT).await.unwrap(), Prepared::UpToDate);
    assert_eq!(snapshot(&database.pool).await, before);

    // At the first thing that it deletes, before it made anything.
    nothing_when_dropped(&database).await;
    when_dropped(&database, "warden_catalog", "RAISE EXCEPTION 'cut short'").await;
    let said = fails(&role, &deployment).await;
    assert!(said.contains("cut short"), "{said}");
    is_kept_out(&database, &role, &deployment, &said).await;
    nothing_when_dropped(&database).await;
    starts_over(&database, &role, &deployment, None).await;
}

#[tokio::test]
async fn the_archives_of_a_broken_log_are_kept() {
    let _sooner = fixture::wait_for_no_service();
    let (database, role, old) = prepared().await;
    append(&old, 3).await;
    database
        .change(format!(
            "DELETE FROM {}.audit_entries WHERE seq = 2",
            old.schema()
        ))
        .await;
    let pool = store::open_existing(&old).await.unwrap();
    AuditLog::accept(&pool, 3).await.unwrap();
    pool.close().await;

    let new = starts_over(&database, &role, &old, None).await;
    let archives: Vec<String> = sqlx::query_scalar(
        "SELECT n.nspname || '.' || c.relname FROM pg_class c \
             JOIN pg_namespace n ON n.oid = c.relnamespace \
         WHERE c.relname LIKE 'audit\\_entries\\_archive\\_%'",
    )
    .fetch_all(&database.pool)
    .await
    .unwrap();
    let [archive] = archives.as_slice() else {
        panic!("{archives:?}");
    };
    assert!(
        archive.starts_with(&format!("{}.", new.schema())),
        "{archive}"
    );
    let (rows, is_held): (i64, bool) = sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "SELECT count(*), has_table_privilege('{role}', '{archive}', \
             'SELECT, INSERT, UPDATE, DELETE, TRUNCATE, TRIGGER') FROM {archive}"
    )))
    .fetch_one(&database.pool)
    .await
    .unwrap();
    assert_eq!((rows, is_held), (2, false));
    // The entry of `audit accept`, and that of the start-over.
    assert_eq!(exported(&new).await.lines().count(), 2);
}

#[tokio::test]
async fn the_service_role_cannot_start_over() {
    let (database, role, deployment) = prepared().await;
    let before = snapshot(&database.pool).await;
    let role = role.to_string();
    let command = ["standalone", "start-over", "--service-role", &role];
    for confirmed in [&[][..], &["--confirm", deployment.id().as_str()]] {
        let output = database.run_as(&role, &[&command[..], confirmed].concat());
        assert_eq!(output.status.code(), Some(1), "{output:?}");
        let said = String::from_utf8(output.stderr).unwrap();
        assert!(said.contains("as the owner of the database"), "{said}");
        assert_eq!(snapshot(&database.pool).await, before);
    }
}

#[tokio::test]
async fn start_over_never_runs_a_function_of_the_roles() {
    for is_in_public in [false, true] {
        let (database, role, deployment) = prepared().await;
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
    starts_over(&database, &role, &deployment, None).await;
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
    starts_over(&database, &role, &deployment, None).await;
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
    let view = format!(
        "CREATE VIEW reports.log AS SELECT * FROM {}.audit_entries",
        deployment.schema()
    );
    database
        .change(format!(
            "CREATE SCHEMA reports; {view}; GRANT DELETE ON reports.log TO {role}"
        ))
        .await;
    let said = refused(&database, &role, &deployment).await;
    assert!(said.contains("reports.log"), "{said}");
    database.change("DROP VIEW reports.log").await;
    let deployment = starts_over(&database, &role, &deployment, None).await;

    // A right that only the last look can see, on a deployment that a start-over made.
    let schema = deployment.schema();
    database
        .change(format!(
            "CREATE VIEW reports.log AS SELECT * FROM {schema}.audit_entries"
        ))
        .await;
    let gives = format!("GRANT UPDATE ON reports.log TO {role}");
    when_dropped(&database, schema, &gives).await;
    let said = fails(&role, &deployment).await;
    assert!(said.contains("reports.log"), "{said}");
    is_kept_out(&database, &role, &deployment, &said).await;
    nothing_when_dropped(&database).await;
    starts_over(&database, &role, &deployment, None).await;
}
