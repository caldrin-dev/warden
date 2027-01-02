//! A database that was restored from an older copy is not used: what was ended since would work
//! again in it. The mark beside the keys tells. A copy of the database stands for the restored one.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use serde_json::{Value, json};
use sqlx::PgPool;
use warden_broker::audit::{AuditEvent, AuditLog, StartRefused, last_recorded};
use warden_broker::requests::remove_approver_device;
use warden_broker::standalone::keys::{Keys, KeysError};
use warden_broker::standalone::mark;
use warden_broker::store::standalone::RoleName;
use warden_broker::store::standalone::prepare::prepare;
use warden_broker::store::standalone::start_over::start_over;
use warden_broker::store::{self, Deployment, fixture};
use warden_broker::test_wait::until;
use warden_broker::testkit::{break_audit_log, repair_audit_log};
use warden_broker_proto::Id;

use super::keys::{chmod, contents, events, log_of, opened, put_directory};
use super::serve::Service;
use super::start_over::append;
use super::update::prepared;
use super::{ROOT, snapshot};
use crate::common::own_database::OwnDatabase;

/// A phone in the database of `deployment`, which learned the receipt key `receipt`.
pub(super) async fn link(database: &OwnDatabase, deployment: &Deployment, receipt: &str) -> Id {
    let (schema, id) = (deployment.schema(), Id::random());
    database
        .change(format!(
            "INSERT INTO {schema}.trusted_apps (id, name, public_key, key_fingerprint, created_at)
                 VALUES ('{id}', 'app-{id}', 'key-{id}', 'SHA256:{id}', 1);
             INSERT INTO {schema}.approver_devices (id, kind, label, public_key, receipt_key,
                     app_id, passkey_id, created_at)
                 VALUES ('{id}', 'phone', 'label-of-the-phone', decode('{id}', 'hex')
                     || decode(repeat('04', 49), 'hex'), '{receipt}', '{id}', 'passkey', 1)"
        ))
        .await;
    id
}

/// A copy of `database` as it is now, on which `role` has its rights: some do not come with a copy.
async fn copied(database: &mut OwnDatabase, role: &RoleName) -> OwnDatabase {
    let copy = database.copied().await;
    fixture::connect_with(copy.options(None));
    prepare(role, ROOT).await.unwrap();
    fixture::connect_with(database.options(None));
    copy
}

/// [`mark::advance`] on `database`, as the service does it.
async fn advanced(
    database: &OwnDatabase,
    role: &RoleName,
    deployment: &Deployment,
    state: &Path,
) -> Result<(), KeysError> {
    let (pool, _) = log_of(database, role, deployment).await;
    let done = mark::advance(state, deployment, &pool).await;
    pool.close().await;
    fixture::connect_with(database.options(None));
    done
}

/// That `done` was refused as the database was restored.
fn is_restored<T: std::fmt::Debug>(done: Result<T, KeysError>) {
    let error = done.unwrap_err();
    assert!(matches!(error, KeysError::Restored), "{error}");
}

/// That the service does not open its keys in `state` with `copy`, and changes neither.
async fn is_refused(copy: &OwnDatabase, role: &RoleName, deployment: &Deployment, state: &Path) {
    let before = (snapshot(&copy.pool).await, contents(state));
    is_restored(opened(copy, role, deployment, state).await);
    assert_eq!((snapshot(&copy.pool).await, contents(state)), before);
}

fn mark_file(state: &Path, deployment: &Deployment) -> PathBuf {
    state.join(deployment.id().as_str()).join("mark")
}

/// The number and the hash of the last entry of the log.
async fn last_entry(database: &OwnDatabase, deployment: &Deployment) -> (i64, String) {
    sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "SELECT seq, hash FROM {}.audit_entries ORDER BY seq DESC LIMIT 1",
        deployment.schema()
    )))
    .fetch_one(&database.pool)
    .await
    .unwrap()
}

/// Wait until the file `mark` has the last entry, and give its content.
async fn until_marked(
    database: &OwnDatabase,
    deployment: &Deployment,
    mark: &Path,
    service: &mut Service,
) -> Vec<u8> {
    let (seq, hash) = last_entry(database, deployment).await;
    until("the mark of the last entry", || {
        assert!(service.is_alive());
        let mark: Value = serde_json::from_slice(&fs::read(mark).unwrap()).unwrap();
        mark["seq"] == seq && mark["hash"] == hash
    })
    .await;
    fs::read(mark).unwrap()
}

/// Delete the last entry, and have the log end before it, as a restore in place leaves it.
async fn take_back_the_last_entry(database: &OwnDatabase, deployment: &Deployment) {
    let schema = deployment.schema();
    database
        .change(format!(
            "BEGIN;
             DELETE FROM {schema}.audit_entries
                 WHERE seq = (SELECT max(seq) FROM {schema}.audit_entries);
             UPDATE {schema}.audit_head SET (seq, hash) =
                 (SELECT seq, hash FROM {schema}.audit_entries ORDER BY seq DESC LIMIT 1);
             COMMIT"
        ))
        .await;
}

fn fingerprints(keys: &Keys) -> [String; 2] {
    [keys.receipt_fingerprint(), keys.listener_fingerprint()].map(str::to_owned)
}

#[tokio::test]
async fn a_restored_database_is_refused() {
    let (mut database, role, deployment) = prepared().await;
    let state = database.state_dir();
    let without_keys = copied(&mut database, &role).await;
    let keys = opened(&database, &role, &deployment, &state).await.unwrap();
    let without_phone = copied(&mut database, &role).await;
    link(&database, &deployment, keys.receipt_fingerprint()).await;
    append(&deployment, 1).await;
    advanced(&database, &role, &deployment, &state)
        .await
        .unwrap();
    for copy in [&without_keys, &without_phone] {
        is_refused(copy, &role, &deployment, &state).await;
    }
    opened(&database, &role, &deployment, &state).await.unwrap();

    let before = contents(&state);
    let setting = ("WARDEN_STATE_DIR", state.to_str().unwrap());
    let mut service = Service::start_with(&without_phone, &role.to_string(), &[setting]).await;
    let status = service.until("refused", Some("database_restored")).await;
    assert_eq!(status["setup"], Value::Null, "{status}");
    assert!(
        status.as_object().unwrap().contains_key("setup"),
        "{status}"
    );
    let line = service.logged("reason=\"database_restored\"").await;
    for part in [
        "as after a restore from an older copy",
        "may work again",
        "Bring back the right database",
        "from the same backup",
        "What was ended after that backup works again then",
        "the phones, agents and rules",
        "the administrator that you chose",
        "`warden-server standalone start-over`",
    ] {
        assert!(line.contains(part), "{part}: {line}");
    }
    assert!(!line.contains(setting.1), "{line}");
    let kind = "start_refused";
    let refused = json!({"type": kind, "reason": "database_restored"});
    assert_eq!(events(&without_phone, &deployment, kind).await, [refused]);
    assert_eq!(contents(&state), before);
}

/// Of a phone that was removed while the log took no entry, the log says nothing yet.
#[tokio::test]
async fn a_restore_that_loses_a_waiting_revocation_is_refused() {
    let (mut database, role, deployment) = prepared().await;
    let state = database.state_dir();
    let keys = opened(&database, &role, &deployment, &state).await.unwrap();
    let phone = link(&database, &deployment, keys.receipt_fingerprint()).await;
    let copy = copied(&mut database, &role).await;

    let pool = store::open_existing(&deployment).await.unwrap();
    break_audit_log(&pool).await;
    remove_approver_device(&pool, &phone, 2).await.unwrap();
    pool.close().await;
    assert_eq!(
        last_entry(&database, &deployment).await,
        last_entry(&copy, &deployment).await
    );
    for _ in 0..2 {
        // The second time, the mark has the entry that waits.
        advanced(&database, &role, &deployment, &state)
            .await
            .unwrap();
    }
    is_refused(&copy, &role, &deployment, &state).await;

    // After a crash, a sequence can be up to 32 numbers ahead of those that it gave. So can the
    // one of a copy of the files that is made without stopping the database.
    let schema = deployment.schema();
    copy.change(format!(
        "SELECT setval(pg_get_serial_sequence('{schema}.unwritten_audit', 'id'), 33)"
    ))
    .await;
    is_refused(&copy, &role, &deployment, &state).await;
    // Nor does the entry of that refusal say that the one that waited is in the log.
    fixture::connect_with(copy.options(None));
    let pool = store::open_existing(&deployment).await.unwrap();
    let log = AuditLog::open(&pool).await.unwrap();
    let refused = StartRefused {
        reason: "database_restored".to_owned(),
    };
    log.append(AuditEvent::StartRefused(refused)).await.unwrap();
    pool.close().await;
    is_refused(&copy, &role, &deployment, &state).await;

    // The right one is taken, also once the entry is in the log and waits no more.
    fixture::connect_with(database.options(None));
    let pool = store::open_existing(&deployment).await.unwrap();
    repair_audit_log(&pool).await;
    pool.close().await;
    append(&deployment, 1).await;
    database
        .change(format!("DELETE FROM {schema}.unwritten_audit"))
        .await;
    opened(&database, &role, &deployment, &state).await.unwrap();
}

/// As after an update that did not start: the way back is the copy from before it.
#[tokio::test]
async fn a_restore_that_loses_nothing_is_taken() {
    let (mut database, role, deployment) = prepared().await;
    let state = database.state_dir();
    let keys = opened(&database, &role, &deployment, &state).await.unwrap();
    let copy = copied(&mut database, &role).await;
    let mark = mark_file(&state, &deployment);
    let before = fs::read(&mark).unwrap();

    let pool = store::open_existing(&deployment).await.unwrap();
    let log = AuditLog::open(&pool).await.unwrap();
    let refused = StartRefused {
        reason: "database_newer".to_owned(),
    };
    log.append(AuditEvent::StartRefused(refused)).await.unwrap();
    pool.close().await;
    advanced(&database, &role, &deployment, &state)
        .await
        .unwrap();
    assert_eq!(fs::read(&mark).unwrap(), before);

    let again = opened(&copy, &role, &deployment, &state).await.unwrap();
    assert_eq!(fingerprints(&again), fingerprints(&keys));
}

/// That `service`, which ran and has ended, put in the log of `deployment` that it did for
/// `reason`. It gives that entry only a second, and its own log says where that was not enough.
async fn has_its_entry(
    service: &mut Service,
    database: &OwnDatabase,
    deployment: &Deployment,
    reason: &str,
) {
    let rest = service.rest_of_log().await;
    if rest.contains("the audit log has no entry of this refusal") {
        return;
    }
    let kind = "start_refused";
    let refused = json!({"type": kind, "reason": reason});
    assert_eq!(events(database, deployment, kind).await, [refused]);
}

#[tokio::test]
async fn a_restore_under_a_running_service_does_not_move_the_mark() {
    let (database, role, deployment) = prepared().await;
    let (state, name) = (database.state_dir(), role.to_string());
    let mark = mark_file(&state, &deployment);
    let mut service = Service::start(&database, &name).await;
    service.until("running", None).await;
    append(&deployment, 1).await;
    let before = until_marked(&database, &deployment, &mark, &mut service).await;

    take_back_the_last_entry(&database, &deployment).await;
    assert_eq!(service.ended().await, Some(1));
    has_its_entry(&mut service, &database, &deployment, "database_restored").await;
    let is_as_before = || {
        assert_eq!(fs::read(&mark).unwrap(), before);
        assert!(!mark.with_extension("new").exists());
    };
    is_as_before();
    is_restored(advanced(&database, &role, &deployment, &state).await);
    is_restored(opened(&database, &role, &deployment, &state).await);
    is_as_before();

    let service = Service::start(&database, &name).await;
    service.until("refused", Some("database_restored")).await;
    // The first process may have no entry of its own, so they are not counted.
    let refused = events(&database, &deployment, "start_refused").await;
    assert_eq!(refused.last().unwrap()["reason"], "database_restored");
    is_as_before();
}

/// Give up the log of `deployment`, whose last entry is missing, and begin another.
async fn accept_without_the_last_entry(database: &OwnDatabase, deployment: &Deployment) {
    fixture::connect_with(database.options(None));
    let schema = deployment.schema();
    database
        .change(format!(
            "DELETE FROM {schema}.audit_entries
                 WHERE seq = (SELECT max(seq) FROM {schema}.audit_entries)"
        ))
        .await;
    let pool = store::open_existing(deployment).await.unwrap();
    let last = last_recorded(&pool).await.unwrap();
    AuditLog::accept(&pool, last.seq).await.unwrap();
    pool.close().await;
}

#[tokio::test]
async fn a_log_accepted_anew_is_taken() {
    let _sooner = fixture::wait_for_no_service();
    let (mut database, role, deployment) = prepared().await;
    let state = database.state_dir();
    opened(&database, &role, &deployment, &state).await.unwrap();
    accept_without_the_last_entry(&database, &deployment).await;
    opened(&database, &role, &deployment, &state).await.unwrap();

    // The mark has moved to the new log, so it tells of a copy of that one too.
    let copy = copied(&mut database, &role).await;
    append(&deployment, 1).await;
    advanced(&database, &role, &deployment, &state)
        .await
        .unwrap();
    is_refused(&copy, &role, &deployment, &state).await;
}

/// The numbers of two logs say nothing of each other: what the second one was accepted for can be
/// far above all that the third one has.
#[tokio::test]
async fn a_log_that_was_given_up_is_never_taken_again() {
    let _sooner = fixture::wait_for_no_service();
    let (mut database, role, deployment) = prepared().await;
    let state = database.state_dir();
    opened(&database, &role, &deployment, &state).await.unwrap();
    append(&deployment, 9).await;
    accept_without_the_last_entry(&database, &deployment).await;
    opened(&database, &role, &deployment, &state).await.unwrap();
    let second = copied(&mut database, &role).await;

    // The name of a table that `accept` keeps has the second in it, and this is not one later.
    let schema = deployment.schema();
    database
        .change(format!(
            "DO $$ DECLARE kept text; BEGIN
                 SELECT tablename INTO STRICT kept FROM pg_tables
                     WHERE schemaname = '{schema}' AND tablename LIKE 'audit_entries_archive_%';
                 EXECUTE format('ALTER TABLE {schema}.%I RENAME TO audit_entries_archive_0', kept);
             END $$"
        ))
        .await;
    append(&deployment, 1).await;
    accept_without_the_last_entry(&database, &deployment).await;
    opened(&database, &role, &deployment, &state).await.unwrap();

    is_refused(&second, &role, &deployment, &state).await;
    let before = contents(&state);
    is_restored(advanced(&second, &role, &deployment, &state).await);
    assert_eq!(contents(&state), before);
    fixture::connect_with(database.options(None));
    append(&deployment, 1).await;
    opened(&database, &role, &deployment, &state).await.unwrap();
    is_refused(&second, &role, &deployment, &state).await;
}

/// To accept the log of a restored database does not hide that it is older.
#[tokio::test]
async fn an_older_log_that_is_accepted_is_still_older() {
    let _sooner = fixture::wait_for_no_service();
    let (mut database, role, deployment) = prepared().await;
    let state = database.state_dir();
    opened(&database, &role, &deployment, &state).await.unwrap();
    let copy = copied(&mut database, &role).await;
    append(&deployment, 1).await;
    advanced(&database, &role, &deployment, &state)
        .await
        .unwrap();
    accept_without_the_last_entry(&copy, &deployment).await;
    is_refused(&copy, &role, &deployment, &state).await;

    // One that had come further was given up by the owner, and passes.
    fixture::connect_with(database.options(None));
    append(&deployment, 1).await;
    accept_without_the_last_entry(&database, &deployment).await;
    opened(&database, &role, &deployment, &state).await.unwrap();
}

#[tokio::test]
async fn a_lost_mark_is_a_lost_key() {
    let (database, role, deployment) = prepared().await;
    let state = database.state_dir();
    opened(&database, &role, &deployment, &state).await.unwrap();
    let mark = mark_file(&state, &deployment);
    let good = fs::read(&mark).unwrap();
    let of_an_empty_log = json!({
        "log": "0".repeat(64), "seq": 0, "hash": "0".repeat(64), "waiting": 0, "former": [],
        "more": 1,
    });
    let second = state.join("second");
    let cases: [(&str, bool, &dyn Fn()); 7] = [
        ("gone", true, &|| fs::remove_file(&mark).unwrap()),
        ("empty", true, &|| fs::write(&mark, "").unwrap()),
        ("no JSON", true, &|| fs::write(&mark, "a mark").unwrap()),
        ("not whole", true, &|| {
            fs::write(&mark, &good[..good.len() - 1]).unwrap();
        }),
        ("with a field more", true, &|| {
            fs::write(&mark, of_an_empty_log.to_string()).unwrap();
        }),
        ("for its group", false, &|| chmod(&mark, 0o640)),
        ("with a second name", false, &|| {
            fs::hard_link(&mark, &second).unwrap();
        }),
    ];
    for (what, is_lost, change) in cases {
        change();
        let before = (snapshot(&database.pool).await, contents(&state));
        for done in [
            opened(&database, &role, &deployment, &state)
                .await
                .map(drop),
            advanced(&database, &role, &deployment, &state).await,
        ] {
            let error = done.expect_err(what);
            let fits = match error {
                KeysError::Lost(_) => is_lost,
                KeysError::Refused(_) => !is_lost,
                _ => false,
            };
            assert!(fits, "{what}: {error}");
        }
        let after = (snapshot(&database.pool).await, contents(&state));
        assert_eq!(after, before, "{what}");
        let _ = fs::remove_file(&second);
        fs::write(&mark, &good).unwrap();
        chmod(&mark, 0o600);
    }
    opened(&database, &role, &deployment, &state).await.unwrap();
}

#[tokio::test]
async fn a_restored_database_deletes_nothing() {
    let _sooner = fixture::wait_for_no_service();
    let (mut database, role, first) = prepared().await;
    let state = database.state_dir();
    let (second, _) = start_over(first.id(), &role, None, None).await.unwrap();
    let copy = copied(&mut database, &role).await;
    opened(&database, &role, &second, &state).await.unwrap();
    let left = [
        put_directory(&state, &format!(".new-{}", Id::random())),
        put_directory(&state, first.id().as_str()),
    ];
    is_refused(&copy, &role, &second, &state).await;
    assert!(left.iter().all(|directory| directory.exists()));
    // The right one has them deleted.
    opened(&database, &role, &second, &state).await.unwrap();
    assert!(!left.iter().any(|directory| directory.exists()));
}

#[tokio::test]
async fn the_mark_follows_a_running_service() {
    let (database, role, deployment) = prepared().await;
    let (state, role) = (database.state_dir(), role.to_string());
    let mark = mark_file(&state, &deployment);
    let mut service = Service::start(&database, &role).await;
    service.until("running", None).await;
    append(&deployment, 1).await;
    until_marked(&database, &deployment, &mark, &mut service).await;
    service.kill().await;
    let service = Service::start(&database, &role).await;
    service.until("running", None).await;
}

/// A service that does not know any more how far its database had come must not go on.
#[tokio::test]
async fn a_mark_that_is_lost_ends_a_running_service() {
    let (database, role, deployment) = prepared().await;
    let (state, role) = (database.state_dir(), role.to_string());
    let mut service = Service::start(&database, &role).await;
    service.until("running", None).await;
    fs::remove_file(mark_file(&state, &deployment)).unwrap();
    let line = service.logged("reason=\"keys_refused\"").await;
    assert!(line.contains("the file mark"), "{line}");
    assert!(!line.contains(state.to_str().unwrap()), "{line}");
    assert_eq!(service.ended().await, Some(1));
    has_its_entry(&mut service, &database, &deployment, "keys_refused").await;
    assert!(!mark_file(&state, &deployment).exists());
    let service = Service::start(&database, &role).await;
    service.until("refused", Some("keys_refused")).await;
}

/// As the next start would be refused, so is the service that runs.
#[tokio::test]
async fn keys_that_are_opened_to_others_end_a_running_service() {
    let (database, role, deployment) = prepared().await;
    let (own, role) = (
        database.state_dir().join(deployment.id().as_str()),
        role.to_string(),
    );
    let mut service = Service::start(&database, &role).await;
    service.until("running", None).await;
    chmod(&own, 0o750);
    let line = service.logged("reason=\"keys_refused\"").await;
    assert!(line.contains("the directory with the keys"), "{line}");
    assert_eq!(service.ended().await, Some(1));
    has_its_entry(&mut service, &database, &deployment, "keys_refused").await;
    chmod(&own, 0o700);
    let service = Service::start(&database, &role).await;
    service.until("running", None).await;
}

/// Entry 1 is another one and does not verify, so nothing says which log this is, or whether it
/// was accepted. To look again does not help, and nothing is added to such a log.
#[tokio::test]
async fn a_log_that_was_replaced_by_a_damaged_one_ends_a_running_service() {
    let (database, role, deployment) = prepared().await;
    let (state, role) = (database.state_dir(), role.to_string());
    let mark = mark_file(&state, &deployment);
    let mut service = Service::start(&database, &role).await;
    service.until("running", None).await;
    append(&deployment, 1).await;
    let before = until_marked(&database, &deployment, &mark, &mut service).await;
    let last = last_entry(&database, &deployment).await;
    database
        .change(format!(
            "UPDATE {}.audit_entries SET hash = repeat('a', 64) WHERE seq = 1",
            deployment.schema()
        ))
        .await;
    service.logged("reason=\"audit_refused\"").await;
    assert_eq!(service.ended().await, Some(1));
    assert_eq!(fs::read(&mark).unwrap(), before);
    assert_eq!(last_entry(&database, &deployment).await, last);
    let service = Service::start(&database, &role).await;
    service.until("refused", Some("audit_refused")).await;
}

/// A right that is missing for a while stands for a database that fails.
#[tokio::test]
async fn a_database_that_fails_now_is_asked_again() {
    let (database, role, deployment) = prepared().await;
    let mark = mark_file(&database.state_dir(), &deployment);
    let role = role.to_string();
    let mut service = Service::start(&database, &role).await;
    service.until("running", None).await;
    let waiting = format!("{}.unwritten_audit", deployment.schema());
    let before = fs::read(&mark).unwrap();
    database
        .change(format!("REVOKE SELECT ON {waiting} FROM {role}"))
        .await;
    append(&deployment, 1).await;
    let line = service.logged("the mark was not moved on").await;
    assert!(line.contains("audit_unreadable"), "{line}");
    service.until("running", None).await;
    assert_eq!(fs::read(&mark).unwrap(), before);
    database
        .change(format!("GRANT SELECT ON {waiting} TO {role}"))
        .await;
    until_marked(&database, &deployment, &mark, &mut service).await;
    service.logged("the mark says again").await;
}

/// A directory in the way of the new file stands for a disk that is full. The service goes on, as
/// that can pass.
#[tokio::test]
async fn a_mark_that_cannot_be_written_now_is_tried_again() {
    let (database, role, deployment) = prepared().await;
    let state = database.state_dir();
    let mark = mark_file(&state, &deployment);
    let mut service = Service::start(&database, &role.to_string()).await;
    service.until("running", None).await;
    let in_the_way = mark.with_extension("new");
    let before = fs::read(&mark).unwrap();
    fs::create_dir(&in_the_way).unwrap();
    append(&deployment, 1).await;
    service.logged("state_unwritable").await;
    service.until("running", None).await;
    assert_eq!(fs::read(&mark).unwrap(), before);
    fs::remove_dir(&in_the_way).unwrap();
    until_marked(&database, &deployment, &mark, &mut service).await;
    assert!(!in_the_way.exists());
}

/// Callers in the same process take turns, or one would find the other's new file in its way.
#[tokio::test(flavor = "multi_thread")]
async fn one_caller_at_a_time_moves_the_mark() {
    let (database, role, deployment) = prepared().await;
    let state: Arc<Path> = database.state_dir().into();
    opened(&database, &role, &deployment, &state).await.unwrap();
    let (pool, log) = log_of(&database, &role, &deployment).await;
    let move_on = |pool: PgPool, log: AuditLog| {
        let (state, deployment) = (Arc::clone(&state), deployment.clone());
        tokio::spawn(async move {
            for _ in 0..5 {
                let added = AuditEvent::AgentAdded {
                    agent: "build-agent".parse().unwrap(),
                };
                log.append(added).await.unwrap();
                mark::advance(&state, &deployment, &pool).await.unwrap();
            }
        })
    };
    let callers: Vec<_> = (0..4).map(|_| move_on(pool.clone(), log.clone())).collect();
    for caller in callers {
        caller.await.unwrap();
    }
    let mark: Value =
        serde_json::from_slice(&fs::read(mark_file(&state, &deployment)).unwrap()).unwrap();
    assert_eq!(mark["seq"], last_entry(&database, &deployment).await.0);
}
