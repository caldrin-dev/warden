//! Who may start over: the choice that is stored when the database is prepared, and the word that
//! the root helper signs. A key pair of the test stands in for that helper.

use std::sync::atomic::{AtomicI64, Ordering};

use base64::{Engine as _, engine::general_purpose::STANDARD};
use p256::ecdsa::signature::Signer as _;
use p256::ecdsa::{Signature, SigningKey};
use sqlx::ConnectOptions as _;
use warden_broker::requests::{Clock, SystemClock};
use warden_broker::standalone::administrator::{Administrator, Operation, Word, text};
use warden_broker::store::standalone::prepare::{Prepared, prepare};
use warden_broker::store::standalone::start_over::{start_over, what_is_forgotten};
use warden_broker::store::standalone::{Found, RoleName, look};
use warden_broker::store::{Deployment, fixture};
use warden_broker_proto::Id;
use warden_broker_proto::approver::DeviceKey;

use super::last_look::command_waits_for_transactions;
use super::others::{closed, command_waits_for_a_lock, log_in, run, with_a_policy_of_the_roles};
use super::start_over::{
    append, fill, gets_to_the_deletion, is_kept_out, lets_nobody_in, nothing_when_dropped,
    starts_over, when_dropped,
};
use super::update::{FAILS, NEXT, version};
use super::{ROOT, snapshot};
use crate::common::own_database::OwnDatabase;

/// What the root helper does, once the system asked for a password.
pub(super) struct StandIn(SigningKey);

impl StandIn {
    pub(super) fn new(scalar: u8) -> Self {
        Self(SigningKey::from_slice(&[scalar; 32]).unwrap())
    }

    pub(super) fn administrator(&self) -> Administrator {
        let point = self.0.verifying_key().to_sec1_bytes();
        let key = DeviceKey::try_from(point.as_ref()).unwrap();
        key.to_string().parse().unwrap()
    }

    fn word_at(&self, deployment: &Deployment, about: &Id, signed_at: i64) -> Word {
        let operation = Operation::StartOver(about.clone());
        let text = text(&operation, deployment.id(), signed_at);
        let signature: Signature = self.0.sign(text.as_bytes());
        Word {
            signed_at,
            signature: STANDARD.encode(signature.to_bytes()),
        }
    }

    /// A word to start `deployment` over now, `about` itself or another one to forget with it.
    pub(super) fn word(&self, deployment: &Deployment, about: &Id) -> Word {
        self.word_at(deployment, about, SystemClock.now())
    }
}

/// A new database, and its service's role. This process connects to it as its owner.
async fn empty() -> (OwnDatabase, RoleName) {
    let database = OwnDatabase::new().await;
    let role = database.service_role().await;
    fixture::connect_with(database.options(None));
    (database, role)
}

/// A database that was prepared with the key of the stand-in.
pub(super) async fn prepared_with_a_helper() -> (OwnDatabase, RoleName, Deployment, StandIn) {
    let (database, role) = empty().await;
    let helper = StandIn::new(7);
    let done = prepare(&role, Some(&helper.administrator())).await.unwrap();
    assert_eq!(done, Prepared::Made);
    let Found::Current(deployment) = look().await.unwrap() else {
        panic!("not prepared");
    };
    (database, role, deployment, helper)
}

pub(super) async fn stored(database: &OwnDatabase) -> String {
    sqlx::query_scalar("SELECT administrator FROM warden_standalone.layout")
        .fetch_one(&database.pool)
        .await
        .unwrap()
}

/// What `start_over` of `deployment` with `word` is refused for, which changes nothing.
pub(super) async fn refused(
    database: &OwnDatabase,
    role: &RoleName,
    deployment: &Deployment,
    word: Option<&Word>,
    also_forget: Option<&Id>,
) -> String {
    let before = snapshot(&database.pool).await;
    let error = start_over(deployment.id(), role, word, also_forget)
        .await
        .unwrap_err();
    let said = format!("{error:#}");
    assert!(said.contains("nothing was changed"), "{said}");
    assert_eq!(snapshot(&database.pool).await, before);
    said
}

/// The event of the last entry of the log of `deployment`.
async fn last_event(database: &OwnDatabase, deployment: &Deployment) -> serde_json::Value {
    let entry: String = sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
        "SELECT line FROM {}.audit_entries ORDER BY seq DESC LIMIT 1",
        deployment.schema()
    )))
    .fetch_one(&database.pool)
    .await
    .unwrap();
    let entry: serde_json::Value = serde_json::from_str(&entry).unwrap();
    entry["event"].clone()
}

/// As the owner of the database, which is all that a root shell can become.
#[tokio::test]
async fn root_alone_cannot_start_over() {
    let (database, role, deployment, _) = prepared_with_a_helper().await;
    fill(&database, &deployment).await;
    let before = snapshot(&database.pool).await;
    let role = role.to_string();
    let command = [
        "standalone",
        "start-over",
        "--service-role",
        &role,
        "--confirm",
        deployment.id().as_str(),
    ];
    for settings in [
        &[][..],
        &[
            ("WARDEN_MODE", "standalone"),
            ("WARDEN_ADMINISTRATOR", "root"),
            ("WARDEN_STANDALONE_ADMINISTRATOR", "root"),
        ],
    ] {
        let output = database.run(settings, &command);
        assert_eq!(output.status.code(), Some(1), "{output:?}");
        let said = String::from_utf8(output.stderr).unwrap();
        assert!(said.contains("the Warden app"), "{said}");
        assert!(said.contains("nothing was changed"), "{said}");
        assert_eq!(snapshot(&database.pool).await, before);
    }
}

#[tokio::test]
async fn the_helpers_word_starts_over_once() {
    let _sooner = fixture::wait_for_no_service();
    let (database, role, old, helper) = prepared_with_a_helper().await;
    let word = helper.word(&old, old.id());
    let new = starts_over(&database, &role, &old, Some(&word)).await;
    let event = last_event(&database, &new).await;
    assert_eq!(event["type"], "started_over");
    assert_eq!(event["by_helper"], true);

    let said = refused(&database, &role, &old, Some(&word), None).await;
    assert!(said.contains("the deployment in use is"), "{said}");
    let said = refused(&database, &role, &new, Some(&word), None).await;
    assert!(said.contains("is not for this"), "{said}");
    assert!(!said.contains(&word.signature), "{said}");

    assert_eq!(stored(&database).await, helper.administrator().to_string());
    let word = helper.word(&new, new.id());
    gets_to_the_deletion(&database, &role, &new, Some(&word), None).await;
}

/// As the helper runs it.
#[tokio::test]
async fn the_command_takes_the_word_whole() {
    let (database, role, old, helper) = prepared_with_a_helper().await;
    let before = snapshot(&database.pool).await;
    let role = role.to_string();
    let word = helper.word(&old, old.id());
    let signed_at = word.signed_at.to_string();
    let command = [
        "standalone",
        "start-over",
        "--service-role",
        &role,
        "--confirm",
        old.id().as_str(),
    ];
    let time = ["--signed-at", &signed_at];
    let signature = ["--signature", &word.signature];
    for partly in [
        [&command[..], &time].concat(),
        [&command[..], &signature].concat(),
        // Without `--confirm`, for which it is.
        [&command[..4], &time, &signature].concat(),
    ] {
        let output = database.run(&[], &partly);
        assert_eq!(output.status.code(), Some(2), "{output:?}");
        assert_eq!(snapshot(&database.pool).await, before);
    }
    let output = database.run(&[], &[&command[..], &time, &signature].concat());
    assert_eq!(output.status.code(), Some(0), "{output:?}");
    assert_ne!(look().await.unwrap(), Found::Current(old));
}

#[tokio::test]
async fn the_stored_choice_cannot_be_changed() {
    let (database, role) = empty().await;
    let args = ["standalone", "prepare-database", "--service-role"];
    let role_name = role.to_string();
    let run_with = |administrator: Option<&str>| {
        let mut args = args.to_vec();
        args.push(&role_name);
        args.extend(
            administrator
                .into_iter()
                .flat_map(|given| ["--administrator", given]),
        );
        let output = database.run(&[], &args);
        let said = String::from_utf8([output.stdout, output.stderr].concat()).unwrap();
        (output.status.code(), said)
    };
    let before = snapshot(&database.pool).await;
    let (code, said) = run_with(None);
    assert_eq!(code, Some(1), "{said}");
    assert!(said.contains("nothing was changed"), "{said}");
    assert!(said.contains("--administrator"), "{said}");
    assert_eq!(snapshot(&database.pool).await, before);

    let key = StandIn::new(7).administrator().to_string();
    let (code, said) = run_with(Some(&key));
    assert_eq!(code, Some(0), "{said}");
    assert!(said.starts_with("made"), "{said}");
    assert!(!said.contains("sudo"), "{said}");
    assert_eq!(stored(&database).await, key);

    let before = snapshot(&database.pool).await;
    let other = StandIn::new(8).administrator().to_string();
    for another in ["root", &other] {
        let (code, said) = run_with(Some(another));
        assert_eq!(code, Some(1), "{said}");
        assert!(said.contains("nothing was changed"), "{said}");
        assert!(said.contains("another administrator"), "{said}");
        // Another role may have put the stored one there.
        assert!(!said.contains("Leave the option out"), "{said}");
        assert!(!said.contains("sudo"), "{said}");
        assert_eq!(snapshot(&database.pool).await, before);
    }
    for same in [None, Some(key.as_str())] {
        let (code, said) = run_with(same);
        assert_eq!(code, Some(0), "{said}");
        assert!(said.starts_with("up to date"), "{said}");
        assert_eq!(snapshot(&database.pool).await, before);
    }
}

/// It is refused before the service's role is kept out.
#[tokio::test]
async fn an_update_does_not_change_the_stored_choice() {
    let (database, role, deployment, helper) = prepared_with_a_helper().await;
    let before = snapshot(&database.pool).await;
    let error = fixture::prepare_with_next(&role, ROOT, NEXT)
        .await
        .unwrap_err();
    let said = format!("{error:#}");
    assert!(said.contains("nothing was changed"), "{said}");
    assert!(said.contains("another administrator"), "{said}");
    assert_eq!(snapshot(&database.pool).await, before);
    let from = version(&database, &deployment).await;
    let done = fixture::prepare_with_next(&role, None, NEXT).await.unwrap();
    assert_eq!(done, Prepared::Migrated { from, to: from + 1 });
    assert_eq!(stored(&database).await, helper.administrator().to_string());
}

#[tokio::test]
async fn without_a_helper_a_word_is_refused_and_none_is_needed() {
    let _sooner = fixture::wait_for_no_service();
    let (database, role) = empty().await;
    let (code, said) = super::run_prepare(&database, &role.to_string());
    assert_eq!(code, Some(0), "{said}");
    // What `root` gives up.
    for part in [
        "whatever can use `sudo` without asking",
        "dedicated to warden",
    ] {
        assert!(said.contains(part), "{said}");
    }
    let Found::Current(deployment) = look().await.unwrap() else {
        panic!("not prepared");
    };
    let word = StandIn::new(7).word(&deployment, deployment.id());
    let said = refused(&database, &role, &deployment, Some(&word), None).await;
    assert!(said.contains("`--administrator root`"), "{said}");
    let new = starts_over(&database, &role, &deployment, None).await;
    assert_eq!(last_event(&database, &new).await["by_helper"], false);
}

/// A choice that cannot be read allows nobody.
#[tokio::test]
async fn a_stored_choice_that_is_no_administrator_allows_nobody() {
    let (database, role, deployment, helper) = prepared_with_a_helper().await;
    // The form of a key, and no point on the curve.
    let damaged = format!("BA{}=", "A".repeat(85));
    database
        .change(format!(
            "UPDATE warden_standalone.layout SET administrator = '{damaged}'"
        ))
        .await;
    for word in [None, Some(helper.word(&deployment, deployment.id()))] {
        let said = refused(&database, &role, &deployment, word.as_ref(), None).await;
        assert!(
            said.contains("does not say who its administrator is"),
            "{said}"
        );
    }
    let before = snapshot(&database.pool).await;
    let error = prepare(&role, None).await.unwrap_err();
    let said = format!("{error:#}");
    assert!(
        said.contains("does not say who its administrator is"),
        "{said}"
    );
    assert_eq!(snapshot(&database.pool).await, before);
}

/// To read the table that holds the choice would run the policy.
#[tokio::test]
async fn the_stored_choice_is_read_without_running_code_of_the_role() {
    let (database, role, deployment) = with_a_policy_of_the_roles("layout").await;
    let helper = StandIn::new(7);
    database
        .change(format!(
            "UPDATE warden_standalone.layout SET administrator = '{}'",
            helper.administrator()
        ))
        .await;
    let before = snapshot(&database.pool).await;
    let administrator = helper.administrator();
    let prepared = prepare(&role, Some(&administrator)).await.unwrap_err();
    let started = start_over(
        deployment.id(),
        &role,
        Some(&helper.word(&deployment, deployment.id())),
        None,
    )
    .await
    .unwrap_err();
    for error in [prepared, started] {
        let said = format!("{error:#}");
        assert!(
            said.contains("the table warden_standalone.layout"),
            "{said}"
        );
        assert!(!said.contains("the planted function ran"), "{said}");
    }
    assert_eq!(snapshot(&database.pool).await, before);
}

/// What `command` says when it is refused, where `role`, with a right given by hand, stores
/// `other` once the command has read the choice, and before it has taken the role's rights.
async fn refused_as_the_role_stores<T: std::fmt::Debug>(
    database: &OwnDatabase,
    role: &RoleName,
    deployment: &Deployment,
    other: &Administrator,
    command: impl Future<Output = anyhow::Result<T>>,
) -> String {
    database
        .change(format!(
            "GRANT UPDATE (administrator) ON warden_standalone.layout TO {role}"
        ))
        .await;
    // The command waits for this when it takes the rights, once it has checked the choice.
    let mut holder = database.options(None).connect().await.unwrap();
    run(
        &mut holder,
        format!(
            "BEGIN; GRANT SELECT ON {}.requests TO {role}",
            deployment.schema()
        ),
    )
    .await;
    let changes = async {
        command_waits_for_a_lock(database).await;
        let mut conn = log_in(database, role).await;
        run(
            &mut conn,
            format!("UPDATE warden_standalone.layout SET administrator = '{other}'"),
        )
        .await;
        closed(database, role, conn).await;
        run(&mut holder, "ROLLBACK").await;
    };
    let (done, ()) = tokio::join!(command, changes);
    let said = format!("{:#}", done.unwrap_err());
    assert_eq!(stored(database).await, other.to_string());
    names_no_way_around(&said);
    said
}

/// That `said` tells of a stored choice that changed, and of no command that would go on with it.
fn names_no_way_around(said: &str) {
    assert!(
        said.contains("the stored administrator changed while this ran"),
        "{said}"
    );
    assert!(said.contains("make a new database"), "{said}");
    for way in [
        "run this again",
        "without `--signed-at`",
        "start-over --service-role",
        "prepare-database --service-role",
        "Leave the option out",
    ] {
        assert!(!said.contains(way), "{said}");
    }
}

/// Until its rights are gone, a role with a right given by hand can put a key of its own there,
/// or `root`, which needs no word.
#[tokio::test]
async fn a_choice_that_changes_before_the_role_is_kept_out_stops_start_over() {
    let _sooner = fixture::wait_for_no_service();
    let (database, role, deployment, helper) = prepared_with_a_helper().await;
    let key = helper.administrator();
    let whole = snapshot(&database.pool).await;
    // It is refused before anything is deleted, which would fail.
    let schema = deployment.schema();
    when_dropped(&database, schema, "RAISE EXCEPTION 'cut short'").await;
    for other in [StandIn::new(8).administrator(), Administrator::Root] {
        let word = helper.word(&deployment, deployment.id());
        let command = start_over(deployment.id(), &role, Some(&word), None);
        let said = refused_as_the_role_stores(&database, &role, &deployment, &other, command).await;
        assert!(said.contains("Nothing was deleted"), "{said}");
        lets_nobody_in(&database, &role, &deployment, &said).await;

        // And the word passes for no other choice later.
        let said = refused(&database, &role, &deployment, Some(&word), None).await;
        assert!(!said.contains("run this again"), "{said}");

        // All is as it was, for the next one.
        database
            .change(format!(
                "UPDATE warden_standalone.layout SET administrator = '{key}'"
            ))
            .await;
        assert_eq!(prepare(&role, None).await.unwrap(), Prepared::UpToDate);
        assert_eq!(snapshot(&database.pool).await, whole);
    }
}

/// The command never reports a choice that is not the stored one.
#[tokio::test]
async fn a_choice_that_changes_before_the_grants_are_set_stops_prepare() {
    let (database, role, deployment, helper) = prepared_with_a_helper().await;
    let key = helper.administrator();
    for given in [Some(&key), None] {
        let command = prepare(&role, given);
        let root = Administrator::Root;
        let said = refused_as_the_role_stores(&database, &role, &deployment, &root, command).await;
        assert!(said.contains("the grants are set"), "{said}");
        database
            .change(format!(
                "UPDATE warden_standalone.layout SET administrator = '{key}'"
            ))
            .await;
    }
}

/// To take a right does not wait for a row that was changed with it.
#[tokio::test]
async fn a_choice_that_is_committed_during_the_last_look_stops_prepare() {
    let (database, role, _, helper) = prepared_with_a_helper().await;
    let table = "warden_standalone.layout";
    database
        .change(format!("GRANT UPDATE ON {table} TO {role}"))
        .await;
    let mut conn = log_in(&database, &role).await;
    run(
        &mut conn,
        format!("BEGIN; UPDATE {table} SET administrator = 'root'"),
    )
    .await;
    let commits = async {
        command_waits_for_transactions(&database, &role, table).await;
        run(&mut conn, "COMMIT").await;
    };
    let key = helper.administrator();
    let (done, ()) = tokio::join!(prepare(&role, Some(&key)), commits);
    names_no_way_around(&format!("{:#}", done.unwrap_err()));
}

/// It is refused before the migrations, of which the one here would fail.
#[tokio::test]
async fn a_choice_that_changes_before_the_role_is_kept_out_stops_an_update() {
    let (database, role, deployment, helper) = prepared_with_a_helper().await;
    let from = version(&database, &deployment).await;
    let key = helper.administrator();
    let command = fixture::prepare_with_next(&role, Some(&key), FAILS);
    let root = Administrator::Root;
    let said = refused_as_the_role_stores(&database, &role, &deployment, &root, command).await;
    lets_nobody_in(&database, &role, &deployment, &said).await;
    assert_eq!(version(&database, &deployment).await, from);
}

/// Whatever changed it: here it is the migration, and what runs when the old deployment is
/// dropped.
#[tokio::test]
async fn a_choice_that_changes_after_the_second_look_stops_either_command() {
    const CHANGES: &str =
        "ALTER TABLE broker_identity DROP CONSTRAINT broker_identity_version_check;
        UPDATE broker_identity SET version = version + 1;
        UPDATE warden_standalone.layout SET administrator = 'root';";
    let _sooner = fixture::wait_for_no_service();
    let (database, role, deployment, helper) = prepared_with_a_helper().await;
    let key = helper.administrator();
    let error = fixture::prepare_with_next(&role, Some(&key), CHANGES)
        .await
        .unwrap_err();
    let said = format!("{error:#}");
    names_no_way_around(&said);
    lets_nobody_in(&database, &role, &deployment, &said).await;
    assert_eq!(stored(&database).await, key.to_string());

    assert_eq!(prepare(&role, None).await.unwrap(), Prepared::UpToDate);
    let changes = "UPDATE warden_standalone.layout SET administrator = 'root'";
    when_dropped(&database, deployment.schema(), changes).await;
    let word = helper.word(&deployment, deployment.id());
    let error = start_over(deployment.id(), &role, Some(&word), None)
        .await
        .unwrap_err();
    let said = format!("{error:#}");
    names_no_way_around(&said);
    lets_nobody_in(&database, &role, &deployment, &said).await;
    assert_eq!(stored(&database).await, key.to_string());
}

/// A run that fails for another reason does not look at the choice again, and the role may have
/// changed it. With the option, the next run is refused then.
#[tokio::test]
async fn a_failed_run_says_to_name_the_administrator_next_time() {
    let _sooner = fixture::wait_for_no_service();
    let (database, role, deployment, helper) = prepared_with_a_helper().await;
    let option = format!("--administrator {}", helper.administrator());
    let error = fixture::prepare_with_next(&role, None, FAILS)
        .await
        .unwrap_err();
    let said = format!("{error:#}");
    assert!(
        said.contains(&format!("run this again with `{option}`")),
        "{said}"
    );

    // And a start-over that is cut short at the last thing that it deletes.
    assert_eq!(prepare(&role, None).await.unwrap(), Prepared::UpToDate);
    append(&deployment, 2).await;
    fill(&database, &deployment).await;
    let before = snapshot(&database.pool).await;
    when_dropped(
        &database,
        deployment.schema(),
        "RAISE EXCEPTION 'cut short'",
    )
    .await;
    let word = helper.word(&deployment, deployment.id());
    let error = start_over(deployment.id(), &role, Some(&word), None)
        .await
        .unwrap_err();
    let said = format!("{error:#}");
    let command = format!("prepare-database --service-role {role} {option}`");
    assert!(said.contains(&command), "{said}");
    assert!(said.contains("cut short"), "{said}");
    is_kept_out(&database, &role, &deployment, &said).await;
    assert_eq!(prepare(&role, None).await.unwrap(), Prepared::UpToDate);
    assert_eq!(snapshot(&database.pool).await, before);
}

/// No release made one. Its choice was never asked for, so nothing is assumed.
#[tokio::test]
async fn a_database_from_before_the_choice_is_refused() {
    let (database, role, deployment, helper) = prepared_with_a_helper().await;
    database
        .change("ALTER TABLE warden_standalone.layout DROP COLUMN administrator")
        .await;
    let before = snapshot(&database.pool).await;
    let (key, word) = (
        helper.administrator(),
        helper.word(&deployment, deployment.id()),
    );
    let mut errors = vec![what_is_forgotten(None).await.unwrap_err()];
    for given in [None, Some(&key), ROOT] {
        errors.push(prepare(&role, given).await.unwrap_err());
        errors.push(
            fixture::prepare_with_next(&role, given, NEXT)
                .await
                .unwrap_err(),
        );
    }
    for word in [None, Some(&word)] {
        errors.push(
            start_over(deployment.id(), &role, word, None)
                .await
                .unwrap_err(),
        );
    }
    for error in errors {
        let said = format!("{error:#}");
        assert!(said.contains("an earlier build of warden"), "{said}");
        assert!(said.contains("prepare-database --administrator"), "{said}");
    }
    assert_eq!(snapshot(&database.pool).await, before);
}

/// The command for it would be refused, with the service already stopped.
#[tokio::test]
async fn where_there_is_a_helper_the_app_is_named_and_no_command() {
    let (database, role, deployment, _) = prepared_with_a_helper().await;
    let output = database.run(
        &[],
        &[
            "standalone",
            "start-over",
            "--service-role",
            &role.to_string(),
        ],
    );
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    let said = String::from_utf8(output.stderr).unwrap();
    for part in [
        "nothing was changed",
        "the Warden app",
        deployment.id().as_str(),
    ] {
        assert!(said.contains(part), "{said}");
    }
    assert!(!said.contains("--confirm"), "{said}");
}

/// Each look at it is ten minutes after the one before.
struct Hurries(AtomicI64);

impl Clock for Hurries {
    fn now(&self) -> i64 {
        self.0.fetch_add(600, Ordering::Relaxed)
    }
}

/// The waits of the command do not make a good word too old.
#[tokio::test]
async fn a_word_that_was_good_at_first_stays_good() {
    let _sooner = fixture::wait_for_no_service();
    let (_database, role, deployment, helper) = prepared_with_a_helper().await;
    // Long ago by any other clock.
    let now = 1_000_000_000;
    let clock = Hurries(AtomicI64::new(now));
    let late = helper.word_at(&deployment, deployment.id(), now - 121);
    let error = fixture::start_over_by(deployment.id(), &role, Some(&late), None, &clock)
        .await
        .unwrap_err();
    assert!(error.to_string().contains("2 minutes old"), "{error:#}");

    let clock = Hurries(AtomicI64::new(now));
    let word = helper.word_at(&deployment, deployment.id(), now - 120);
    fixture::start_over_by(deployment.id(), &role, Some(&word), None, &clock)
        .await
        .unwrap();
}

#[tokio::test]
async fn a_good_word_does_not_pass_the_last_look() {
    let _sooner = fixture::wait_for_no_service();
    let (database, role, deployment, helper) = prepared_with_a_helper().await;
    let schema = deployment.schema();
    database
        .change(format!(
            "CREATE SCHEMA reports; \
             CREATE VIEW reports.log AS SELECT * FROM {schema}.audit_entries"
        ))
        .await;
    let gives = format!("GRANT UPDATE ON reports.log TO {role}");
    when_dropped(&database, schema, &gives).await;
    let word = helper.word(&deployment, deployment.id());
    let error = start_over(deployment.id(), &role, Some(&word), None)
        .await
        .unwrap_err();
    let said = format!("{error:#}");
    assert!(said.contains("reports.log"), "{said}");
    // A new word may be needed, which `prepare-database` never asks for.
    assert!(said.contains("--signed-at"), "{said}");
    assert!(said.contains("a new word"), "{said}");
    assert!(!said.contains(&word.signature), "{said}");
    is_kept_out(&database, &role, &deployment, &said).await;

    assert_eq!(prepare(&role, None).await.unwrap(), Prepared::UpToDate);
    let conn = log_in(&database, &role).await;
    closed(&database, &role, conn).await;
    nothing_when_dropped(&database).await;
    let word = helper.word(&deployment, deployment.id());
    gets_to_the_deletion(&database, &role, &deployment, Some(&word), None).await;
}
