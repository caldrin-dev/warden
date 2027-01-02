//! The keys of the service: made once and never in place of lost ones, deleted once their
//! deployment was started over, and refused where the database does not know them.

use std::collections::BTreeMap;
use std::fs::{self, Permissions};
use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _, symlink};
use std::path::{Path, PathBuf};

use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{ECDSA_P256_SHA256_ASN1_SIGNING, EcdsaKeyPair};
use p256::ecdsa::SigningKey;
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};
use warden_broker::approver::new_receipt_file;
use warden_broker::audit::AuditLog;
use warden_broker::standalone::administrator::Word;
use warden_broker::standalone::keys::{Announced, Keys, KeysError, open};
use warden_broker::store::standalone::prepare::prepare;
use warden_broker::store::standalone::start_over::{start_over, what_is_forgotten};
use warden_broker::store::standalone::{Found, RoleName, look};
use warden_broker::store::{self, Deployment, fixture};
use warden_broker::testkit::{break_audit_log, repair_audit_log};
use warden_broker_proto::Id;

use super::administrator::{prepared_with_a_helper, refused};
use super::others::with_a_policy_of_the_roles;
use super::serve::Service;
use super::start_over::{is_kept_out, nothing_when_dropped, when_dropped};
use super::update::prepared;
use super::{ROOT, snapshot};
use crate::common::own_database::OwnDatabase;

/// The keys of `deployment`, opened as the service does, as `role`. This process connects as the
/// owner of the database again afterwards.
pub(super) async fn opened(
    database: &OwnDatabase,
    role: &RoleName,
    deployment: &Deployment,
    state: &Path,
) -> Result<Keys, KeysError> {
    opened_after(database, role, deployment, state, async |_| {}).await
}

/// [`opened`], once the log is open and `then` is done.
async fn opened_after(
    database: &OwnDatabase,
    role: &RoleName,
    deployment: &Deployment,
    state: &Path,
    then: impl AsyncFnOnce(&sqlx::PgPool),
) -> Result<Keys, KeysError> {
    let (pool, log) = log_of(database, role, deployment).await;
    then(&pool).await;
    let keys = open(state, deployment, &pool, &log, &mut Announced::default()).await;
    pool.close().await;
    fixture::connect_with(database.options(None));
    keys
}

/// The state of `deployment` and its log, opened as the service does, as `role`. This process
/// connects as `role` from then on.
pub(super) async fn log_of(
    database: &OwnDatabase,
    role: &RoleName,
    deployment: &Deployment,
) -> (sqlx::PgPool, AuditLog) {
    fixture::connect_with(database.options(Some(&role.to_string())));
    let pool = store::open_existing(deployment).await.unwrap();
    let log = AuditLog::open(&pool).await.unwrap();
    (pool, log)
}

/// The fingerprints of `keys`.
fn prints(keys: &Keys) -> (String, String) {
    (
        keys.receipt_fingerprint().to_owned(),
        keys.listener_fingerprint().to_owned(),
    )
}

/// The rows of `service_keys`.
async fn rows(database: &OwnDatabase) -> Vec<(String, String, String)> {
    sqlx::query_as(
        "SELECT deployment, receipt_key, listener_key FROM warden_standalone.service_keys",
    )
    .fetch_all(&database.pool)
    .await
    .unwrap()
}

/// The events of the log of `deployment` that are of the type `kind`.
pub(super) async fn events(
    database: &OwnDatabase,
    deployment: &Deployment,
    kind: &str,
) -> Vec<Value> {
    let lines: Vec<String> = sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
        "SELECT line FROM {}.audit_entries ORDER BY seq",
        deployment.schema()
    )))
    .fetch_all(&database.pool)
    .await
    .unwrap();
    lines
        .iter()
        .map(|line| serde_json::from_str::<Value>(line).unwrap()["event"].clone())
        .filter(|event| event["type"] == kind)
        .collect()
}

/// Every path in `directory` with its mode, and for a file the hash of its content: no test shows
/// a key.
pub(super) fn contents(directory: &Path) -> BTreeMap<PathBuf, String> {
    let mut seen = BTreeMap::new();
    for entry in fs::read_dir(directory).unwrap() {
        let path = entry.unwrap().path();
        let meta = fs::symlink_metadata(&path).unwrap();
        let what = if meta.is_dir() {
            seen.extend(contents(&path));
            "directory".to_owned()
        } else if meta.is_file() {
            hex::encode(Sha256::digest(fs::read(&path).unwrap()))
        } else {
            "other".to_owned()
        };
        seen.insert(path, format!("{:o} {what}", meta.mode()));
    }
    seen
}

pub(super) fn chmod(path: &Path, mode: u32) {
    fs::set_permissions(path, Permissions::from_mode(mode)).unwrap();
}

/// A directory `name` in `state` as the service makes one, with a file in it.
pub(super) fn put_directory(state: &Path, name: &str) -> PathBuf {
    let directory = state.join(name);
    fs::create_dir(&directory).unwrap();
    chmod(&directory, 0o700);
    fs::write(directory.join("receipt.key"), "not a key").unwrap();
    directory
}

/// What `opened` was refused for, whose text names no path.
pub(super) fn refusal(opened: Result<Keys, KeysError>, state: &Path) -> String {
    let error = opened.unwrap_err();
    assert!(
        matches!(error, KeysError::Refused(_) | KeysError::Lost(_)),
        "{error}"
    );
    let said = error.to_string();
    assert!(!said.contains(state.to_str().unwrap()), "{said}");
    said
}

/// The fingerprint that a phone computes from a certificate with the P-256 key in `pkcs8`, by
/// another library than the one that made it.
fn phones_fingerprint(pkcs8: &[u8]) -> String {
    // A PKCS#8 file of a P-256 key without attributes, up to the 32 bytes of the key.
    let (_, rest) = pkcs8.split_at(36);
    let key = SigningKey::from_slice(&rest[..32]).unwrap();
    // The header of a `SubjectPublicKeyInfo` for a point on P-256, uncompressed.
    let header = hex::decode("3059301306072a8648ce3d020106082a8648ce3d030107034200").unwrap();
    let info = [&header[..], &key.verifying_key().to_sec1_bytes()].concat();
    hex::encode(Sha256::digest(info))
}

#[tokio::test]
async fn the_first_start_makes_both_keys_once() {
    let (database, role, deployment) = prepared().await;
    let state = database.state_dir();
    let keys = opened(&database, &role, &deployment, &state).await.unwrap();
    let (receipt, listener) = prints(&keys);
    assert!(receipt.starts_with("SHA256:"), "{receipt}");
    assert_eq!(listener, phones_fingerprint(keys.listener().pkcs8()));

    let id = deployment.id().as_str();
    let made = contents(&state);
    let modes: Vec<_> = made
        .iter()
        .map(|(path, what)| {
            let (bits, _) = what.split_once(' ').unwrap();
            (path.strip_prefix(&state).unwrap().to_owned(), bits)
        })
        .collect();
    assert_eq!(
        modes,
        [
            (PathBuf::from(id), "40700"),
            (Path::new(id).join("listener.key"), "100600"),
            (Path::new(id).join("mark"), "100600"),
            (Path::new(id).join("receipt.key"), "100600"),
        ]
    );
    let row = [(id.to_owned(), receipt.clone(), listener.clone())];
    assert_eq!(rows(&database).await, row);
    let event = [json!({
        "type": "service_keys_made",
        "receipt_key": receipt,
        "listener_key": listener,
    })];
    let kind = "service_keys_made";
    assert_eq!(events(&database, &deployment, kind).await, event);

    let again = opened(&database, &role, &deployment, &state).await.unwrap();
    assert_eq!(prints(&again), prints(&keys));
    assert_eq!(contents(&state), made);
    assert_eq!(rows(&database).await, row);
    assert_eq!(events(&database, &deployment, kind).await, event);
}

/// A way to lose the keys, and its name.
type Case<'a> = (&'a str, &'a dyn Fn());

/// The cases that only a backup helps against.
const LOST: [&str; 9] = [
    "no directory",
    "no receipt key",
    "no listener key",
    "another receipt key",
    "another listener key",
    "one key for both",
    "an empty receipt key",
    "an empty listener key",
    "a file that is too large",
];

#[tokio::test]
async fn lost_keys_are_never_made_again() {
    let (database, role, deployment) = prepared().await;
    let state = database.state_dir();
    let keys = opened(&database, &role, &deployment, &state).await.unwrap();
    let own = state.join(deployment.id().as_str());
    let (receipt, listener) = (own.join("receipt.key"), own.join("listener.key"));
    let good = (fs::read(&receipt).unwrap(), fs::read(&listener).unwrap());
    let mark = (own.join("mark"), fs::read(own.join("mark")).unwrap());
    let elsewhere = tempfile::tempdir().unwrap();
    let elsewhere = elsewhere.path().canonicalize().unwrap();
    let before = rows(&database).await;

    let other_receipt = new_receipt_file().unwrap();
    let other_listener =
        EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &SystemRandom::new())
            .unwrap();
    let cases: [Case<'_>; 17] = [
        ("no directory", &|| fs::remove_dir_all(&own).unwrap()),
        ("no receipt key", &|| fs::remove_file(&receipt).unwrap()),
        ("no listener key", &|| fs::remove_file(&listener).unwrap()),
        ("a receipt key for its group", &|| chmod(&receipt, 0o640)),
        ("a listener key for others", &|| chmod(&listener, 0o604)),
        ("a key that may not be read", &|| chmod(&receipt, 0o000)),
        ("another receipt key", &|| {
            fs::write(&receipt, other_receipt.as_bytes()).unwrap();
        }),
        ("another listener key", &|| {
            fs::write(&listener, other_listener.as_ref()).unwrap();
        }),
        ("one key for both", &|| {
            fs::copy(&receipt, &listener).unwrap();
        }),
        ("an empty receipt key", &|| fs::write(&receipt, "").unwrap()),
        ("an empty listener key", &|| {
            fs::write(&listener, "").unwrap();
        }),
        ("a file that is too large", &|| {
            fs::write(&receipt, [&good.0[..], &[b'\n'; 8192]].concat()).unwrap();
        }),
        ("a directory for its group", &|| chmod(&own, 0o750)),
        ("a state directory for its group", &|| chmod(&state, 0o750)),
        ("a key behind a link", &|| {
            fs::rename(&receipt, elsewhere.join("key")).unwrap();
            symlink(elsewhere.join("key"), &receipt).unwrap();
        }),
        ("a key with a second name", &|| {
            fs::hard_link(&receipt, elsewhere.join("second")).unwrap();
        }),
        ("a directory behind a link", &|| {
            fs::rename(&own, elsewhere.join("own")).unwrap();
            symlink(elsewhere.join("own"), &own).unwrap();
        }),
    ];
    // Only the files change, so the log stays open. Each look at the keys is a new one.
    let (pool, log) = log_of(&database, &role, &deployment).await;
    let look_again = async || {
        let mut announced = Announced::default();
        open(&state, &deployment, &pool, &log, &mut announced).await
    };
    for (what, lose) in cases {
        lose();
        // The hashes of a file that may not be read cannot be had.
        let is_shut = what == "a key that may not be read";
        let lost = (!is_shut).then(|| contents(&state));
        let error = look_again().await.expect_err(what);
        // What a mode or a link keeps away is not lost, and nobody is told to start over for it.
        let is_lost = matches!(error, KeysError::Lost(_));
        assert_eq!(is_lost, LOST.contains(&what), "{what}: {error}");
        refusal(Err(error), &state);
        if let Some(lost) = lost {
            assert_eq!(contents(&state), lost, "{what}");
        }
        assert_eq!(rows(&database).await, before, "{what}");

        // As it was, from a backup.
        for left in [state.as_path(), elsewhere.as_path()] {
            for entry in fs::read_dir(left).unwrap() {
                let path = entry.unwrap().path();
                if fs::symlink_metadata(&path).unwrap().is_dir() {
                    fs::remove_dir_all(&path).unwrap();
                } else {
                    fs::remove_file(&path).unwrap();
                }
            }
        }
        chmod(&state, 0o700);
        fs::create_dir(&own).unwrap();
        chmod(&own, 0o700);
        for (path, content) in [
            (&receipt, &good.0),
            (&listener, &good.1),
            (&mark.0, &mark.1),
        ] {
            fs::write(path, content).unwrap();
            chmod(path, 0o600);
        }
        let back = look_again().await;
        assert_eq!(prints(&back.expect(what)), prints(&keys), "{what}");
    }
    let made = events(&database, &deployment, "service_keys_made").await;
    assert_eq!(made.len(), 1, "{made:?}");
}

/// A state directory that is not there, or is not the service's alone, is no first start.
#[tokio::test]
async fn no_key_is_made_in_a_directory_that_is_not_safe() {
    let (database, role, deployment) = prepared().await;
    let state = database.state_dir();
    let missing = state.join("missing");
    let opening = opened(&database, &role, &deployment, &missing).await;
    assert!(refusal(opening, &state).contains("does not exist"));
    let real = put_directory(&state, "real");
    let link = state.join("link");
    symlink(&real, &link).unwrap();
    let open_to_others = put_directory(&state, "open");
    chmod(&open_to_others, 0o711);
    for unsafe_one in [link, open_to_others] {
        let before = contents(&state);
        refusal(
            opened(&database, &role, &deployment, &unsafe_one).await,
            &state,
        );
        assert_eq!(contents(&state), before);
    }
    assert_eq!(rows(&database).await, []);
}

#[tokio::test]
async fn a_first_start_that_was_cut_short_is_finished() {
    let (database, role, deployment) = prepared().await;
    let state = database.state_dir();
    let id = deployment.id();
    // Before the directory got its name.
    for left in [format!(".new-{id}"), format!(".new-{}", Id::random())] {
        put_directory(&state, &left);
    }
    let keys = opened(&database, &role, &deployment, &state).await.unwrap();
    let names: Vec<_> = fs::read_dir(&state)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .collect();
    assert_eq!(names, [id.to_string()]);

    // After that, and before the row and its entry were stored.
    database
        .change("DELETE FROM warden_standalone.service_keys")
        .await;
    // All but the mark, which moves on with the entry.
    let but_the_mark = || {
        let mut made = contents(&state);
        let mark = state.join(id.as_str()).join("mark");
        (made.remove(&mark).unwrap(), made)
    };
    let (mark, made) = but_the_mark();
    let again = opened(&database, &role, &deployment, &state).await.unwrap();
    assert_eq!(prints(&again), prints(&keys));
    let (moved, now) = but_the_mark();
    assert_eq!(now, made);
    assert_ne!(moved, mark);
    let (receipt, listener) = prints(&keys);
    assert_eq!(rows(&database).await, [(id.to_string(), receipt, listener)]);
    let entries = events(&database, &deployment, "service_keys_made").await;
    assert_eq!(entries.len(), 2);
    assert_eq!(entries[0], entries[1]);

    // Files that are not whole get no row.
    database
        .change("DELETE FROM warden_standalone.service_keys")
        .await;
    fs::remove_file(state.join(id.as_str()).join("listener.key")).unwrap();
    refusal(opened(&database, &role, &deployment, &state).await, &state);
    assert_eq!(rows(&database).await, []);
}

#[tokio::test]
async fn a_log_that_takes_no_entry_stops_the_first_start() {
    let (database, role, deployment) = prepared().await;
    let state = database.state_dir();
    let broken = opened_after(&database, &role, &deployment, &state, break_audit_log).await;
    let error = broken.unwrap_err();
    assert!(matches!(error, KeysError::Audit(_)), "{error}");
    assert_eq!(rows(&database).await, []);

    fixture::connect_with(database.options(None));
    let pool = store::open_existing(&deployment).await.unwrap();
    repair_audit_log(&pool).await;
    pool.close().await;
    let keys = opened(&database, &role, &deployment, &state).await.unwrap();
    let entries = events(&database, &deployment, "service_keys_made").await;
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0]["receipt_key"], keys.receipt_fingerprint());
    assert_eq!(rows(&database).await.len(), 1);
}

#[tokio::test]
async fn the_secrets_of_a_former_deployment_are_deleted() {
    let _sooner = fixture::wait_for_no_service();
    let (database, role, first) = prepared().await;
    let state = database.state_dir();
    let old = opened(&database, &role, &first, &state).await.unwrap();
    let former = state.join(first.id().as_str());
    fs::write(former.join("token"), "not a token").unwrap();

    let (second, _) = start_over(first.id(), &role, None, None).await.unwrap();
    let before = contents(&state);
    let broken = opened_after(&database, &role, &second, &state, break_audit_log).await;
    let error = broken.unwrap_err();
    assert!(matches!(error, KeysError::Audit(_)), "{error}");
    assert_eq!(contents(&state), before);
    let pool = store::open_existing(&second).await.unwrap();
    repair_audit_log(&pool).await;
    pool.close().await;

    // What warden never makes there is not deleted for it, and nothing else is then.
    let kind = "former_secrets_removing";
    fs::create_dir(former.join("notes")).unwrap();
    let before = contents(&state);
    refusal(opened(&database, &role, &second, &state).await, &state);
    assert_eq!(contents(&state), before);
    assert_eq!(events(&database, &second, kind).await, [] as [Value; 0]);
    fs::remove_dir(former.join("notes")).unwrap();

    let new = opened(&database, &role, &second, &state).await.unwrap();
    assert!(!former.exists());
    assert_ne!(new.receipt_fingerprint(), old.receipt_fingerprint());
    assert_ne!(new.listener_fingerprint(), old.listener_fingerprint());
    let removing = json!({"type": kind, "deployment": first.id()});
    let entries = events(&database, &second, kind).await;
    assert_eq!(entries, std::slice::from_ref(&removing));

    // Once more, with the directory of the first there again. The entry of before is still there.
    put_directory(&state, first.id().as_str());
    let (third, _) = start_over(second.id(), &role, None, None).await.unwrap();
    opened(&database, &role, &third, &state).await.unwrap();
    let names: Vec<_> = fs::read_dir(&state)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .collect();
    assert_eq!(names, [third.id().to_string()]);
    let entries = events(&database, &third, kind).await;
    assert_eq!(entries[0], removing);
    // One more for each of the two, in an order of their own.
    let second = json!({"type": kind, "deployment": second.id()});
    assert_eq!(entries.len(), 3, "{entries:?}");
    for one in [&removing, &second] {
        assert!(entries[1..].contains(one), "{one} {entries:?}");
    }
}

#[tokio::test]
async fn a_directory_of_an_unknown_deployment_is_refused() {
    let _sooner = fixture::wait_for_no_service();
    let (database, role, first) = prepared().await;
    let state = database.state_dir();
    fs::write(state.join(".DS_Store"), "of the system").unwrap();
    put_directory(&state, "notes");
    opened(&database, &role, &first, &state).await.unwrap();
    assert!(state.join(".DS_Store").exists());
    assert!(state.join("notes/receipt.key").exists());

    let unknown = Id::random();
    put_directory(&state, unknown.as_str());
    // A database that does not know one of them is not trusted about the others.
    let (second, _) = start_over(first.id(), &role, None, None).await.unwrap();
    let (before, known) = (contents(&state), rows(&database).await);
    let error = opened(&database, &role, &second, &state).await.unwrap_err();
    assert!(
        matches!(&error, KeysError::Unknown(id) if *id == unknown),
        "{error}"
    );
    assert!(error.to_string().contains(unknown.as_str()), "{error}");
    assert_eq!(contents(&state), before);
    assert_eq!(rows(&database).await, known);
}

#[tokio::test]
async fn a_lost_database_is_started_over() {
    let _sooner = fixture::wait_for_no_service();
    let (lost, role, old) = prepared().await;
    let state = lost.state_dir();
    opened(&lost, &role, &old, &state).await.unwrap();
    let old = old.id();
    assert!(state.join(old.as_str()).exists());

    let (database, role, deployment, helper) = {
        let database = OwnDatabase::new().await;
        let role = database.service_role().await;
        let setting = ("WARDEN_STATE_DIR", state.to_str().unwrap());
        let mut service = Service::start_with(&database, &role.to_string(), &[setting]).await;
        service.until("waiting", Some("database_lost")).await;

        fixture::connect_with(database.options(None));
        let helper = super::administrator::StandIn::new(7);
        prepare(&role, Some(&helper.administrator())).await.unwrap();
        let Found::Current(deployment) = look().await.unwrap() else {
            panic!("not prepared");
        };
        let line = service.logged("reason=\"keys_refused\"").await;
        assert!(line.contains(&format!("--also-forget {old}")), "{line}");
        assert!(line.contains("the administrator that you chose"), "{line}");
        assert!(!line.contains(setting.1), "{line}");
        service.until("refused", Some("keys_refused")).await;
        service.stop().await;
        (database, role, deployment, helper)
    };
    assert!(state.join(old.as_str()).exists());

    let role = role.to_string();
    let run = |word: &Word| {
        let signed_at = word.signed_at.to_string();
        let command = [
            "standalone",
            "start-over",
            "--service-role",
            &role,
            "--confirm",
            deployment.id().as_str(),
            "--also-forget",
            old.as_str(),
            "--signed-at",
            &signed_at,
            "--signature",
            &word.signature,
        ];
        let output = database.run(&[], &command);
        let said = String::from_utf8([output.stdout, output.stderr].concat()).unwrap();
        (output.status.code(), said)
    };
    let before = snapshot(&database.pool).await;
    let (code, said) = run(&helper.word(&deployment, deployment.id()));
    assert_eq!(code, Some(1), "{said}");
    assert!(said.contains("is not for this"), "{said}");
    assert_eq!(snapshot(&database.pool).await, before);
    let (code, said) = run(&helper.word(&deployment, old));
    assert_eq!(code, Some(0), "{said}");
    assert!(said.contains(old.as_str()), "{said}");

    let Found::Current(new) = look().await.unwrap() else {
        panic!("not prepared");
    };
    let over = events(&database, &new, "started_over").await;
    assert_eq!(over[0]["also_forgotten"], old.as_str());
    let setting = ("WARDEN_STATE_DIR", state.to_str().unwrap());
    let service = Service::start_with(&database, &role, &[setting]).await;
    service.until("running", None).await;
    assert!(!state.join(old.as_str()).exists());
    assert!(state.join(new.id().as_str()).exists());
}

/// The IDs that `database` says were started over.
async fn given_up(database: &OwnDatabase) -> Vec<String> {
    sqlx::query_scalar(
        "SELECT id FROM warden_standalone.deployments WHERE started_over_at IS NOT NULL",
    )
    .fetch_all(&database.pool)
    .await
    .unwrap()
}

/// As [`super::start_over::refused`], which gives no other ID to forget.
#[tokio::test]
async fn an_id_that_the_database_knows_is_not_forgotten_again() {
    let _sooner = fixture::wait_for_no_service();
    let (database, role, old, helper) = prepared_with_a_helper().await;
    let new = {
        let word = helper.word(&old, old.id());
        let (new, _) = start_over(old.id(), &role, Some(&word), None)
            .await
            .unwrap();
        new
    };
    for known in [&old, &new] {
        let word = helper.word(&new, known.id());
        let said = refused(&database, &role, &new, Some(&word), Some(known.id())).await;
        assert!(said.contains("knows the deployment"), "{said}");
        assert!(said.contains(known.id().as_str()), "{said}");
        // Nor does the command without `--confirm` name one that would be refused.
        let error = what_is_forgotten(Some(known.id())).await.unwrap_err();
        let said = format!("{error:#}");
        assert!(said.contains("knows the deployment"), "{said}");
    }
}

#[tokio::test]
async fn also_forget_never_runs_a_policy_of_the_roles() {
    let (database, role, deployment) = with_a_policy_of_the_roles("deployments").await;
    let said = refused(&database, &role, &deployment, None, Some(&Id::random())).await;
    assert!(
        said.contains("the table warden_standalone.deployments"),
        "{said}"
    );
    assert!(!said.contains("the planted function ran"), "{said}");
}

#[tokio::test]
async fn a_start_over_that_fails_forgets_no_other_deployment() {
    let _sooner = fixture::wait_for_no_service();
    let (database, role, deployment) = prepared().await;
    let schema = deployment.schema();
    database
        .change(format!(
            "CREATE SCHEMA reports; \
             CREATE VIEW reports.log AS SELECT * FROM {schema}.audit_entries"
        ))
        .await;
    let gives = format!("GRANT UPDATE ON reports.log TO {role}");
    when_dropped(&database, schema, &gives).await;
    let lost = Id::random();
    let error = start_over(deployment.id(), &role, None, Some(&lost))
        .await
        .unwrap_err();
    let said = format!("{error:#}");
    assert!(said.contains("reports.log"), "{said}");
    is_kept_out(&database, &role, &deployment, &said).await;
    assert!(said.contains(&format!("--also-forget {lost}`")), "{said}");
    assert_eq!(given_up(&database).await, [] as [String; 0]);

    nothing_when_dropped(&database).await;
    start_over(deployment.id(), &role, None, Some(&lost))
        .await
        .unwrap();
    let mut expected = [deployment.id().to_string(), lost.to_string()];
    expected.sort();
    let mut now = given_up(&database).await;
    now.sort();
    assert_eq!(now, expected);
}

#[tokio::test]
async fn what_is_forgotten_repeats_the_other_deployment() {
    let (database, role, deployment) = prepared().await;
    let (before, lost) = (snapshot(&database.pool).await, Id::random());
    let output = database.run(
        &[],
        &[
            "standalone",
            "start-over",
            "--service-role",
            &role.to_string(),
            "--also-forget",
            lost.as_str(),
        ],
    );
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    let said = String::from_utf8(output.stderr).unwrap();
    let id = deployment.id();
    assert!(
        said.contains(&format!("--confirm {id} --also-forget {lost}`")),
        "{said}"
    );
    assert_eq!(snapshot(&database.pool).await, before);
}

#[tokio::test]
async fn a_dump_from_before_a_start_over_is_refused() {
    let _sooner = fixture::wait_for_no_service();
    let (mut database, role, old) = prepared().await;
    let state = database.state_dir();
    opened(&database, &role, &old, &state).await.unwrap();
    let dump = database.copied().await;
    let (new, _) = start_over(old.id(), &role, None, None).await.unwrap();
    opened(&database, &role, &new, &state).await.unwrap();
    assert!(!state.join(old.id().as_str()).exists());

    let before = contents(&state);
    // A right on a database is not copied with it.
    fixture::connect_with(dump.options(None));
    prepare(&role, ROOT).await.unwrap();
    let error = opened(&dump, &role, &old, &state).await.unwrap_err();
    assert!(
        matches!(&error, KeysError::Unknown(id) if id == new.id()),
        "{error}"
    );
    assert_eq!(contents(&state), before);
}

#[tokio::test]
async fn lost_keys_leave_a_service_that_says_so() {
    let (database, role, deployment) = prepared().await;
    let state = database.state_dir();
    let role = role.to_string();
    let mut service = Service::start(&database, &role).await;
    service.until("running", None).await;
    service.stop().await;
    fs::remove_dir_all(state.join(deployment.id().as_str())).unwrap();

    let mut service = Service::start(&database, &role).await;
    let status = service.until("refused", Some("keys_refused")).await;
    assert_eq!(status["audit_log_takes_entries"], false, "{status}");
    let line = service.logged("reason=\"keys_refused\"").await;
    assert!(!line.contains(state.to_str().unwrap()), "{line}");
    let kind = "start_refused";
    let refused = json!({"type": kind, "reason": "keys_refused"});
    assert_eq!(events(&database, &deployment, kind).await, [refused]);
    assert_eq!(contents(&state), BTreeMap::new());
}

/// A refusal of an earlier step, once the log is open. Where the role may not add to the log there
/// can be no entry, and the service is refused all the same.
#[tokio::test]
async fn a_refusal_is_in_the_log_if_that_takes_entries() {
    for (sql, entries) in [
        ("GRANT DELETE ON {s}.audit_entries TO {r}", 1),
        ("REVOKE INSERT ON {s}.audit_entries FROM {r}", 0),
    ] {
        let (database, role, deployment) = prepared().await;
        let role = role.to_string();
        let sql = sql
            .replace("{s}", deployment.schema())
            .replace("{r}", &role);
        database.change(sql).await;
        let service = Service::start(&database, &role).await;
        service.until("refused", Some("database_refused")).await;
        let kind = "start_refused";
        let refused = json!({"type": kind, "reason": "database_refused"});
        assert_eq!(
            events(&database, &deployment, kind).await,
            vec![refused; entries]
        );
        assert_eq!(contents(&database.state_dir()), BTreeMap::new());
    }
}

/// What waits is tried again every few seconds, so an entry for each would fill the log.
#[tokio::test]
async fn a_start_that_waits_has_no_entry() {
    let (database, role, deployment) = prepared().await;
    let state = database.state_dir();
    let role = role.to_string();
    let table = "warden_standalone.service_keys";
    database
        .change(format!("REVOKE SELECT ON {table} FROM {role}"))
        .await;
    let mut service = Service::start(&database, &role).await;
    let line = service.logged("database_unreachable").await;
    assert!(line.contains("42501"), "{line}");
    assert!(!line.contains("service_keys"), "{line}");
    service.until("waiting", Some("database_unreachable")).await;
    assert_eq!(contents(&state), BTreeMap::new());
    database
        .change(format!("GRANT SELECT ON {table} TO {role}"))
        .await;
    service.until("running", None).await;
    let refused = events(&database, &deployment, "start_refused").await;
    assert_eq!(refused, [] as [Value; 0]);
}
