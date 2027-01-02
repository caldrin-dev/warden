//! What the service says where it cannot use its keys or the directory that it keeps them in, and
//! how it goes on with the deletion of a former deployment's.

use std::fs;
use std::path::Path;

use serde_json::{Value, json};
use warden_broker::store::fixture;
use warden_broker::store::standalone::start_over::start_over;
use warden_broker::test_wait::until;
use warden_broker_proto::Id;

use super::keys::{chmod, contents, events, opened, put_directory};
use super::serve::Service;
use super::update::prepared;
use crate::common::own_database::OwnDatabase;

/// Start the service on `database` with its keys in `state`, and wait until it is refused for its
/// keys. Gives the sentence of its status, and the line in its log that says why.
async fn refused_for_its_keys(database: &OwnDatabase, role: &str, state: &Path) -> [String; 2] {
    let path = state.to_str().unwrap();
    let mut service = Service::start_with(database, role, &[("WARDEN_STATE_DIR", path)]).await;
    let status = service.until("refused", Some("keys_refused")).await;
    let says = status["service"]["says"].as_str().unwrap().to_owned();
    let line = service.logged("reason=\"keys_refused\"").await;
    service.stop().await;
    assert!(!line.contains(path), "{line}");
    assert!(line.contains(&says), "{line}");
    [says, line]
}

/// Nothing is lost there, so to start over, which forgets every phone, would be for nothing.
fn is_to_be_corrected([says, line]: &[String; 2], cause: &str) {
    assert!(line.contains(cause), "{line}");
    for said in [says, line] {
        assert!(!said.contains("start-over"), "{said}");
        assert!(!said.contains("has to be started over"), "{said}");
        assert!(!said.contains("backup"), "{said}");
    }
    assert!(line.contains("Correct that"), "{line}");
    assert!(line.contains("does not need to be started over"), "{line}");
}

/// A key that another user could read may be known to them, and stays in use once the mode is
/// corrected.
fn may_be_copied([says, line]: &[String; 2], cause: &str) {
    assert!(!says.contains("has to be started over"), "{says}");
    for part in [
        cause,
        "Correct that",
        "treat the key as copied",
        "forgets every phone",
        "the owner's choice",
        "`--administrator` and the administrator that you chose",
        "`warden-server standalone start-over`",
    ] {
        assert!(line.contains(part), "{part}: {line}");
    }
    assert!(!line.contains("does not need to be"), "{line}");
}

#[tokio::test]
async fn a_key_that_others_could_read_may_have_been_copied() {
    let (database, role, deployment) = prepared().await;
    let (state, name) = (database.state_dir(), role.to_string());
    opened(&database, &role, &deployment, &state).await.unwrap();
    let own = state.join(deployment.id().as_str());
    for (path, open, closed, cause) in [
        (own.join("receipt.key"), 0o644, 0o600, "receipt.key must be"),
        (own.clone(), 0o750, 0o700, "the directory with the keys"),
    ] {
        chmod(&path, open);
        let said = refused_for_its_keys(&database, &name, &state).await;
        may_be_copied(&said, cause);
        chmod(&path, closed);
    }
    // Nobody else could read these.
    for (file, cause) in [("mark", "the file mark"), ("listener.key", "listener.key")] {
        chmod(&own.join(file), if file == "mark" { 0o644 } else { 0o400 });
        let said = refused_for_its_keys(&database, &name, &state).await;
        is_to_be_corrected(&said, cause);
        chmod(&own.join(file), 0o600);
    }
    opened(&database, &role, &deployment, &state).await.unwrap();
}

/// No key was ever made there.
#[tokio::test]
async fn a_first_install_with_a_wrong_directory_is_not_told_to_start_over() {
    let database = OwnDatabase::new().await;
    let role = database.service_role().await.to_string();
    let state = database.state_dir();
    // Whether keys were in a directory that is gone is not known, so nothing is said of it.
    let [_, line] = refused_for_its_keys(&database, &role, &state.join("missing")).await;
    assert!(
        line.contains("the state directory does not exist"),
        "{line}"
    );
    assert!(!line.contains("start-over"), "{line}");
    assert!(!line.contains("does not need to be"), "{line}");
    chmod(&state, 0o755);
    let open = refused_for_its_keys(&database, &role, &state).await;
    is_to_be_corrected(&open, "the state directory must belong");
    assert!(contents(&state).is_empty());
}

#[tokio::test]
async fn what_is_said_of_the_keys_fits_the_cause() {
    let _sooner = fixture::wait_for_no_service();
    let (database, role, first) = prepared().await;
    let (state, name) = (database.state_dir(), role.to_string());
    opened(&database, &role, &first, &state).await.unwrap();
    let own = state.join(first.id().as_str());

    chmod(&state, 0o750);
    let said = refused_for_its_keys(&database, &name, &state).await;
    is_to_be_corrected(&said, "the state directory must belong");
    chmod(&state, 0o700);

    chmod(&own.join("receipt.key"), 0o640);
    let said = refused_for_its_keys(&database, &name, &state).await;
    may_be_copied(&said, "receipt.key must be a regular file");
    chmod(&own.join("receipt.key"), 0o600);

    // Here it is the only remedy where there is no backup.
    fs::remove_file(own.join("receipt.key")).unwrap();
    let [says, line] = refused_for_its_keys(&database, &name, &state).await;
    assert!(!says.contains("has to be started over"), "{says}");
    for part in [
        "receipt.key is missing",
        "backup",
        "forgets every phone",
        "`--administrator` and the administrator that you chose",
        "`warden-server standalone start-over`",
    ] {
        assert!(line.contains(part), "{line}");
    }
    assert!(!line.contains("--also-forget"), "{line}");

    // A former deployment's directory that the service does not delete.
    fs::create_dir(own.join("notes")).unwrap();
    let before = contents(&state);
    let (second, _) = start_over(first.id(), &role, None, None).await.unwrap();
    let said = refused_for_its_keys(&database, &name, &state).await;
    is_to_be_corrected(&said, "has a directory in it");
    assert_eq!(contents(&state), before);
    let removing = events(&database, &second, "former_secrets_removing").await;
    assert_eq!(removing, [] as [Value; 0]);

    // Another warden may have these keys in use.
    fs::remove_dir(own.join("notes")).unwrap();
    let unknown = Id::random();
    put_directory(&state, unknown.as_str());
    let [says, line] = refused_for_its_keys(&database, &name, &state).await;
    assert!(!says.contains("has to be started over"), "{says}");
    for part in [
        "another warden",
        "a state directory of its own",
        &format!("--also-forget {unknown}"),
    ] {
        assert!(line.contains(part), "{line}");
    }
    assert!(own.exists());
}

/// A name that is too long stands for a disk that fails: neither is a fault of the directory.
#[tokio::test]
async fn a_state_directory_that_cannot_be_read_now_is_waited_for() {
    let (database, role, deployment) = prepared().await;
    let state = database.state_dir().join("a".repeat(300));
    let setting = ("WARDEN_STATE_DIR", state.to_str().unwrap());
    let mut service = Service::start_with(&database, &role.to_string(), &[setting]).await;
    let status = service.until("waiting", Some("state_unwritable")).await;
    assert_eq!(status["audit_log_takes_entries"], false, "{status}");
    let line = service.logged("state_unwritable").await;
    assert!(!line.contains("aaa"), "{line}");
    service.stop().await;
    let refused = events(&database, &deployment, "start_refused").await;
    assert_eq!(refused, [] as [Value; 0]);
}

/// What each step of the deletion leaves, and what the next start makes of it.
#[tokio::test]
async fn a_deletion_that_was_cut_short_is_finished() {
    let _sooner = fixture::wait_for_no_service();
    let (database, role, first) = prepared().await;
    let state = database.state_dir();
    let former = state.join(first.id().as_str());
    let (second, _) = start_over(first.id(), &role, None, None).await.unwrap();
    let count = async |kind: &str| events(&database, &second, kind).await.len();

    // The former directory is gone, and no new keys were made.
    let keys = opened(&database, &role, &second, &state).await.unwrap();
    assert_eq!(count("former_secrets_removing").await, 0);
    assert_eq!(count("service_keys_made").await, 1);

    // The entry is there, or was not confirmed, and all files are still there.
    put_directory(&state, first.id().as_str());
    opened(&database, &role, &second, &state).await.unwrap();
    assert!(!former.exists());
    put_directory(&state, first.id().as_str());
    opened(&database, &role, &second, &state).await.unwrap();
    assert!(!former.exists());

    // The files are gone. Or the directory was too, and a power cut brought its name back.
    fs::create_dir(&former).unwrap();
    let again = opened(&database, &role, &second, &state).await.unwrap();
    assert!(!former.exists());
    let kind = "former_secrets_removing";
    let removing = json!({"type": kind, "deployment": first.id()});
    assert_eq!(
        events(&database, &second, kind).await,
        vec![removing; 3],
        "one for each start"
    );
    assert_eq!(again.receipt_fingerprint(), keys.receipt_fingerprint());
    assert_eq!(count("service_keys_made").await, 1);
}

/// A service that waits begins the deletion again at each try, which comes every few seconds.
#[tokio::test]
async fn a_running_process_adds_one_entry_for_each_former_deployment() {
    let _sooner = fixture::wait_for_no_service();
    let (database, role, first) = prepared().await;
    let state = database.state_dir();
    let former = state.join(first.id().as_str());
    let (second, _) = start_over(first.id(), &role, None, None).await.unwrap();
    // It comes after the deletion, and keeps the service waiting.
    let table = "warden_standalone.service_keys";
    database
        .change(format!("REVOKE SELECT ON {table} FROM {role}"))
        .await;
    put_directory(&state, first.id().as_str());
    let service = Service::start(&database, &role.to_string()).await;
    for _ in 0..2 {
        until("the deletion", || !former.exists()).await;
        // Whole at once, as the service can look at any moment.
        fs::rename(put_directory(&state, "spare"), &former).unwrap();
    }
    until("the last deletion", || !former.exists()).await;
    service.until("waiting", Some("database_unreachable")).await;
    let removing = events(&database, &second, "former_secrets_removing").await;
    assert_eq!(removing.len(), 1, "{removing:?}");
}

/// Nothing is deleted on the word of a database that may be the wrong one, not even what a first
/// start left that was cut short.
#[tokio::test]
async fn beside_unknown_keys_nothing_unfinished_is_deleted() {
    let (database, role, deployment) = prepared().await;
    let state = database.state_dir();
    put_directory(&state, &format!(".new-{}", Id::random()));
    put_directory(&state, Id::random().as_str());
    let before = contents(&state);
    let error = opened(&database, &role, &deployment, &state)
        .await
        .unwrap_err();
    assert!(error.to_string().contains("does not know"), "{error}");
    assert_eq!(contents(&state), before);
}

/// The names that the service is refused for come before its entry, so that none is added for a
/// deletion that does not happen.
#[cfg(target_os = "linux")]
#[tokio::test]
async fn a_name_that_is_no_text_is_refused_before_the_entry() {
    use std::ffi::OsStr;
    use std::os::unix::ffi::OsStrExt as _;

    use super::keys::refusal;

    let _sooner = fixture::wait_for_no_service();
    let (database, role, first) = prepared().await;
    let state = database.state_dir();
    opened(&database, &role, &first, &state).await.unwrap();
    let former = state.join(first.id().as_str());
    fs::write(former.join(OsStr::from_bytes(b"\xff")), "not a key").unwrap();
    let before = contents(&state);
    let (second, _) = start_over(first.id(), &role, None, None).await.unwrap();
    let said = refusal(opened(&database, &role, &second, &state).await, &state);
    assert!(said.contains("not text"), "{said}");
    assert_eq!(contents(&state), before);
    let removing = events(&database, &second, "former_secrets_removing").await;
    assert_eq!(removing, [] as [Value; 0]);
}
