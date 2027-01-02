//! Tests of the state directory without a database. `tests/it/standalone/keys.rs` has the rest.

use std::fs::{self, Permissions};
use std::io;
use std::os::unix::fs::{PermissionsExt as _, symlink};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use serde_json::{Value, json};
use tempfile::TempDir;
use warden_broker_proto::Id;

use super::files::StateDirectory;
use super::{Announced, KeysError, forget, has_any};
use crate::audit::{AuditLog, Position};
use crate::store::fixture;
use crate::testkit::audit_entries;

/// A state directory as the installer makes it, at its real path.
fn state_directory() -> (TempDir, PathBuf) {
    let dir = TempDir::new().unwrap();
    let path = dir.path().canonicalize().unwrap();
    chmod(&path, 0o700);
    (dir, path)
}

fn chmod(path: &Path, mode: u32) {
    fs::set_permissions(path, Permissions::from_mode(mode)).unwrap();
}

/// That of an empty log.
fn first_mark() -> Position {
    let none = "0".repeat(64);
    let json = json!({"log": none, "seq": 0, "hash": none, "waiting": 0, "former": []});
    Position::parse(json.to_string().as_bytes()).unwrap()
}

/// A log that is left out of the mark could be used again, so a mark that is too large to be read
/// back is not written.
#[test]
fn a_mark_keeps_every_former_log_or_is_not_replaced() {
    let (_dir, path) = state_directory();
    let (state, id) = (StateDirectory::open(&path).unwrap(), Id::random());
    state.make(&id, &first_mark()).unwrap();
    let own = state.own(&id).unwrap();
    let with = |count: usize| Position {
        former: (1..=count).map(|log| format!("{log:064x}")).collect(),
        ..first_mark()
    };
    own.replace_mark(&with(900)).unwrap();
    assert_eq!(own.mark().unwrap(), with(900));
    let error = own.replace_mark(&with(1000)).unwrap_err();
    assert!(matches!(error, KeysError::Files(_)), "{error}");
    assert_eq!(own.mark().unwrap(), with(900));
}

#[test]
fn debug_shows_no_key() {
    let (_dir, path) = state_directory();
    let (state, id) = (StateDirectory::open(&path).unwrap(), Id::random());
    state.make(&id, &first_mark()).unwrap();
    let keys = state.own(&id).unwrap().keys().unwrap();
    let shown = format!("{keys:?} {:?}", keys.listener());
    assert!(shown.contains(keys.receipt_fingerprint()));
    assert!(shown.contains(keys.listener_fingerprint()));

    let pkcs8 = keys.listener().pkcs8();
    // Where the key itself is in it.
    let secret = &pkcs8[36..68];
    let receipt = fs::read_to_string(path.join(id.as_str()).join("receipt.key")).unwrap();
    let receipt = receipt.lines().nth(2).unwrap();
    for form in [
        receipt.to_owned(),
        hex::encode(secret),
        STANDARD.encode(secret),
        format!("{secret:?}").trim_matches(['[', ']']).to_owned(),
    ] {
        // Without the text, which would show it.
        assert!(!shown.contains(&form), "a key is shown");
    }
}

#[test]
fn has_any_sees_the_keys_of_a_deployment_alone() {
    let (_dir, path) = state_directory();
    assert!(!has_any(&path).unwrap());
    fs::create_dir(path.join("notes")).unwrap();
    fs::create_dir(path.join(format!(".new-{}", Id::random()))).unwrap();
    assert!(!has_any(&path).unwrap());
    fs::create_dir(path.join(Id::random().as_str())).unwrap();
    assert!(has_any(&path).unwrap());
    chmod(&path, 0o750);
    assert!(matches!(has_any(&path), Err(KeysError::Refused(_))));
}

/// As a full disk does, which cannot be had here: what the service cannot do now is tried again.
#[test]
fn a_change_that_fails_is_no_refusal() {
    let (_dir, path) = state_directory();
    let (state, id) = (StateDirectory::open(&path).unwrap(), Id::random());
    state.make(&id, &first_mark()).unwrap();
    let made = fs::read(path.join(id.as_str()).join("listener.key")).unwrap();
    // The name is taken, by a directory that is not empty.
    let error = state.make(&id, &first_mark()).unwrap_err();
    assert!(matches!(error, KeysError::Files(_)), "{error}");
    assert!(
        !error.to_string().contains(path.to_str().unwrap()),
        "{error}"
    );
    let now = fs::read(path.join(id.as_str()).join("listener.key")).unwrap();
    assert!(now == made, "the key was replaced");
    // What that left does not stop the next try.
    state.remove_unfinished().unwrap();
    assert_eq!(state.deployments().unwrap(), [id]);
    assert_eq!(fs::read_dir(&path).unwrap().count(), 1);
}

/// The service gives itself the rights on its own directory before it says that it deletes it, and
/// not halfway.
#[test]
fn a_former_directory_of_any_mode_is_deleted_or_refused_before_that() {
    let (_dir, path) = state_directory();
    let state = StateDirectory::open(&path).unwrap();
    for mode in [0o700, 0o755, 0o600, 0o500, 0o400, 0o300, 0o000] {
        let id = Id::random();
        let former = path.join(id.as_str());
        fs::create_dir(&former).unwrap();
        fs::write(former.join("receipt.key"), "not a key").unwrap();
        chmod(&former, mode);
        // To list it takes the right to read it.
        if mode & 0o400 == 0 {
            let error = state.check_former(&id).unwrap_err();
            assert!(matches!(error, KeysError::Refused(_)), "{mode:o}: {error}");
            assert!(error.to_string().contains("can read"), "{mode:o}: {error}");
            chmod(&former, 0o700);
            assert!(former.join("receipt.key").exists(), "{mode:o}");
        }
        state.check_former(&id).unwrap();
        assert!(former.join("receipt.key").exists(), "{mode:o}");
        state.remove_former(&id).unwrap();
        assert!(!former.exists(), "{mode:o}");
    }
}

fn fails(_: &StateDirectory, _: &Id) -> Result<(), KeysError> {
    Err(KeysError::Files(io::ErrorKind::ResourceBusy.into()))
}

/// The database is restored under a service that waits, as its deletion fails: the log in use then
/// has no entry of it. The mark does not see that, as the new deployment has no directory yet.
#[tokio::test]
async fn a_deletion_has_its_entry_in_the_log_in_use() {
    let (_dir, path) = state_directory();
    let database = tempfile::tempdir().unwrap();
    let pool = fixture::open(&database.path().join("warden.db"))
        .await
        .unwrap();
    let audit = AuditLog::open(&pool).await.unwrap();
    let id = Id::random();
    fs::create_dir(path.join(id.as_str())).unwrap();
    let state = Arc::new(StateDirectory::open(&path).unwrap());
    let mut announced = Announced::default();
    let mut entries = Vec::new();
    for restored in [false, true, false] {
        if restored {
            sqlx::raw_sql("DELETE FROM audit_entries; DELETE FROM audit_head")
                .execute(&pool)
                .await
                .unwrap();
            assert_eq!(audit_entries(&pool).await, [] as [Value; 0]);
        }
        forget(&state, id.clone(), &pool, &audit, &mut announced, fails)
            .await
            .unwrap_err();
        entries.push(audit_entries(&pool).await.len());
    }
    assert_eq!(entries, [1, 1, 1]);
}

/// As on a faulty disk, which cannot be had here: each try of the same process begins again.
#[tokio::test]
async fn a_deletion_that_fails_again_and_again_has_one_entry() {
    let (_dir, path) = state_directory();
    let database = tempfile::tempdir().unwrap();
    let pool = fixture::open(&database.path().join("warden.db"))
        .await
        .unwrap();
    let audit = AuditLog::open(&pool).await.unwrap();
    let (first, second) = (Id::random(), Id::random());
    for id in [&first, &second] {
        fs::create_dir(path.join(id.as_str())).unwrap();
    }
    let state = Arc::new(StateDirectory::open(&path).unwrap());
    let mut announced = Announced::default();
    for id in [&first, &first, &second, &first] {
        let error = forget(&state, id.clone(), &pool, &audit, &mut announced, fails)
            .await
            .unwrap_err();
        assert!(matches!(error, KeysError::Files(_)), "{error}");
    }
    for id in [&first, &second] {
        let remove = StateDirectory::remove_former;
        forget(&state, id.clone(), &pool, &audit, &mut announced, remove)
            .await
            .unwrap();
    }
    assert_eq!(state.deployments().unwrap(), []);
    let removing: Vec<_> = audit_entries(&pool)
        .await
        .into_iter()
        .map(|entry| entry["event"].clone())
        .collect();
    let of = |id: &Id| json!({"type": "former_secrets_removing", "deployment": id});
    assert_eq!(removing, [of(&first), of(&second)]);
}

/// The entry is in the log then, whether or not its place there can be read.
#[tokio::test]
async fn a_deletion_whose_entry_cannot_be_placed_has_one_entry() {
    let (_dir, path) = state_directory();
    let database = tempfile::tempdir().unwrap();
    let pool = fixture::open(&database.path().join("warden.db"))
        .await
        .unwrap();
    let audit = AuditLog::open(&pool).await.unwrap();
    let id = Id::random();
    fs::create_dir(path.join(id.as_str())).unwrap();
    let state = Arc::new(StateDirectory::open(&path).unwrap());
    let mut announced = Announced::default();
    let rename = async |from: &str, to: &str| {
        let sql = format!("ALTER TABLE {from} RENAME TO {to}");
        sqlx::raw_sql(sqlx::AssertSqlSafe(sql))
            .execute(&pool)
            .await
            .unwrap();
    };
    // To add an entry does not need this table, and to read how far the log has come does.
    rename("unwritten_audit", "away").await;
    for _ in 0..2 {
        let remove = StateDirectory::remove_former;
        let error = forget(&state, id.clone(), &pool, &audit, &mut announced, remove)
            .await
            .unwrap_err();
        assert!(matches!(error, KeysError::Database(_)), "{error}");
        assert_eq!(audit_entries(&pool).await.len(), 1);
    }
    assert_eq!(state.deployments().unwrap(), [id.clone()]);
    rename("away", "unwritten_audit").await;
    let remove = StateDirectory::remove_former;
    forget(&state, id, &pool, &audit, &mut announced, remove)
        .await
        .unwrap();
    assert_eq!(audit_entries(&pool).await.len(), 1);
    assert_eq!(state.deployments().unwrap(), []);
}

/// What is behind a link is neither read nor deleted.
#[test]
fn nothing_is_deleted_through_a_link() {
    let (_dir, path) = state_directory();
    let (_other, elsewhere) = state_directory();
    fs::write(elsewhere.join("receipt.key"), "of somebody").unwrap();
    let (state, id) = (StateDirectory::open(&path).unwrap(), Id::random());
    symlink(&elsewhere, path.join(id.as_str())).unwrap();
    for done in [state.check_former(&id), state.remove_former(&id)] {
        assert!(matches!(done, Err(KeysError::Refused(_))));
    }
    assert!(elsewhere.join("receipt.key").exists());
    fs::remove_file(path.join(id.as_str())).unwrap();

    // A link among the files goes, and what it leads to stays.
    fs::create_dir(path.join(id.as_str())).unwrap();
    chmod(&path.join(id.as_str()), 0o700);
    symlink(
        elsewhere.join("receipt.key"),
        path.join(id.as_str()).join("token"),
    )
    .unwrap();
    state.check_former(&id).unwrap();
    state.remove_former(&id).unwrap();
    assert_eq!(state.deployments().unwrap(), []);
    assert!(elsewhere.join("receipt.key").exists());
}
