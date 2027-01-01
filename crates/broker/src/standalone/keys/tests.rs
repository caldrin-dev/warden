//! Tests of the state directory without a database. `tests/it/standalone/keys.rs` has the rest.

use std::fs::{self, Permissions};
use std::os::unix::fs::{PermissionsExt as _, symlink};
use std::path::{Path, PathBuf};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use tempfile::TempDir;
use warden_broker_proto::Id;

use super::files::StateDirectory;
use super::{KeysError, has_any};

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

#[test]
fn debug_shows_no_key() {
    let (_dir, path) = state_directory();
    let (state, id) = (StateDirectory::open(&path).unwrap(), Id::random());
    state.make(&id).unwrap();
    let keys = state.load(&id).unwrap();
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
    state.make(&id).unwrap();
    let made = fs::read(path.join(id.as_str()).join("listener.key")).unwrap();
    // The name is taken, by a directory that is not empty.
    let error = state.make(&id).unwrap_err();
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
