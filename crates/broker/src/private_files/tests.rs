use std::fs::Permissions;
use std::os::unix::fs::PermissionsExt as _;

use super::{Path, PrivateFileError, check_directory, directory_of, fs};

fn euid() -> u32 {
    rustix::process::geteuid().as_raw()
}

fn directory_with_mode(mode: u32) -> tempfile::TempDir {
    let dir = tempfile::tempdir().unwrap();
    fs::set_permissions(dir.path(), Permissions::from_mode(mode)).unwrap();
    dir
}

/// The non-root owner of `dir`, a directory these tests made: who warden
/// runs as in a test about its own directory. Root's are never warden's, so
/// tests run as root give this one away.
fn non_root_owner(dir: &Path) -> u32 {
    if euid() != 0 {
        return euid();
    }
    std::os::unix::fs::chown(dir, Some(65532), None).unwrap();
    65532
}

/// Its owner can replace what is in it, whatever its mode.
#[test]
fn another_user_s_directory_stops_warden_and_keeps_its_mode() {
    for loose in [0o700, 0o755, 0o777] {
        let dir = directory_with_mode(loose);
        // Root's directories are accepted: this one must not be root's.
        let owner = non_root_owner(dir.path());
        let error = check_directory(dir.path(), owner + 1).unwrap_err();
        let message = error.to_string();
        assert!(
            message.contains(&format!("belongs to uid {owner}")),
            "{message}"
        );
        assert!(message.contains("can replace warden's files"), "{message}");
        let after = fs::metadata(dir.path()).unwrap().permissions().mode() & 0o777;
        assert_eq!(after, loose);
    }
}

#[test]
fn the_directory_of_a_bare_name_is_the_current_one() {
    assert_eq!(directory_of(Path::new("relay_host")), Path::new("."));
    assert_eq!(
        directory_of(Path::new("/data/relay_host")),
        Path::new("/data")
    );
}

#[test]
fn another_file_s_directory_is_refused_only_if_someone_else_can_replace_the_file() {
    let owner = euid();
    for (loose, euid, accepted) in [
        (0o700, owner, true),
        (0o755, owner, true),
        (0o775, owner, false),
        (0o757, owner, false),
        (0o1777, owner, false),
    ] {
        let dir = directory_with_mode(loose);
        let checked = check_directory(dir.path(), euid);
        assert_eq!(checked.is_ok(), accepted, "{loose:o}: {checked:?}");
        let after = fs::metadata(dir.path()).unwrap().permissions().mode() & 0o7777;
        assert_eq!(after, loose, "warden changed a directory it only checks");
    }
    // Root's is accepted: root can replace the files anywhere.
    check_directory(Path::new("/usr"), owner).unwrap();
}

#[test]
fn a_missing_directory_of_another_file_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let missing = dir.path().join("missing");
    let error = check_directory(&missing, euid()).unwrap_err();
    assert!(
        matches!(&error, PrivateFileError::DirectoryMissing { path, .. } if *path == missing),
        "{error}"
    );
}
