use std::os::unix::fs::{PermissionsExt as _, symlink};

use super::{
    DirectoryState, FILE_MODE, File, OsStr, Path, Permissions, PrivateFileError, check_directory,
    directory_of, fs, io, is_own_file, make_existing_private, make_private, make_private_with,
    open_error, open_private_log, prepare_database, tighten_directory,
};

fn own() -> [&'static OsStr; 4] {
    ["warden.db", "audit.jsonl", "audience", "relay_host_ed25519"].map(OsStr::new)
}

fn euid() -> u32 {
    rustix::process::geteuid().as_raw()
}

fn mode(path: &Path) -> u32 {
    fs::metadata(path).unwrap().permissions().mode() & 0o777
}

fn file_with_mode(path: &Path, mode: u32) -> File {
    fs::write(path, "x").unwrap();
    fs::set_permissions(path, Permissions::from_mode(mode)).unwrap();
    File::open(path).unwrap()
}

#[test]
fn a_loose_file_becomes_private_and_keeps_its_content() {
    let dir = tempfile::tempdir().unwrap();
    for loose in [0o644, 0o640, 0o666, 0o604, 0o660] {
        let path = dir.path().join("file");
        let file = file_with_mode(&path, loose);
        make_private(&file, &path).unwrap();
        assert_eq!(mode(&path), FILE_MODE, "{loose:o}");
        assert_eq!(fs::read_to_string(&path).unwrap(), "x");
    }
}

#[test]
fn a_private_file_is_left_alone_even_where_its_mode_cannot_change() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("file");
    for private in [0o600, 0o400] {
        let file = file_with_mode(&path, private);
        make_private_with(&file, &path, |_| panic!("no change is needed")).unwrap();
        assert_eq!(mode(&path), private);
    }
}

#[test]
fn a_failure_to_change_the_mode_stops_warden_and_names_the_file() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("file");
    let file = file_with_mode(&path, 0o644);
    let error = make_private_with(&file, &path, |_| {
        Err(io::Error::from(io::ErrorKind::ReadOnlyFilesystem))
    })
    .unwrap_err();
    assert!(matches!(error, PrivateFileError::Loose { mode: 0o644, .. }));
    let message = error.to_string();
    assert!(message.contains("with mode 0644"), "{message}");
    assert!(message.contains("file belongs to uid"), "{message}");
    assert!(message.contains("chown"), "{message}");
    assert!(message.contains("read-only"), "{message}");
}

#[test]
fn a_file_system_that_ignores_the_change_is_noticed() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("file");
    let file = file_with_mode(&path, 0o644);
    let error = make_private_with(&file, &path, |_| Ok(())).unwrap_err();
    assert!(error.to_string().contains("did not change"), "{error}");
}

#[test]
fn something_other_than_a_file_is_refused_without_waiting_on_it() {
    let dir = tempfile::tempdir().unwrap();
    let error = make_existing_private(dir.path()).unwrap_err();
    assert!(
        matches!(error, PrivateFileError::NotRegular { .. }),
        "{error}"
    );
    // Linux refuses to open a directory for creating a file, and macOS
    // opens it and leaves the check to find out.
    prepare_database(dir.path()).unwrap_err();

    // Opening a FIFO without O_NONBLOCK would wait for a writer forever.
    let fifo = dir.path().join("fifo");
    let made = std::process::Command::new("mkfifo")
        .arg(&fifo)
        .status()
        .unwrap();
    assert!(made.success());
    for error in [
        make_existing_private(&fifo).unwrap_err(),
        prepare_database(&fifo).unwrap_err(),
    ] {
        assert!(
            matches!(error, PrivateFileError::NotRegular { .. }),
            "{error}"
        );
    }
}

#[test]
fn a_new_database_file_is_created_private() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("warden.db");
    prepare_database(&db).unwrap();
    assert_eq!(mode(&db), FILE_MODE);
}

#[test]
fn existing_database_companions_become_private() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("warden.db");
    let names = [
        "warden.db",
        "warden.db-wal",
        "warden.db-shm",
        "warden.db-journal",
    ];
    for name in names {
        file_with_mode(&dir.path().join(name), 0o644);
    }
    prepare_database(&db).unwrap();
    for name in names {
        assert_eq!(mode(&dir.path().join(name)), FILE_MODE, "{name}");
    }
}

#[test]
fn a_link_in_place_of_a_file_is_refused_and_its_target_untouched() {
    let dir = tempfile::tempdir().unwrap();
    let outside = dir.path().join("outside");
    file_with_mode(&outside, 0o644);
    let link = dir.path().join("link");
    symlink(&outside, &link).unwrap();
    for error in [
        prepare_database(&link).unwrap_err(),
        open_private_log(&link).unwrap_err(),
        make_existing_private(&link).unwrap_err(),
    ] {
        assert!(
            matches!(error, PrivateFileError::SymbolicLink { .. }),
            "{error}"
        );
        assert!(error.to_string().contains("symbolic link"), "{error}");
    }
    assert_eq!(mode(&outside), 0o644);
}

#[test]
fn a_database_under_a_linked_directory_has_its_companions_made_private() {
    let dir = tempfile::tempdir().unwrap();
    let real = dir.path().join("real");
    fs::create_dir(&real).unwrap();
    file_with_mode(&real.join("warden.db-wal"), 0o644);
    let link = dir.path().join("link");
    symlink(&real, &link).unwrap();
    prepare_database(&link.join("warden.db")).unwrap();
    assert_eq!(mode(&real.join("warden.db")), FILE_MODE);
    assert_eq!(mode(&real.join("warden.db-wal")), FILE_MODE);
}

#[test]
fn a_file_warden_may_not_open_is_named_with_its_owner_and_what_to_do() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("warden.db");
    file_with_mode(&path, 0o600);
    let message = open_error(&path, rustix::io::Errno::ACCESS).to_string();
    let uid = euid();
    assert!(message.contains("warden.db belongs to uid"), "{message}");
    assert!(
        message.contains(&format!("uid {uid} with mode 0600")),
        "{message}"
    );
    assert!(message.contains(&format!("chown {uid} ")), "{message}");
    assert!(message.contains("warden.db"), "{message}");
}

#[test]
fn a_link_in_place_of_a_companion_is_refused_and_its_target_untouched() {
    let dir = tempfile::tempdir().unwrap();
    let outside = dir.path().join("outside");
    file_with_mode(&outside, 0o644);
    symlink(&outside, dir.path().join("warden.db-wal")).unwrap();
    let error = prepare_database(&dir.path().join("warden.db")).unwrap_err();
    assert!(
        matches!(error, PrivateFileError::SymbolicLink { .. }),
        "{error}"
    );
    assert_eq!(mode(&outside), 0o644);
}

#[test]
fn a_read_only_directory_still_allows_private_files() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("warden.db");
    file_with_mode(&db, 0o600);
    fs::set_permissions(dir.path(), Permissions::from_mode(0o500)).unwrap();
    let result = prepare_database(&db);
    fs::set_permissions(dir.path(), Permissions::from_mode(0o700)).unwrap();
    result.unwrap();
}

#[test]
fn warden_s_own_files_are_told_from_others() {
    let own = own();
    for name in [
        "warden.db",
        "warden.db-wal",
        "warden.db-shm",
        "warden.db-journal",
        "audit.jsonl",
        "audience",
        "relay_host_ed25519",
        ".audience.00112233aabbccdd.tmp",
        ".relay_host_ed25519.00112233aabbccdd.tmp",
    ] {
        assert!(is_own_file(OsStr::new(name), &own), "{name}");
    }
    for name in [
        "notes.txt",
        ".ssh",
        "warden.db.bak",
        "lost+found",
        ".audience.tmp.other",
        ".other.00112233aabbccdd.tmp",
    ] {
        assert!(!is_own_file(OsStr::new(name), &own), "{name}");
    }
}

fn directory_with_mode(mode: u32, files: &[&str]) -> tempfile::TempDir {
    let dir = tempfile::tempdir().unwrap();
    for file in files {
        fs::write(dir.path().join(file), "x").unwrap();
    }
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

#[test]
fn a_directory_holding_only_warden_s_files_is_tightened() {
    for files in [
        &[][..],
        &["warden.db", "warden.db-wal", "audit.jsonl", "audience"][..],
    ] {
        let dir = directory_with_mode(0o755, files);
        let warden = non_root_owner(dir.path());
        let state = tighten_directory(dir.path(), &own(), warden).unwrap();
        assert_eq!(state, DirectoryState::Tightened, "{files:?}");
        assert_eq!(mode(dir.path()), 0o700);
        let state = tighten_directory(dir.path(), &own(), warden).unwrap();
        assert_eq!(state, DirectoryState::Private);
    }
    // Writable by others is corrected too when it is warden's.
    let dir = directory_with_mode(0o777, &["warden.db"]);
    let warden = non_root_owner(dir.path());
    let state = tighten_directory(dir.path(), &own(), warden).unwrap();
    assert_eq!(state, DirectoryState::Tightened);
    assert_eq!(mode(dir.path()), 0o700);
}

#[test]
fn a_shared_parent_directory_keeps_its_mode_and_is_reported() {
    let dir = directory_with_mode(0o755, &["warden.db", "notes.txt"]);
    let warden = non_root_owner(dir.path());
    let state = tighten_directory(dir.path(), &own(), warden).unwrap();
    assert!(
        matches!(&state, DirectoryState::Readable { reason } if reason.contains("not warden's")),
        "{state:?}"
    );
    assert_eq!(mode(dir.path()), 0o755);
}

#[test]
fn a_shared_directory_others_can_write_to_stops_warden_and_keeps_its_mode() {
    for loose in [0o775, 0o757, 0o777, 0o1777] {
        let dir = directory_with_mode(loose, &["warden.db", "notes.txt"]);
        let error = tighten_directory(dir.path(), &own(), euid()).unwrap_err();
        let message = error.to_string();
        assert!(
            matches!(error, PrivateFileError::DirectoryWritable { .. }),
            "{message}"
        );
        assert!(message.contains("can replace warden's files"), "{message}");
        assert!(message.contains(&format!("{loose:04o}")), "{message}");
        assert_eq!(
            fs::metadata(dir.path()).unwrap().permissions().mode() & 0o7777,
            loose
        );
    }
}

#[test]
fn root_s_directory_is_left_alone() {
    // Root's and readable on every system the tests run on.
    let system = Path::new("/usr");
    let before = mode(system);
    let state = tighten_directory(system, &own(), euid()).unwrap();
    assert!(
        matches!(state, DirectoryState::Readable { .. }),
        "{state:?}"
    );
    assert_eq!(mode(system), before);

    // Run as root, owning a directory does not make it warden's.
    let state = tighten_directory(system, &own(), 0).unwrap();
    assert!(
        matches!(&state, DirectoryState::Readable { reason } if reason.contains("as root")),
        "{state:?}"
    );
    assert_eq!(mode(system), before);
}

/// Its owner can replace what is in it, whatever its mode.
#[test]
fn another_user_s_directory_stops_warden_and_keeps_its_mode() {
    for loose in [0o700, 0o755, 0o777] {
        let dir = directory_with_mode(loose, &[]);
        // Root's directories are accepted: this one must not be root's.
        let owner = non_root_owner(dir.path());
        let error = tighten_directory(dir.path(), &own(), owner + 1).unwrap_err();
        let message = error.to_string();
        assert!(
            message.contains(&format!("belongs to uid {owner}")),
            "{message}"
        );
        assert!(message.contains("can replace warden's files"), "{message}");
        assert_eq!(mode(dir.path()), loose);
    }
}

#[test]
fn a_missing_directory_is_reported_as_not_checked_rather_than_blamed_on_its_mode() {
    let dir = tempfile::tempdir().unwrap();
    let state = tighten_directory(&dir.path().join("missing"), &own(), euid()).unwrap();
    assert!(
        matches!(state, DirectoryState::Unchecked { .. }),
        "{state:?}"
    );
}

#[test]
fn the_directory_of_a_bare_name_is_the_current_one() {
    assert_eq!(directory_of(Path::new("warden.db")), Path::new("."));
    assert_eq!(
        directory_of(Path::new("/data/warden.db")),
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
        let dir = directory_with_mode(loose, &["audit.jsonl"]);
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
