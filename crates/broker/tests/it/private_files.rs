//! The server refuses a relay host key that someone else could replace, and keeps no other
//! file.

use std::fs::{self, Permissions};
use std::net::TcpListener;
use std::os::unix::fs::PermissionsExt as _;
use std::path::Path;
use std::process::{Command, Stdio};

fn mode(path: &Path) -> u32 {
    fs::metadata(path).unwrap().permissions().mode() & 0o777
}

/// A directory with this mode, whatever umask the tests were started with.
fn directory(mode: u32) -> tempfile::TempDir {
    let dir = tempfile::tempdir().unwrap();
    fs::set_permissions(dir.path(), Permissions::from_mode(mode)).unwrap();
    dir
}

/// `warden-server serve` in the directory `cwd`. Its API port is taken, so that a server
/// that gets past the checks stops too.
fn serve(cwd: &Path, relay_key: &Path, relay: bool) -> String {
    let files = crate::local_backend_support::Files::new();
    files.policy("");
    let database = tempfile::tempdir().unwrap();
    let database = database.path().join("warden.db");
    warden_broker::testkit::create_database(&database);
    let taken = TcpListener::bind("127.0.0.1:0").unwrap();
    let mut command = Command::new(env!("CARGO_BIN_EXE_warden-server"));
    // Only `cargo llvm-cov` sets this: without it, this process reports no coverage.
    command
        .arg("serve")
        .current_dir(cwd)
        .env_clear()
        .envs(warden_broker::testkit::postgres_env())
        .envs(std::env::var_os("LLVM_PROFILE_FILE").map(|file| ("LLVM_PROFILE_FILE", file)))
        .env(
            "WARDEN_DEPLOYMENT",
            warden_broker::store::fixture::setting(&database),
        )
        .env("WARDEN_RELAY_HOST_KEY_PATH", relay_key)
        .env("WARDEN_PUBLIC_URL", "https://warden.example.ts.net")
        .env("WARDEN_OWNER_LOGIN", "owner@example.com")
        .env("WARDEN_SECRET_BACKEND", "local")
        .env("WARDEN_LOCAL_POLICY_FILE", &files.settings.policy_file)
        .env("WARDEN_LOCAL_SECRETS_DIR", &files.settings.secrets_dir)
        .env("WARDEN_NOTIFY", "ntfy")
        .env("WARDEN_NOTIFY_NTFY_URL", "https://ntfy.invalid/warden")
        .env("WARDEN_API_LISTEN", taken.local_addr().unwrap().to_string())
        .stdin(Stdio::null());
    if relay {
        command.env("WARDEN_RELAY_PUBLIC_ADDR", "relay.example.ts.net:2222");
    }
    let output = command.output().unwrap();
    assert!(!output.status.success());
    [output.stdout, output.stderr]
        .map(|bytes| String::from_utf8(bytes).unwrap())
        .concat()
}

const REACHED_THE_PORT: &str = "binding the agent API";

/// The relay's host key is only a file of warden's when the relay is on.
#[test]
fn the_relay_key_s_directory_matters_only_when_the_relay_is_on() {
    let cwd = directory(0o700);
    let shared = directory(0o777);
    let key = shared.path().join("relay_host_ed25519");
    let off = serve(cwd.path(), &key, false);
    assert!(off.contains(REACHED_THE_PORT), "{off}");
    let on = serve(cwd.path(), &key, true);
    assert!(on.contains("can replace warden's files"), "{on}");
    assert!(on.contains(&shared.path().display().to_string()), "{on}");
    assert!(!key.exists(), "warden used the directory it refuses");
    assert_eq!(mode(shared.path()), 0o777);
}

#[test]
fn the_server_says_how_to_fix_a_missing_directory() {
    let cwd = directory(0o700);
    let missing = cwd.path().join("missing");
    let shown = serve(cwd.path(), &missing.join("relay_host_ed25519"), true);
    let expected = format!("the directory {} does not exist", missing.display());
    assert!(shown.contains(&expected), "{shown}");
    assert!(shown.contains("Create it with mode 0700"), "{shown}");
    assert!(
        !missing.exists(),
        "warden created a directory it only checks"
    );
}

#[test]
fn a_directory_others_can_only_read_does_not_stop_the_server() {
    let cwd = directory(0o700);
    let readable = directory(0o755);
    let shown = serve(
        cwd.path(),
        &readable.path().join("relay_host_ed25519"),
        true,
    );
    assert!(shown.contains(REACHED_THE_PORT), "{shown}");
    assert_eq!(mode(readable.path()), 0o755);
}

/// Its state is in the database, so there is no file to keep private.
#[test]
fn a_server_without_the_relay_writes_no_file() {
    let cwd = directory(0o755);
    let key = cwd.path().join("relay_host_ed25519");
    let shown = serve(cwd.path(), &key, false);
    assert!(shown.contains(REACHED_THE_PORT), "{shown}");
    assert_eq!(fs::read_dir(cwd.path()).unwrap().count(), 0);
    assert_eq!(mode(cwd.path()), 0o755);
}
