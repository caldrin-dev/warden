//! warden's files are private to its user, whatever the directory's mode, with
//! the real `SQLite` creating its own files.

use std::fs::{self, Permissions};
use std::net::TcpListener;
use std::os::unix::fs::{PermissionsExt as _, symlink};
use std::path::Path;
use std::process::{Command, Stdio};

use warden_broker::audit::{self, AuditError, AuditLog};
use warden_broker::private_files::{DirectoryState, PrivateFileError, tighten_data_directory};
use warden_broker::store;

fn mode(path: &Path) -> u32 {
    fs::metadata(path).unwrap().permissions().mode() & 0o777
}

/// A directory others can enter, in a process whose new files others can read
/// unless warden says otherwise, whatever umask the tests were started with.
fn open_directory() -> tempfile::TempDir {
    rustix::process::umask(rustix::fs::Mode::from_raw_mode(0o022));
    let dir = tempfile::tempdir().unwrap();
    fs::set_permissions(dir.path(), Permissions::from_mode(0o755)).unwrap();
    dir
}

/// Force a write, so `SQLite` has its WAL and SHM files in place.
async fn write(pool: &sqlx::PgPool) {
    sqlx::query("INSERT INTO agents (name, key_hash, created_at) VALUES ('bot', 'h', 1)")
        .execute(pool)
        .await
        .unwrap();
}

#[tokio::test]
async fn a_new_marker_is_private_and_has_no_local_database_files() {
    let dir = open_directory();
    let db = dir.path().join("warden.db");
    let pool = store::open(&db).await.unwrap();
    write(&pool).await;
    assert_eq!(mode(&db), 0o600);
    for name in ["warden.db-wal", "warden.db-shm"] {
        assert!(!dir.path().join(name).exists());
    }
    pool.close().await;
}

#[tokio::test]
async fn an_existing_loose_database_is_made_private_and_keeps_its_data() {
    let dir = open_directory();
    let db = dir.path().join("warden.db");
    let pool = store::open(&db).await.unwrap();
    write(&pool).await;
    pool.close().await;
    fs::set_permissions(&db, Permissions::from_mode(0o644)).unwrap();
    // Left behind by a process that stopped without closing the database.
    for name in ["warden.db-wal", "warden.db-shm"] {
        let path = dir.path().join(name);
        fs::write(&path, "").unwrap();
        fs::set_permissions(&path, Permissions::from_mode(0o644)).unwrap();
    }

    let pool = store::open(&db).await.unwrap();
    let agents: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM agents")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(agents, 1);
    for name in ["warden.db", "warden.db-wal", "warden.db-shm"] {
        assert_eq!(mode(&dir.path().join(name)), 0o600, "{name}");
    }
    pool.close().await;
}

#[tokio::test]
async fn an_existing_loose_audit_log_is_made_private_and_still_verifies() {
    let dir = open_directory();
    let path = dir.path().join("audit.jsonl");
    let log = AuditLog::open(&path).await.unwrap();
    assert_eq!(mode(&path), 0o600);
    drop(log);
    fs::set_permissions(&path, Permissions::from_mode(0o644)).unwrap();
    AuditLog::open(&path).await.unwrap();
    assert_eq!(mode(&path), 0o600);
    audit::verify(&path).unwrap();
}

#[tokio::test]
async fn a_symbolic_link_for_the_audit_log_is_refused_and_its_target_untouched() {
    let dir = open_directory();
    let target = dir.path().join("target");
    fs::write(&target, "").unwrap();
    fs::set_permissions(&target, Permissions::from_mode(0o644)).unwrap();
    let link = dir.path().join("audit.jsonl");
    symlink(&target, &link).unwrap();
    let Err(err) = AuditLog::open(&link).await else {
        panic!("a symbolic link was opened as the audit log");
    };
    assert!(
        matches!(&err, AuditError::Private(PrivateFileError::SymbolicLink { path }) if path == &link),
        "{err:?}"
    );
    assert_eq!(mode(&target), 0o644);
}

#[tokio::test]
async fn only_a_data_directory_that_is_clearly_warden_s_is_tightened() {
    let others = [Path::new("audit.jsonl"), Path::new("audience")];
    let dir = open_directory();
    let db = dir.path().join("warden.db");
    store::open(&db).await.unwrap().close().await;
    let first = tighten_data_directory(&db, &others).await.unwrap();
    if rustix::process::geteuid().is_root() {
        assert!(matches!(first, DirectoryState::Readable { .. }));
        assert_eq!(mode(dir.path()), 0o755);
    } else {
        assert_eq!(first, DirectoryState::Tightened);
        assert_eq!(mode(dir.path()), 0o700);
    }

    // The same, with something else in the directory: it is shared, like $HOME.
    let shared = open_directory();
    fs::write(shared.path().join(".profile"), "").unwrap();
    let db = shared.path().join("warden.db");
    let state = tighten_data_directory(&db, &others).await.unwrap();
    assert!(
        matches!(state, DirectoryState::Readable { .. }),
        "{state:?}"
    );
    assert_eq!(mode(shared.path()), 0o755);
}

/// `warden-server serve` with its audience in `audience` and the rest in
/// `data`. Its API port is taken, so that a server that gets past the checks of
/// its directories stops too.
fn serve(data: &Path, audience: &Path, relay_key: &Path, relay: bool) -> String {
    let files = crate::local_backend_support::Files::new();
    files.policy("");
    if !data.join("warden.db").exists() {
        warden_broker::testkit::create_database(&data.join("warden.db"));
    }
    let taken = TcpListener::bind("127.0.0.1:0").unwrap();
    let mut command = Command::new(env!("CARGO_BIN_EXE_warden-server"));
    // Only `cargo llvm-cov` sets this: without it, this process reports no coverage.
    command
        .arg("serve")
        .env_clear()
        .envs(warden_broker::testkit::postgres_env())
        .envs(std::env::var_os("LLVM_PROFILE_FILE").map(|file| ("LLVM_PROFILE_FILE", file)))
        .env("WARDEN_DB_PATH", data.join("warden.db"))
        .env("WARDEN_AUDIT_PATH", data.join("audit.jsonl"))
        .env("WARDEN_AUDIENCE_PATH", audience)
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

#[test]
fn the_server_refuses_a_file_in_a_directory_others_can_write_to() {
    let data = open_directory();
    let shared = open_directory();
    fs::set_permissions(shared.path(), Permissions::from_mode(0o777)).unwrap();
    let audience = shared.path().join("audience");
    let key = data.path().join("relay_host_ed25519");
    let shown = serve(data.path(), &audience, &key, false);
    assert!(shown.contains("can replace warden's files"), "{shown}");
    assert!(
        shown.contains(&shared.path().display().to_string()),
        "{shown}"
    );
    assert!(!audience.exists(), "warden used the directory it refuses");
    assert_eq!(mode(shared.path()), 0o777);
}

/// The relay's host key is only a file of warden's when the relay is on.
#[test]
fn the_relay_key_s_directory_matters_only_when_the_relay_is_on() {
    let data = open_directory();
    let shared = open_directory();
    fs::set_permissions(shared.path(), Permissions::from_mode(0o777)).unwrap();
    let key = shared.path().join("relay_host_ed25519");
    let audience = data.path().join("audience");
    let off = serve(data.path(), &audience, &key, false);
    assert!(off.contains(REACHED_THE_PORT), "{off}");
    let on = serve(data.path(), &audience, &key, true);
    assert!(on.contains("can replace warden's files"), "{on}");
    assert!(!key.exists(), "warden used the directory it refuses");
}

#[test]
fn the_server_says_how_to_fix_a_missing_directory() {
    let data = open_directory();
    let missing = data.path().join("missing");
    let key = data.path().join("relay_host_ed25519");
    let shown = serve(data.path(), &missing.join("audience"), &key, false);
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
    let data = open_directory();
    let readable = open_directory();
    let audience = readable.path().join("audience");
    let key = data.path().join("relay_host_ed25519");
    let shown = serve(data.path(), &audience, &key, true);
    assert!(shown.contains(REACHED_THE_PORT), "{shown}");
    assert_eq!(mode(readable.path()), 0o755);
}
