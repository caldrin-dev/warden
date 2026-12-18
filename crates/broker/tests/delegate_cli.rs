//! `warden-server delegate add|list|revoke`, the real binary.

use std::path::PathBuf;
use std::process::{Command, Output};

use tempfile::TempDir;

struct Server {
    dir: TempDir,
}

impl Server {
    fn new() -> Self {
        Self {
            dir: tempfile::tempdir().unwrap(),
        }
    }

    fn path(&self, name: &str) -> PathBuf {
        self.dir.path().join(name)
    }

    fn run(&self, args: &[&str]) -> Output {
        Command::new(env!("CARGO_BIN_EXE_warden-server"))
            .args(args)
            .env("WARDEN_DB_PATH", self.path("db.sqlite"))
            .env("WARDEN_AUDIT_PATH", self.path("audit.log"))
            .output()
            .unwrap()
    }

    fn succeeds(&self, args: &[&str]) -> Output {
        let out = self.run(args);
        assert!(out.status.success(), "{}", text(&out.stderr));
        out
    }

    fn audit(&self) -> String {
        std::fs::read_to_string(self.path("audit.log")).unwrap_or_default()
    }
}

fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

// warden-4pk: clearing the last permission is a revocation even when the
// audit mount is unavailable. A new permission still needs a working log.
#[tokio::test]
async fn clearing_the_ceiling_survives_an_unavailable_audit_log() {
    use std::io::Write as _;
    use std::process::Stdio;
    let server = Server::new();
    server.succeeds(&["delegate", "add", "controller"]);
    let configure = |input: &str, path: &str| {
        let mut child = Command::new(env!("CARGO_BIN_EXE_warden-server"))
            .args(["delegate", "configure", "controller"])
            .env("WARDEN_DB_PATH", server.path("db.sqlite"))
            .env("WARDEN_AUDIT_PATH", server.path(path))
            .stdin(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        child
            .stdin
            .take()
            .unwrap()
            .write_all(input.as_bytes())
            .unwrap();
        child.wait_with_output().unwrap()
    };
    let policy = r#"[{"project":"33333333-3333-4333-8333-333333333333","repository":"example/service","permission":{"kind":"commit"}}]"#;
    assert!(configure(policy, "audit.log").status.success());
    assert!(!configure("[]", ".").status.success());
    assert!(!configure(policy, ".").status.success());
    let db = sqlx::SqlitePool::connect(server.path("db.sqlite").to_str().unwrap())
        .await
        .unwrap();
    let (current, revision): (String, i64) =
        sqlx::query_as("SELECT policy,revision FROM delegate_limits WHERE delegate='controller'")
            .fetch_one(&db)
            .await
            .unwrap();
    assert_eq!(current, "[]");
    assert_eq!(revision, 2);
    assert_eq!(
        warden_broker::requests::unwritten_entries(&db)
            .await
            .unwrap()
            .len(),
        1
    );
}

#[test]
fn revoking_with_missing_or_empty_audit_settings_still_stops_access() {
    for setting in [None, Some("")] {
        let server = Server::new();
        server.succeeds(&["delegate", "add", "controller"]);
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_warden-server"));
        cmd.args(["delegate", "revoke", "controller"])
            .env("WARDEN_DB_PATH", server.path("db.sqlite"))
            .env_remove("WARDEN_AUDIT_PATH");
        if let Some(value) = setting {
            cmd.env("WARDEN_AUDIT_PATH", value);
        }
        let output = cmd.output().unwrap();
        assert!(!output.status.success());
        let listing = server.succeeds(&["delegate", "list"]);
        assert!(text(&listing.stdout).contains("revoked@"));
        assert!(text(&output.stderr).contains("revoked"));
    }
}

#[test]
fn add_prints_the_token_alone_on_stdout_and_records_no_token() {
    let server = Server::new();
    let out = server.succeeds(&["delegate", "add", "phone-cards"]);
    let stdout = text(&out.stdout);
    let token = stdout.strip_suffix('\n').unwrap();
    assert!(token.starts_with("wdd_") && token.len() == 47, "{stdout}");
    assert!(!text(&out.stderr).contains(token));

    let audit = server.audit();
    assert!(audit.contains(r#""type":"delegate_added""#), "{audit}");
    assert!(audit.contains("phone-cards"), "{audit}");
    assert!(!audit.contains(token), "{audit}");

    let list = text(&server.succeeds(&["delegate", "list"]).stdout);
    assert!(list.starts_with("phone-cards\tcreated@"), "{list}");
    assert!(list.trim_end().ends_with("\tactive"), "{list}");
    // A delegate is not an agent.
    assert_eq!(text(&server.succeeds(&["agent", "list"]).stdout), "");
}

#[test]
fn a_name_is_taken_for_good_and_must_be_valid() {
    let server = Server::new();
    server.succeeds(&["delegate", "add", "phone-cards"]);
    let again = server.run(&["delegate", "add", "phone-cards"]);
    assert!(!again.status.success());
    assert!(
        text(&again.stderr).contains("already exists"),
        "{}",
        text(&again.stderr)
    );
    assert_eq!(text(&again.stdout), "");

    let invalid = server.run(&["delegate", "add", "Phone_Cards"]);
    assert!(!invalid.status.success());
    assert_eq!(text(&invalid.stdout), "");
}

#[test]
fn revoke_ends_the_delegate_and_is_on_record() {
    let server = Server::new();
    server.succeeds(&["delegate", "add", "phone-cards"]);
    let revoked = server.succeeds(&["delegate", "revoke", "phone-cards"]);
    assert!(text(&revoked.stderr).contains("delegate phone-cards revoked"));
    assert!(
        server.audit().contains(r#""type":"delegate_revoked""#),
        "{}",
        server.audit()
    );

    let list = text(&server.succeeds(&["delegate", "list"]).stdout);
    assert!(list.contains("\trevoked@"), "{list}");

    let twice = server.run(&["delegate", "revoke", "phone-cards"]);
    assert!(!twice.status.success());
    assert!(
        text(&twice.stderr).contains("delegate revoked"),
        "{}",
        text(&twice.stderr)
    );
    let unknown = server.run(&["delegate", "revoke", "tablet"]);
    assert!(!unknown.status.success());
    assert!(
        text(&unknown.stderr).contains("unknown delegate"),
        "{}",
        text(&unknown.stderr)
    );
    assert_eq!(server.audit().matches("delegate_revoked").count(), 1);

    // The name stays taken.
    assert!(
        !server
            .run(&["delegate", "add", "phone-cards"])
            .status
            .success()
    );
}
