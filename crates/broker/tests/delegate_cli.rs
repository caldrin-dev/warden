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
