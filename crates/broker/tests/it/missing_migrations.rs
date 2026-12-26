//! What the commands do on a database on which migration 0008 or 0009 was not applied, the
//! real binary. That the server does not start is in `database_unavailable.rs`.

use std::path::PathBuf;
use std::process::{Command, Output};

use tempfile::TempDir;
use warden_broker::testkit::{break_audit_log, create_database, with_database};

const CUTOVER: &str = include_str!("../../postgres/0009_audit_cutover.sql");
const OLD_LOG: &str = include_str!("../fixtures/audit-0.34.0.jsonl");

/// `unwritten_audit` as 0.35.0 has it.
const UNDO_CUTOVER: &str = "ALTER TABLE unwritten_audit DROP COLUMN counted, \
     ADD COLUMN claim TEXT, ADD COLUMN claimed_at BIGINT";

/// Every command that changes who has access.
const CHANGES: [&[&str]; 5] = [
    &["agent", "revoke", "bot"],
    &["agent", "add", "other"],
    &["delegate", "revoke", "controller"],
    &["passkey", "remove", "passkey-1"],
    &["enroll"],
];

struct Server {
    dir: TempDir,
}

impl Server {
    /// With an agent, and with the changes `sql` to its database.
    fn new(sql: &'static str) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let server = Self { dir };
        create_database(&server.db());
        let added = server.run(&["agent", "add", "bot"]);
        assert!(added.status.success(), "{added:?}");
        server.change(sql);
        server
    }

    fn db(&self) -> PathBuf {
        self.dir.path().join("warden.db")
    }

    fn change(&self, sql: &'static str) {
        with_database(&self.db(), async |pool| {
            sqlx::raw_sql(sql).execute(pool).await.unwrap();
        });
    }

    fn run(&self, args: &[&str]) -> Output {
        Command::new(env!("CARGO_BIN_EXE_warden-server"))
            .args(args)
            .env("WARDEN_DB_PATH", self.db())
            .env("WARDEN_PUBLIC_URL", "https://warden.example.ts.net")
            .output()
            .unwrap()
    }

    /// Run `args`, which must fail because of `file`.
    fn names(&self, args: &[&str], file: &str) {
        let output = self.run(args);
        let said = String::from_utf8(output.stderr).unwrap();
        assert!(!output.status.success(), "{args:?}: {said}");
        for part in [file, "docs/postgres.md"] {
            assert!(said.contains(part), "{args:?}: {said}");
        }
        assert!(!said.contains("error returned"), "{args:?}: {said}");
    }

    fn succeeds(&self, args: &[&str]) {
        let output = self.run(args);
        assert!(output.status.success(), "{args:?}: {output:?}");
    }
}

#[test]
fn without_0009_a_change_of_access_names_it_and_works_once_it_is_applied() {
    let server = Server::new(UNDO_CUTOVER);
    for args in CHANGES {
        server.names(args, "0009_audit_cutover.sql");
    }
    server.change(CUTOVER);
    server.succeeds(&["agent", "revoke", "bot"]);
}

/// The import comes before 0009, and so does accepting a log when the old one is lost.
#[test]
fn without_0009_the_commands_on_the_log_work() {
    let server = Server::new(UNDO_CUTOVER);
    server.succeeds(&["audit", "verify"]);
    server.succeeds(&["audit", "export"]);
    with_database(&server.db(), async |pool| break_audit_log(pool).await);
    server.succeeds(&["audit", "accept", "--last-entry", "2"]);
    server.change(CUTOVER);

    let server = Server::new(UNDO_CUTOVER);
    server.change("DELETE FROM audit_entries; DELETE FROM audit_head");
    let file = server.dir.path().join("audit.jsonl");
    std::fs::write(&file, OLD_LOG).unwrap();
    server.succeeds(&["audit", "import", file.to_str().unwrap()]);
    server.change(CUTOVER);
}

#[test]
fn without_0008_every_command_that_needs_the_log_names_it() {
    let server = Server::new("DROP TABLE audit_entries");
    let on_the_log: [&[&str]; 4] = [
        &["audit", "verify"],
        &["audit", "export"],
        &["audit", "accept"],
        &["audit", "import", "missing.jsonl"],
    ];
    for args in CHANGES.into_iter().chain(on_the_log) {
        server.names(args, "0008_audit_entries.sql");
    }
}
