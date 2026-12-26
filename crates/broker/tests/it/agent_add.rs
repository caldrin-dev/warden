//! `warden-server agent add`, the real binary: a bearer key reaches stdout and
//! nothing else does, and the owner is told what to run on the agent machine.

use std::path::PathBuf;
use std::process::{Command, Output};

use tempfile::TempDir;
use warden_broker::store;
use warden_broker::testkit::{break_audit_log, create_database, repair_audit_log, with_database};

const PUBLIC_KEY: &str =
    "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOh0zJ+xlPfFH6uwtZmJ2O9GrkMxjqMwPQTsBVmbbBrE bot@host";

const SERVER: &str = "https://warden-api.example.ts.net";

struct Server {
    dir: TempDir,
}

impl Server {
    /// A server that has started once: it has a database.
    fn new() -> Self {
        let server = Self::never_started();
        create_database(&server.path("db.sqlite"));
        server
    }

    fn never_started() -> Self {
        Self {
            dir: tempfile::tempdir().unwrap(),
        }
    }

    fn path(&self, name: &str) -> PathBuf {
        self.dir.path().join(name)
    }

    fn audience(&self) -> String {
        with_database(&self.path("db.sqlite"), async |pool| {
            store::audience(pool).await.unwrap().to_string()
        })
    }

    fn run(&self, args: &[&str]) -> Output {
        Command::new(env!("CARGO_BIN_EXE_warden-server"))
            .args(args)
            .env(
                "WARDEN_DEPLOYMENT",
                store::fixture::setting(self.path("db.sqlite")),
            )
            .output()
            .unwrap()
    }

    /// The agents `agent list` shows.
    fn agents(&self) -> String {
        let list = self.run(&["agent", "list"]);
        assert!(list.status.success(), "{}", text(&list.stderr));
        text(&list.stdout)
    }
}

fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

/// Revoking must work with an audit log that cannot be used, and must say so:
/// an operator's script sees a failure, and the agent is revoked anyway.
#[test]
fn agent_revoke_works_with_a_broken_audit_log_and_exits_with_an_error() {
    let server = Server::new();
    let added = server.run(&["agent", "add", "build-agent"]);
    assert!(added.status.success(), "{}", text(&added.stderr));
    let db = server.path("db.sqlite");
    with_database(&db, async |pool| break_audit_log(pool).await);

    let revoked = server.run(&["agent", "revoke", "build-agent"]);
    let stderr = text(&revoked.stderr);
    assert!(!revoked.status.success(), "{stderr}");
    assert!(stderr.contains("the audit log ends at entry 1"), "{stderr}");
    assert!(stderr.contains("is revoked"), "{stderr}");
    assert!(stderr.contains("NOT in the audit log"), "{stderr}");
    // With no server log here, what is missing is printed.
    assert!(stderr.contains(r#""type":"agent_revoked""#), "{stderr}");
    assert!(stderr.contains("build-agent"), "{stderr}");
    assert!(server.agents().contains("revoked@"), "{}", server.agents());

    // With the log repaired, verifying it says it is not the whole story.
    with_database(&db, async |pool| repair_audit_log(pool).await);
    let verified = server.run(&["audit", "verify"]);
    assert!(verified.status.success(), "{}", text(&verified.stderr));
    assert!(
        text(&verified.stderr).contains("waiting in the database"),
        "{}",
        text(&verified.stderr)
    );
}

/// Piped into a password manager, stdout must be the key and only the key,
/// and the key must appear nowhere else.
#[test]
fn bearer_key_goes_to_stdout_alone() {
    let server = Server::new();
    let out = server.run(&["agent", "add", "build-agent", "--server", SERVER]);
    assert!(out.status.success(), "{}", text(&out.stderr));

    let stdout = text(&out.stdout);
    let key = stdout.strip_suffix('\n').unwrap();
    assert!(key.starts_with("wdn_") && key.len() == 47, "{stdout}");
    assert!(!key.contains('\n'), "{stdout}");

    let stderr = text(&out.stderr);
    assert!(!stderr.contains(key), "{stderr}");
    assert!(!stderr.contains("wdn_"), "{stderr}");
    assert!(
        stderr.contains(&format!(
            "warden login --server {SERVER} --agent build-agent\n"
        )),
        "{stderr}"
    );
    assert!(stderr.contains("WARDEN_AGENT_KEY"), "{stderr}");
}

#[test]
fn bearer_without_server_shows_what_to_fill_in() {
    let server = Server::new();
    let out = server.run(&["agent", "add", "build-agent"]);
    assert!(out.status.success(), "{}", text(&out.stderr));
    let stderr = text(&out.stderr);
    assert!(
        stderr.contains("warden login --server <agent-api-url> --agent build-agent\n"),
        "{stderr}"
    );
    assert!(stderr.contains("Replace <agent-api-url>"), "{stderr}");
}

#[test]
fn signing_agent_is_told_the_exact_command_with_the_audience() {
    let server = Server::new();
    let audience = server.audience();
    let out = server.run(&[
        "agent",
        "add",
        "build-agent",
        "--server",
        SERVER,
        "--public-key",
        PUBLIC_KEY,
    ]);
    assert!(out.status.success(), "{}", text(&out.stderr));
    assert_eq!(out.stdout, [] as [u8; 0]);
    let stderr = text(&out.stderr);
    assert!(
        stderr.contains(&format!(
            "warden login --server {SERVER} --agent build-agent --ssh-key \
             ~/.ssh/build-agent.pub --audience {audience}\n"
        )),
        "{stderr}"
    );
}

/// A database that an earlier version made and never started on has no audience: the agent
/// is still added, the command leaves the pin out, and `agent add` does not make one up:
/// the owner may have one in a file.
#[test]
fn signing_agent_without_an_audience_yet_is_added_without_the_pin() {
    let server = Server::new();
    with_database(&server.path("db.sqlite"), async |pool| {
        sqlx::query("UPDATE broker_identity SET audience = NULL")
            .execute(pool)
            .await
            .unwrap();
    });
    let out = server.run(&[
        "agent",
        "add",
        "build-agent",
        "--server",
        SERVER,
        "--public-key",
        PUBLIC_KEY,
    ]);
    assert!(out.status.success(), "{}", text(&out.stderr));
    let stderr = text(&out.stderr);
    assert!(stderr.contains("does not pin"), "{stderr}");
    assert!(
        stderr.contains("--ssh-key ~/.ssh/build-agent.pub\n"),
        "{stderr}"
    );
    assert!(!stderr.contains("--audience"), "{stderr}");
    let stored: Option<String> = with_database(&server.path("db.sqlite"), async |pool| {
        sqlx::query_scalar("SELECT audience FROM broker_identity")
            .fetch_one(pool)
            .await
            .unwrap()
    });
    assert_eq!(stored, None);
    assert!(server.agents().contains("build-agent"));
}

/// A bad URL is refused before an agent exists, so no key is spent on it.
#[test]
fn bad_server_url_is_refused_before_the_agent_is_made() {
    let server = Server::never_started();
    let out = server.run(&[
        "agent",
        "add",
        "build-agent",
        "--server",
        "http://warden-api.example.ts.net",
    ]);
    assert!(!out.status.success());
    assert_eq!(out.stdout, [] as [u8; 0]);
    let stderr = text(&out.stderr);
    assert!(stderr.contains("https"), "{stderr}");
    assert!(!stderr.contains("WARDEN_DEPLOYMENT"), "{stderr}");
}
