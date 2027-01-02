//! The owner's `warden-server` commands that change who has access, the real
//! binary against its own database and audit log.

use std::io::{BufRead as _, BufReader, Read as _, Write as _};
use std::os::fd::OwnedFd;
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::process::{Child, Command, Output, Stdio};

use rustix::process::{Pid, Signal, kill_process};
use tempfile::TempDir;
use warden_broker::audit::{AuditLog, verify};
use warden_broker::testkit::{audit_text, break_audit_log, create_database, with_database};
use warden_broker::{agents, store};

use crate::common::own_database::at_once;

mod approver_devices;
mod launchers;

const PUBLIC_KEY: &str =
    "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOh0zJ+xlPfFH6uwtZmJ2O9GrkMxjqMwPQTsBVmbbBrE bot@host";

struct Server {
    dir: TempDir,
}

impl Server {
    /// A server that has started once: it has a database.
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        create_database(&dir.path().join("db.sqlite"));
        Self { dir }
    }

    /// The same with agents, each on record as `agent add` leaves it, for a test of what comes
    /// after that command.
    fn with_agents(names: &[&str]) -> Self {
        let server = Self::new();
        with_database(&server.path("db.sqlite"), async |pool| {
            let audit = AuditLog::open(pool).await.unwrap();
            for name in names {
                let name = name.parse().unwrap();
                agents::add_audited(pool, &audit, &name).await.unwrap();
            }
        });
        server
    }

    fn path(&self, name: &str) -> PathBuf {
        self.dir.path().join(name)
    }

    fn command(&self, args: &[&str]) -> Command {
        let mut command = Command::new(env!("CARGO_BIN_EXE_warden-server"));
        command
            .args(args)
            .envs(warden_broker::testkit::postgres_env())
            .env(
                "WARDEN_DEPLOYMENT",
                store::fixture::setting(self.path("db.sqlite")),
            )
            .env_remove("WARDEN_PUBLIC_URL");
        command
    }

    fn run(&self, args: &[&str]) -> Output {
        self.command(args).output().unwrap()
    }

    /// What each of `commands` says, which must fail. They run at the same time, as none of them
    /// changes anything.
    fn all_fail(&self, commands: &[&[&str]]) -> Vec<String> {
        at_once(commands.iter().map(|args| {
            move || {
                let output = self.run(args);
                assert!(!output.status.success(), "{args:?}: {}", stdout(&output));
                stderr(&output)
            }
        }))
    }

    fn succeeds(&self, args: &[&str]) -> Output {
        let output = self.run(args);
        assert!(output.status.success(), "{args:?}: {}", stderr(&output));
        output
    }

    fn enroll(&self) -> Output {
        self.command(&["enroll"])
            .env("WARDEN_PUBLIC_URL", "https://warden.example.ts.net")
            .output()
            .unwrap()
    }

    fn audit(&self) -> String {
        with_database(&self.path("db.sqlite"), async |pool| audit_text(pool).await)
    }

    /// Change the database behind the commands' back.
    fn change(&self, sql: &'static str) {
        with_database(&self.path("db.sqlite"), async |pool| {
            sqlx::raw_sql(sql).execute(pool).await.unwrap();
        });
    }

    /// The audit log's entries of `kind`, after checking its chain.
    fn audited(&self, kind: &str) -> usize {
        with_database(&self.path("db.sqlite"), async |pool| {
            verify(pool).await.unwrap()
        });
        self.audit()
            .lines()
            .filter(|line| line.contains(&format!(r#""type":"{kind}""#)))
            .count()
    }

    /// Enroll a stand-in passkey straight in the database; these commands only
    /// list and remove it, and never read its credential.
    async fn add_passkey(&self, id: &str) {
        let pool = store::open(&self.path("db.sqlite")).await.unwrap();
        sqlx::query(
            "INSERT INTO passkeys (id, label, credential, created_at) VALUES ($1, 'phone', '{}', 1)",
        )
        .bind(id)
        .execute(&pool)
        .await
        .unwrap();
        pool.close().await;
    }
}

fn stdout(output: &Output) -> String {
    String::from_utf8_lossy(&output.stdout).into_owned()
}

fn stderr(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

/// The receipt key follows the rules of the relay's host key, so its tests share that setup.
mod receipt {
    use std::fs::{self, Permissions};
    use std::os::unix::fs::PermissionsExt as _;

    use crate::common::own_database::at_once;
    use crate::relay_key::{REACHED_THE_PORT, Setup, WAITS, command, fingerprint, has_failed};

    const SETTING: &str = "WARDEN_RECEIPT_KEY_FILE";

    #[test]
    fn a_receipt_key_that_others_can_read_stops_the_start() {
        let setup = Setup::new();
        let file = setup.path("receipt");
        let made = command(&["receipt-key"]).output().unwrap();
        fs::write(&file, &made.stdout).unwrap();
        fs::set_permissions(&file, Permissions::from_mode(0o644)).unwrap();
        let missing = setup.path("missing");
        // Waiting for the database cannot make the file right.
        let id = "0".repeat(32);
        let absent = format!("warden_{id}:{id}");
        let (open, gone) = ("other users", "No such file");
        // All at the same time: each ends at the key, which none of them changes.
        at_once(
            [
                ("serve", &file, open, None),
                ("doctor", &file, open, None),
                ("serve", &missing, gone, None),
                ("doctor", &missing, gone, None),
                ("serve", &missing, gone, Some(&absent)),
            ]
            .map(|(name, path, reason, database)| {
                let setup = &setup;
                move || {
                    let mut more = vec![(SETTING, path.to_str().unwrap())];
                    more.extend(database.map(|absent| ("WARDEN_DEPLOYMENT", absent.as_str())));
                    let said = setup.run(name, &more);
                    let case = format!("{name} {reason} {database:?}: {said}");
                    assert!(said.contains(reason), "{case}");
                    assert!(said.contains(SETTING), "{case}");
                    assert!(!said.contains(WAITS), "{case}");
                    if name == "doctor" {
                        assert!(has_failed(&said, "approver.receipt-key"), "{case}");
                    } else {
                        assert!(!said.contains(REACHED_THE_PORT), "{case}");
                    }
                }
            }),
        );
        assert!(!missing.exists(), "warden made a key");
    }

    #[test]
    fn receipt_key_prints_a_key_that_the_setting_accepts() {
        let made = || {
            // No setting and no database: it is run before there is any.
            let output = command(&["receipt-key"]).output().unwrap();
            assert!(output.status.success(), "{:?}", output.status);
            output
        };
        let (one, other) = (made(), made());
        assert!(one.stdout != other.stdout, "the same file twice");
        let setup = Setup::new();
        let file = setup.path("receipt");
        fs::write(&file, &one.stdout).unwrap();
        fs::set_permissions(&file, Permissions::from_mode(0o400)).unwrap();
        let expected = fingerprint(&file);
        assert_eq!(
            String::from_utf8(one.stderr).unwrap(),
            format!("{expected}\n")
        );
        let secret = String::from_utf8(one.stdout).unwrap();
        for name in ["serve", "doctor"] {
            let said = setup.run(name, &[(SETTING, file.to_str().unwrap())]);
            assert!(said.contains(&expected), "{name}: {said}");
            assert!(!has_failed(&said, "approver.receipt-key"), "{said}");
            assert!(secret.lines().all(|line| !said.contains(line)), "{name}");
            if name == "serve" {
                assert!(said.contains(REACHED_THE_PORT), "{said}");
            }
        }
    }
}

#[test]
fn revoking_an_agent_is_on_record_when_the_log_works() {
    let server = Server::new();
    server.succeeds(&["agent", "add", "build-agent"]);
    server.succeeds(&["agent", "revoke", "build-agent"]);
    assert_eq!(server.audited("agent_revoked"), 1);
    let agents = stdout(&server.succeeds(&["agent", "list"]));
    assert!(agents.contains("revoked@"), "{agents}");
    let verified = server.succeeds(&["audit", "verify"]);
    assert!(
        !stderr(&verified).contains("waiting"),
        "{}",
        stderr(&verified)
    );
}

/// The command is a check, so it must not pass when it could not make all of it.
#[test]
fn verifying_fails_when_the_database_cannot_be_read() {
    let server = Server::new();
    server.succeeds(&["agent", "add", "build-agent"]);
    // Without the entries, then without the last one recorded.
    for table in ["audit_entries", "audit_head"] {
        let (away, back) = match table {
            "audit_entries" => (
                "ALTER TABLE audit_entries RENAME TO away",
                "ALTER TABLE away RENAME TO audit_entries",
            ),
            _ => (
                "ALTER TABLE audit_head RENAME TO away",
                "ALTER TABLE away RENAME TO audit_head",
            ),
        };
        server.change(away);
        let output = server.run(&["audit", "verify"]);
        server.change(back);
        let case = table;
        assert!(
            !output.status.success(),
            "{case}: {}{}",
            stdout(&output),
            stderr(&output)
        );
        assert!(
            !stdout(&output).contains("audit log ok"),
            "{}",
            stdout(&output)
        );
        let said = stderr(&output);
        assert!(said.contains("does not exist"), "{said}");
    }
}

/// A command must not write waiting entries to a log that was cut, or they would go
/// when the owner puts the whole one back.
#[test]
fn nothing_is_lost_when_an_agent_is_revoked_on_a_cut_log_that_is_then_restored() {
    let server = Server::with_agents(&["first", "second", "third"]);
    let whole = server.audit();
    server.change("CREATE TABLE whole AS TABLE audit_entries");
    let cuts = [
        ("first", "DELETE FROM audit_entries WHERE seq = 3"),
        ("second", "DELETE FROM audit_entries WHERE seq > 1"),
        ("third", "DELETE FROM audit_entries"),
    ];
    for (agent, cut) in cuts {
        server.change(cut);
        let left = server.audit();
        // It takes effect, and says that it is not on record and why.
        let revoked = server.run(&["agent", "revoke", agent]);
        assert!(!revoked.status.success());
        let said = stderr(&revoked);
        assert!(said.contains("not with entry 3"), "{said}");
        assert!(said.contains("agent_revoked"), "{said}");
        // Nothing else that writes to the log goes on, nor does it verify.
        server.all_fail(&[&["agent", "add", "another"], &["audit", "verify"]]);
        assert_eq!(server.audit(), left);
    }
    let agents = stdout(&server.succeeds(&["agent", "list"]));
    assert_eq!(agents.matches("revoked@").count(), 3, "{agents}");
    assert!(!agents.contains("another"), "{agents}");

    server.change("INSERT INTO audit_entries TABLE whole");
    server.succeeds(&["agent", "add", "fourth"]);
    server.succeeds(&["agent", "revoke", "fourth"]);
    assert!(server.audit().starts_with(&whole));
    assert_eq!(server.audited("agent_revoked"), 4);
    let verified = stderr(&server.succeeds(&["audit", "verify"]));
    assert!(!verified.contains("waiting"), "{verified}");
}

#[test]
fn another_log_is_accepted_only_by_naming_the_entry_it_lacks() {
    let server = Server::with_agents(&["first", "second"]);
    let whole = server.audit();
    // One that verifies is not given up, even when its last entry is named.
    for args in [
        &["audit", "accept"][..],
        &["audit", "accept", "--last-entry", "2"],
    ] {
        let held = server.succeeds(args);
        assert!(stdout(&held).contains("nothing to accept"));
        assert_eq!(server.audit(), whole);
    }
    server.change("DELETE FROM audit_entries WHERE seq = 1");
    let damaged = server.audit();

    let asked = server.run(&["audit", "accept"]);
    assert!(!asked.status.success());
    assert!(
        stderr(&asked).contains("--last-entry 2"),
        "{}",
        stderr(&asked)
    );
    let wrong = server.run(&["audit", "accept", "--last-entry", "1"]);
    assert!(!wrong.status.success());
    assert_eq!(server.audit(), damaged);

    server.succeeds(&["audit", "accept", "--last-entry", "2"]);
    assert_eq!(server.audited("audit_log_accepted"), 1);
    let entry: serde_json::Value = serde_json::from_str(server.audit().trim_end()).unwrap();
    let last: serde_json::Value = serde_json::from_str(whole.lines().last().unwrap()).unwrap();
    assert_eq!(entry["event"]["missing_seq"], 2);
    assert_eq!(entry["event"]["missing_hash"], last["hash"]);
    assert_eq!(entry["event"]["after_seq"], 0);
    // The damaged rows are kept.
    let kept = with_database(&server.path("db.sqlite"), async |pool| {
        let table: String = sqlx::query_scalar(
            "SELECT table_name FROM information_schema.tables \
             WHERE table_schema = current_schema() AND table_name LIKE 'audit_entries_archive_%'",
        )
        .fetch_one(pool)
        .await
        .unwrap();
        let lines = sqlx::AssertSqlSafe(format!("SELECT line FROM {table} ORDER BY seq"));
        let lines: Vec<String> = sqlx::query_scalar(lines).fetch_all(pool).await.unwrap();
        lines
    });
    assert_eq!(kept, damaged.lines().collect::<Vec<_>>());
    server.succeeds(&["agent", "revoke", "first"]);
    server.succeeds(&["audit", "verify"]);
}

#[test]
fn setting_a_key_switches_the_agent_and_is_on_record() {
    let server = Server::new();
    server.succeeds(&["agent", "add", "build-agent"]);
    let set = server.succeeds(&["agent", "set-key", "build-agent", PUBLIC_KEY]);
    assert!(stderr(&set).contains("no longer works"), "{}", stderr(&set));
    assert_eq!(server.audited("agent_key_set"), 1);
    let agents = stdout(&server.succeeds(&["agent", "list"]));
    assert!(agents.contains("SHA256:"), "{agents}");
}

/// An agent `build-agent` with an automatic approval rule, which a new key stops.
fn with_a_rule() -> Server {
    let server = Server::new();
    server.succeeds(&["agent", "add", "build-agent"]);
    server.change(
        "INSERT INTO automatic_rules (id, agent, repository, extras, revision, state, generation) \
         VALUES ('0123456789abcdef0123456789abcdef', 'build-agent', 'example/app', '', 1, \
                 'enabled', 1)",
    );
    server
}

/// The entries that wait in the database for the log.
fn waiting(server: &Server) -> Vec<String> {
    with_database(&server.path("db.sqlite"), async |pool| {
        sqlx::query_scalar("SELECT event FROM unwritten_audit ORDER BY id")
            .fetch_all(pool)
            .await
            .unwrap()
    })
}

/// No server runs here, so nothing else would write it.
#[test]
fn what_a_new_key_stops_is_on_record_when_the_command_ends() {
    let server = with_a_rule();
    let set = server.succeeds(&["agent", "set-key", "build-agent", PUBLIC_KEY]);
    assert_eq!(server.audited("agent_key_set"), 1);
    assert_eq!(server.audited("automatic_rule_stopped"), 1);
    assert_eq!(waiting(&server), [] as [String; 0]);
    assert!(!stderr(&set).contains("warning"), "{}", stderr(&set));
}

#[test]
fn a_key_is_set_even_if_what_it_stops_cannot_be_recorded_yet() {
    let server = with_a_rule();
    server.change(
        "CREATE TRIGGER refuse_it BEFORE INSERT ON audit_entries FOR EACH ROW \
         WHEN (strpos(NEW.line, 'automatic_rule_stopped') > 0) EXECUTE FUNCTION test_refuse()",
    );
    let set = server.succeeds(&["agent", "set-key", "build-agent", PUBLIC_KEY]);
    let said = stderr(&set);
    assert!(said.contains("now signs requests with key"), "{said}");
    assert!(said.contains("warning"), "{said}");
    assert!(said.contains("wait in the database"), "{said}");
    assert_eq!(server.audited("agent_key_set"), 1);
    assert_eq!(server.audited("automatic_rule_stopped"), 0);
    let left = waiting(&server);
    assert_eq!(left.len(), 1, "{left:?}");
    assert!(left[0].contains("automatic_rule_stopped"), "{left:?}");
    let agents = stdout(&server.succeeds(&["agent", "list"]));
    assert!(agents.contains("SHA256:"), "{agents}");
}

#[test]
fn a_bad_key_or_unknown_agent_changes_nothing() {
    let server = Server::new();
    server.succeeds(&["agent", "add", "build-agent"]);
    let before = stdout(&server.succeeds(&["agent", "list"]));
    let entries = server.audit();

    let bad = server.run(&["agent", "set-key", "build-agent", "not a key"]);
    assert!(!bad.status.success());
    assert!(
        stderr(&bad).contains("refusing the public key"),
        "{}",
        stderr(&bad)
    );

    let unknown = server.run(&["agent", "set-key", "no-such-agent", PUBLIC_KEY]);
    assert!(!unknown.status.success());
    assert!(
        stderr(&unknown).contains("no-such-agent"),
        "{}",
        stderr(&unknown)
    );

    assert_eq!(stdout(&server.succeeds(&["agent", "list"])), before);
    assert!(server.audit().starts_with(&entries));
    assert_eq!(server.audited("agent_key_set"), 0);
}

/// The audit log says that a code was made, and must never hold the code.
#[test]
fn an_enrollment_code_is_shown_once_and_not_recorded() {
    let server = Server::new();
    let output = server.enroll();
    assert!(output.status.success(), "{}", stderr(&output));
    let shown = stdout(&output);
    let code = shown
        .lines()
        .find_map(|line| line.strip_prefix("enrollment code: "))
        .unwrap_or_else(|| panic!("no code in {shown}"));
    assert!(
        shown.contains("https://warden.example.ts.net/enroll"),
        "{shown}"
    );
    assert_eq!(server.audited("enrollment_code_created"), 1);
    assert!(!server.audit().contains(code));
    assert!(!stderr(&output).contains(code));
}

#[test]
fn no_enrollment_code_without_a_public_url() {
    let server = Server::new();
    let output = server.run(&["enroll"]);
    assert!(!output.status.success());
    assert!(
        stderr(&output).contains("WARDEN_PUBLIC_URL"),
        "{}",
        stderr(&output)
    );
    assert!(stdout(&output).is_empty(), "{}", stdout(&output));
    assert!(!server.audit().contains("enrollment_code_created"));
}

#[tokio::test]
async fn removing_a_passkey_ends_it_and_is_on_record() {
    let server = Server::new();
    server.add_passkey("passkey-1").await;
    server.add_passkey("passkey-2").await;
    let listed = stdout(&server.succeeds(&["passkey", "list"]));
    assert!(listed.contains("passkey-1\tphone\tcreated@1"), "{listed}");

    server.succeeds(&["passkey", "remove", "passkey-1"]);
    let listed = stdout(&server.succeeds(&["passkey", "list"]));
    assert!(!listed.contains("passkey-1"), "{listed}");
    assert!(listed.contains("passkey-2"), "{listed}");
    assert_eq!(server.audited("passkey_removed"), 1);
}

#[tokio::test]
async fn removing_an_unknown_passkey_fails_and_records_nothing() {
    let server = Server::new();
    server.add_passkey("passkey-1").await;
    let output = server.run(&["passkey", "remove", "no-such-passkey"]);
    assert!(!output.status.success());
    assert!(
        stderr(&output).contains("no-such-passkey"),
        "{}",
        stderr(&output)
    );
    assert_eq!(server.audited("passkey_removed"), 0);
}

/// The command opens the log before anything else, so it stops there. That a log
/// failing after this point also keeps the passkey is in `audit_gaps.rs`.
#[tokio::test]
async fn a_passkey_stays_when_the_audit_log_cannot_be_opened() {
    let server = Server::new();
    server.add_passkey("passkey-1").await;
    break_audit_log(&store::open(&server.path("db.sqlite")).await.unwrap()).await;
    let output = server.run(&["passkey", "remove", "passkey-1"]);
    assert!(!output.status.success());
    assert!(
        stderr(&output).contains("opening the audit log"),
        "{}",
        stderr(&output)
    );
    let listed = stdout(&server.succeeds(&["passkey", "list"]));
    assert!(listed.contains("passkey-1"), "{listed}");
}

/// The app `desk-app`, trusted as a launcher until long from now and as an approval screen until
/// 1970, and `old-app`, which was removed before its role ended.
fn with_apps() -> Server {
    let server = Server::with_agents(&["build-agent"]);
    server.change(
        "INSERT INTO requests (id, agent, fingerprint, dedupe_key, body, approval_token_hash, \
             status, created_at, expires_at) \
         SELECT id, 'build-agent', 'fp', id, '{}', id, 'approved', 1, 2 \
         FROM unnest(ARRAY['ask-1', 'ask-2', 'ask-3']) AS id; \
         INSERT INTO trusted_apps (id, name, public_key, key_fingerprint, created_at, removed_at) \
         VALUES ('0123456789abcdef0123456789abcdef', 'desk-app', 'key', 'SHA256:one', 1, NULL), \
                ('fedcba9876543210fedcba9876543210', 'old-app', 'key', 'SHA256:two', 1, 5); \
         INSERT INTO trusted_app_roles (request_id, app_id, role, passkey_id, approved_at, ends_at) \
         VALUES ('ask-1', '0123456789abcdef0123456789abcdef', 'launcher', 'p', 1, 99999999999), \
                ('ask-2', '0123456789abcdef0123456789abcdef', 'approval_screen', 'p', 1, 9), \
                ('ask-3', 'fedcba9876543210fedcba9876543210', 'launcher', 'p', 1, 9)",
    );
    server
}

#[test]
fn removing_a_role_or_an_app_ends_it_and_is_on_record() {
    let server = with_apps();
    let listed = stdout(&server.succeeds(&["app", "list"]));
    let expected = "desk-app\tcreated@1\ttrusted\tSHA256:one\t\
                    approval_screen:ended@9,launcher:ends@99999999999\n\
                    old-app\tcreated@1\tremoved@5\tSHA256:two\tlauncher:removed@5\n";
    assert_eq!(listed, expected);

    let remove = ["app", "remove", "desk-app", "--role", "launcher"];
    let removed = server.succeeds(&remove);
    let said = stderr(&removed);
    assert!(said.contains("the launcher role of desk-app"), "{said}");
    let listed = stdout(&server.succeeds(&["app", "list"]));
    assert!(listed.contains("launcher:removed@"), "{listed}");
    assert!(listed.contains("\ttrusted\t"), "{listed}");
    let again = server.run(&remove);
    assert!(!again.status.success());
    assert!(stderr(&again).contains("desk-app"), "{}", stderr(&again));
    assert_eq!(server.audited("trusted_app_removed"), 1);

    server.succeeds(&["app", "remove", "desk-app"]);
    let listed = stdout(&server.succeeds(&["app", "list"]));
    assert!(!listed.contains("\ttrusted\t"), "{listed}");
    let gone = ["desk-app", "old-app", "no-such-app"].map(|name| ["app", "remove", name]);
    for said in server.all_fail(&gone.each_ref().map(|args| &args[..])) {
        assert!(said.contains("no trusted app is named"), "{said}");
    }
    assert_eq!(server.audited("trusted_app_removed"), 2);
    assert_eq!(waiting(&server), [] as [String; 0]);
}

/// A removed app leaves its name free, and the command means the app that has it now.
#[test]
fn removing_by_name_ends_the_app_that_is_trusted_not_a_removed_one() {
    let server = with_apps();
    server.change(
        "INSERT INTO trusted_apps (id, name, public_key, key_fingerprint, created_at) \
         VALUES ('00000000000000000000000000000001', 'old-app', 'key', 'SHA256:three', 2)",
    );
    server.succeeds(&["app", "remove", "old-app"]);
    let listed = stdout(&server.succeeds(&["app", "list"]));
    let line = |key: &str| listed.lines().find(|line| line.contains(key)).unwrap();
    assert!(line("SHA256:two").contains("\tremoved@5\t"), "{listed}");
    assert!(line("SHA256:three").contains("\tremoved@"), "{listed}");
    assert!(line("SHA256:one").contains("\ttrusted\t"), "{listed}");
}

/// As for an agent: nothing about the log can keep the app.
#[tokio::test]
async fn an_app_is_removed_even_if_the_audit_log_cannot_be_opened() {
    let server = with_apps();
    break_audit_log(&store::open(&server.path("db.sqlite")).await.unwrap()).await;
    let output = server.run(&["app", "remove", "desk-app"]);
    assert_eq!(output.status.code(), Some(1));
    let said = stderr(&output);
    assert!(said.contains("NOT in the audit log"), "{said}");
    assert!(said.contains("trusted_app_removed"), "{said}");
    assert_eq!(waiting(&server).len(), 1);
    let listed = stdout(&server.succeeds(&["app", "list"]));
    assert!(!listed.contains("\ttrusted\t"), "{listed}");
}

/// The write end of a pipe nothing reads any more, as after `| head` left.
fn closed() -> std::io::PipeWriter {
    let (reader, writer) = std::io::pipe().unwrap();
    drop(reader);
    writer
}

#[tokio::test]
async fn closed_output_ends_a_listing_quietly_and_fails_a_lost_key_or_code() {
    let server = Server::new();
    server.add_passkey("first").await;
    for args in [&["passkey", "list"][..], &["--help"]] {
        let out = server.command(args).stdout(closed()).output().unwrap();
        assert_eq!(out.status.code(), Some(0), "{args:?}: {}", stderr(&out));
        assert!(!stderr(&out).contains("panicked"), "{}", stderr(&out));
    }

    let code = server
        .command(&["enroll"])
        .env("WARDEN_PUBLIC_URL", "https://warden.example.ts.net")
        .stdout(closed())
        .output()
        .unwrap();
    assert_eq!(code.status.code(), Some(1), "{}", stderr(&code));
    assert!(
        stderr(&code).contains("cannot write the enrollment code"),
        "{}",
        stderr(&code)
    );

    let key = server
        .command(&["agent", "add", "build-agent"])
        .stdout(closed())
        .output()
        .unwrap();
    assert_eq!(key.status.code(), Some(1), "{}", stderr(&key));
    let said = stderr(&key);
    // A revoked name stays taken, so what keeps the agent comes first.
    let set_key = said.find("`warden-server agent set-key build-agent '<public key>'`");
    let revoke = said.find("`warden-server agent revoke build-agent`");
    assert!(set_key.is_some() && set_key < revoke, "{said}");
    assert!(said.contains("under a new name"), "{said}");
    server.succeeds(&["agent", "set-key", "build-agent", PUBLIC_KEY]);

    // The revocation is done, and recorded, with nowhere to say so.
    let revoked = server
        .command(&["agent", "revoke", "build-agent"])
        .stderr(closed())
        .output()
        .unwrap();
    assert_eq!(revoked.status.code(), Some(0));
    assert_eq!(server.audited("agent_revoked"), 1);
}

/// Only `init-database` creates a database. A new one has no agents, passkeys or
/// grants, and a server that waits for its own would open it.
#[tokio::test]
async fn no_command_creates_a_missing_database() {
    let dir = tempfile::tempdir().unwrap();
    let pool = warden_broker::testkit::new_database(&dir.path().join("warden.db")).await;
    let commands: &[&[&str]] = &[
        &["agent", "add", "build-agent"],
        &["agent", "add", "build-agent", "--public-key", PUBLIC_KEY],
        &["agent", "add-device", "build-agent"],
        &["agent", "set-key", "build-agent", PUBLIC_KEY],
        &["agent", "list"],
        &["agent", "revoke", "build-agent"],
        &["delegate", "add", "controller"],
        &["delegate", "configure", "controller"],
        &["delegate", "list"],
        &["delegate", "revoke", "controller"],
        &["audit", "accept"],
        &["audit", "accept", "--last-entry", "1"],
        &["enroll"],
        &["passkey", "list"],
        &["passkey", "remove", "passkey-1"],
    ];
    // Only the observer shares a pool. Each command gets a fresh deployment,
    // with no schema or one without tables, as at the beginning of a restore.
    for empty in [false, true] {
        let mut runs = Vec::new();
        for &args in commands {
            let missing = store::fixture::deployment(dir.path().join("missing"));
            if empty {
                let sql = format!("CREATE SCHEMA {}", missing.schema());
                sqlx::raw_sql(sqlx::AssertSqlSafe(sql))
                    .execute(&pool)
                    .await
                    .unwrap();
            }
            runs.push((args, missing));
        }
        let outputs = at_once(runs.iter().map(|(args, missing)| {
            move || {
                Command::new(env!("CARGO_BIN_EXE_warden-server"))
                    .args(*args)
                    .env("WARDEN_DEPLOYMENT", missing.to_string())
                    .env("WARDEN_PUBLIC_URL", "https://warden.example.ts.net")
                    .stdin(Stdio::null())
                    .output()
                    .unwrap()
            }
        }));
        for ((args, missing), output) in runs.into_iter().zip(outputs) {
            let said = stderr(&output);
            let case = format!("{empty} {args:?}: {said}");
            assert!(!output.status.success(), "{case}");
            let wanted = format!("has no deployment {missing}");
            assert!(said.contains(&wanted), "{case}");
            let relations = sqlx::query_scalar::<_, i64>(
                "SELECT (SELECT COUNT(*) FROM pg_class WHERE relnamespace = n.oid) \
                 FROM pg_namespace n WHERE nspname = $1",
            )
            .bind(missing.schema())
            .fetch_optional(&pool)
            .await
            .unwrap();
            assert_eq!(relations, empty.then_some(0), "{case}");
        }
    }
    pool.close().await;
}

/// Kills the server if a test fails before it stopped it.
struct Running(Child);

impl Drop for Running {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// A full disk must not make a supervisor take a clean stop for a crash.
#[test]
fn a_server_whose_log_cannot_be_written_still_stops_cleanly() {
    let files = crate::local_backend_support::Files::new();
    files.policy("");
    let server = Server::new();
    let (log, stdout) = UnixStream::pair().unwrap();
    let mut filler = stdout.try_clone().unwrap();
    let child = server
        .command(&["serve"])
        .env("WARDEN_PUBLIC_URL", "https://warden.example.ts.net")
        .env("WARDEN_OWNER_LOGIN", "owner@example.com")
        .env("WARDEN_SECRET_BACKEND", "local")
        .env("WARDEN_LOCAL_POLICY_FILE", &files.settings.policy_file)
        .env("WARDEN_LOCAL_SECRETS_DIR", &files.settings.secrets_dir)
        .env("WARDEN_NOTIFY", "ntfy")
        .env("WARDEN_NOTIFY_NTFY_URL", "https://ntfy.invalid/warden")
        .env("WARDEN_API_LISTEN", "127.0.0.1:0")
        .env("WARDEN_APPROVAL_LISTEN", "127.0.0.1:0")
        .stdout(OwnedFd::from(stdout))
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut running = Running(child);
    let started = BufReader::new(&log)
        .lines()
        .any(|line| line.unwrap().contains("warden-server listening"));
    assert!(started);

    // From here every write fails: the socket is full, and the server shares its
    // non-blocking mode with this end.
    filler.set_nonblocking(true).unwrap();
    while filler.write(&[b'.'; 1024]).is_ok() {}
    while filler.write(b".").is_ok() {}
    kill_process(Pid::from_child(&running.0), Signal::TERM).unwrap();
    let mut said = String::new();
    let mut errors = running.0.stderr.take().unwrap();
    errors.read_to_string(&mut said).unwrap();
    let status = running.0.wait().unwrap();
    assert!(said.contains("cannot write to standard output"), "{said}");
    assert_eq!(status.code(), Some(0), "{said}");
}
