//! What the commands do on a database on which migration 0008, 0009 or 0010 was not applied, the
//! real binary. That the server does not start is in `database_unavailable.rs`.

use std::io::Write as _;
use std::path::PathBuf;
use std::process::{Command, Output, Stdio};
use std::sync::Arc;

use tempfile::TempDir;
use warden_broker::audit::AuditLog;
use warden_broker::requests::{self, Clock, StoredEntries, SystemClock};
use warden_broker::testkit::{audit_text, break_audit_log, create_database, with_database};

use crate::audit_cutover::UNDO_CUTOVER;

const CUTOVER: &str = include_str!("../../postgres/0009_audit_cutover.sql");
const ONE_PATH: &str = include_str!("../../postgres/0010_one_approval_path.sql");
/// Back to what the earlier migrations made, but for what 0007 adds, which is applied again
/// after this.
const UNDO_ONE_PATH: &str = "ALTER TABLE requests DROP COLUMN listened, DROP COLUMN ended_by; \
     DROP INDEX requests_counted; DROP STATISTICS requests_of_rules_stats; \
     DROP INDEX proxy_operations_stopped_or_deployment; ALTER TABLE automatic_rules DROP COLUMN use_day, \
         DROP COLUMN use_count, DROP COLUMN use_limit_noticed_day; \
     ALTER TABLE automatic_decisions DROP COLUMN operation, ALTER COLUMN grant_id SET NOT NULL; \
     DROP INDEX proxy_operations_running; ALTER TABLE proxy_launches DROP COLUMN protocol; \
     ALTER TABLE automatic_checks ADD COLUMN proxy_operation TEXT, ADD COLUMN proxy_deadline BIGINT; \
     CREATE INDEX automatic_checks_proxy_pending ON automatic_checks(agent, proxy_deadline) \
         WHERE proxy_deadline IS NOT NULL; \
     ALTER TABLE proxy_operations DROP COLUMN request_id, DROP COLUMN live_until, \
         DROP COLUMN deployment, DROP COLUMN http_status,DROP COLUMN ended_by, \
         ALTER COLUMN passkey_id DROP NOT NULL, \
         DROP CONSTRAINT proxy_operations_phase_check, \
         ADD CONSTRAINT proxy_operations_phase_check CHECK (phase IN ('pending','approving', \
             'approved','consumed','completed','cancelled','denied','revoked')), \
         ADD CONSTRAINT proxy_operations_check CHECK (phase NOT IN \
             ('approving','approved','consumed','completed') OR passkey_id IS NOT NULL); \
     CREATE OR REPLACE VIEW request_repository_names AS \
         SELECT id AS request_id, \
             jsonb_array_elements_text(body::jsonb #> '{access,repositories}') AS repository \
         FROM requests WHERE body::jsonb #>> '{access,kind}' = 'github_token' \
         UNION ALL \
         SELECT id, body::jsonb #>> '{access,repository}' FROM requests \
         WHERE body::jsonb #>> '{access,kind}' = 'release'; \
     DROP VIEW agent_identities; \
     CREATE VIEW agent_identities AS SELECT name, created_at, revoked_at, \
         CASE WHEN key_hash = 'device:' || name THEN 'device' ELSE auth_kind END AS auth_kind, \
         CASE WHEN key_hash = 'device:' || name THEN key_hash ELSE key_fingerprint END \
             AS key_fingerprint \
         FROM agents; \
     DROP TRIGGER automatic_agent_key_changed ON agents; \
     CREATE TRIGGER automatic_agent_key_changed AFTER UPDATE OF key_fingerprint ON agents \
         FOR EACH ROW WHEN (OLD.key_fingerprint IS DISTINCT FROM NEW.key_fingerprint) \
         EXECUTE FUNCTION invalidate_agent_rules()";
const PROXY_RULES: &str = include_str!("../../postgres/0007_proxy_rules.sql");
const OLD_LOG: &str = include_str!("../fixtures/audit-0.34.0.jsonl");

/// As if 0008 had not been applied. The entries are kept, to stand for their import.
const UNDO_LOG: &str = "ALTER TABLE audit_entries RENAME TO audit_entries_away";
const REDO_LOG: &str = "ALTER TABLE audit_entries_away RENAME TO audit_entries";

// Public, inert test vectors.
const DIGEST: &str = "81a3a37ca7ffafabe9b9e67c2807c9eb5675501c320ee5938afae6bb24ecfb80";
const PUBLIC_KEY: &str =
    "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl";

/// The commands that give access or change it.
const GIVING: [&[&str]; 6] = [
    &["agent", "add", "other"],
    &["agent", "add-device", "device"],
    &["agent", "set-key", "bot", PUBLIC_KEY],
    &["delegate", "add", "other"],
    &["delegate", "configure", "controller"],
    &["enroll"],
];

/// A removal of a passkey is committed with its entry, so it needs the log, but not the
/// table as 0009 leaves it.
const REMOVE_PASSKEY: &[&str] = &["passkey", "remove", "passkey-1"];

struct Server {
    dir: TempDir,
}

impl Server {
    /// With an agent, a delegate and a passkey, and then the changes `sql` to its database.
    fn new(sql: &[&'static str]) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let server = Self { dir };
        create_database(&server.db());
        server.succeeds(&["agent", "add", "bot"]);
        server.succeeds(&["delegate", "add", "controller"]);
        server.change(
            "INSERT INTO passkeys (id, label, credential, created_at) \
             VALUES ('passkey-1', 'phone', '{}', 1)",
        );
        for sql in sql {
            server.change(sql);
        }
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
        let mut child = Command::new(env!("CARGO_BIN_EXE_warden-server"))
            .args(args)
            .env(
                "WARDEN_DEPLOYMENT",
                warden_broker::store::fixture::setting(self.db()),
            )
            .env("WARDEN_PUBLIC_URL", "https://warden.example.ts.net")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let input = if args.starts_with(&["delegate", "add"]) {
            DIGEST
        } else {
            ""
        };
        // A command that refuses may end before it reads this.
        let _ = child.stdin.take().unwrap().write_all(input.as_bytes());
        child.wait_with_output().unwrap()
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

    fn succeeds(&self, args: &[&str]) -> String {
        let output = self.run(args);
        assert!(output.status.success(), "{args:?}: {output:?}");
        String::from_utf8(output.stdout).unwrap()
    }

    fn count(&self, sql: &'static str) -> i64 {
        with_database(&self.db(), async |pool| {
            sqlx::query_scalar(sql).fetch_one(pool).await.unwrap()
        })
    }

    fn waiting(&self) -> i64 {
        self.count("SELECT count(*) FROM unwritten_audit")
    }

    /// How many entries of `kind` the log has.
    fn logged(&self, kind: &str) -> usize {
        let log = with_database(&self.db(), async |pool| audit_text(pool).await);
        log.matches(&format!("\"type\":\"{kind}\"")).count()
    }

    /// As a sweep of a running server does.
    fn move_waiting(&self) {
        with_database(&self.db(), async |pool| {
            let audit = Arc::new(AuditLog::open(pool).await.unwrap());
            let clock: Arc<dyn Clock> = Arc::new(SystemClock);
            requests::write_entries(pool, &audit, &StoredEntries::default(), &clock).await;
        });
    }
}

/// Each way a migration can be missing: what undoes it, and what applies it.
const MISSING: [(&str, &[&str], &[&str]); 3] = [
    ("0008", &[UNDO_LOG], &[REDO_LOG]),
    ("0009", &[UNDO_CUTOVER], &[CUTOVER]),
    ("both", &[UNDO_LOG, UNDO_CUTOVER], &[REDO_LOG, CUTOVER]),
];

#[test]
fn whatever_migration_is_missing_access_can_be_ended() {
    let ending: [(&[&str], &str, &str); 2] = [
        (
            &["agent", "revoke", "bot"],
            "SELECT count(*) FROM agents WHERE name = 'bot' AND revoked_at IS NOT NULL",
            "agent_revoked",
        ),
        (
            &["delegate", "revoke", "controller"],
            "SELECT count(*) FROM delegates WHERE name = 'controller' AND revoked IS NOT NULL",
            "delegate_revoked",
        ),
    ];
    for (missing, undo, apply) in MISSING {
        for (args, ended, kind) in ending {
            let case = format!("{args:?} without {missing}");
            let server = Server::new(undo);
            let output = server.run(args);
            let said = String::from_utf8(output.stderr).unwrap();
            // As for a log that is refused.
            assert_eq!(output.status.code(), Some(1), "{case}: {said}");
            assert!(
                said.contains("is revoked, but this is NOT in the audit log"),
                "{case}: {said}"
            );
            assert_eq!(server.count(ended), 1, "{case}");
            assert_eq!(server.waiting(), 1, "{case}");

            for sql in apply {
                server.change(sql);
            }
            assert_eq!(server.logged(kind), 0, "{case}");
            server.move_waiting();
            server.move_waiting();
            assert_eq!(server.logged(kind), 1, "{case}");
            assert_eq!(server.waiting(), 0, "{case}");
        }
    }
}

#[test]
fn whatever_migration_is_missing_access_can_be_listed() {
    let listing: [(&[&str], &str); 3] = [
        (&["agent", "list"], "bot\t"),
        (&["delegate", "list"], "controller\t"),
        (&["passkey", "list"], "passkey-1\t"),
    ];
    for (missing, undo, _) in MISSING {
        let server = Server::new(undo);
        for (args, shown) in listing {
            let listed = server.succeeds(args);
            assert!(
                listed.contains(shown),
                "{args:?} without {missing}: {listed}"
            );
        }
        assert_eq!(server.waiting(), 0, "without {missing}");
    }
}

#[test]
fn without_0009_a_change_that_gives_access_names_it_and_works_once_it_is_applied() {
    let server = Server::new(&[UNDO_CUTOVER]);
    for args in GIVING {
        server.names(args, "0009_audit_cutover.sql");
    }
    server.change(CUTOVER);
    server.succeeds(&["agent", "add", "other"]);
}

#[test]
fn without_0009_a_passkey_can_be_removed() {
    let server = Server::new(&[UNDO_CUTOVER]);
    server.succeeds(REMOVE_PASSKEY);
    assert_eq!(server.count("SELECT count(*) FROM passkeys"), 0);
    assert_eq!(server.logged("passkey_removed"), 1);
}

/// The import comes before 0009, and so does accepting a log when the old one is lost.
#[test]
fn without_0009_the_commands_on_the_log_work() {
    let server = Server::new(&[UNDO_CUTOVER]);
    server.succeeds(&["audit", "verify"]);
    server.succeeds(&["audit", "export"]);
    with_database(&server.db(), async |pool| break_audit_log(pool).await);
    server.succeeds(&["audit", "accept", "--last-entry", "3"]);
    server.change(CUTOVER);

    let server = Server::new(&[UNDO_CUTOVER]);
    server.change("DELETE FROM audit_entries; DELETE FROM audit_head");
    let file = server.dir.path().join("audit.jsonl");
    std::fs::write(&file, OLD_LOG).unwrap();
    server.succeeds(&["audit", "import", file.to_str().unwrap()]);
    server.change(CUTOVER);
}

#[test]
fn without_0010_a_change_that_gives_access_names_it_and_the_others_work() {
    let server = Server::new(&[UNDO_ONE_PATH, PROXY_RULES]);
    for args in GIVING {
        server.names(args, "0010_one_approval_path.sql");
    }
    server.succeeds(&["audit", "verify"]);
    server.succeeds(REMOVE_PASSKEY);
    server.succeeds(&["agent", "revoke", "bot"]);
    assert_eq!(server.logged("agent_revoked"), 1);
    server.change(ONE_PATH);
    server.succeeds(&["agent", "add", "other"]);
}

/// What ended the requests of an earlier version is read from what it stored of them.
#[test]
fn applying_0010_says_what_ended_the_earlier_requests() {
    let server = Server::new(&[UNDO_ONE_PATH, PROXY_RULES]);
    // The id of each is the cause it should get, after a number.
    server.change(
        "INSERT INTO requests (id, agent, fingerprint, dedupe_key, body, approval_token_hash,
                               status, error, created_at, expires_at, decided_at)
         SELECT id, 'bot', '', id, body, id, status, error, 1, 3, decided_at FROM (VALUES
            ('1:owner', 'denied', '{}', NULL, 2),
            ('2:agent', 'cancelled', '{}', NULL, 2),
            ('3:no answer', 'expired', '{\"access\":{\"kind\":\"ssh\"}}', NULL, 3),
            ('4:no answer', 'expired',
             '{\"access\":{\"kind\":\"github_token\",\"repositories\":[\"example/service\"]}}', NULL, 3),
            ('5:no repositories named', 'expired', '{\"access\":{\"kind\":\"github_token\"}}', NULL, 2),
            ('6:agent revoked', 'revoked', '{}', NULL, 2),
            ('7:', 'revoked', '{}', NULL, 2),
            ('8:not notified', 'error', '{}', 'could not notify the owner: offline', 2),
            ('9:', 'error', '{}', 'another failure', 2),
            ('10:', 'approved', '{}', NULL, 2),
            ('11:', 'pending', '{}', NULL, NULL),
            -- Its time ran out before a broker that needs a repository started.
            ('12:no answer', 'expired', '{\"access\":{\"kind\":\"github_token\"}}', NULL, 3),
            ('13:no answer', 'expired', '{\"access\":{\"kind\":\"github_token\"}}', NULL, 4)
            ) AS old (id, status, body, error, decided_at);
         INSERT INTO grants (id, request_id, agent, window_secs, not_before, not_after, view)
         VALUES ('grant', '7:', 'bot', 1, 1, 2, '{}')",
    );
    server.change(ONE_PATH);
    let wrong = "SELECT count(*) FROM requests
                 WHERE COALESCE(ended_by, '') <> split_part(id, ':', 2)";
    assert_eq!(server.count(wrong), 0);
    assert_eq!(server.count("SELECT count(*) FROM requests"), 13);
}

#[test]
fn without_0008_every_command_that_needs_the_log_names_it() {
    let server = Server::new(&["DROP TABLE audit_entries"]);
    let on_the_log: [&[&str]; 4] = [
        &["audit", "verify"],
        &["audit", "export"],
        &["audit", "accept"],
        &["audit", "import", "missing.jsonl"],
    ];
    for args in GIVING.into_iter().chain([REMOVE_PASSKEY]).chain(on_the_log) {
        server.names(args, "0008_audit_entries.sql");
    }
    assert_eq!(server.count("SELECT count(*) FROM passkeys"), 1);
}
