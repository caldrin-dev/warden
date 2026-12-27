//! What the commands do on a database on which a migration from 0008 on was not applied, the
//! real binary. That the server does not start is in `database_unavailable.rs`.

use std::io::Write as _;
use std::path::PathBuf;
use std::process::{Command, Output, Stdio};
use std::sync::Arc;

use tempfile::TempDir;
use warden_broker::audit::AuditLog;
use warden_broker::lease::BrokerLease;
use warden_broker::requests::{self, Clock, StoredEntries, SystemClock};
use warden_broker::testkit::{audit_text, break_audit_log, create_database, with_database};

use crate::audit_cutover::UNDO_CUTOVER;
use crate::common::own_database::OwnDatabase;

const CUTOVER: &str = include_str!("../../postgres/0009_audit_cutover.sql");
const ONE_PATH: &str = include_str!("../../postgres/0010_one_approval_path.sql");
const SETS: &str = include_str!("../../postgres/0011_request_sets.sql");
const UNSENT: &str = include_str!("../../postgres/0012_operation_not_sent.sql");
const APPROVERS: &str = include_str!("../../postgres/0014_approvers.sql");
/// The indexes of 0014 go with its tables.
const UNDO_APPROVERS: &str = "DROP TABLE trusted_app_roles, trusted_apps; \
     ALTER TABLE broker_identity DROP CONSTRAINT broker_identity_version_check; \
     UPDATE broker_identity SET version = 5; \
     ALTER TABLE broker_identity \
         ADD CONSTRAINT broker_identity_version_check CHECK (version = 5)";
/// The state that 0.38.0 leaves.
const UNDO_UNSENT: &str = "ALTER TABLE proxy_operations DROP CONSTRAINT proxy_operations_ended, \
         DROP CONSTRAINT proxy_operations_ended_by_check, DROP COLUMN login_status, \
         ADD CONSTRAINT proxy_operations_ended_by_check CHECK (ended_by IN ('owner','agent', \
             'launch closed','launch not renewed','agent revoked','broker restarted', \
             'caller timeout','automatic approval rule stopped','agent key changed')), \
         ADD CONSTRAINT proxy_operations_ended CHECK ( \
             stopped = (ended_by IS NOT NULL) AND (stopped OR phase <> 'revoked')); \
     ALTER TABLE broker_identity DROP CONSTRAINT broker_identity_version_check; \
     UPDATE broker_identity SET version = 4; \
     ALTER TABLE broker_identity \
         ADD CONSTRAINT broker_identity_version_check CHECK (version = 4)";
/// The constraint and the indexes of 0011 on requests go with its columns.
const UNDO_SETS: &str = "ALTER TABLE requests DROP COLUMN set_id, DROP COLUMN set_position, \
         DROP COLUMN set_token_hash, DROP COLUMN counted_by_set; \
     DROP INDEX automatic_decisions_ahead; \
     ALTER TABLE automatic_decisions DROP CONSTRAINT automatic_decisions_for_one, \
         ADD CONSTRAINT automatic_decisions_for_one \
             CHECK ((grant_id IS NULL) <> (operation IS NULL)); \
     DO $undo$ BEGIN \
         EXECUTE replace(pg_get_functiondef('invalidate_agent_rules'::regproc), \
             ' OR d.request_id = grants.request_id', ''); \
     END; $undo$; \
     ALTER TABLE broker_identity DROP CONSTRAINT broker_identity_version_check; \
     UPDATE broker_identity SET version = 3; \
     ALTER TABLE broker_identity \
         ADD CONSTRAINT broker_identity_version_check CHECK (version = 3)";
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
         EXECUTE FUNCTION invalidate_agent_rules(); \
     ALTER TABLE broker_identity DROP CONSTRAINT broker_identity_version_check; \
     UPDATE broker_identity SET version = 2; \
     ALTER TABLE broker_identity \
         ADD CONSTRAINT broker_identity_version_check CHECK (version = 2)";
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
        let guide = if file.starts_with("0010") {
            "\"Upgrading from 0.36.0\" in docs/upgrading.md"
        } else if file.starts_with("0011") {
            "\"Upgrading from 0.37.0\" in docs/upgrading.md"
        } else if file.starts_with("0012") || file.starts_with("0014") {
            "\"Upgrading from 0.38.0\" in docs/upgrading.md"
        } else {
            "docs/postgres.md"
        };
        for part in [file, guide] {
            assert!(said.contains(part), "{args:?}: {said}");
        }
        assert!(!said.contains("error returned"), "{args:?}: {said}");
    }

    /// Apply `migration`, which must refuse because of `reason`.
    fn refuses(&self, migration: &'static str, reason: &str) {
        self.refuses_after("SELECT 1", migration, reason);
    }

    /// The same, in a session that ran `before`. The database prepares no more than one statement
    /// at a time, so this also checks that the file is one after the limit that it lifts first:
    /// `psql -f` goes on after an error, and would run whatever else there was.
    fn refuses_after(&self, before: &'static str, migration: &'static str, reason: &str) {
        let (limit, block) = migration.split_at(migration.find("DO $migration$").unwrap());
        let refused = with_database(&self.db(), async |pool| {
            let mut session = pool.acquire().await.unwrap();
            for sql in [before, limit, block] {
                if let Err(refused) = sqlx::query(sql).execute(&mut *session).await {
                    assert_eq!(sql, block, "{refused}");
                    return refused;
                }
            }
            panic!("the migration was applied")
        });
        let said = refused.to_string();
        let number = match migration {
            APPROVERS => "0014",
            UNSENT => "0012",
            SETS => "0011",
            _ => "0010",
        };
        assert!(
            said.contains(&format!("{number} changed nothing")),
            "{said}"
        );
        assert!(said.contains(reason), "{said}");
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
    let server = Server::new(&[
        UNDO_APPROVERS,
        UNDO_UNSENT,
        UNDO_SETS,
        UNDO_ONE_PATH,
        PROXY_RULES,
        UNDO_CUTOVER,
    ]);
    for args in GIVING {
        server.names(args, "0009_audit_cutover.sql");
    }
    server.change(CUTOVER);
    server.change(ONE_PATH);
    server.change(SETS);
    server.change(UNSENT);
    server.change(APPROVERS);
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
    let server = Server::new(&[
        UNDO_APPROVERS,
        UNDO_UNSENT,
        UNDO_SETS,
        UNDO_ONE_PATH,
        PROXY_RULES,
    ]);
    for args in GIVING {
        server.names(args, "0010_one_approval_path.sql");
    }
    server.succeeds(&["audit", "verify"]);
    server.succeeds(REMOVE_PASSKEY);
    server.succeeds(&["agent", "revoke", "bot"]);
    assert_eq!(server.logged("agent_revoked"), 1);
    server.change(ONE_PATH);
    server.change(SETS);
    server.change(UNSENT);
    server.change(APPROVERS);
    server.succeeds(&["agent", "add", "other"]);
}

/// Session settings under which a migration does not find the state schema first. The tables are
/// found on both of the first paths, and the views would go to the wrong schema.
const NOT_FIRST: [&str; 3] = [
    "SELECT set_config('search_path', 'public,' || current_schema(), false)",
    "SELECT set_config('search_path', 'missing_schema,public,' || current_schema(), false)",
    "SELECT set_config('search_path', 'missing_schema', false)",
];

/// Each time in an operator's words, and nothing has changed after it.
#[test]
fn the_database_refuses_0010_where_it_does_not_belong() {
    let version = "SELECT version FROM broker_identity";
    // What 0010 would make of this request again is `agent`.
    let request = "INSERT INTO requests (id, agent, fingerprint, dedupe_key, body,
             approval_token_hash, status, created_at, expires_at, decided_at, ended_by)
         VALUES ('ended', 'bot', '', 'd', '{}', 't', 'cancelled', 1, 3, 2, 'caller timeout')";
    let kept = "SELECT count(*) FROM requests WHERE ended_by = 'caller timeout'";

    let server = Server::new(&[request]);
    server.refuses(ONE_PATH, "already applied");
    assert_eq!((server.count(version), server.count(kept)), (6, 1));

    let server = Server::new(&[
        UNDO_APPROVERS,
        UNDO_UNSENT,
        UNDO_SETS,
        UNDO_ONE_PATH,
        PROXY_RULES,
        UNDO_CUTOVER,
    ]);
    server.refuses(ONE_PATH, "lacks migration 0009");
    assert_eq!(server.count(version), 1);

    let server = Server::new(&[
        UNDO_APPROVERS,
        UNDO_UNSENT,
        UNDO_SETS,
        UNDO_ONE_PATH,
        PROXY_RULES,
    ]);
    with_database(&server.db(), async |pool| {
        let running = BrokerLease::claim(pool, || ()).await.unwrap();
        server.refuses(ONE_PATH, "a broker");
        drop(running);
    });
    for path in NOT_FIRST {
        server.refuses_after(path, ONE_PATH, "put the state schema");
    }
    assert_eq!(server.count(version), 2);
    let added = "SELECT count(*) FROM pg_attribute WHERE attrelid = 'requests'::regclass
                 AND attname = 'listened' AND NOT attisdropped";
    assert_eq!(server.count(added), 0);
}

#[test]
fn without_0011_a_change_that_gives_access_names_it_and_the_others_work() {
    let server = Server::new(&[UNDO_APPROVERS, UNDO_UNSENT, UNDO_SETS]);
    for args in GIVING {
        server.names(args, "0011_request_sets.sql");
    }
    server.succeeds(&["audit", "verify"]);
    server.succeeds(REMOVE_PASSKEY);
    server.succeeds(&["agent", "revoke", "bot"]);
    server.change(SETS);
    server.change(UNSENT);
    server.change(APPROVERS);
    server.succeeds(&["agent", "add", "other"]);
}

#[test]
fn the_database_refuses_0011_where_it_does_not_belong() {
    let version = "SELECT version FROM broker_identity";
    Server::new(&[]).refuses(SETS, "already applied");
    let earlier = Server::new(&[
        UNDO_APPROVERS,
        UNDO_UNSENT,
        UNDO_SETS,
        UNDO_ONE_PATH,
        PROXY_RULES,
    ]);
    earlier.refuses(SETS, "lacks migration 0010");
    assert_eq!(earlier.count(version), 2);

    let server = Server::new(&[UNDO_APPROVERS, UNDO_UNSENT, UNDO_SETS]);
    // 0.37.0 would serve on beside it until it loses its connections.
    with_database(&server.db(), async |pool| {
        let running = BrokerLease::claim(pool, || ()).await.unwrap();
        server.refuses(SETS, "a broker");
        drop(running);
    });
    for path in NOT_FIRST {
        server.refuses_after(path, SETS, "put the state schema");
    }
    assert_eq!(server.count(version), 3);
    let added = "SELECT count(*) FROM pg_attribute WHERE attrelid = 'requests'::regclass
                 AND attname = 'set_id' AND NOT attisdropped";
    assert_eq!(server.count(added), 0);
}

#[test]
fn without_0012_a_change_that_gives_access_names_it_and_the_others_work() {
    let server = Server::new(&[UNDO_APPROVERS, UNDO_UNSENT]);
    for args in GIVING {
        server.names(args, "0012_operation_not_sent.sql");
    }
    server.succeeds(&["audit", "verify"]);
    server.succeeds(REMOVE_PASSKEY);
    server.succeeds(&["agent", "revoke", "bot"]);
    server.change(UNSENT);
    server.change(APPROVERS);
    server.succeeds(&["agent", "add", "other"]);
}

#[test]
fn the_database_refuses_0012_where_it_does_not_belong() {
    let version = "SELECT version FROM broker_identity";
    Server::new(&[]).refuses(UNSENT, "already applied");
    let earlier = Server::new(&[UNDO_APPROVERS, UNDO_UNSENT, UNDO_SETS]);
    earlier.refuses(UNSENT, "lacks migration 0011");
    assert_eq!(earlier.count(version), 3);

    let server = Server::new(&[UNDO_APPROVERS, UNDO_UNSENT]);
    with_database(&server.db(), async |pool| {
        let running = BrokerLease::claim(pool, || ()).await.unwrap();
        server.refuses(UNSENT, "a broker");
        drop(running);
    });
    for path in NOT_FIRST {
        server.refuses_after(path, UNSENT, "put the state schema");
    }
    assert_eq!(server.count(version), 4);
}

#[test]
fn without_0014_a_change_that_gives_access_names_it_and_the_others_work() {
    let server = Server::new(&[UNDO_APPROVERS]);
    for args in GIVING {
        server.names(args, "0014_approvers.sql");
    }
    server.succeeds(&["audit", "verify"]);
    server.succeeds(REMOVE_PASSKEY);
    server.succeeds(&["agent", "revoke", "bot"]);
    server.change(APPROVERS);
    server.succeeds(&["agent", "add", "other"]);
}

#[test]
fn the_database_refuses_0014_where_it_does_not_belong() {
    let version = "SELECT version FROM broker_identity";
    Server::new(&[]).refuses(APPROVERS, "already applied");
    let earlier = Server::new(&[UNDO_APPROVERS, UNDO_UNSENT]);
    earlier.refuses(APPROVERS, "lacks migration 0012");
    assert_eq!(earlier.count(version), 4);

    let server = Server::new(&[UNDO_APPROVERS]);
    // An earlier broker would serve on beside it until it loses its connections.
    with_database(&server.db(), async |pool| {
        let running = BrokerLease::claim(pool, || ()).await.unwrap();
        server.refuses(APPROVERS, "a broker");
        drop(running);
    });
    for path in NOT_FIRST {
        server.refuses_after(path, APPROVERS, "put the state schema");
    }
    assert_eq!(server.count(version), 5);
    let added = "SELECT count(*) FROM pg_tables WHERE schemaname = current_schema()
                 AND tablename LIKE 'trusted_app%'";
    assert_eq!(server.count(added), 0);
}

/// A new key ends the grant of a rule whose decision lost it, which only the request still names.
#[test]
fn after_0011_a_new_key_ends_a_grant_that_its_decision_lost() {
    let upgraded = Server::new(&[UNDO_APPROVERS, UNDO_UNSENT, UNDO_SETS]);
    upgraded.change(SETS);
    upgraded.change(UNSENT);
    upgraded.change(APPROVERS);
    for server in [Server::new(&[]), upgraded] {
        server.change(
            "INSERT INTO automatic_rules (id, agent, repository, extras, revision, state, generation)
                 VALUES (repeat('1', 32), 'bot', 'nas', '', 1, 'enabled', 1);
             INSERT INTO automatic_rule_versions (rule_id, revision, scope, passkey_id, created_at)
                 VALUES (repeat('1', 32), 1, '{}', 'passkey-1', 1);
             INSERT INTO requests (id, agent, fingerprint, dedupe_key, body, approval_token_hash,
                                   status, created_at, expires_at, decided_at)
                 VALUES (repeat('2', 32), 'bot', '', '', '{}', 'automatic:1', 'approved', 1, 2, 1);
             INSERT INTO grants (id, request_id, agent, window_secs, not_before, not_after, view)
                 VALUES (repeat('3', 32), repeat('2', 32), 'bot', 60, 1, 99999999999, '{}');
             INSERT INTO automatic_decisions (request_id, rule_id, revision, reused)
                 VALUES (repeat('2', 32), repeat('1', 32), 1, 0)",
        );
        server.succeeds(&["agent", "set-key", "bot", PUBLIC_KEY]);
        let ended = "SELECT count(*) FROM grants g JOIN requests r ON r.id = g.request_id
                     WHERE g.revoked_by = 'agent key changed' AND r.status = 'revoked'";
        assert_eq!(server.count(ended), 1);
        assert_eq!(server.logged("grant_revoked"), 1);
        assert_eq!(server.waiting(), 0);
    }
}

impl Server {
    /// Every column, constraint, index, view and function of its database.
    fn schema(&self) -> Vec<String> {
        with_database(&self.db(), async |pool| {
            // Each test database is a schema of its own, whose name an index and a view may hold.
            sqlx::query_scalar::<_, String>(
                "SELECT replace(line, current_schema() || '.', '') FROM (
                     SELECT concat_ws(' ', table_name, column_name, data_type, is_nullable,
                                      column_default) AS line
                     FROM information_schema.columns WHERE table_schema = current_schema()
                     UNION ALL
                     SELECT conname || ' ' || pg_get_constraintdef(oid) FROM pg_constraint
                     WHERE connamespace = current_schema()::regnamespace
                     UNION ALL
                     SELECT indexdef FROM pg_indexes WHERE schemaname = current_schema()
                     UNION ALL
                     SELECT viewname || ' ' || definition FROM pg_views
                     WHERE schemaname = current_schema()
                     UNION ALL
                     SELECT replace(pg_get_functiondef(oid), current_schema(), 'state')
                     FROM pg_proc WHERE pronamespace = current_schema()::regnamespace
                         AND prokind = 'f') AS lines ORDER BY 1",
            )
            .fetch_all(pool)
            .await
            .unwrap()
        })
    }
}

/// A database made by 0001 to 0013 and one made with 0014 have the same.
#[test]
fn applying_0014_leaves_what_a_new_database_has() {
    let new = Server::new(&[]).schema();
    let earlier = Server::new(&[UNDO_APPROVERS]);
    assert_ne!(earlier.schema(), new);
    earlier.change(APPROVERS);
    assert_eq!(earlier.schema(), new);
    for start in [
        "trusted_apps_key_fingerprint_key UNIQUE",
        "trusted_app_roles_role_check CHECK",
        "CREATE UNIQUE INDEX trusted_app_roles_live",
    ] {
        assert!(new.iter().any(|line| line.starts_with(start)), "{new:#?}");
    }
}

/// The same for 0011, on one made by 0001 to 0010.
#[test]
fn applying_0011_leaves_what_a_new_database_has() {
    let new = Server::new(&[]).schema();
    let earlier = Server::new(&[UNDO_APPROVERS, UNDO_UNSENT, UNDO_SETS]);
    assert_ne!(earlier.schema(), new);
    earlier.change(SETS);
    earlier.change(UNSENT);
    earlier.change(APPROVERS);
    assert_eq!(earlier.schema(), new);
    let counted = "requests counted_by_set boolean NO false";
    assert!(new.iter().any(|line| line == counted), "{new:#?}");
    // Replacing a function drops its path, and then the session decides which tables it changes.
    let keys = "CREATE OR REPLACE FUNCTION state.invalidate_agent_rules()";
    let of_keys = new.iter().find(|line| line.starts_with(keys)).unwrap();
    let path = "SET search_path TO 'pg_catalog', 'state', 'pg_temp'";
    assert!(of_keys.contains(path), "{of_keys}");
    let named = |line: &&String| line.starts_with("automatic_decisions_for_one ");
    let limits: Vec<_> = new.iter().filter(named).collect();
    assert_eq!(
        limits,
        ["automatic_decisions_for_one CHECK (((grant_id IS NULL) OR (operation IS NULL)))"]
    );
}

/// A role or a database can have limits that are shorter than what 0010 waits for.
#[test]
fn a_limit_on_statements_or_locks_does_not_stop_0010() {
    let server = Server::new(&[
        UNDO_APPROVERS,
        UNDO_UNSENT,
        UNDO_SETS,
        UNDO_ONE_PATH,
        PROXY_RULES,
    ]);
    let lock = with_database(&server.db(), async |pool| {
        let mut tx = pool.begin().await.unwrap();
        sqlx::raw_sql("SET LOCAL statement_timeout TO '2s'; SET LOCAL lock_timeout TO '1ms'")
            .execute(&mut *tx)
            .await
            .unwrap();
        sqlx::raw_sql(ONE_PATH).execute(&mut *tx).await.unwrap();
        let lock: String = sqlx::query_scalar("SELECT current_setting('lock_timeout')")
            .fetch_one(&mut *tx)
            .await
            .unwrap();
        tx.commit().await.unwrap();
        lock
    });
    assert_eq!(lock, "30s");
    assert_eq!(server.count("SELECT version FROM broker_identity"), 3);
}

/// What ended the requests of an earlier version is read from what it stored of them.
#[test]
fn applying_0010_says_what_ended_the_earlier_requests() {
    let server = Server::new(&[
        UNDO_APPROVERS,
        UNDO_UNSENT,
        UNDO_SETS,
        UNDO_ONE_PATH,
        PROXY_RULES,
    ]);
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
    server.change(SETS);
    server.change(UNSENT);
    server.change(APPROVERS);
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

/// 0013 changes the policy catalog, which every deployment of a database shares, so this has
/// a database of its own.
#[tokio::test(flavor = "multi_thread")]
async fn without_0013_a_catalog_of_0_38_0_is_named_until_it_is_applied() {
    const KINDS: &str = include_str!("../../postgres/0013_federation_kinds.sql");
    let database = OwnDatabase::new().await;
    let made = database.run(&[], &["init-database"]);
    assert!(made.status.success(), "{made:?}");
    let setting = String::from_utf8(made.stdout).unwrap();
    let settings = [
        setting.trim_end().split_once('=').unwrap(),
        ("WARDEN_PUBLIC_URL", "https://warden.example.ts.net"),
    ];
    let run = |args: &[&str]| {
        let output = database.run(&settings, args);
        let said = String::from_utf8([output.stdout, output.stderr].concat()).unwrap();
        (output.status.success(), said)
    };
    // Without a catalog, as with the local backend, nothing is missing.
    let (done, said) = run(&["agent", "add", "first"]);
    assert!(done, "{said}");

    database
        .change(include_str!("../../postgres/0002_catalog.sql"))
        .await;
    for args in [&["agent", "add", "second"][..], &["enroll"]] {
        let (done, said) = run(args);
        assert!(!done, "{said}");
        assert!(said.contains("0013_federation_kinds.sql"), "{said}");
        assert!(said.contains("Upgrading from 0.38.0"), "{said}");
    }
    let (done, said) = run(&["agent", "list"]);
    assert!(done && said.contains("first"), "{said}");
    assert!(!said.contains("second"), "{said}");

    // Again changes nothing.
    database.change(KINDS).await;
    database.change(KINDS).await;
    let (done, said) = run(&["agent", "add", "second"]);
    assert!(done, "{said}");
    let insert = async |kind: &str| {
        sqlx::query("INSERT INTO warden_catalog.entries VALUES (md5($1), 'vault', $1, $1, '{}')")
            .bind(kind)
            .execute(&database.pool)
            .await
    };
    for kind in ["warden:ssh-target", "warden:issuer", "warden:tailscale"] {
        insert(kind).await.unwrap();
    }
    let refused = insert("warden:other").await.unwrap_err().to_string();
    assert!(refused.contains("entries_kind_check"), "{refused}");
}
