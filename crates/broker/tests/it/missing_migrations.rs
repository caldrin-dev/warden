//! What the commands do on a database on which a migration from 0008 on was not applied, the
//! real binary. That the server does not start is in `database_unavailable.rs`.

use std::io::Write as _;
use std::path::PathBuf;
use std::process::{Command, Output, Stdio};
use std::sync::Arc;

use sqlx::PgPool;
use tempfile::TempDir;
use warden_broker::audit::AuditLog;
use warden_broker::lease::BrokerLease;
use warden_broker::requests::{self, Clock, StoredEntries, SystemClock};
use warden_broker::testkit::{
    audit_text, break_audit_log, create_migrated_database, with_database,
};
use warden_broker::{agents, delegate};

use crate::audit_cutover::UNDO_CUTOVER;
use crate::common::own_database::at_once;

/// Undo 0028 and later changes except the version.
macro_rules! undo_agent_credentials {
    () => {
        "DROP TABLE request_limits; ALTER TABLE proxy_launches DROP CONSTRAINT proxy_launches_kind, \
             DROP COLUMN key_fingerprint, \
             ADD CONSTRAINT proxy_launches_kind CHECK (CASE WHEN launcher_app IS NULL \
                 THEN num_nulls(agent, repository, target, goal, origin, revision) = 0 \
                     AND num_nonnulls(provider, project_label, session_label, credential_hash, \
                                      is_open) = 0 \
                 ELSE num_nonnulls(agent, repository, target, goal, origin, revision) = 0 \
                     AND num_nulls(provider, project_label, session_label, credential_hash, \
                                   is_open) = 0 END); "
    };
}

mod added_tables;
mod agent_credentials;
mod app_launches;
mod approvals_by_device;
mod approver_devices;
mod catalog;
mod dedupe_key_index;
mod launch_asks;
mod launch_call_uses;
mod launch_calls;
mod launcher_enrolment;
mod launcher_rules;
mod left_calls;
mod one_approval_path;
mod request_limits;
mod request_sets;

const CUTOVER: &str = include_str!("../../postgres/0009_audit_cutover.sql");
const ONE_PATH: &str = include_str!("../../postgres/0010_one_approval_path.sql");
const SETS: &str = include_str!("../../postgres/0011_request_sets.sql");
const UNSENT: &str = include_str!("../../postgres/0012_operation_not_sent.sql");
const APPROVERS: &str = include_str!("../../postgres/0014_approvers.sql");
const CHILDREN: &str = include_str!("../../postgres/0015_tailscale_children.sql");
const DEVICES: &str = include_str!("../../postgres/0016_approver_devices.sql");
const BY_DEVICE: &str = include_str!("../../postgres/0017_approvals_by_device.sql");
const ENROLMENT: &str = include_str!("../../postgres/0018_launcher_enrolment.sql");
const APP_LAUNCHES: &str = include_str!("../../postgres/0019_app_launches.sql");
const LAUNCH_CALLS: &str = include_str!("../../postgres/0020_launch_calls.sql");
const LAUNCH_CALL_USES: &str = include_str!("../../postgres/0021_launch_call_uses.sql");
const LAUNCHER_RULES: &str = include_str!("../../postgres/0022_launcher_rules.sql");
const CLOUDFLARE_TOKENS: &str = include_str!("../../postgres/0023_cloudflare_tokens.sql");
const LEFT_CALLS: &str = include_str!("../../postgres/0025_left_calls.sql");
const LAUNCH_ASKS: &str = include_str!("../../postgres/0026_launch_asks.sql");
const KEY_INDEX: &str = include_str!("../../postgres/0027_dedupe_key_index.sql");
const AGENT_CREDENTIALS: &str = include_str!("../../postgres/0028_agent_launch_credentials.sql");
const REQUEST_LIMITS: &str = include_str!("../../postgres/0029_request_limits.sql");
/// What 0025 changed but for the version, and what came after. Its index goes with its table, and so
/// does that of 0026. That of 0027 goes by itself.
macro_rules! undo_left_calls {
    () => {
        concat!(
            undo_agent_credentials!(),
            "DROP INDEX requests_dedupe_key; DROP TABLE launch_asks; DROP TABLE launch_passes; \
             ALTER TABLE requests DROP COLUMN left_at, DROP COLUMN pass_kind; "
        )
    };
}
use undo_left_calls;
/// What 0022 changed but for the version, and what came after. Its other constraints and its index
/// go with their columns.
macro_rules! undo_launcher_rules {
    () => {
        concat!(
            undo_left_calls!(),
            "DROP TABLE cloudflare_tokens; DROP VIEW current_automatic_rules; \
             ALTER TABLE automatic_rules DROP COLUMN agent_ref, DROP COLUMN launcher_app, \
                 ADD CONSTRAINT automatic_rules_agent_fkey FOREIGN KEY (agent) \
                     REFERENCES agents(name); \
             CREATE VIEW current_automatic_rules AS \
                 SELECT r.id, r.agent, r.repository, r.extras, r.revision, r.state, r.generation, \
                     r.file_limit, v.scope FROM automatic_rules r \
                 LEFT JOIN automatic_rule_versions v \
                     ON v.rule_id = r.id AND v.revision = r.revision; "
        )
    };
}
use undo_launcher_rules;
/// What 0021 changed but for the version, and what came after. Its constraint and its index go with their
/// columns.
macro_rules! undo_launch_call_uses {
    () => {
        concat!(
            undo_launcher_rules!(),
        "ALTER TABLE requests DROP CONSTRAINT requests_ended_by_check, \
             ADD CONSTRAINT requests_ended_by_check CHECK (CASE status \
                 WHEN 'denied' THEN ended_by IS NOT NULL AND ended_by = 'owner' \
                 WHEN 'cancelled' THEN ended_by IS NOT NULL AND ended_by IN \
                     ('agent','launch closed','launch not renewed','broker restarted', \
                      'caller timeout') \
                 WHEN 'expired' THEN ended_by IS NOT NULL \
                     AND ended_by IN ('no answer','no repositories named') \
                 WHEN 'revoked' THEN ended_by IS NULL OR ended_by = 'agent revoked' \
                 WHEN 'error' THEN ended_by IS NULL OR ended_by = 'not notified' \
                 ELSE ended_by IS NULL END); \
         ALTER TABLE proxy_operations DROP COLUMN budget, DROP COLUMN used_at, \
             DROP COLUMN exit_status, DROP CONSTRAINT proxy_operations_ended, \
             DROP CONSTRAINT proxy_operations_ended_by_check, \
             ADD CONSTRAINT proxy_operations_ended_by_check CHECK (ended_by IN ('owner','agent', \
                 'launch closed','launch not renewed','agent revoked','broker restarted', \
                 'caller timeout','automatic approval rule stopped','agent key changed', \
                 'login refused')), \
             ADD CONSTRAINT proxy_operations_ended CHECK ( \
                 stopped = (ended_by IS NOT NULL) AND (stopped OR phase <> 'revoked') \
                 AND (ended_by IS DISTINCT FROM 'login refused' OR phase = 'revoked') \
                 AND (login_status IS NULL OR ended_by IS NOT DISTINCT FROM 'login refused')); "
        )
    };
}
use undo_launch_call_uses;
/// What 0020 changed but for the version, and 0021. Its constraints and its indexes go with their
/// columns.
macro_rules! undo_launch_calls {
    () => {
        concat!(
            undo_launch_call_uses!(),
            "ALTER TABLE requests DROP COLUMN agent_ref, DROP COLUMN launcher_app, \
                 DROP COLUMN call_nonce, DROP COLUMN call_description, \
                 ADD CONSTRAINT requests_agent_fkey FOREIGN KEY (agent) REFERENCES agents(name); \
             CREATE OR REPLACE VIEW request_repository_names AS \
                 SELECT id AS request_id, \
                     jsonb_array_elements_text(body::jsonb #> '{access,repositories}') \
                         AS repository \
                 FROM requests WHERE body::jsonb #>> '{access,kind}' = 'github_token' \
                 UNION ALL \
                 SELECT id, body::jsonb #>> '{access,repository}' FROM requests \
                 WHERE body::jsonb #>> '{access,kind}' IN ('release', 'operation', 'permission'); "
        )
    };
}
use undo_launch_calls;
/// What 0019 changed but for the version, and what came after. Its other constraints and its
/// indexes go with their columns.
macro_rules! undo_app_launches {
    () => {
        concat!(
            undo_launch_calls!(),
            "ALTER TABLE proxy_launches DROP CONSTRAINT proxy_launches_of_agent, \
                 DROP COLUMN principal, DROP COLUMN launcher_app, DROP COLUMN provider, \
                 DROP COLUMN project_label, DROP COLUMN session_label, \
                 DROP COLUMN credential_hash, DROP COLUMN is_open, \
                 ALTER COLUMN agent SET NOT NULL, ALTER COLUMN target SET NOT NULL, \
                 ALTER COLUMN goal SET NOT NULL, ALTER COLUMN origin SET NOT NULL, \
                 ALTER COLUMN repository SET NOT NULL, ALTER COLUMN revision SET NOT NULL, \
                 ADD CONSTRAINT proxy_launches_pkey PRIMARY KEY (agent, generation); "
        )
    };
}
use undo_app_launches;
/// What 0018 changed but for the version, and what came after. Its constraints and its index go
/// with their columns.
macro_rules! undo_enrolment {
    () => {
        concat!(
            undo_app_launches!(),
            "ALTER TABLE proxy_launcher_policy DROP COLUMN launcher_app, \
                 DROP COLUMN repository_id, DROP COLUMN permission, \
                 ALTER COLUMN agent SET NOT NULL, ALTER COLUMN fingerprint SET NOT NULL, \
                 ALTER COLUMN target SET NOT NULL, ALTER COLUMN origin SET NOT NULL; "
        )
    };
}
use undo_enrolment;
/// What 0017 changed but for the version, and what came after. Its constraints go with their
/// columns.
macro_rules! undo_by_device {
    () => {
        concat!(
            undo_enrolment!(),
            "ALTER TABLE automatic_rule_versions DROP COLUMN approver_device_id, \
                 ALTER COLUMN passkey_id SET NOT NULL; \
             ALTER TABLE proxy_operations DROP COLUMN approver_device_id, \
                 ALTER COLUMN passkey_id SET NOT NULL; \
             ALTER TABLE requests DROP COLUMN approver_device_id, DROP COLUMN denied_app_id; "
        )
    };
}
use undo_by_device;
/// What 0017 to 0022 changed, which came after, goes too.
const UNDO_DEVICES: &str = concat!(
    undo_by_device!(),
    "DROP TABLE approver_devices; \
     ALTER TABLE broker_identity DROP CONSTRAINT broker_identity_version_check; \
     UPDATE broker_identity SET version = 7; \
     ALTER TABLE broker_identity \
         ADD CONSTRAINT broker_identity_version_check CHECK (version = 7)"
);
/// From state version 7, only 0015 remains to undo to get to 6.
macro_rules! undo_children {
    () => {
        "DROP TABLE tailscale_children; \
         ALTER TABLE broker_identity DROP CONSTRAINT broker_identity_version_check; \
         UPDATE broker_identity SET version = 6; \
         ALTER TABLE broker_identity \
             ADD CONSTRAINT broker_identity_version_check CHECK (version = 6)"
    };
}
use undo_children;
const UNDO_CHILDREN: &str = concat!(
    undo_by_device!(),
    "DROP TABLE approver_devices; ",
    undo_children!()
);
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
const GIVING: [&[&str]; 7] = [
    &["agent", "add", "other"],
    &["agent", "add-device", "device"],
    &["agent", "set-key", "bot", PUBLIC_KEY],
    &["delegate", "add", "other"],
    &["delegate", "configure", "controller"],
    &["launcher", "configure", "desk-app"],
    &["enroll"],
];

/// A removal of a passkey is committed with its entry, so it needs the log, but not the
/// table as 0009 leaves it.
const REMOVE_PASSKEY: &[&str] = &["passkey", "remove", "passkey-1"];

/// Only for isolated upgrade fixtures. No broker can outlive a lost lease here.
/// Keep the lookup of `broker_identity` and every lock and version check.
pub(crate) fn without_broker_wait(sql: &'static str) -> String {
    with_broker_wait_of(sql, "0")
}

/// A migration that waits `seconds` for a broker to end, in place of the 5 that it has.
fn with_broker_wait_of(sql: &'static str, seconds: &str) -> String {
    const WAIT: &str = "PERFORM pg_sleep(5) FROM broker_identity;";
    assert_eq!(sql.matches(WAIT).count(), 1, "expected one broker wait");
    let wait = format!("PERFORM pg_sleep({seconds}) FROM broker_identity;");
    sql.replace(WAIT, &wait)
}

async fn apply(pool: &PgPool, migration: &'static str) {
    sqlx::raw_sql(sqlx::AssertSqlSafe(without_broker_wait(migration)))
        .execute(pool)
        .await
        .unwrap();
}

/// Bring an older database up to date, starting with its first missing migration.
async fn upgrade_from(pool: &PgPool, first: &'static str) {
    let migrations = [
        CUTOVER,
        ONE_PATH,
        SETS,
        UNSENT,
        APPROVERS,
        CHILDREN,
        DEVICES,
        BY_DEVICE,
        ENROLMENT,
        APP_LAUNCHES,
        LAUNCH_CALLS,
        LAUNCH_CALL_USES,
        LAUNCHER_RULES,
        CLOUDFLARE_TOKENS,
        LEFT_CALLS,
        LAUNCH_ASKS,
        KEY_INDEX,
        AGENT_CREDENTIALS,
        REQUEST_LIMITS,
    ];
    let start = migrations.iter().position(|&sql| sql == first).unwrap();
    for &sql in &migrations[start..] {
        if sql == CUTOVER {
            // The one of these that waits for no broker.
            sqlx::raw_sql(sql).execute(pool).await.unwrap();
        } else {
            apply(pool, sql).await;
        }
    }
}

struct Server {
    dir: TempDir,
}

impl Server {
    /// With an agent, a delegate and a passkey, and then the changes `sql` to its database.
    fn new(sql: &[&'static str]) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let server = Self { dir };
        create_migrated_database(&server.db());
        server.on(async |pool| {
            let audit = AuditLog::open(pool).await.unwrap();
            let (bot, controller) = ("bot".parse().unwrap(), "controller".parse().unwrap());
            agents::add_audited(pool, &audit, &bot).await.unwrap();
            delegate::add_audited(pool, &audit, &controller, DIGEST, SystemClock.now())
                .await
                .unwrap();
        });
        let passkey = "INSERT INTO passkeys (id, label, credential, created_at) \
             VALUES ('passkey-1', 'phone', '{}', 1)";
        server.changes(std::iter::once(passkey).chain(sql.iter().copied()));
        server
    }

    /// Record the schema made by all the real migrations before undoing any of
    /// them. Each test still compares against a newly initialized database.
    fn downgraded(undo: &[&'static str]) -> (Vec<String>, Self) {
        let server = Self::new(&[]);
        let new = server.schema();
        server.changes(undo.iter().copied());
        (new, server)
    }

    /// Refusals leave the database intact. Apply the missing `migration` and what came after it,
    /// then step back through versions 7 and 6, still trying it in a session of its own.
    fn refuses_wrong_versions(&self, migration: &'static str, reason: &str) {
        self.upgrade(migration);
        self.refuses(migration, "already applied");
        for (undo, left) in [(UNDO_DEVICES, 7), (undo_children!(), 6)] {
            self.change(undo);
            self.refuses(migration, reason);
            assert_eq!(self.count("SELECT version FROM broker_identity"), left);
        }
    }

    fn db(&self) -> PathBuf {
        self.dir.path().join("warden.db")
    }

    /// Do `work` on the database, also during another work on it.
    fn on<T: Send>(&self, work: impl AsyncFnOnce(&PgPool) -> T + Send) -> T {
        with_database(&self.db(), work)
    }

    fn change(&self, sql: &'static str) {
        self.changes([sql]);
    }

    /// Apply the migration `first` and all that came after it.
    fn upgrade(&self, first: &'static str) {
        self.on(async |pool| upgrade_from(pool, first).await);
    }

    /// Each is committed by itself.
    fn changes(&self, statements: impl IntoIterator<Item = &'static str> + Send) {
        self.on(async |pool| {
            for sql in statements {
                match sql {
                    // Earlier upgrade tests go on with 0025, which needs 0023.
                    LAUNCHER_RULES => {
                        apply(pool, LAUNCHER_RULES).await;
                        apply(pool, CLOUDFLARE_TOKENS).await;
                    }
                    // From 0025 on, the caller expects a complete database.
                    LEFT_CALLS | LAUNCH_ASKS | KEY_INDEX | AGENT_CREDENTIALS | REQUEST_LIMITS => {
                        upgrade_from(pool, sql).await;
                    }
                    _ if sql.contains("DO $migration$") => apply(pool, sql).await,
                    // Fixture setup, undo statements and pre-lease migrations.
                    _ => {
                        sqlx::raw_sql(sql).execute(pool).await.unwrap();
                    }
                }
            }
        });
    }

    fn run(&self, args: &[&str]) -> Output {
        let mut child = Command::new(env!("CARGO_BIN_EXE_warden-server"))
            .args(args)
            .envs(warden_broker::testkit::postgres_env())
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
        } else if [
            "0012", "0014", "0015", "0016", "0017", "0018", "0019", "0020",
        ]
        .contains(&&file[..4])
        {
            "\"Upgrading from 0.38.0\" in docs/upgrading.md"
        } else if file.starts_with("0021") {
            "\"Upgrading from 0.39.0\" in docs/upgrading.md"
        } else if file.starts_with("0022") {
            "\"Upgrading from 0.41.0\" in docs/upgrading.md"
        } else if ["0025", "0026"].contains(&&file[..4]) {
            "\"Upgrading from 0.44.0\" in docs/upgrading.md"
        } else if ["0027", "0028"].contains(&&file[..4]) {
            "\"Upgrading from 0.45.0\" in docs/upgrading.md"
        } else if file.starts_with("0029") {
            "\"Upgrading from 0.46.0\" in docs/upgrading.md"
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
        let refused = self.on(async |pool| {
            let mut session = pool.acquire().await.unwrap();
            for sql in [before, limit, block] {
                if let Err(refused) = sqlx::query(sql).execute(&mut *session).await {
                    assert_eq!(sql, block, "{refused}");
                    // What `before` set stays with this session.
                    session.close().await.unwrap();
                    return refused;
                }
            }
            panic!("the migration was applied")
        });
        let said = refused.to_string();
        let number = match migration {
            REQUEST_LIMITS => "0029",
            AGENT_CREDENTIALS => "0028",
            KEY_INDEX => "0027",
            LAUNCH_ASKS => "0026",
            LEFT_CALLS => "0025",
            CLOUDFLARE_TOKENS => "0023",
            LAUNCHER_RULES => "0022",
            LAUNCH_CALL_USES => "0021",
            LAUNCH_CALLS => "0020",
            APP_LAUNCHES => "0019",
            ENROLMENT => "0018",
            BY_DEVICE => "0017",
            DEVICES => "0016",
            CHILDREN => "0015",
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

    /// [`Self::names`] for each of `commands`, all at the same time: none changes anything.
    fn all_name(&self, commands: &[&[&str]], file: &str) {
        at_once(commands.iter().map(|args| move || self.names(args, file)));
    }

    /// Each of `commands` succeeds, all at the same time.
    fn all_succeed(&self, commands: &[&[&str]]) {
        at_once(commands.iter().map(|args| move || self.succeeds(args)));
    }

    fn succeeds(&self, args: &[&str]) -> String {
        let output = self.run(args);
        assert!(output.status.success(), "{args:?}: {output:?}");
        String::from_utf8(output.stdout).unwrap()
    }

    fn count(&self, sql: &'static str) -> i64 {
        self.on(async |pool| sqlx::query_scalar(sql).fetch_one(pool).await.unwrap())
    }

    fn waiting(&self) -> i64 {
        self.count("SELECT count(*) FROM unwritten_audit")
    }

    /// How many entries of `kind` the log has.
    fn logged(&self, kind: &str) -> usize {
        let log = self.on(async |pool| audit_text(pool).await);
        log.matches(&format!("\"type\":\"{kind}\"")).count()
    }

    /// As a sweep of a running server does.
    fn move_waiting(&self) {
        self.on(async |pool| {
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
    // One after another in the same database, which each leaves complete.
    let server = Server::new(&[]);
    for (round, (missing, undo, apply)) in MISSING.into_iter().enumerate() {
        server.on(async |pool| activate_again(pool, round).await);
        server.changes(undo.iter().copied());
        for (waiting, (args, ended, _)) in (1..).zip(ending) {
            let case = format!("{args:?} without {missing}");
            assert_eq!(server.count(ended), 0, "{case}");
            let output = server.run(args);
            let said = String::from_utf8(output.stderr).unwrap();
            // As for a log that is refused.
            assert_eq!(output.status.code(), Some(1), "{case}: {said}");
            assert!(
                said.contains("is revoked, but this is NOT in the audit log"),
                "{case}: {said}"
            );
            assert_eq!(server.count(ended), 1, "{case}");
            assert_eq!(server.waiting(), waiting, "{case}");
        }

        server.changes(apply.iter().copied());
        for (_, _, kind) in ending {
            assert_eq!(server.logged(kind), round, "{kind} without {missing}");
        }
        server.move_waiting();
        server.move_waiting();
        for (_, _, kind) in ending {
            assert_eq!(server.logged(kind), round + 1, "{kind} without {missing}");
        }
        assert_eq!(server.waiting(), 0, "without {missing}");
    }
}

/// Undo how the commands ended access in an earlier round.
async fn activate_again(pool: &PgPool, round: usize) {
    for again in [
        "UPDATE agents SET revoked_at = NULL WHERE name = 'bot'",
        "UPDATE delegates SET revoked = NULL WHERE name = 'controller'",
    ] {
        let changed = sqlx::query(again).execute(pool).await.unwrap();
        assert_eq!(changed.rows_affected(), 1, "round {round}");
    }
}

#[test]
fn whatever_migration_is_missing_access_can_be_listed() {
    let listing: [(&[&str], &str); 3] = [
        (&["agent", "list"], "bot\t"),
        (&["delegate", "list"], "controller\t"),
        (&["passkey", "list"], "passkey-1\t"),
    ];
    // One after another in the same database, which each leaves complete.
    let server = Server::new(&[]);
    for (missing, undo, apply) in MISSING {
        server.changes(undo.iter().copied());
        at_once(listing.map(|(args, shown)| {
            let server = &server;
            move || {
                let listed = server.succeeds(args);
                assert!(
                    listed.contains(shown),
                    "{args:?} without {missing}: {listed}"
                );
            }
        }));
        assert_eq!(server.waiting(), 0, "without {missing}");
        server.changes(apply.iter().copied());
    }
}

#[test]
fn without_0009_a_change_that_gives_access_names_it_and_works_once_it_is_applied() {
    let server = Server::new(&[
        UNDO_CHILDREN,
        UNDO_APPROVERS,
        UNDO_UNSENT,
        UNDO_SETS,
        UNDO_ONE_PATH,
        PROXY_RULES,
        UNDO_CUTOVER,
    ]);
    server.all_name(&GIVING, "0009_audit_cutover.sql");
    server.upgrade(CUTOVER);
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
    server.all_succeed(&[&["audit", "verify"], &["audit", "export"]]);
    server.on(async |pool| break_audit_log(pool).await);
    server.succeeds(&["audit", "accept", "--last-entry", "3"]);
    server.change(CUTOVER);

    server.changes([
        UNDO_CUTOVER,
        "DELETE FROM audit_entries; DELETE FROM audit_head",
    ]);
    let file = server.dir.path().join("audit.jsonl");
    std::fs::write(&file, OLD_LOG).unwrap();
    server.succeeds(&["audit", "import", file.to_str().unwrap()]);
    server.change(CUTOVER);
}

/// Session settings under which a migration does not find the state schema first. The tables are
/// found on both of the first paths, and the views would go to the wrong schema.
const NOT_FIRST: [&str; 3] = [
    "SELECT set_config('search_path', 'public,' || current_schema(), false)",
    "SELECT set_config('search_path', 'missing_schema,public,' || current_schema(), false)",
    "SELECT set_config('search_path', 'missing_schema', false)",
];

impl Server {
    /// Every column, constraint, index, view and function of its database.
    fn schema(&self) -> Vec<String> {
        self.on(async |pool| {
            // Each test database is a schema of its own, whose name an index and a view may hold.
            sqlx::query_scalar::<_, String>(
                "SELECT replace(line, current_schema() || '.', '') FROM (
                     SELECT concat_ws(' ', c.relname, a.attname,
                                      format_type(a.atttypid, a.atttypmod),
                                      CASE WHEN a.attnotnull THEN 'NO' ELSE 'YES' END,
                                      pg_get_expr(d.adbin, d.adrelid)) AS line
                     FROM pg_class c JOIN pg_attribute a ON a.attrelid = c.oid
                         LEFT JOIN pg_attrdef d ON d.adrelid = c.oid AND d.adnum = a.attnum
                     WHERE c.relnamespace = current_schema()::regnamespace
                         AND c.relkind IN ('r', 'v') AND a.attnum > 0 AND NOT a.attisdropped
                     UNION ALL
                     SELECT conname || ' ' || pg_get_constraintdef(oid) FROM pg_constraint
                     WHERE connamespace = current_schema()::regnamespace
                     UNION ALL
                     SELECT pg_get_indexdef(i.indexrelid)
                     FROM pg_index i JOIN pg_class c ON c.oid = i.indexrelid
                     WHERE c.relnamespace = current_schema()::regnamespace
                     UNION ALL
                     SELECT relname || ' ' || pg_get_viewdef(oid) FROM pg_class
                     WHERE relnamespace = current_schema()::regnamespace AND relkind = 'v'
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

#[test]
fn without_0008_every_command_that_needs_the_log_names_it() {
    let server = Server::new(&["DROP TABLE audit_entries"]);
    let on_the_log: [&[&str]; 4] = [
        &["audit", "verify"],
        &["audit", "export"],
        &["audit", "accept"],
        &["audit", "import", "missing.jsonl"],
    ];
    server.all_name(&GIVING, "0008_audit_entries.sql");
    server.all_name(&[REMOVE_PASSKEY], "0008_audit_entries.sql");
    server.all_name(&on_the_log, "0008_audit_entries.sql");
    assert_eq!(server.count("SELECT count(*) FROM passkeys"), 1);
}
