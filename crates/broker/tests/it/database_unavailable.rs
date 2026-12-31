//! A server that cannot open its database stays up, tells the owner after some minutes
//! and starts once it can, but never where a new start would refuse to, nor on a new
//! database.

use std::cell::Cell;
use std::io::{BufRead as _, BufReader};
use std::process::{Command, Stdio};
use std::time::Duration;

use sqlx::PgPool;
use sqlx::postgres::PgConnectOptions;
use warden_broker::config::Config;
use warden_broker::requests::Teller;
use warden_broker::server_cli::{Wait, open_database_or_tell};
use warden_broker::store::{self, Deployment};
use warden_broker::testkit::{CapturingNotifier, ManualClock, hold_all};

use crate::common::own_database::OwnDatabase;

const HOUR: u64 = 3_600;
const DAY: u64 = 24 * HOUR;
/// How long the database cannot be opened before the owner is told.
const PATIENCE: u64 = 300;
/// How long the server waits between two tries.
const TRY_AGAIN: u64 = 15;

const SETTINGS: [(&str, &str); 8] = [
    ("WARDEN_PUBLIC_URL", "https://warden.example.ts.net"),
    ("WARDEN_OWNER_LOGIN", "owner@example.com"),
    ("WARDEN_OP_CONNECT_URL", "http://127.0.0.1:9"),
    ("WARDEN_OP_CONNECT_TOKEN", "unused"),
    ("WARDEN_NOTIFY", "ntfy"),
    ("WARDEN_NOTIFY_NTFY_URL", "https://ntfy.invalid/warden"),
    ("WARDEN_API_LISTEN", "127.0.0.1:0"),
    ("WARDEN_APPROVAL_LISTEN", "127.0.0.1:0"),
];

/// The start of a server, with waits that take no time.
struct Start {
    deployment: Deployment,
    /// Connections to the same server that no deployment's checks bind.
    admin: PgPool,
    owner: CapturingNotifier,
    /// Seconds that each try after the first takes.
    try_takes: Cell<u64>,
}

impl Start {
    /// With a database that has an agent.
    async fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("warden.db");
        let pool = store::open(&path).await.unwrap();
        sqlx::query("INSERT INTO agents (name, key_hash, created_at) VALUES ('bot', 'h', 1)")
            .execute(&pool)
            .await
            .unwrap();
        pool.close().await;
        Self {
            deployment: store::fixture::deployment(&path),
            admin: PgPool::connect_with(PgConnectOptions::new()).await.unwrap(),
            owner: CapturingNotifier::new(),
            try_takes: Cell::new(0),
        }
    }

    /// Run `sql`, in which `$SCHEMA` is the deployment's.
    async fn change(&self, sql: &str) {
        let sql = sql.replace("$SCHEMA", self.deployment.schema());
        sqlx::raw_sql(sqlx::AssertSqlSafe(sql))
            .execute(&self.admin)
            .await
            .unwrap();
    }

    /// Take the database away, as one that is not restored yet.
    async fn take_away(&self) {
        self.change("ALTER SCHEMA $SCHEMA RENAME TO away_$SCHEMA")
            .await;
    }

    async fn restore(&self) {
        self.change("ALTER SCHEMA away_$SCHEMA RENAME TO $SCHEMA")
            .await;
    }

    /// How many tables and other relations the deployment's schema has, if there is one.
    async fn relations(&self) -> Option<i64> {
        sqlx::query_scalar(
            "SELECT (SELECT COUNT(*) FROM pg_class WHERE relnamespace = n.oid) \
             FROM pg_namespace n WHERE nspname = $1",
        )
        .bind(self.deployment.schema())
        .fetch_optional(&self.admin)
        .await
        .unwrap()
    }

    fn settings(&self) -> Vec<(&'static str, String)> {
        let mut settings = vec![("WARDEN_DEPLOYMENT", self.deployment.to_string())];

        settings.extend(SETTINGS.map(|(name, value)| (name, value.to_owned())));
        settings
    }

    /// Start, calling `meanwhile` at each wait with the seconds since the start. Returns
    /// the error, if the server gave up.
    async fn run(&self, meanwhile: impl AsyncFn(u64)) -> Result<PgPool, String> {
        let settings = self.settings();
        let config = Config::from_lookup(|variable| {
            let (_, value) = settings.iter().find(|(name, _)| *name == variable)?;
            Some(value.clone())
        })
        .unwrap();
        let teller = Teller {
            notifier: &self.owner,
            public_url: &config.public_url,
            clock: &ManualClock::new(1_800_000_000),
        };
        let now = Cell::new(0);
        let pause = async |wait: Wait| {
            meanwhile(now.get()).await;
            now.set(now.get() + wait.duration().as_secs() + self.try_takes.get());
        };
        let elapsed = || Duration::from_secs(now.get());
        open_database_or_tell(&config, teller, pause, elapsed)
            .await
            .map_err(|e| format!("{e:#}"))
    }

    /// Start, which must not wait.
    async fn run_at_once(&self) -> Result<PgPool, String> {
        self.run(async |now| panic!("waited at {now}")).await
    }

    fn told(&self) -> usize {
        self.owner.rung().len()
    }
}

/// The database is the one that was away, not a new one.
async fn assert_restored(pool: &PgPool) {
    let agents: Vec<String> = sqlx::query_scalar("SELECT name FROM agents")
        .fetch_all(pool)
        .await
        .unwrap();
    assert_eq!(agents, ["bot"]);
}

#[tokio::test]
async fn the_owner_is_told_after_some_minutes_and_then_daily_until_it_opens() {
    let start = Start::new().await;
    start.take_away().await;
    let opened = start
        .run(async |now| {
            let due = [PATIENCE, PATIENCE + DAY];
            let expected = due.iter().filter(|due| now >= **due).count();
            assert_eq!(start.told(), expected, "{now}");
            if now == PATIENCE {
                // One try an hour from here on, not thousands.
                start.try_takes.set(HOUR - TRY_AGAIN);
            } else if now == PATIENCE + DAY {
                start.restore().await;
            }
        })
        .await;
    assert_restored(&opened.unwrap()).await;
    let bell = &start.owner.rung()[0];
    assert_eq!(bell.title, "warden: not started, database unavailable");
    assert!(bell.message.contains("disk may be full"), "{bell:?}");
    assert!(bell.message.contains("WARDEN_DEPLOYMENT"), "{bell:?}");
    assert_eq!(bell.url.path(), "/grants");
}

/// A database that does not answer takes seconds to say so.
#[tokio::test]
async fn the_time_the_tries_take_counts() {
    let start = Start::new().await;
    start.try_takes.set(TRY_AGAIN);
    start.take_away().await;
    let opened = start
        .run(async |now| {
            assert_eq!(start.told(), usize::from(now >= PATIENCE), "{now}");
            if now >= PATIENCE {
                start.restore().await;
            }
        })
        .await;
    assert_restored(&opened.unwrap()).await;
}

#[tokio::test]
async fn a_short_trouble_is_not_told() {
    let start = Start::new().await;
    start.take_away().await;
    let opened = start
        .run(async |now| {
            if now == PATIENCE - TRY_AGAIN {
                start.restore().await;
            }
        })
        .await;
    assert_restored(&opened.unwrap()).await;
    assert_eq!(start.told(), 0);
}

#[tokio::test]
async fn a_notice_no_channel_took_is_tried_again_after_an_hour() {
    let start = Start::new().await;
    start.take_away().await;
    start.owner.set_outage(true);
    let opened = start
        .run(async |now| {
            assert_eq!(start.told(), usize::from(now >= PATIENCE + HOUR), "{now}");
            if now == PATIENCE {
                start.try_takes.set(PATIENCE - TRY_AGAIN);
                start.owner.set_outage(false);
            } else if now == PATIENCE + HOUR {
                start.restore().await;
            }
        })
        .await;
    assert_restored(&opened.unwrap()).await;
}

/// Neither where the schema is missing nor where it is empty, as at the beginning of a
/// restore.
#[tokio::test]
async fn no_database_is_created_where_one_is_missing() {
    let start = Start::new().await;
    start.take_away().await;
    let opened = start
        .run(async |now| match now {
            0 => assert_eq!(start.relations().await, None),
            15 => {
                assert_eq!(start.relations().await, None);
                start.change("CREATE SCHEMA $SCHEMA").await;
            }
            30 => {
                assert_eq!(start.relations().await, Some(0));
                start.change("DROP SCHEMA $SCHEMA").await;
                start.restore().await;
            }
            _ => panic!("the server did not open the database"),
        })
        .await;
    assert_restored(&opened.unwrap()).await;
}

/// Waiting does not help there, and whoever changed the version is looking.
#[tokio::test]
async fn the_database_of_a_later_version_stops_the_server_at_once() {
    let start = Start::new().await;
    start
        .change(
            "ALTER TABLE $SCHEMA.broker_identity DROP CONSTRAINT broker_identity_version_check; \
             UPDATE $SCHEMA.broker_identity SET version=9999",
        )
        .await;
    let error = start.run_at_once().await.unwrap_err();
    assert!(error.contains("a later version of warden"), "{error}");
    assert_eq!(start.told(), 0);
}

#[tokio::test]
async fn an_incomplete_import_cannot_start() {
    let start = Start::new().await;
    start.change("DELETE FROM $SCHEMA.broker_identity").await;
    let error = start.run_at_once().await.unwrap_err();
    assert!(error.contains("its import did not finish"), "{error}");
}

/// A pool replaces its connections for as long as a server runs, and each is checked.
#[tokio::test]
async fn a_connection_made_after_the_start_finds_no_table_of_another_deployment() {
    let start = Start::new().await;
    let pool = start.run_at_once().await.unwrap();
    assert_restored(&pool).await;
    let mut old = hold_all(&pool).await;
    start
        .change("UPDATE $SCHEMA.broker_identity SET deployment=repeat('0',32)")
        .await;
    let mut new = pool.acquire().await.unwrap();
    let count = "SELECT COUNT(*) FROM agents";
    let known: i64 = sqlx::query_scalar(count)
        .fetch_one(&mut *old[0])
        .await
        .unwrap();
    assert_eq!(known, 1);
    let refused = sqlx::query_scalar::<_, i64>(count).fetch_one(&mut *new);
    let error = refused.await.unwrap_err().to_string();
    assert!(error.contains("does not exist"), "{error}");
}

#[tokio::test]
async fn missing_request_limits_stop_startup_without_recreating_the_row() {
    let start = Start::new().await;
    start.change("DELETE FROM $SCHEMA.request_limits").await;
    let error = start.run_at_once().await.unwrap_err();
    assert!(error.contains("request_limits"), "{error}");
    start
        .change("INSERT INTO $SCHEMA.request_limits DEFAULT VALUES")
        .await;
    assert_restored(&start.run_at_once().await.unwrap()).await;
}

/// What leaves a database as if a migration was not applied, its file and what the server says of
/// how to apply it.
const LACKING: [(&str, &str, &str); 20] = [
    (
        "ALTER TABLE $SCHEMA.unwritten_audit DROP COLUMN counted",
        "0009_audit_cutover.sql",
        "docs/postgres.md",
    ),
    (
        "DROP TABLE $SCHEMA.audit_entries",
        "0008_audit_entries.sql",
        "docs/postgres.md",
    ),
    // All of 0010 but its end, as when it was cut off.
    (
        "ALTER TABLE $SCHEMA.broker_identity DROP CONSTRAINT broker_identity_version_check; \
             UPDATE $SCHEMA.broker_identity SET version=2",
        "0010_one_approval_path.sql",
        "docs/upgrading.md",
    ),
    (
        "ALTER TABLE $SCHEMA.broker_identity DROP CONSTRAINT broker_identity_version_check; \
             UPDATE $SCHEMA.broker_identity SET version=3",
        "0011_request_sets.sql",
        "\"Upgrading from 0.37.0\" in docs/upgrading.md",
    ),
    (
        "ALTER TABLE $SCHEMA.broker_identity DROP CONSTRAINT broker_identity_version_check; \
             UPDATE $SCHEMA.broker_identity SET version=4",
        "0012_operation_not_sent.sql",
        "\"Upgrading from 0.38.0\" in docs/upgrading.md",
    ),
    (
        "ALTER TABLE $SCHEMA.broker_identity DROP CONSTRAINT broker_identity_version_check; \
             UPDATE $SCHEMA.broker_identity SET version=5",
        "0014_approvers.sql",
        "\"Upgrading from 0.38.0\" in docs/upgrading.md",
    ),
    (
        "ALTER TABLE $SCHEMA.broker_identity DROP CONSTRAINT broker_identity_version_check; \
             UPDATE $SCHEMA.broker_identity SET version=6",
        "0015_tailscale_children.sql",
        "\"Upgrading from 0.38.0\" in docs/upgrading.md",
    ),
    (
        "ALTER TABLE $SCHEMA.broker_identity DROP CONSTRAINT broker_identity_version_check; \
             UPDATE $SCHEMA.broker_identity SET version=7",
        "0016_approver_devices.sql",
        "\"Upgrading from 0.38.0\" in docs/upgrading.md",
    ),
    (
        "ALTER TABLE $SCHEMA.broker_identity DROP CONSTRAINT broker_identity_version_check; \
             UPDATE $SCHEMA.broker_identity SET version=8",
        "0017_approvals_by_device.sql",
        "\"Upgrading from 0.38.0\" in docs/upgrading.md",
    ),
    (
        "ALTER TABLE $SCHEMA.broker_identity DROP CONSTRAINT broker_identity_version_check; \
             UPDATE $SCHEMA.broker_identity SET version=9",
        "0018_launcher_enrolment.sql",
        "\"Upgrading from 0.38.0\" in docs/upgrading.md",
    ),
    (
        "ALTER TABLE $SCHEMA.broker_identity DROP CONSTRAINT broker_identity_version_check; \
             UPDATE $SCHEMA.broker_identity SET version=10",
        "0019_app_launches.sql",
        "\"Upgrading from 0.38.0\" in docs/upgrading.md",
    ),
    (
        "ALTER TABLE $SCHEMA.broker_identity DROP CONSTRAINT broker_identity_version_check; \
             UPDATE $SCHEMA.broker_identity SET version=11",
        "0020_launch_calls.sql",
        "\"Upgrading from 0.38.0\" in docs/upgrading.md",
    ),
    (
        "ALTER TABLE $SCHEMA.broker_identity DROP CONSTRAINT broker_identity_version_check; \
             UPDATE $SCHEMA.broker_identity SET version=12",
        "0021_launch_call_uses.sql",
        "\"Upgrading from 0.39.0\" in docs/upgrading.md",
    ),
    (
        "ALTER TABLE $SCHEMA.broker_identity DROP CONSTRAINT broker_identity_version_check; \
             UPDATE $SCHEMA.broker_identity SET version=13",
        "0022_launcher_rules.sql",
        "\"Upgrading from 0.41.0\" in docs/upgrading.md",
    ),
    (
        "ALTER TABLE $SCHEMA.broker_identity DROP CONSTRAINT broker_identity_version_check; \
             UPDATE $SCHEMA.broker_identity SET version=14",
        "0023_cloudflare_tokens.sql",
        "\"Upgrading from 0.41.0\" in docs/upgrading.md",
    ),
    (
        "ALTER TABLE $SCHEMA.broker_identity DROP CONSTRAINT broker_identity_version_check; \
             UPDATE $SCHEMA.broker_identity SET version=15",
        "0025_left_calls.sql",
        "\"Upgrading from 0.44.0\" in docs/upgrading.md",
    ),
    (
        "ALTER TABLE $SCHEMA.broker_identity DROP CONSTRAINT broker_identity_version_check; \
             UPDATE $SCHEMA.broker_identity SET version=16",
        "0026_launch_asks.sql",
        "\"Upgrading from 0.44.0\" in docs/upgrading.md",
    ),
    (
        "ALTER TABLE $SCHEMA.broker_identity DROP CONSTRAINT broker_identity_version_check; \
             UPDATE $SCHEMA.broker_identity SET version=17",
        "0027_dedupe_key_index.sql",
        "\"Upgrading from 0.45.0\" in docs/upgrading.md",
    ),
    (
        "ALTER TABLE $SCHEMA.broker_identity DROP CONSTRAINT broker_identity_version_check; \
             UPDATE $SCHEMA.broker_identity SET version=18",
        "0028_agent_launch_credentials.sql",
        "\"Upgrading from 0.45.0\" in docs/upgrading.md",
    ),
    (
        "ALTER TABLE $SCHEMA.broker_identity DROP CONSTRAINT broker_identity_version_check; \
             UPDATE $SCHEMA.broker_identity SET version=19",
        "0029_request_limits.sql",
        "\"Upgrading from 0.46.0\" in docs/upgrading.md",
    ),
];

/// Otherwise it would run, and fail to revoke only once the log refuses an entry. Waiting
/// does not help: whoever upgrades is looking.
#[tokio::test]
async fn a_database_that_lacks_a_migration_stops_the_server_at_once_and_names_it() {
    for (undo, file, guide) in LACKING {
        let start = Start::new().await;
        start.change(undo).await;
        let said = start.run_at_once().await.unwrap_err();
        assert!(said.contains(file), "{said}");
        assert!(said.contains(guide), "{said}");
        assert_eq!(start.told(), 0);
    }
}

/// 0013 is about the policy catalog, of which a database has one: this has a database of its
/// own, and runs the real binary.
#[test]
fn without_0013_the_server_does_not_start_and_doctor_says_why() {
    let runtime = tokio::runtime::Runtime::new().unwrap();
    let database = runtime.block_on(OwnDatabase::new());
    let made = database.run(&[], &["init-database"]);
    assert!(made.status.success(), "{made:?}");
    runtime.block_on(database.change(include_str!("../../postgres/0002_catalog.sql")));
    let setting = String::from_utf8(made.stdout).unwrap();
    let mut settings = vec![setting.trim_end().split_once('=').unwrap()];
    settings.extend(SETTINGS);
    // Doctor looks no further than a catalog that it cannot read, so there is one, as the
    // shared database has it.
    runtime.block_on(database.change(
        "INSERT INTO warden_catalog.entries VALUES ('ca1','vault0000000000000000000a1', \
             'warden:ssh-ca','warden-ssh-ca','{}'); \
         INSERT INTO warden_catalog.bindings \
             VALUES ('ca1','private_key','private_key','CONCEALED')",
    ));
    settings.push(("WARDEN_CATALOG_REVISION", crate::doctor::REVISION));
    for command in ["serve", "doctor"] {
        let output = database.run(&settings, &[command]);
        assert!(!output.status.success(), "{command}: {output:?}");
        let said = String::from_utf8([output.stdout, output.stderr].concat()).unwrap();
        assert!(said.contains("0013_federation_kinds.sql"), "{said}");
        assert!(said.contains("Upgrading from 0.38.0"), "{said}");
    }
}

/// The process itself stays up, says why, and stops as told.
#[tokio::test]
async fn the_server_stays_up_until_it_is_stopped() {
    let start = Start::new().await;
    start.take_away().await;
    let mut child = Command::new(env!("CARGO_BIN_EXE_warden-server"))
        .env_clear()
        .envs(warden_broker::testkit::postgres_env())
        .envs(std::env::var_os("LLVM_PROFILE_FILE").map(|file| ("LLVM_PROFILE_FILE", file)))
        .envs(start.settings())
        .arg("serve")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut log = BufReader::new(child.stdout.take().unwrap()).lines();
    let said = log.find(|line| line.as_ref().unwrap().contains("cannot open its database"));
    let pid = i32::try_from(child.id()).unwrap();
    let pid = rustix::process::Pid::from_raw(pid).unwrap();
    rustix::process::kill_process(pid, rustix::process::Signal::TERM).unwrap();
    let status = child.wait().unwrap();
    let said = said.expect("the server exited").unwrap();
    assert!(said.contains("has no deployment"), "{said}");
    assert!(status.success(), "{status}");
}
