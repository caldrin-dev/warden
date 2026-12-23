//! A server that cannot open its database stays up, tells the owner after some minutes
//! and starts once it can.

use std::io::{BufRead as _, BufReader};
use std::path::PathBuf;
use std::process::{Command, Stdio};

use url::Url;
use warden_broker::requests::Teller;
use warden_broker::server_cli::{Wait, open_database_or_tell};
use warden_broker::store;
use warden_broker::testkit::{CapturingNotifier, ManualClock};

const HOUR: u64 = 3_600;
const DAY: u64 = 24 * HOUR;
/// How long the database cannot be opened before the owner is told.
const PATIENCE: u64 = 300;

/// The start of a server, with waits that take no time.
struct Start {
    dir: tempfile::TempDir,
    owner: CapturingNotifier,
}

impl Start {
    fn new() -> Self {
        Self {
            dir: tempfile::tempdir().unwrap(),
            owner: CapturingNotifier::new(),
        }
    }

    fn database(&self) -> PathBuf {
        self.dir.path().join("warden.db")
    }

    /// Put something that is no database in its place.
    fn damage(&self) {
        std::fs::write(
            self.database(),
            "not a database, but long enough".repeat(64),
        )
        .unwrap();
    }

    fn repair(&self) {
        std::fs::remove_file(self.database()).unwrap();
    }

    /// Start, calling `meanwhile` at each wait with the seconds waited before it. Returns
    /// the error, if the server gave up.
    async fn run(&self, meanwhile: impl Fn(u64)) -> Option<String> {
        let url = Url::parse("https://warden.example.ts.net").unwrap();
        let teller = Teller {
            notifier: &self.owner,
            public_url: &url,
            clock: &ManualClock::new(1_800_000_000),
        };
        let waited = std::cell::Cell::new(0);
        let opened = open_database_or_tell(&self.database(), teller, async |wait: Wait| {
            meanwhile(waited.get());
            waited.set(waited.get() + wait.duration().as_secs());
        })
        .await;
        opened.err().map(|e| format!("{e:#}"))
    }

    fn told(&self) -> usize {
        self.owner.rung().len()
    }
}

#[tokio::test]
async fn the_owner_is_told_after_some_minutes_and_then_daily_until_it_opens() {
    let start = Start::new();
    start.damage();
    let error = start
        .run(|waited| {
            let due = [PATIENCE, PATIENCE + DAY];
            let expected = due.iter().filter(|due| waited >= **due).count();
            assert_eq!(start.told(), expected, "{waited}");
            if waited == PATIENCE + DAY {
                start.repair();
            }
        })
        .await;
    assert_eq!(error, None);
    let bell = &start.owner.rung()[0];
    assert_eq!(bell.title, "warden: not started, database unavailable");
    assert!(bell.message.contains("disk may be full"), "{bell:?}");
    assert_eq!(bell.url.path(), "/grants");
}

#[tokio::test]
async fn a_short_trouble_is_not_told() {
    let start = Start::new();
    start.damage();
    let error = start
        .run(|waited| {
            if waited == PATIENCE - 15 {
                start.repair();
            }
        })
        .await;
    assert_eq!((error, start.told()), (None, 0));
}

#[tokio::test]
async fn a_notice_no_channel_took_is_tried_again_after_an_hour() {
    let start = Start::new();
    start.damage();
    start.owner.set_outage(true);
    let error = start
        .run(|waited| {
            assert_eq!(
                start.told(),
                usize::from(waited >= PATIENCE + HOUR),
                "{waited}"
            );
            if waited == PATIENCE {
                start.owner.set_outage(false);
            } else if waited == PATIENCE + HOUR {
                start.repair();
            }
        })
        .await;
    assert_eq!(error, None);
}

/// Waiting does not help there, and whoever changed the version is looking.
#[tokio::test]
async fn the_database_of_a_later_version_stops_the_server_at_once() {
    let start = Start::new();
    let pool = store::open(&start.database()).await.unwrap();
    sqlx::query(
        "INSERT INTO _sqlx_migrations (version, description, success, checksum, execution_time) \
         VALUES (9999, 'later', TRUE, x'00', 0)",
    )
    .execute(&pool)
    .await
    .unwrap();
    pool.close().await;
    let error = start.run(|waited| panic!("waited {waited}")).await;
    let error = error.expect("the server refuses the database");
    assert!(error.contains("applying database migrations"), "{error}");
    assert_eq!(start.told(), 0);
}

/// The process itself stays up, says why, and stops as told.
#[test]
fn the_server_stays_up_until_it_is_stopped() {
    let start = Start::new();
    start.damage();
    let mut child = Command::new(env!("CARGO_BIN_EXE_warden-server"))
        .env_clear()
        .envs(std::env::var_os("LLVM_PROFILE_FILE").map(|file| ("LLVM_PROFILE_FILE", file)))
        .env("WARDEN_DB_PATH", start.database())
        .env("WARDEN_AUDIT_PATH", start.dir.path().join("audit.jsonl"))
        .env("WARDEN_AUDIENCE_PATH", start.dir.path().join("audience"))
        .env("WARDEN_PUBLIC_URL", "https://warden.example.ts.net")
        .env("WARDEN_OWNER_LOGIN", "owner@example.com")
        .env("WARDEN_OP_CONNECT_URL", "http://127.0.0.1:9")
        .env("WARDEN_OP_CONNECT_TOKEN", "unused")
        .env("WARDEN_NOTIFY", "ntfy")
        .env("WARDEN_NOTIFY_NTFY_URL", "https://ntfy.invalid/warden")
        .env("WARDEN_API_LISTEN", "127.0.0.1:0")
        .env("WARDEN_APPROVAL_LISTEN", "127.0.0.1:0")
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
    assert!(said.contains("file is not a database"), "{said}");
    assert!(status.success(), "{status}");
}
