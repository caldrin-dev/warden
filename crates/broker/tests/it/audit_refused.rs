//! The owner is told when the audit log is refused because it was cut, replaced or
//! changed, and when it cannot be checked or written for some minutes: by a running
//! server, and by one that does not start because of it.

use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::Mutex;
use std::time::Duration;

use async_trait::async_trait;
use sqlx::pool::PoolConnection;
use sqlx::{PgPool, Postgres};
use url::Url;
use warden_broker::audit::{AuditEvent, AuditLog, verify};
use warden_broker::notify::{Doorbell, Notifier, NotifyError};
use warden_broker::requests::{Clock, Teller};
use warden_broker::server_cli::{Wait, open_audit_or_tell};
use warden_broker::testkit::{CapturingNotifier, ManualClock, TestBroker, new_database};
use warden_broker::{store, test_wait};
use warden_broker_proto::Id;
use wiremock::matchers::path;
use wiremock::{Mock, MockServer, ResponseTemplate};

const DAY: i64 = 86_400;
const HOUR: i64 = 3_600;
/// How long the log is unavailable before the owner is told.
const PATIENCE: i64 = 300;

/// A broker whose log has a few entries, and that log.
async fn broker() -> (TestBroker, String) {
    let broker = TestBroker::new().await;
    broker.add_agent("bot").await;
    for _ in 0..3 {
        broker.state().audit.append(denied()).await.unwrap();
    }
    let whole = std::fs::read_to_string(broker.audit_path()).unwrap();
    (broker, whole)
}

fn denied() -> AuditEvent {
    AuditEvent::Denied { id: Id::random() }
}

/// `log` without its last entry.
fn cut(log: &str) -> String {
    let lines: Vec<&str> = log.split_inclusive('\n').collect();
    lines[..lines.len() - 1].concat()
}

fn write(broker: &TestBroker, log: &str) {
    std::fs::write(broker.audit_path(), log).unwrap();
}

async fn rung_after_check(broker: &TestBroker) -> usize {
    broker.state().requests.check_audit_log().await;
    broker.capture.rung().len()
}

/// Hold the log's file lock, as another program can, until the result is dropped.
async fn lock(broker: &TestBroker) -> std::fs::File {
    let audit = &broker.state().audit;
    audit.set_lock_wait(Duration::from_millis(1)).await;
    let held = std::fs::File::open(broker.audit_path()).unwrap();
    held.lock().unwrap();
    held
}

/// Neither the agent nor the entries are named: the text is fixed.
fn assert_says(bell: &Doorbell, title: &str, parts: &[&str]) {
    assert!(bell.title.contains(title), "{bell:?}");
    let always = [
        "has stopped",
        "Revoking still works",
        "server's log",
        "warden-server doctor",
        "docs/deployment.md",
    ];
    for part in always.iter().chain(parts) {
        assert!(bell.message.contains(part), "{part}: {bell:?}");
    }
    assert!(!bell.message.contains("bot"), "{bell:?}");
    assert_eq!(bell.url.path(), "/grants");
}

/// No agent asks for anything here: the sweep alone finds the cut.
#[tokio::test]
async fn the_sweep_tells_the_owner_that_the_log_was_cut() {
    let (broker, whole) = broker().await;
    write(&broker, &cut(&whole));
    let (stop, stopped) = tokio::sync::watch::channel(false);
    let sweeper = tokio::spawn(warden_broker::requests::sweep_loop(
        broker.state().requests.clone(),
        Duration::from_secs(3600),
        stopped,
    ));
    let bell = broker.capture.next().await;
    assert_says(&bell, "audit log refused", &["tampered"]);
    stop.send(true).unwrap();
    sweeper.await.unwrap();
    // Looking at the log does not change it.
    let left = std::fs::read_to_string(broker.audit_path()).unwrap();
    assert_eq!(left, cut(&whole));
}

#[tokio::test]
async fn the_owner_is_told_once_a_day_while_it_lasts_and_again_when_it_comes_back() {
    let (broker, whole) = broker().await;
    assert_eq!(rung_after_check(&broker).await, 0, "a whole log");
    write(&broker, &cut(&whole));
    assert_eq!(rung_after_check(&broker).await, 1, "it begins");
    broker.clock.advance(DAY - 1);
    assert_eq!(rung_after_check(&broker).await, 1, "within the day");
    broker.clock.advance(1);
    assert_eq!(rung_after_check(&broker).await, 2, "it still lasts");

    // Put back: entries are taken again, and nothing more is said.
    write(&broker, &whole);
    assert_eq!(rung_after_check(&broker).await, 2);
    broker.state().audit.append(denied()).await.unwrap();
    verify(broker.audit_path()).unwrap();
    broker.clock.advance(HOUR);
    assert_eq!(rung_after_check(&broker).await, 2);

    // Another cut is news, though it is within a day of the last notice.
    write(&broker, &whole);
    assert_eq!(rung_after_check(&broker).await, 3);
    broker.clock.advance(HOUR);
    assert_eq!(rung_after_check(&broker).await, 3, "told of this one");
}

/// A log that comes and goes cannot flood the owner, nor keep them from being told.
#[tokio::test]
async fn a_log_that_comes_and_goes_is_told_once_an_hour() {
    let (broker, whole) = broker().await;
    for _ in 0..3 {
        write(&broker, &cut(&whole));
        assert_eq!(rung_after_check(&broker).await, 1);
        write(&broker, &whole);
        assert_eq!(rung_after_check(&broker).await, 1);
    }
    write(&broker, &cut(&whole));
    assert_eq!(rung_after_check(&broker).await, 1);
    broker.clock.advance(HOUR);
    assert_eq!(rung_after_check(&broker).await, 2);
}

/// Nor does restarting the server in between, whether it saw the log whole or not.
#[tokio::test]
async fn a_restart_does_not_shorten_the_hour() {
    for is_seen_whole in [true, false] {
        let (broker, whole) = broker().await;
        write(&broker, &cut(&whole));
        assert_eq!(rung_after_check(&broker).await, 1);
        write(&broker, &whole);
        if is_seen_whole {
            assert_eq!(rung_after_check(&broker).await, 1);
        }
        let broker = broker.restart().await;
        write(&broker, &cut(&whole));
        assert_eq!(rung_after_check(&broker).await, 0, "{is_seen_whole}");
        // The day's wait was for the refusal that is over.
        broker.clock.advance(HOUR);
        assert_eq!(rung_after_check(&broker).await, 1, "{is_seen_whole}");
    }
}

/// Changing the database, as whoever changed the log can, does not silence it.
#[tokio::test]
async fn a_running_server_does_not_ask_the_database_whether_the_owner_was_told() {
    let (broker, whole) = broker().await;
    // The first check is the server's start, which reads the database.
    assert_eq!(rung_after_check(&broker).await, 0);
    let now = broker.state().clock.now();
    sqlx::query("INSERT INTO audit_notices VALUES ('refused', $1, $1, 1) ON CONFLICT (trouble) DO UPDATE SET began_at=$1, tried_at=$1, delivered=1")
        .bind(now)
        .execute(&broker.state().pool)
        .await
        .unwrap();
    write(&broker, &cut(&whole));
    assert_eq!(rung_after_check(&broker).await, 1);
    sqlx::query("DROP TABLE audit_notices")
        .execute(&broker.state().pool)
        .await
        .unwrap();
    broker.clock.advance(DAY);
    assert_eq!(rung_after_check(&broker).await, 2);
}

/// A lock held for a moment says nothing of the log.
#[tokio::test]
async fn a_log_that_is_only_busy_is_not_reported() {
    let (broker, _) = broker().await;
    for _ in 0..2 {
        let held = lock(&broker).await;
        assert_eq!(rung_after_check(&broker).await, 0);
        broker.clock.advance(PATIENCE - 1);
        assert_eq!(rung_after_check(&broker).await, 0);
        drop(held);
        assert_eq!(rung_after_check(&broker).await, 0);
        broker.clock.advance(1);
    }
    broker.state().audit.append(denied()).await.unwrap();
}

#[tokio::test]
async fn a_log_that_stays_unavailable_is_told_after_some_minutes_and_then_daily() {
    let (broker, whole) = broker().await;
    let held = lock(&broker).await;
    assert_eq!(rung_after_check(&broker).await, 0);
    broker.clock.advance(PATIENCE);
    assert_eq!(rung_after_check(&broker).await, 1);
    let bell = &broker.capture.rung()[0];
    assert_says(bell, "audit log unavailable", &["disk may be full"]);
    assert!(!bell.message.contains("tampered"), "{bell:?}");
    broker.clock.advance(DAY - 1);
    assert_eq!(rung_after_check(&broker).await, 1);
    broker.clock.advance(1);
    assert_eq!(rung_after_check(&broker).await, 2);

    // It was cut meanwhile, which does not wait for the other notice's hour or day.
    drop(held);
    write(&broker, &cut(&whole));
    assert_eq!(rung_after_check(&broker).await, 3);
    let bell = &broker.capture.rung()[2];
    assert_says(bell, "audit log refused", &["tampered"]);
}

/// A disk that no longer answers gives no error: whatever uses the log just waits.
#[tokio::test]
async fn a_log_that_never_answers_is_told_too() {
    let (broker, _) = broker().await;
    let requests = &broker.state().requests;
    requests.set_log_check_wait(Duration::from_millis(1)).await;
    let _busy = broker.state().audit.hold().await;
    assert_eq!(rung_after_check(&broker).await, 0);
    broker.clock.advance(PATIENCE);
    assert_eq!(rung_after_check(&broker).await, 1);
}

/// What another process added is followed, and a cut of that is still found.
#[tokio::test]
async fn entries_of_another_process_are_followed() {
    let (broker, _) = broker().await;
    let other = AuditLog::open_with_database(broker.audit_path(), &broker.state().pool)
        .await
        .unwrap();
    other.append(denied()).await.unwrap();
    let whole = std::fs::read_to_string(broker.audit_path()).unwrap();
    assert_eq!(rung_after_check(&broker).await, 0);
    write(&broker, &cut(&whole));
    assert_eq!(rung_after_check(&broker).await, 1);
}

/// A server that starts ends what one that did not start left behind, so that doctor
/// does not report it, and keeps when the owner was told.
#[tokio::test]
async fn a_whole_log_ends_what_the_database_holds() {
    let (broker, _) = broker().await;
    let pool = broker.state().pool.clone();
    sqlx::query("INSERT INTO audit_notices VALUES ('refused', 5, 6, 1), ('unavailable', 7, 8, 1)")
        .execute(&pool)
        .await
        .unwrap();
    assert_eq!(rung_after_check(&broker).await, 0);
    let left: Vec<(Option<i64>, Option<i64>, bool)> = sqlx::query_as(
        "SELECT began_at, tried_at, delivered = 1 FROM audit_notices ORDER BY trouble",
    )
    .fetch_all(&pool)
    .await
    .unwrap();
    assert_eq!(left, [(None, Some(6), false), (None, Some(8), false)]);
}

/// What an earlier server stored holds a notice back also when it can only be read later.
#[tokio::test]
async fn a_notice_that_cannot_be_read_is_not_overwritten() {
    let (broker, whole) = broker().await;
    let pool = &broker.state().pool;
    // Text in place of a time fails the read, not a write.
    sqlx::query("ALTER TABLE audit_notices ALTER COLUMN began_at TYPE text")
        .execute(pool)
        .await
        .unwrap();
    sqlx::query("INSERT INTO audit_notices VALUES ('refused', 'unreadable', $1, 1)")
        .bind(broker.state().clock.now())
        .execute(pool)
        .await
        .unwrap();
    assert_eq!(rung_after_check(&broker).await, 0);
    sqlx::query("ALTER TABLE audit_notices ALTER COLUMN began_at TYPE bigint USING NULL::bigint")
        .execute(pool)
        .await
        .unwrap();
    write(&broker, &cut(&whole));
    assert_eq!(rung_after_check(&broker).await, 0);
    broker.clock.advance(HOUR);
    assert_eq!(rung_after_check(&broker).await, 1);
}

/// A write that reports a failure may have been made all the same.
#[tokio::test]
async fn trouble_that_is_over_is_cleared_after_a_failed_store() {
    let (broker, _) = broker().await;
    let pool = &broker.state().pool;
    assert_eq!(rung_after_check(&broker).await, 0);
    sqlx::raw_sql(DROP_TABLE).execute(pool).await.unwrap();
    let held = lock(&broker).await;
    assert_eq!(rung_after_check(&broker).await, 0);
    sqlx::raw_sql(CREATE_TABLE).execute(pool).await.unwrap();
    sqlx::query("INSERT INTO audit_notices VALUES ('unavailable', $1, NULL, 0)")
        .bind(broker.state().clock.now())
        .execute(pool)
        .await
        .unwrap();
    drop(held);
    assert_eq!(rung_after_check(&broker).await, 0);
    let began: Option<i64> = sqlx::query_scalar("SELECT began_at FROM audit_notices")
        .fetch_one(pool)
        .await
        .unwrap();
    assert_eq!(began, None);
}

/// Takes each notice, and changes the database when the first arrives.
struct Owner {
    capture: CapturingNotifier,
    pool: PgPool,
    change: Mutex<Option<&'static str>>,
    /// Keeps anything else from being written until the first notice arrives.
    writing: Mutex<Option<sqlx::Transaction<'static, Postgres>>>,
}

#[async_trait]
impl Notifier for Owner {
    fn name(&self) -> &'static str {
        "owner"
    }

    async fn ring(&self, bell: &Doorbell) -> Result<&'static str, NotifyError> {
        let change = self.change.lock().unwrap().take();
        if let Some(sql) = change {
            sqlx::raw_sql(sql).execute(&self.pool).await.unwrap();
        }
        let writing = self.writing.lock().unwrap().take();
        if let Some(writing) = writing {
            writing.rollback().await.unwrap();
        }
        self.capture.ring(bell).await
    }
}

/// Without this table, no notice can be stored.
const DROP_TABLE: &str = "DROP TABLE audit_notices";
const CREATE_TABLE: &str = "CREATE TABLE audit_notices (
    trouble text PRIMARY KEY CHECK (trouble IN ('refused','unavailable')),
    began_at bigint, tried_at bigint, delivered bigint NOT NULL CHECK (delivered IN (0,1)))";

/// A clock that moves by some seconds before each reading, as time passes between two.
struct Passing<'a>(&'a ManualClock, i64);

impl Clock for Passing<'_> {
    fn now(&self) -> i64 {
        self.0.advance(self.1);
        self.0.now()
    }
}

/// The start of a server, with a clock that the waits move.
struct Start {
    dir: tempfile::TempDir,
    pool: PgPool,
    clock: ManualClock,
    owner: Owner,
    /// Whether opening the log, or failing to, takes no time on that clock.
    opens_at_once: bool,
    /// How many seconds pass before the server reads that clock, each time.
    between_readings: i64,
}

/// All the connections of a database.
struct Hung(Mutex<Vec<PoolConnection<Postgres>>>);

impl Hung {
    /// Let the database answer again, in real time.
    fn answer(&self) {
        tokio::time::resume();
        self.0.lock().unwrap().clear();
    }
}

impl Start {
    async fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let pool = new_database(&dir.path().join("warden.db")).await;
        Self {
            dir,
            owner: Owner {
                capture: CapturingNotifier::new(),
                pool: pool.clone(),
                change: Mutex::new(None),
                writing: Mutex::new(None),
            },
            pool,
            clock: ManualClock::new(1_800_000_000),
            opens_at_once: true,
            between_readings: 0,
        }
    }

    /// The directory of the log.
    fn place(&self) -> PathBuf {
        self.dir.path().join("log")
    }

    /// Put a file where the log's directory should be, so that it cannot be opened.
    fn make_unavailable(&self) {
        std::fs::write(self.place(), "").unwrap();
    }

    /// Repair what [`Self::make_unavailable`] did.
    fn make_available(&self) {
        std::fs::remove_file(self.place()).unwrap();
        std::fs::create_dir(self.place()).unwrap();
    }

    /// Put a directory in place of the log, which is refused.
    fn make_refused(&self) {
        std::fs::create_dir_all(self.place().join("audit.jsonl")).unwrap();
    }

    async fn change_database(&self, sql: &'static str) {
        sqlx::raw_sql(sql).execute(&self.pool).await.unwrap();
    }

    /// Take every connection, so that the database does not answer until
    /// [`Hung::answer`]. No query can be under way until then, so tokio's clock is
    /// paused: each wait for the database runs to its limit without taking that long.
    async fn hang_database(&self) -> Hung {
        let mut taken = Vec::new();
        for _ in 0..self.pool.options().get_max_connections() {
            taken.push(self.pool.acquire().await.unwrap());
        }
        tokio::time::pause();
        Hung(Mutex::new(taken))
    }

    /// Start, calling `meanwhile` at each wait with the seconds waited so far. Returns
    /// whether the log was opened and how long that took, in seconds. The log is looked
    /// at again at least every 15 s.
    async fn run(&self, meanwhile: impl AsyncFn(i64)) -> (bool, i64) {
        let url = Url::parse("https://warden.example.ts.net").unwrap();
        let teller = Teller {
            notifier: &self.owner,
            public_url: &url,
            clock: &Passing(&self.clock, self.between_readings),
        };
        let began = self.clock.now();
        let log = self.place().join("audit.jsonl");
        let opened = open_audit_or_tell(&log, &self.pool, teller, async |wait: Wait| {
            if self.opens_at_once && matches!(wait, Wait::ForOpening(_)) {
                return std::future::pending().await;
            }
            let wait = i64::try_from(wait.duration().as_secs()).unwrap();
            assert!((1..=15).contains(&wait), "{wait}");
            self.clock.advance(wait);
            meanwhile(self.clock.now() - began).await;
        })
        .await;
        (opened.is_ok(), self.clock.now() - began)
    }

    fn told(&self) -> usize {
        self.owner.capture.rung().len()
    }
}

#[tokio::test]
async fn a_server_restarted_on_an_unavailable_log_tells_after_some_minutes_and_then_daily() {
    let start = Start::new().await;
    start.make_unavailable();
    for (later, told) in [
        (0, 0),
        (PATIENCE - 1, 0),
        (1, 1),
        (HOUR, 1),
        (DAY - HOUR - 1, 1),
        (1, 2),
    ] {
        start.clock.advance(later);
        assert_eq!(start.run(async |_| ()).await, (false, 0));
        assert_eq!(start.told(), told, "{later} s later");
    }
    let bell = &start.owner.capture.rung()[0];
    let title = "not started, audit log unavailable";
    assert_says(bell, title, &["disk may be full"]);
    // It may have worked meanwhile: a start that failed days ago can have been the last.
    let since = "This began at least 5 minutes ago";
    assert!(bell.message.contains(since), "{bell:?}");
}

/// With nothing stored, the next start tells the owner again, so it has to be later.
#[tokio::test]
async fn a_notice_that_cannot_be_stored_holds_the_exit() {
    let start = Start::new().await;
    start.change_database(DROP_TABLE).await;
    start.make_refused();
    for told in 1..=2 {
        assert_eq!(start.run(async |_| ()).await, (false, HOUR));
        assert_eq!(start.told(), told);
    }
}

/// The next start then knows when the owner was told.
#[tokio::test]
async fn a_notice_that_is_stored_before_or_after_it_is_sent_does_not_hold_the_exit() {
    for (before, meanwhile) in [(DROP_TABLE, CREATE_TABLE), ("", DROP_TABLE)] {
        let start = Start::new().await;
        start.change_database(before).await;
        *start.owner.change.lock().unwrap() = Some(meanwhile);
        start.make_refused();
        assert_eq!(start.run(async |_| ()).await, (false, 0), "{meanwhile}");
        assert_eq!(start.told(), 1);
    }
}

#[tokio::test]
async fn an_unavailable_log_and_database_are_waited_for_before_the_owner_is_told() {
    let start = Start::new().await;
    start.change_database(DROP_TABLE).await;
    start.make_unavailable();
    let told_in_time = async |waited| {
        assert_eq!(start.told(), usize::from(waited > PATIENCE), "{waited}");
    };
    let waited = PATIENCE + HOUR;
    assert_eq!(start.run(told_in_time).await, (false, waited));
    assert_eq!(start.told(), 1);
}

/// The 5 minutes can end while the database is asked, which is no reason to exit untold.
#[tokio::test]
async fn the_owner_is_told_however_long_the_database_takes() {
    for between_readings in 1..=15 {
        let mut start = Start::new().await;
        start.between_readings = between_readings;
        start.change_database(DROP_TABLE).await;
        start.make_unavailable();
        assert!(!start.run(async |_| ()).await.0);
        assert_eq!(start.told(), 1, "{between_readings} s");
    }
}

/// A store that took too long is given up, not made after the one that followed it.
#[tokio::test]
async fn a_store_that_came_too_late_does_not_replace_a_newer_one() {
    let start = Start::new().await;
    start.make_refused();
    let mut writing = start.pool.begin().await.unwrap();
    sqlx::query("LOCK TABLE audit_notices IN SHARE MODE")
        .execute(&mut *writing)
        .await
        .unwrap();
    *start.owner.writing.lock().unwrap() = Some(writing);
    assert_eq!(start.run(async |_| ()).await, (false, 0));
    assert_eq!(start.told(), 1);
    // A connection is free again only once it is done with what it was asked.
    let mut all = Vec::new();
    for _ in 0..start.pool.options().get_max_connections() {
        all.push(start.pool.acquire().await.unwrap());
    }
    let delivered: bool = sqlx::query_scalar("SELECT delivered = 1 FROM audit_notices")
        .fetch_one(&mut *all[0])
        .await
        .unwrap();
    assert!(delivered);
}

/// What an opening that hangs told the owner does not stand for what it then finds.
#[tokio::test]
async fn a_log_found_to_be_refused_after_it_hung_for_hours_is_told() {
    let mut start = Start::new().await;
    start.opens_at_once = false;
    start.make_refused();
    let database = start.hang_database().await;
    let answer = async |_| {
        if start.told() == 0 {
            start.clock.advance(PATIENCE);
        } else {
            start.clock.advance(HOUR);
            database.answer();
            std::future::pending::<()>().await;
        }
    };
    assert!(!start.run(answer).await.0);
    let told = start.owner.capture.rung().into_iter();
    let titles: Vec<_> = told.map(|bell| bell.title).collect();
    let expected =
        ["unavailable", "refused"].map(|t| format!("warden: not started, audit log {t}"));
    assert_eq!(titles, expected);
}

/// Such as a database that a backup locked, or a disk that was full.
#[tokio::test]
async fn a_log_that_opens_during_a_wait_starts_the_server_at_once() {
    for (repaired_at, told) in [(15, 0), (PATIENCE + 600, 1)] {
        let start = Start::new().await;
        start.change_database(DROP_TABLE).await;
        start.make_unavailable();
        let repair = async |waited| {
            if waited == repaired_at {
                start.make_available();
            }
        };
        assert_eq!(start.run(repair).await, (true, repaired_at));
        assert_eq!(start.told(), told);
    }
}

/// The database remembers for the next start, which then need not be later.
#[tokio::test]
async fn a_hold_ends_once_the_notice_is_stored() {
    let start = Start::new().await;
    start.change_database(DROP_TABLE).await;
    start.make_refused();
    let repair = async |waited| {
        if waited == 60 {
            start.change_database(CREATE_TABLE).await;
        }
    };
    assert_eq!(start.run(repair).await, (false, 60));
    assert_eq!(start.run(async |_| ()).await, (false, 0));
    start.clock.advance(HOUR);
    assert_eq!(start.run(async |_| ()).await, (false, 0));
    assert_eq!(start.told(), 1);
}

/// Opening gives no error on a disk that no longer answers. Here the database does not
/// answer either, as all its connections are taken, which does not keep the notice back.
#[tokio::test]
async fn a_log_that_never_finishes_opening_is_told_and_still_waited_for() {
    let mut start = Start::new().await;
    start.opens_at_once = false;
    std::fs::create_dir(start.place()).unwrap();
    let database = start.hang_database().await;
    let answer = async |waited| {
        assert_eq!(start.told(), usize::from(waited > PATIENCE), "{waited}");
        if waited > PATIENCE {
            database.answer();
            std::future::pending::<()>().await;
        }
    };
    assert_eq!(start.run(answer).await, (true, PATIENCE + 15));
    let title = "not started, audit log unavailable";
    assert_says(&start.owner.capture.rung()[0], title, &[]);
}

/// The hour counts from the last notice, whatever it said.
#[tokio::test]
async fn a_log_found_to_be_refused_during_a_hold_is_told_at_once() {
    let start = Start::new().await;
    start.change_database(DROP_TABLE).await;
    start.make_unavailable();
    let change = async |waited| {
        if waited == PATIENCE + 600 {
            start.make_available();
            start.make_refused();
        }
    };
    let waited = PATIENCE + 600 + HOUR;
    assert_eq!(start.run(change).await, (false, waited));
    let told = start.owner.capture.rung().into_iter();
    let titles: Vec<_> = told.map(|bell| bell.title).collect();
    let expected =
        ["unavailable", "refused"].map(|t| format!("warden: not started, audit log {t}"));
    assert_eq!(titles, expected);
}

/// A server's files in a directory, with a log that was cut.
struct Refused {
    dir: tempfile::TempDir,
    notifier: MockServer,
}

impl Refused {
    async fn new(notifier_answers: u16) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let log = dir.path().join("audit.jsonl");
        let pool = store::open(&dir.path().join("warden.db")).await.unwrap();
        let audit = AuditLog::open_with_database(&log, &pool).await.unwrap();
        for _ in 0..3 {
            audit.append(denied()).await.unwrap();
        }
        drop(audit);
        pool.close().await;
        let whole = std::fs::read_to_string(&log).unwrap();
        std::fs::write(&log, cut(&whole)).unwrap();
        let notifier = MockServer::start().await;
        Mock::given(path("/topic"))
            .respond_with(ResponseTemplate::new(notifier_answers))
            .mount(&notifier)
            .await;
        Self { dir, notifier }
    }

    fn path(&self, name: &str) -> String {
        Path::new(self.dir.path()).join(name).display().to_string()
    }

    /// What starts the server.
    fn command(&self) -> Command {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_warden-server"));
        cmd.env_clear()
            .envs(warden_broker::testkit::postgres_env())
            .envs(std::env::var_os("LLVM_PROFILE_FILE").map(|file| ("LLVM_PROFILE_FILE", file)))
            .env("WARDEN_DB_PATH", self.path("warden.db"))
            .env("WARDEN_AUDIT_PATH", self.path("audit.jsonl"))
            .env("WARDEN_AUDIENCE_PATH", self.path("audience"))
            .env("WARDEN_PUBLIC_URL", "https://warden.example.ts.net")
            .env("WARDEN_OWNER_LOGIN", "owner@example.com")
            .env("WARDEN_OP_CONNECT_URL", self.notifier.uri())
            .env("WARDEN_OP_CONNECT_TOKEN", "unused-connect-token")
            .env("WARDEN_CATALOG_REVISION", crate::doctor::REVISION)
            .env("WARDEN_NOTIFY", "ntfy")
            .env(
                "WARDEN_NOTIFY_NTFY_URL",
                format!("{}/topic", self.notifier.uri()),
            )
            .env("WARDEN_API_LISTEN", "127.0.0.1:0")
            .env("WARDEN_APPROVAL_LISTEN", "127.0.0.1:0")
            .arg("serve")
            .stdin(Stdio::null());
        cmd
    }

    /// Start the server, which does not stay up.
    fn start(&self) -> Output {
        let output = self.command().output().unwrap();
        let said = String::from_utf8_lossy(&output.stderr);
        assert!(!output.status.success(), "{said}");
        assert!(said.contains("does not hold entry 3"), "{said}");
        output
    }

    /// The bodies of the notices sent so far.
    async fn sent(&self) -> Vec<String> {
        let requests = self.notifier.received_requests().await.unwrap();
        requests
            .iter()
            .map(|r| String::from_utf8(r.body.clone()).unwrap())
            .collect()
    }

    async fn change_database(&self, sql: &'static str) {
        let pool = store::open(Path::new(&self.path("warden.db")))
            .await
            .unwrap();
        sqlx::query(sql).execute(&pool).await.unwrap();
        pool.close().await;
    }
}

const AN_HOUR_BACK: &str = "UPDATE audit_notices SET tried_at = tried_at - 3600";
const A_DAY_BACK: &str = "UPDATE audit_notices SET tried_at = tried_at - 86400";

#[tokio::test(flavor = "multi_thread")]
async fn a_server_that_does_not_start_tells_the_owner_once_a_day() {
    let server = Refused::new(200).await;
    server.start();
    let sent = server.sent().await;
    assert_eq!(sent.len(), 1, "{sent:?}");
    assert!(sent[0].contains("tampered"), "{sent:?}");
    // Restarted over and over, as a supervisor does.
    server.start();
    server.change_database(AN_HOUR_BACK).await;
    server.start();
    assert_eq!(server.sent().await.len(), 1);
    server.change_database(A_DAY_BACK).await;
    server.start();
    assert_eq!(server.sent().await.len(), 2);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_notice_no_channel_took_at_start_is_tried_again_after_an_hour() {
    let server = Refused::new(503).await;
    server.start();
    server.start();
    assert_eq!(server.sent().await.len(), 1);
    server.change_database(AN_HOUR_BACK).await;
    server.start();
    assert_eq!(server.sent().await.len(), 2);
}

/// Without a table to remember the notice in, as on a full disk, it would otherwise
/// tell the owner again at each restart.
#[tokio::test(flavor = "multi_thread")]
async fn a_server_that_cannot_remember_its_notice_stays_up_until_it_is_stopped() {
    let server = Refused::new(200).await;
    server.change_database("DROP TABLE audit_notices").await;
    let mut child = tokio::process::Command::from(server.command())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .kill_on_drop(true)
        .spawn()
        .unwrap();
    test_wait::within_hang("the owner is told", async {
        while server.sent().await.is_empty() {
            tokio::task::yield_now().await;
        }
    })
    .await;
    let pid = i32::try_from(child.id().unwrap()).unwrap();
    let pid = rustix::process::Pid::from_raw(pid).unwrap();
    rustix::process::kill_process(pid, rustix::process::Signal::TERM).unwrap();
    // It was still there, and stops at once.
    let stopped = test_wait::within_hang("the server stops", child.wait()).await;
    let status = stopped.unwrap();
    assert!(status.success(), "{status}");
    assert_eq!(server.sent().await.len(), 1);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_server_with_a_directory_for_a_log_tells_the_owner() {
    let server = Refused::new(200).await;
    std::fs::remove_file(server.path("audit.jsonl")).unwrap();
    std::fs::create_dir(server.path("audit.jsonl")).unwrap();
    let output = server.command().output().unwrap();
    assert!(!output.status.success());
    let sent = server.sent().await;
    assert_eq!(sent.len(), 1, "{sent:?}");
    assert!(sent[0].contains("tampered"), "{sent:?}");
}
