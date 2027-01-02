//! The owner is told when the audit log is refused because it was cut, replaced or
//! changed, and when it cannot be checked or written for some minutes: by a running
//! server, and by one that does not start because it cannot read the log. A server on a
//! refused log runs, gives no access and still ends it.

use std::process::Stdio;
use std::sync::Mutex;
use std::time::Duration;

use axum::http::StatusCode;
use serde_json::json;
use sqlx::PgPool;
use url::Url;
use warden_broker::audit::{AuditError, AuditEvent, AuditLog, export, import, verify, verify_file};
use warden_broker::notify::Doorbell;
use warden_broker::requests::{AuditOutcome, Clock as _, Teller};
use warden_broker::server_cli::{Wait, open_audit_or_tell};
use warden_broker::testkit::{
    CapturingNotifier, FakeBackend, ManualClock, TestBroker, audit_text, new_database,
};
use warden_broker::{store, test_wait};
use warden_broker_proto::{AgentName, Id, RequestStatus, Window};
use wiremock::matchers::path;
use wiremock::{Mock, MockServer, ResponseTemplate};

const DAY: i64 = 86_400;
const HOUR: i64 = 3_600;
/// How long the log is unavailable before the owner is told.
const PATIENCE: i64 = 300;

/// A broker whose log has a few entries.
async fn broker() -> TestBroker {
    let broker = TestBroker::new().await;
    broker.add_agent("bot").await;
    for _ in 0..3 {
        broker.state().audit.append(denied()).await.unwrap();
    }
    broker
}

fn denied() -> AuditEvent {
    AuditEvent::Denied {
        id: Id::random(),
        app: None,
    }
}

async fn change(pool: &PgPool, sql: &'static str) {
    sqlx::raw_sql(sql).execute(pool).await.unwrap();
}

/// Take the last entry off the log, until [`put_back`].
const CUT: &str = "DROP TABLE IF EXISTS whole; CREATE TABLE whole AS TABLE audit_entries;
    DELETE FROM audit_entries WHERE seq = (SELECT max(seq) FROM audit_entries)";

async fn cut(broker: &TestBroker) {
    change(&broker.state().pool, CUT).await;
}

async fn put_back(broker: &TestBroker) {
    change(
        &broker.state().pool,
        "INSERT INTO audit_entries TABLE whole ON CONFLICT DO NOTHING",
    )
    .await;
}

/// Without its table, the log can be neither checked nor written.
const TAKE_AWAY: &str = "ALTER TABLE audit_entries RENAME TO audit_entries_away";
const BRING_BACK: &str = "ALTER TABLE audit_entries_away RENAME TO audit_entries";

/// Change an entry that is not the last one, which only a check of the whole log finds.
const FORGE: &str = r#"UPDATE audit_entries SET line = replace(line, '"ts":1', '"ts":11')
    WHERE seq = 1"#;
const UNDO_FORGERY: &str = r#"UPDATE audit_entries SET line = replace(line, '"ts":11', '"ts":1')
    WHERE seq = 1"#;

async fn rung_after_check(broker: &TestBroker) -> usize {
    broker.state().requests.check_audit_log().await;
    broker.capture.rung().len()
}

/// Neither the agent nor the entries are named: the text is fixed.
fn assert_says(bell: &Doorbell, title: &str, parts: &[&str]) {
    assert!(bell.title.contains(title), "{bell:?}");
    let always = ["server's log", "docs/deployment.md"];
    for part in always.iter().chain(parts) {
        assert!(bell.message.contains(part), "{part}: {bell:?}");
    }
    assert!(!bell.message.contains("bot"), "{bell:?}");
    assert_eq!(bell.url.path(), "/grants");
}

const REFUSED: &[&str] = &[
    "tampered",
    "has stopped",
    "Revoking still works",
    "warden-server doctor",
];
const UNAVAILABLE: &[&str] = &[
    "database may be down",
    "has stopped",
    "Revoking still works",
    "warden-server doctor",
];

/// No agent asks for anything here: the sweep alone finds the cut.
#[tokio::test]
async fn the_sweep_tells_the_owner_that_the_log_was_cut() {
    let broker = broker().await;
    cut(&broker).await;
    let left = audit_text(&broker.state().pool).await;
    let (stop, stopped) = tokio::sync::watch::channel(false);
    let sweeper = tokio::spawn(warden_broker::requests::sweep_loop(
        broker.state().requests.clone(),
        Duration::from_secs(3600),
        stopped,
    ));
    let bell = broker.capture.next().await;
    assert_says(&bell, "audit log refused", REFUSED);
    stop.send(true).unwrap();
    sweeper.await.unwrap();
    // Looking at the log does not change it.
    assert_eq!(audit_text(&broker.state().pool).await, left);
}

#[tokio::test]
async fn the_owner_is_told_once_a_day_while_it_lasts_and_again_when_it_comes_back() {
    let broker = broker().await;
    assert_eq!(rung_after_check(&broker).await, 0, "a whole log");
    cut(&broker).await;
    assert_eq!(rung_after_check(&broker).await, 1, "it begins");
    broker.clock.advance(HOUR);
    assert_eq!(rung_after_check(&broker).await, 1, "within the day");

    // Put back: entries are taken again, and nothing more is said.
    put_back(&broker).await;
    assert_eq!(rung_after_check(&broker).await, 1);
    broker.state().audit.append(denied()).await.unwrap();
    verify(&broker.state().pool).await.unwrap();

    // Another cut is news, though it is within a day of the last notice.
    cut(&broker).await;
    assert_eq!(rung_after_check(&broker).await, 2);
    broker.clock.advance(DAY - 1);
    assert_eq!(rung_after_check(&broker).await, 2, "told of this one");
    broker.clock.advance(1);
    assert_eq!(rung_after_check(&broker).await, 3, "it still lasts");
}

/// Between two checks of the whole log, only its end is looked at. What the daily one
/// refuses stays refused until the next one.
#[tokio::test]
async fn a_change_before_the_last_entry_is_found_within_a_day() {
    let broker = broker().await;
    let audit = &broker.state().audit;
    assert_eq!(rung_after_check(&broker).await, 0, "a whole log");
    change(&broker.state().pool, FORGE).await;
    broker.clock.advance(DAY - 1);
    assert_eq!(rung_after_check(&broker).await, 0, "only the end is read");
    audit.append(denied()).await.unwrap();

    broker.clock.advance(1);
    assert_eq!(rung_after_check(&broker).await, 1);
    assert_says(&broker.capture.rung()[0], "audit log refused", REFUSED);
    let left = audit_text(&broker.state().pool).await;
    let refused = audit.append(denied()).await;
    assert!(
        matches!(refused, Err(AuditError::Refused(_))),
        "{refused:?}"
    );
    assert_eq!(audit_text(&broker.state().pool).await, left);

    change(&broker.state().pool, UNDO_FORGERY).await;
    assert_eq!(rung_after_check(&broker).await, 1);
    assert!(audit.append(denied()).await.is_err());
    broker.clock.advance(DAY);
    assert_eq!(rung_after_check(&broker).await, 1);
    audit.append(denied()).await.unwrap();
    verify(&broker.state().pool).await.unwrap();
}

/// A log that comes and goes cannot flood the owner, nor keep them from being told.
#[tokio::test]
async fn a_log_that_comes_and_goes_is_told_once_an_hour() {
    let broker = broker().await;
    assert_eq!(rung_after_check(&broker).await, 0);
    for _ in 0..3 {
        cut(&broker).await;
        assert_eq!(rung_after_check(&broker).await, 1);
        put_back(&broker).await;
        assert_eq!(rung_after_check(&broker).await, 1);
    }
    cut(&broker).await;
    assert_eq!(rung_after_check(&broker).await, 1);
    broker.clock.advance(HOUR);
    assert_eq!(rung_after_check(&broker).await, 2);
}

/// Nor does restarting the server in between, whether it saw the log whole or not.
#[tokio::test]
async fn a_restart_does_not_shorten_the_hour() {
    let mut broker = broker().await;
    for is_seen_whole in [true, false] {
        let told = broker.capture.rung().len();
        assert_eq!(rung_after_check(&broker).await, told);
        cut(&broker).await;
        assert_eq!(rung_after_check(&broker).await, told + 1);
        put_back(&broker).await;
        if is_seen_whole {
            assert_eq!(rung_after_check(&broker).await, told + 1);
        }
        broker = broker.restart().await;
        cut(&broker).await;
        assert_eq!(rung_after_check(&broker).await, 0, "{is_seen_whole}");
        // The day's wait was for the refusal that is over.
        broker.clock.advance(HOUR);
        assert_eq!(rung_after_check(&broker).await, 1, "{is_seen_whole}");

        // That is over as well before the next case, once the whole log is read again a day
        // later: this server has not seen it whole yet.
        put_back(&broker).await;
        broker.clock.advance(DAY);
        assert_eq!(rung_after_check(&broker).await, 1, "{is_seen_whole}");
    }
}

/// A server that starts on the refused log its owner was told of goes on with the day's
/// wait, however often it is restarted.
#[tokio::test]
async fn a_restart_on_a_refused_log_does_not_repeat_the_notice() {
    let mut broker = broker().await;
    cut(&broker).await;
    assert_eq!(rung_after_check(&broker).await, 1);
    for _ in 0..2 {
        broker.clock.advance(HOUR);
        broker = broker.restart().await;
        assert_eq!(rung_after_check(&broker).await, 0);
    }
    broker.clock.advance(DAY - 2 * HOUR - 1);
    assert_eq!(rung_after_check(&broker).await, 0);
    broker.clock.advance(1);
    assert_eq!(rung_after_check(&broker).await, 1);
}

/// Changing the database, as whoever changed the log can, does not silence it.
#[tokio::test]
async fn a_running_server_does_not_ask_the_database_whether_the_owner_was_told() {
    let broker = broker().await;
    // The first check is the server's start, which reads the database.
    assert_eq!(rung_after_check(&broker).await, 0);
    let now = broker.state().clock.now();
    sqlx::query("INSERT INTO audit_notices VALUES ('refused', $1, $1, 1) ON CONFLICT (trouble) DO UPDATE SET began_at=$1, tried_at=$1, delivered=1")
        .bind(now)
        .execute(&broker.state().pool)
        .await
        .unwrap();
    cut(&broker).await;
    assert_eq!(rung_after_check(&broker).await, 1);
    change(&broker.state().pool, "DROP TABLE audit_notices").await;
    broker.clock.advance(DAY);
    assert_eq!(rung_after_check(&broker).await, 2);
}

/// An outage of a moment says nothing of the log.
#[tokio::test]
async fn a_log_that_is_away_for_a_moment_is_not_reported() {
    let broker = broker().await;
    let pool = &broker.state().pool;
    for _ in 0..2 {
        change(pool, TAKE_AWAY).await;
        assert_eq!(rung_after_check(&broker).await, 0);
        broker.clock.advance(PATIENCE - 1);
        assert_eq!(rung_after_check(&broker).await, 0);
        change(pool, BRING_BACK).await;
        assert_eq!(rung_after_check(&broker).await, 0);
        broker.clock.advance(1);
    }
    broker.state().audit.append(denied()).await.unwrap();
}

#[tokio::test]
async fn a_log_that_stays_unavailable_is_told_after_some_minutes_and_then_daily() {
    let broker = broker().await;
    let pool = &broker.state().pool;
    change(pool, TAKE_AWAY).await;
    assert_eq!(rung_after_check(&broker).await, 0);
    broker.clock.advance(PATIENCE);
    assert_eq!(rung_after_check(&broker).await, 1);
    let bell = &broker.capture.rung()[0];
    assert_says(bell, "audit log unavailable", UNAVAILABLE);
    assert!(!bell.message.contains("tampered"), "{bell:?}");
    broker.clock.advance(DAY - 1);
    assert_eq!(rung_after_check(&broker).await, 1);
    broker.clock.advance(1);
    assert_eq!(rung_after_check(&broker).await, 2);

    // It was cut meanwhile, which does not wait for the other notice's hour or day.
    change(pool, BRING_BACK).await;
    cut(&broker).await;
    assert_eq!(rung_after_check(&broker).await, 3);
    let bell = &broker.capture.rung()[2];
    assert_says(bell, "audit log refused", REFUSED);
}

/// A database that no longer answers gives no error: whatever uses the log just waits.
#[tokio::test]
async fn a_log_that_never_answers_is_told_too() {
    let broker = broker().await;
    let requests = &broker.state().requests;
    requests.set_log_check_wait(Duration::from_millis(1)).await;
    let mut busy = broker.state().pool.begin().await.unwrap();
    sqlx::query("LOCK TABLE audit_entries IN ACCESS EXCLUSIVE MODE")
        .execute(&mut *busy)
        .await
        .unwrap();
    assert_eq!(rung_after_check(&broker).await, 0);
    broker.clock.advance(PATIENCE);
    assert_eq!(rung_after_check(&broker).await, 1);
    busy.rollback().await.unwrap();
}

/// What another process added is followed, and a cut of that is still found.
#[tokio::test]
async fn entries_of_another_process_are_followed() {
    let broker = broker().await;
    assert_eq!(rung_after_check(&broker).await, 0);
    let other = AuditLog::open(&broker.state().pool).await.unwrap();
    other.append(denied()).await.unwrap();
    assert_eq!(rung_after_check(&broker).await, 0);
    broker.state().audit.append(denied()).await.unwrap();
    cut(&broker).await;
    assert_eq!(rung_after_check(&broker).await, 1);
}

/// A server that starts ends what one before it left behind, so that doctor does not
/// report it, and keeps when the owner was told.
#[tokio::test]
async fn a_whole_log_ends_what_the_database_holds() {
    let broker = broker().await;
    let pool = &broker.state().pool;
    change(
        pool,
        "INSERT INTO audit_notices VALUES ('refused', 5, 6, 1), ('unavailable', 7, 8, 1)",
    )
    .await;
    assert_eq!(rung_after_check(&broker).await, 0);
    let left: Vec<(Option<i64>, Option<i64>, bool)> = sqlx::query_as(
        "SELECT began_at, tried_at, delivered = 1 FROM audit_notices ORDER BY trouble",
    )
    .fetch_all(pool)
    .await
    .unwrap();
    assert_eq!(left, [(None, Some(6), false), (None, Some(8), false)]);
}

/// What an earlier server stored holds a notice back also when it can only be read later.
#[tokio::test]
async fn a_notice_that_cannot_be_read_is_not_overwritten() {
    let broker = broker().await;
    let pool = &broker.state().pool;
    // Text in place of a time fails the read, not a write.
    change(
        pool,
        "ALTER TABLE audit_notices ALTER COLUMN began_at TYPE text",
    )
    .await;
    sqlx::query("INSERT INTO audit_notices VALUES ('refused', 'unreadable', $1, 1)")
        .bind(broker.state().clock.now())
        .execute(pool)
        .await
        .unwrap();
    assert_eq!(rung_after_check(&broker).await, 0);
    change(
        pool,
        "ALTER TABLE audit_notices ALTER COLUMN began_at TYPE bigint USING NULL::bigint",
    )
    .await;
    cut(&broker).await;
    assert_eq!(rung_after_check(&broker).await, 0);
    broker.clock.advance(HOUR);
    assert_eq!(rung_after_check(&broker).await, 1);
}

/// A write that reports a failure may have been made all the same.
#[tokio::test]
async fn trouble_that_is_over_is_cleared_after_a_failed_store() {
    let broker = broker().await;
    let pool = &broker.state().pool;
    assert_eq!(rung_after_check(&broker).await, 0);
    change(pool, "ALTER TABLE audit_notices RENAME TO notices_away").await;
    change(pool, TAKE_AWAY).await;
    assert_eq!(rung_after_check(&broker).await, 0);
    change(pool, "ALTER TABLE notices_away RENAME TO audit_notices").await;
    sqlx::query("INSERT INTO audit_notices VALUES ('unavailable', $1, NULL, 0)")
        .bind(broker.state().clock.now())
        .execute(pool)
        .await
        .unwrap();
    change(pool, BRING_BACK).await;
    assert_eq!(rung_after_check(&broker).await, 0);
    let began: Option<i64> = sqlx::query_scalar("SELECT began_at FROM audit_notices")
        .fetch_one(pool)
        .await
        .unwrap();
    assert_eq!(began, None);
}

/// The start of a server on `pool`, with a clock that the waits move. Calls `meanwhile`
/// at each wait with the seconds waited so far, and returns the log and how long that
/// took. Opening the log, or failing to, takes no time on that clock if `opens_at_once`.
async fn start(
    pool: &PgPool,
    owner: &CapturingNotifier,
    opens_at_once: bool,
    meanwhile: impl AsyncFn(i64),
) -> (AuditLog, i64) {
    let url = Url::parse("https://warden.example.ts.net").unwrap();
    let clock = ManualClock::new(1_800_000_000);
    let began = clock.now();
    let teller = Teller {
        notifier: owner,
        public_url: &url,
        clock: &clock,
    };
    let pause = async |wait: Wait| {
        if opens_at_once && matches!(wait, Wait::ForOpening(_)) {
            return std::future::pending().await;
        }
        let wait = i64::try_from(wait.duration().as_secs()).unwrap();
        assert!((1..=15).contains(&wait), "{wait}");
        // Nothing is due for a day, which is thousands of waits: each takes up to 4 hours
        // then, as on a machine that slept. What is told meanwhile is still counted.
        let quiet = PATIENCE + 60..PATIENCE + DAY - 60;
        let waited = clock.now() - began;
        let is_quiet = quiet.contains(&waited);
        let most = (4 * HOUR).min(quiet.end - waited);
        clock.advance(if is_quiet { most } else { wait });
        meanwhile(clock.now() - began).await;
    };
    let elapsed = || Duration::from_secs(u64::try_from(clock.now() - began).unwrap());
    let log = open_audit_or_tell(pool, teller, pause, elapsed).await;
    (log, clock.now() - began)
}

fn assert_says_not_started(owner: &CapturingNotifier) {
    let bell = &owner.rung()[0];
    let title = "not started, audit log unavailable";
    let parts = [
        "This began at least 5 minutes ago",
        "revoking included",
        "fsync",
    ];
    assert_says(bell, title, &parts);
}

/// A supervisor that restarts a server would not bring the database back sooner, so the
/// server stays up, and starts as soon as it can.
#[tokio::test]
async fn a_server_that_cannot_read_its_log_tells_after_some_minutes_then_daily_and_then_starts() {
    let dir = tempfile::tempdir().unwrap();
    let pool = new_database(&dir.path().join("warden.db")).await;
    let owner = CapturingNotifier::new();
    change(&pool, TAKE_AWAY).await;
    let back_at = PATIENCE + DAY + 30;
    let meanwhile = async |waited| {
        let told = usize::from(waited > PATIENCE) + usize::from(waited > PATIENCE + DAY);
        assert_eq!(owner.rung().len(), told, "{waited}");
        if waited == back_at {
            change(&pool, BRING_BACK).await;
        }
    };
    let (log, waited) = start(&pool, &owner, true, meanwhile).await;
    assert_eq!(waited, back_at);
    assert_says_not_started(&owner);
    log.append(denied()).await.unwrap();
}

/// Opening gives no error on a database that no longer answers: here all its connections
/// are taken.
#[tokio::test]
async fn a_log_that_never_finishes_opening_is_told_and_still_waited_for() {
    let dir = tempfile::tempdir().unwrap();
    let pool = new_database(&dir.path().join("warden.db")).await;
    let owner = CapturingNotifier::new();
    let mut taken = Vec::new();
    for _ in 0..pool.options().get_max_connections() {
        taken.push(pool.acquire().await.unwrap());
    }
    let taken = Mutex::new(taken);
    let meanwhile = async |waited| {
        assert_eq!(
            owner.rung().len(),
            usize::from(waited > PATIENCE),
            "{waited}"
        );
        if waited > PATIENCE {
            taken.lock().unwrap().clear();
            std::future::pending::<()>().await;
        }
    };
    let (log, waited) = start(&pool, &owner, false, meanwhile).await;
    assert_eq!(waited, PATIENCE + 15);
    assert_says_not_started(&owner);
    log.append(denied()).await.unwrap();
}

/// It is refused as any other, so that access can be ended before the import.
#[tokio::test]
async fn a_server_whose_old_log_was_not_imported_starts_and_gives_no_access() {
    let dir = tempfile::tempdir().unwrap();
    let pool = new_database(&dir.path().join("warden.db")).await;
    let file = dir.path().join("audit.jsonl");
    std::fs::write(&file, include_str!("../fixtures/audit-0.34.0.jsonl")).unwrap();
    let last = verify_file(&file).unwrap();
    sqlx::query("INSERT INTO audit_head (id, seq, hash) VALUES (1, 5, $1)")
        .bind(&last.hash)
        .execute(&pool)
        .await
        .unwrap();
    let owner = CapturingNotifier::new();
    let (log, waited) = start(&pool, &owner, true, async |_| ()).await;
    assert_eq!((waited, owner.rung().len()), (0, 0));
    let refused = log.append(denied()).await;
    assert!(
        matches!(refused, Err(AuditError::Refused(_))),
        "{refused:?}"
    );
    assert_eq!(audit_text(&pool).await, "");
}

/// The first sweep tells the owner of it, so the start does not.
#[tokio::test]
async fn a_refused_log_does_not_hold_up_the_start() {
    let dir = tempfile::tempdir().unwrap();
    let pool = new_database(&dir.path().join("warden.db")).await;
    let log = AuditLog::open(&pool).await.unwrap();
    for _ in 0..3 {
        log.append(denied()).await.unwrap();
    }
    change(&pool, FORGE).await;
    let owner = CapturingNotifier::new();
    let (log, waited) = start(&pool, &owner, true, async |_| ()).await;
    assert_eq!((waited, owner.rung().len()), (0, 0));
    let refused = log.append(denied()).await;
    assert!(
        matches!(refused, Err(AuditError::Refused(_))),
        "{refused:?}"
    );
}

#[tokio::test]
async fn a_server_on_a_refused_log_gives_no_access_and_still_ends_it() {
    Box::pin(refused_server(FORGE)).await;
}

/// Deleting every entry does not keep access from being ended. Importing the log then
/// leaves the entries that waited, and the server writes them after it.
#[tokio::test]
async fn a_server_whose_entries_were_all_deleted_ends_access_and_records_it_after_an_import() {
    let (broker, whole) = Box::pin(refused_server("DELETE FROM audit_entries")).await;
    // Of the revocation that is not in the log, then of the log itself.
    assert_eq!(rung_after_check(&broker).await, 2);
    assert_says(&broker.capture.rung()[1], "audit log refused", REFUSED);

    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("audit.jsonl");
    std::fs::write(&file, &whole).unwrap();
    let imported = import(&broker.state().pool, &file).await.unwrap();
    assert_eq!(
        broker
            .state()
            .requests
            .unwritten_entry_count()
            .await
            .unwrap(),
        2
    );

    broker.clock.advance(HOUR);
    let broker = broker.restart().await;
    let requests = broker.state().requests.clone();
    let (stop, stopped) = tokio::sync::watch::channel(false);
    let sweeper = tokio::spawn(warden_broker::requests::sweep_loop(
        requests.clone(),
        Duration::from_secs(3600),
        stopped,
    ));
    test_wait::within_hang("the waiting entries are written", async {
        while requests.unwritten_entry_count().await.unwrap() > 0 {
            tokio::task::yield_now().await;
        }
    })
    .await;
    stop.send(true).unwrap();
    sweeper.await.unwrap();

    let written = audit_text(&broker.state().pool).await;
    let after = written.strip_prefix(std::str::from_utf8(&whole).unwrap());
    let after = after.expect("the entries follow the imported ones");
    for part in ["\"denied\"", "\"grant_revoked\"", "written late"] {
        assert!(after.contains(part), "{part}: {after}");
    }
    assert!(verify(&broker.state().pool).await.unwrap().seq > imported.seq);
}

/// A server that starts on a log that `damage` made it refuse: whatever has to be recorded
/// first is refused, and what ends access works, its entry waiting in the database. Returns
/// it with the log as it was before.
async fn refused_server(damage: &'static str) -> (TestBroker, Vec<u8>) {
    let broker = TestBroker::new().await;
    broker
        .backend
        .set_api_secret(FakeBackend::example_api_secret(), "not-a-real-secret");
    let key = broker.add_agent("bot").await;
    let bot = AgentName::try_from("bot".to_owned()).unwrap();
    let request = TestBroker::api_request("github", "list issues", Window::M15);
    let (approved, token) = broker.create_request("bot", request).await;
    let done = broker.approve(&token, Window::M15).await;
    assert_eq!(done.status, StatusCode::OK, "{}", done.body);

    let (waiting, _) = broker
        .create_request(
            "bot",
            TestBroker::commit_signing_request("sign my commits", Window::D30),
        )
        .await;
    broker.wait_for_audit_kind("notified", 2).await;
    let mut whole = Vec::new();
    export(&broker.state().pool, &mut whole).await.unwrap();
    change(&broker.state().pool, damage).await;
    let left = audit_text(&broker.state().pool).await;

    let broker = broker.restart().await;
    let requests = &broker.state().requests;
    let status = async |id: &Id| requests.status(&bot, id, Duration::ZERO).await.unwrap();
    let RequestStatus::Approved(grant) = status(&approved.id).await else {
        panic!("the grant outlives the restart");
    };
    let call = format!("/v1/grants/{}/http", grant.grant_id);
    let body = json!({
        "method": "GET", "url": "https://api.example.com/issues", "headers": [], "body_b64": null,
    });
    for (path, body) in [
        (
            "/v1/requests",
            serde_json::to_value(TestBroker::pi_request("restart the job", Window::M15)).unwrap(),
        ),
        (call.as_str(), body),
    ] {
        let refused = broker.api_post_json(&key, path, &body).await;
        // Not the 502 of a call that was sent.
        assert_eq!(
            (refused.status, refused.body.as_str()),
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                r#"{"error":"internal error"}"#
            ),
            "{path}"
        );
    }
    let code = broker.state().passkeys.create_enrollment_code().await;
    assert!(code.is_err(), "a code would let in another passkey");

    let page = broker.get("/grants").await;
    assert_eq!(page.status, StatusCode::OK, "{}", page.body);
    let denial = format!("/pending/{}/deny", waiting.id);
    let denial = broker.post_json(&denial, &json!({})).await;
    assert_eq!(denial.status, StatusCode::OK, "{}", denial.body);
    assert_eq!(status(&waiting.id).await, RequestStatus::Denied);
    let revoked = requests.revoke_grant(&grant.grant_id, "owner").await;
    assert_eq!(revoked.unwrap(), AuditOutcome::Missing);
    assert_eq!(status(&approved.id).await, RequestStatus::Revoked);
    assert_eq!(requests.unwritten_entry_count().await.unwrap(), 2);
    assert_eq!(audit_text(&broker.state().pool).await, left);
    (broker, whole)
}

/// The real server, on a log that was cut: it stays up and tells the owner.
#[tokio::test(flavor = "multi_thread")]
async fn the_server_runs_on_a_log_that_was_cut_and_tells_the_owner() {
    let dir = tempfile::tempdir().unwrap();
    let pool = store::open(&dir.path().join("warden.db")).await.unwrap();
    let audit = AuditLog::open(&pool).await.unwrap();
    for _ in 0..3 {
        audit.append(denied()).await.unwrap();
    }
    change(&pool, CUT).await;
    let left = audit_text(&pool).await;
    let notifier = MockServer::start().await;
    Mock::given(path("/topic"))
        .respond_with(ResponseTemplate::new(200))
        .mount(&notifier)
        .await;
    let files = crate::local_backend_support::Files::new();
    files.policy("");
    let mut server = tokio::process::Command::new(env!("CARGO_BIN_EXE_warden-server"));
    server
        .arg("serve")
        .env_clear()
        .envs(warden_broker::testkit::postgres_env())
        // Only `cargo llvm-cov` sets this: without it, this process reports no coverage.
        .envs(std::env::var_os("LLVM_PROFILE_FILE").map(|file| ("LLVM_PROFILE_FILE", file)))
        .env(
            "WARDEN_DEPLOYMENT",
            store::fixture::setting(dir.path().join("warden.db")),
        )
        .env("WARDEN_PUBLIC_URL", "https://warden.example.ts.net")
        .env("WARDEN_OWNER_LOGIN", "owner@example.com")
        .env("WARDEN_SECRET_BACKEND", "local")
        .env("WARDEN_LOCAL_POLICY_FILE", &files.settings.policy_file)
        .env("WARDEN_LOCAL_SECRETS_DIR", &files.settings.secrets_dir)
        .env("WARDEN_NOTIFY", "ntfy")
        .env(
            "WARDEN_NOTIFY_NTFY_URL",
            format!("{}/topic", notifier.uri()),
        )
        .env("WARDEN_API_LISTEN", "127.0.0.1:0")
        .env("WARDEN_APPROVAL_LISTEN", "127.0.0.1:0")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .kill_on_drop(true);
    let mut server = server.spawn().unwrap();
    let sent = async || notifier.received_requests().await.unwrap();
    test_wait::within_hang("the owner is told", async {
        while sent().await.is_empty() {
            tokio::task::yield_now().await;
        }
    })
    .await;
    let pid = i32::try_from(server.id().unwrap()).unwrap();
    let pid = rustix::process::Pid::from_raw(pid).unwrap();
    rustix::process::kill_process(pid, rustix::process::Signal::TERM).unwrap();
    // It was still there, and stops as asked.
    let status = test_wait::within_hang("the server stops", server.wait()).await;
    assert!(status.unwrap().success());
    let sent = sent().await;
    assert_eq!(sent.len(), 1, "{sent:?}");
    let body = String::from_utf8(sent[0].body.clone()).unwrap();
    assert!(body.contains("tampered"), "{body}");
    assert_eq!(audit_text(&pool).await, left);
}
