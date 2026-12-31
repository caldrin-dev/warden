use std::cell::Cell;

use sqlx::{AssertSqlSafe, PgPool, Postgres, Transaction};
use tokio::time::Instant;
use warden_broker_proto::Window;

use super::*;
use crate::audit::tests::dead_connection::{DiesAt, through_relay};
use crate::requests::sweep_loop;
use crate::test_wait::{until, within_hang};
use crate::testkit::TestBroker;

/// Longest that work may be stuck in a test that waits for that in real time.
const SOON_MS: u64 = 300;

fn works() -> [Arc<Work>; 3] {
    ["a", "b", "c"].map(|what| Arc::new(Work::new(what)))
}

#[tokio::test]
async fn a_panic_leaves_the_sweep_under_way_for_good_and_frees_a_lock() {
    let sweep = Arc::new(Work::new("sweep"));
    let lock = WatchedLock::new("lock");
    let (sweeping, held) = (Arc::clone(&sweep), lock.clone());
    let broken = tokio::spawn(async move {
        let _sweep = sweeping.begin_or_break_off();
        let held = held.lock().await;
        held.work.wait_for(async { panic!("a bug") }).await;
    });
    assert!(broken.await.unwrap_err().is_panic());
    assert!(sweep.step().is_some(), "the sweep is gone, and seems idle");
    assert_eq!(lock.work.step(), None, "nobody holds the lock");
    drop(lock.lock().await);
    assert_eq!(lock.work.step(), None);
    drop(sweep.begin_or_break_off());
}

/// Each try can take as long as one that works.
#[tokio::test]
async fn each_rule_that_could_not_be_cut_is_progress() {
    let broker = TestBroker::new().await;
    broker.add_agent("bot").await;
    let requests = &broker.state().requests;
    let dir = tempfile::tempdir().unwrap();
    // Without the file, every rule is to be stopped.
    let missing = Some(dir.path().join("rules.toml"));
    requests.configure_github_file(missing).await.unwrap();
    let scope = serde_json::json!({
        "agent": "bot", "key_fingerprint": "SHA256:example", "cap": Window::M15,
        "expires_at": null,
        "target": { "installation": {
            "app_digest": "example", "installation_id": 7, "permissions": "all" } },
    });
    for slot in ["first", "second"] {
        let id = warden_broker_proto::Id::random();
        sqlx::query(
            "INSERT INTO automatic_rules \
             (id, agent, repository, extras, revision, generation, state) \
             VALUES ($1, 'bot', $2, 'all', 1, 1, 'enabled')",
        )
        .bind(id.as_str())
        .bind(slot)
        .execute(&requests.pool)
        .await
        .unwrap();
        sqlx::query("INSERT INTO automatic_rule_versions VALUES ($1, 1, $2, 'passkey', 1)")
            .bind(id.as_str())
            .bind(scope.to_string())
            .execute(&requests.pool)
            .await
            .unwrap();
    }
    sqlx::raw_sql(
        "CREATE TRIGGER refuse BEFORE UPDATE ON automatic_rules
         FOR EACH ROW EXECUTE FUNCTION test_refuse()",
    )
    .execute(&requests.pool)
    .await
    .unwrap();
    let _sweep = requests.sweeping.begin();
    let before = requests.sweeping.step().unwrap();
    let cut = requests.sync_github_file().await;
    assert!(
        matches!(cut, Err(crate::requests::RequestError::Db(_))),
        "{cut:?}"
    );
    assert_eq!(requests.sweeping.step(), Some(before + 2 * 2));

    // Now both are cut, and the log takes neither entry: whether it did is read for each.
    sqlx::raw_sql(
        "DROP TRIGGER refuse ON automatic_rules;
         CREATE TRIGGER refuse BEFORE INSERT ON audit_entries
         FOR EACH ROW EXECUTE FUNCTION test_refuse()",
    )
    .execute(&requests.pool)
    .await
    .unwrap();
    let before = requests.sweeping.step().unwrap();
    requests.sync_github_file().await.unwrap();
    assert_eq!(requests.unwritten_entry_count().await.unwrap(), 2);
    assert_eq!(requests.sweeping.step(), Some(before + 2 * 2 + 2 * 2));
}

/// A sweep that panics ends the process, although no connection died.
#[tokio::test]
async fn a_sweep_that_broke_off_ends_the_process() {
    let _soon = STUCK_AFTER_MS.lower(SOON_MS);
    let broker = TestBroker::new().await;
    let requests = broker.state().requests.clone();
    let (stop, stopped) = watch::channel(false);
    let (exit, exited) = tokio::sync::oneshot::channel();
    let breaks_off = move || -> Instant { panic!("a bug in the sweep") };
    let every = Duration::from_secs(3600);
    // The first call is before the loop, so this one is made in a sweep.
    let mut calls = 0;
    let clock = move || {
        calls += 1;
        if calls == 1 {
            Instant::now()
        } else {
            breaks_off()
        }
    };
    let sweeping =
        crate::requests::expiry::sweep_with_clock(requests.clone(), every, stopped.clone(), clock);
    let ended = tokio::spawn(sweeping).await;
    assert!(ended.unwrap_err().is_panic());
    let watching = requests.watch(stopped, move || exit.send(()).unwrap());
    within_hang("the watchdog giving up", watching).await;
    exited.await.unwrap();
    drop(stop);
}

/// What `warden-server` starts, with something else than the end of the process.
#[tokio::test]
async fn the_server_watches_the_sweep_that_it_starts() {
    let _soon = STUCK_AFTER_MS.lower(SOON_MS);
    let broker = TestBroker::new().await;
    let requests = broker.state().requests.clone();
    let blocking = block(&requests.pool, "native_requests").await;
    let (stop, stopped) = watch::channel(false);
    let (exit, exited) = tokio::sync::oneshot::channel();
    let every = Duration::from_secs(3600);
    let sweeper = requests.start_sweeping(every, &stopped, move || exit.send(()).unwrap());
    within_hang("the exit", exited).await.unwrap();
    blocking.rollback().await.unwrap();
    stop.send(true).unwrap();
    within_hang("the sweep stopping", sweeper).await.unwrap();
}

/// The time of those that write before it is not the writer's own.
#[tokio::test]
async fn a_writer_that_waits_for_its_turn_is_not_under_way() {
    let broker = TestBroker::new().await;
    let requests = broker.state().requests.clone();
    let event = serde_json::json!({ "type": "denied", "id": "00112233445566778899aabbccddeeff" });
    sqlx::query("INSERT INTO unwritten_audit (event, took_effect_at) VALUES ($1, 1)")
        .bind(event.to_string())
        .execute(&requests.pool)
        .await
        .unwrap();
    let stall = requests.audit.stall_appends(|_| true);
    let writing = requests.clone();
    let writing = tokio::spawn(async move { writing.flush_waiting_entries().await });
    within_hang("the entry waiting", stall.until_holding(1)).await;
    assert!(requests.entry_writer.try_lock().is_err());
    assert_eq!(requests.entry_writer.work.step(), None);
    drop(stall);
    within_hang("the writer", writing).await.unwrap();
    until("the entry being written", || {
        requests.entry_writer.try_lock().is_ok()
    })
    .await;
    assert_eq!(requests.unwritten_entry_count().await.unwrap(), 0);
}

/// Have an entry in memory only: the database takes it neither into the log nor to wait.
async fn hold_an_entry(pool: &PgPool, audit: &crate::audit::AuditLog) {
    for table in ["audit_entries", "unwritten_audit"] {
        let refuse = format!(
            "CREATE TRIGGER refuse BEFORE INSERT ON {table}
             FOR EACH ROW EXECUTE FUNCTION test_refuse()"
        );
        sqlx::raw_sql(AssertSqlSafe(refuse))
            .execute(pool)
            .await
            .unwrap();
    }
    let id = warden_broker_proto::Id::random();
    let event = crate::audit::AuditEvent::Denied { id, app: None };
    within_hang("the entry", audit.append_late(event)).await;
    assert_eq!(audit.queued_entries(), 1);
}

/// Have the database take entries again.
async fn take_entries(pool: &PgPool) {
    sqlx::raw_sql("DROP TRIGGER refuse ON audit_entries; DROP TRIGGER refuse ON unwritten_audit")
        .execute(pool)
        .await
        .unwrap();
}

/// What is in memory only is written first, as when the server is stopped.
#[tokio::test]
async fn what_is_held_back_is_written_before_the_exit() {
    let _soon = STUCK_AFTER_MS.lower(SOON_MS);
    let broker = TestBroker::new().await;
    let requests = broker.state().requests.clone();
    let held = requests.recorded_change.lock().await;
    hold_an_entry(&requests.pool, &requests.audit).await;
    take_entries(&requests.pool).await;
    given_up(&requests).await;
    assert_eq!(requests.audit.queued_entries(), 0);
    assert_eq!(broker.audit_events("denied").await.len(), 1);
    drop(held);
}

/// The connection that was to write it is dead too.
#[tokio::test]
async fn a_database_that_hangs_delays_the_exit_by_a_few_seconds_only() {
    let _soon = STUCK_AFTER_MS.lower(SOON_MS);
    let broker = TestBroker::new().await;
    let mut requests = broker.state().requests.clone();
    let sockets = tempfile::tempdir_in("/tmp").unwrap();
    let dies_at = DiesAt::default();
    let relayed = through_relay(&requests.pool, sockets.path(), &dies_at).await;
    requests.audit = Arc::new(crate::audit::AuditLog::open(&relayed).await.unwrap());
    hold_an_entry(&requests.pool, &requests.audit).await;
    *dies_at.lock().unwrap() = Some("INSERT INTO audit_entries");
    take_entries(&requests.pool).await;

    let held = requests.recorded_change.lock().await;
    let (_stop, stopped) = watch::channel(false);
    let (exit, exited) = tokio::sync::oneshot::channel();
    let watching = requests.clone();
    tokio::spawn(async move {
        watching
            .watch(stopped, move || exit.send(()).unwrap())
            .await;
    });
    until("the flush hanging", || dies_at.lock().unwrap().is_none()).await;
    let start = Instant::now();
    crate::test_wait::pass(FLUSH_WAIT).await;
    within_hang("the exit", exited).await.unwrap();
    let took = start.elapsed();
    // Without a limit of its own, the flush waits as long as for any commit.
    assert!(took < crate::audit::STATEMENT_WAIT / 2, "{took:?}");
    drop(held);
}

#[tokio::test(start_paused = true)]
async fn a_flush_that_hangs_or_panics_does_not_keep_the_process() {
    let start = Instant::now();
    before_exit(std::future::pending()).await;
    let took = start.elapsed();
    assert!(took >= FLUSH_WAIT && took < FLUSH_WAIT * 2, "{took:?}");
    before_exit(async { panic!("a bug in the flush") }).await;
}

/// Whether one of `works` is found stuck within an hour, and which.
async fn found([a, b, c]: &[Arc<Work>; 3]) -> Option<&'static str> {
    let hour = Duration::from_secs(3600);
    tokio::time::timeout(hour, stuck([a, b, c])).await.ok()
}

#[tokio::test(start_paused = true)]
async fn work_that_stops_moving_is_found_soon_after_the_limit() {
    let works = works();
    drop(works[0].begin());
    let _stuck = works[1].begin();
    let start = Instant::now();
    assert_eq!(found(&works).await, Some("b"));
    let limit = Duration::from_millis(STUCK_AFTER_MS.get());
    let took = start.elapsed();
    assert!(took >= limit && took < limit + limit / 10, "{took:?}");
}

#[tokio::test(start_paused = true)]
async fn work_that_moves_or_is_not_under_way_is_never_stuck() {
    let works = works();
    let nearly = Duration::from_millis(STUCK_AFTER_MS.get()) * 9 / 10;
    let moving = async {
        let sweep = works[0].begin();
        loop {
            // One holder after the other, each for long.
            let _held = works[1].begin();
            tokio::time::sleep(nearly).await;
            sweep.moved();
        }
    };
    // Something else can move work that nobody does.
    works[2].moved();
    tokio::select! {
        found = found(&works) => assert_eq!(found, None),
        () = moving => {}
    }
}

#[tokio::test(start_paused = true)]
async fn a_process_that_was_frozen_gets_its_time_again() {
    let works = works();
    let _slow = works[0].begin();
    let limit = Duration::from_millis(STUCK_AFTER_MS.get());
    let mut found = std::pin::pin!(found(&works));
    tokio::select! {
        biased;
        _ = &mut found => panic!("found at once"),
        () = tokio::task::yield_now() => {}
    }
    // One late tick, whatever the time that went by.
    tokio::time::advance(limit * 5).await;
    tokio::select! {
        biased;
        _ = &mut found => panic!("found by the time alone"),
        () = tokio::time::sleep(limit / 2) => {}
    }
    assert_eq!(found.await, Some("a"));
}

/// Wait until the watchdog of `requests` gives up. The caller lowered the limit.
async fn given_up(requests: &Requests) {
    let (_stop, stopped) = watch::channel(false);
    let has_given_up = Cell::new(false);
    let watching = requests.watch(stopped, || has_given_up.set(true));
    within_hang("the watchdog giving up", watching).await;
    assert!(has_given_up.get());
}

#[tokio::test]
async fn a_lock_held_for_too_long_ends_the_process_and_waiting_for_it_does_not_count() {
    let broker = TestBroker::new().await;
    let requests = broker.state().requests.clone();
    let held = requests.recorded_change.lock().await;
    let first = requests.recorded_change.work.step();
    let mut waiting = std::pin::pin!(requests.recorded_change.lock());
    tokio::select! {
        biased;
        _ = &mut waiting => panic!("two hold the lock"),
        () = tokio::task::yield_now() => {}
    }
    assert_eq!(requests.recorded_change.work.step(), first);

    let (stop, stopped) = watch::channel(false);
    stop.send(true).unwrap();
    let watching = requests.watch(stopped, || panic!("gave up during a stop"));
    within_hang("the watch ending", watching).await;

    let _soon = STUCK_AFTER_MS.lower(SOON_MS);
    given_up(&requests).await;
    drop(held);
    assert_ne!(requests.recorded_change.work.step(), first);
    drop(waiting.await);
    assert_eq!(requests.recorded_change.work.step(), None);
}

/// Have every statement on `table` wait until the result is dropped.
async fn block(pool: &PgPool, table: &str) -> Transaction<'static, Postgres> {
    let mut tx = pool.begin().await.unwrap();
    let lock = format!("LOCK TABLE {table} IN ACCESS EXCLUSIVE MODE");
    sqlx::raw_sql(AssertSqlSafe(lock))
        .execute(&mut *tx)
        .await
        .unwrap();
    tx
}

/// Sweep once with `requests`, for as long as the sender is kept.
fn sweep_once(requests: &Requests) -> watch::Sender<bool> {
    let (stop, stopped) = watch::channel(false);
    let hour = Duration::from_secs(3600);
    tokio::spawn(sweep_loop(requests.clone(), hour, stopped));
    stop
}

#[tokio::test]
async fn a_sweep_reports_each_step_and_one_that_never_ends_ends_the_process() {
    let _soon = STUCK_AFTER_MS.lower(SOON_MS);
    let broker = TestBroker::new().await;
    let requests = broker.state().requests.clone();
    let expiry = block(&requests.pool, "native_requests").await;
    let _entries = block(&requests.pool, "unwritten_audit").await;
    let _stop = sweep_once(&requests);
    let step = || requests.sweeping.step();
    // It reached the first of the two, which is past the file of rules.
    until("the sweep reaching expiry", || step() == Some(3)).await;
    given_up(&requests).await;
    expiry.rollback().await.unwrap();
    // Past all seven signs of progress.
    until("the sweep reaching the waiting entries", || {
        step() == Some(1 + 7 * 2)
    })
    .await;
}

/// The work that hangs once a connection dies.
#[derive(Clone, Copy, Debug)]
enum Hangs {
    Sweep,
    Change,
    Entries,
}

/// Have a connection die at `statement`, and wait until the watchdog gives up.
async fn dies(hangs: Hangs, statement: &'static str) {
    let broker = TestBroker::new().await;
    broker.add_agent("bot").await;
    let (created, _) = broker
        .create_request("bot", TestBroker::pi_request("restart", Window::M15))
        .await;
    // A short path: that of a socket has a small limit.
    let sockets = tempfile::tempdir_in("/tmp").unwrap();
    let dies_at = DiesAt::default();
    let mut requests = broker.state().requests.clone();
    requests.pool = through_relay(&requests.pool, sockets.path(), &dies_at).await;
    *dies_at.lock().unwrap() = Some(statement);

    let mut stop = None;
    let working = requests.clone();
    let work = match hangs {
        Hangs::Sweep => {
            stop = Some(sweep_once(&requests));
            &requests.sweeping
        }
        Hangs::Change => {
            tokio::spawn(async move { working.replace_link(&created.id).await });
            &requests.recorded_change.work
        }
        Hangs::Entries => {
            tokio::spawn(async move { working.flush_waiting_entries().await });
            &requests.entry_writer.work
        }
    };
    until("the connection dying", || dies_at.lock().unwrap().is_none()).await;
    assert!(work.step().is_some(), "{hangs:?} is not watched");
    given_up(&requests).await;
    drop(stop);
}

#[tokio::test]
async fn a_connection_that_dies_silently_ends_the_process() {
    let _soon = STUCK_AFTER_MS.lower(SOON_MS);
    // At once, as each has a database of its own.
    tokio::join!(
        Box::pin(dies(Hangs::Sweep, "DELETE FROM native_requests")),
        Box::pin(dies(Hangs::Change, "SELECT id FROM requests WHERE (id =")),
        Box::pin(dies(Hangs::Entries, "FROM unwritten_audit WHERE id >")),
    );
}

#[tokio::test]
async fn a_waiting_entry_that_was_written_is_progress() {
    let broker = TestBroker::new().await;
    let requests = broker.state().requests.clone();
    let event = serde_json::json!({ "type": "denied", "id": "00112233445566778899aabbccddeeff" });
    for _ in 0..3 {
        sqlx::query("INSERT INTO unwritten_audit (event, took_effect_at) VALUES ($1, 1)")
            .bind(event.to_string())
            .execute(&requests.pool)
            .await
            .unwrap();
    }
    let writing = &requests.entry_writer.work;
    let before = writing.step.load(Ordering::Relaxed);
    requests.flush_waiting_entries().await;
    assert_eq!(requests.unwritten_entry_count().await.unwrap(), 0);
    // `flush_waiting_entries` first tries the lock, then holds it for the three entries.
    assert_eq!(writing.step.load(Ordering::Relaxed), before + 2 + 2 + 3 * 2);
}
