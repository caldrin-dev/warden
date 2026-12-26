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
    until("the sweep reaching the waiting entries", || {
        step() == Some(9)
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
        Box::pin(dies(Hangs::Change, "SELECT 1 FROM requests WHERE id")),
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
