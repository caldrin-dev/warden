use std::sync::Arc;

use sqlx::PgPool;
use tempfile::TempDir;
use warden_broker_proto::AgentName;

use super::{Allowance, AuditThrottles, FlushHeld, Summary, Throttle};
use crate::audit::{AuditEvent, AuditLog};
use crate::store;

fn agent(name: &str) -> AgentName {
    name.parse().unwrap()
}

fn refusal(agent: &AgentName) -> AuditEvent {
    AuditEvent::CommitSigningRefused {
        agent: agent.clone(),
        grant_id: None,
        reason: "test".to_owned(),
        payload_sha256: None,
    }
}

fn held(agent: AgentName, count: u64) -> AuditEvent {
    AuditEvent::CommitSigningRefusalsHeld { agent, count }
}

fn aggregate(keys: u64, count: u64) -> AuditEvent {
    AuditEvent::Error {
        context: "aggregate".to_owned(),
        message: format!("{keys} {count}"),
    }
}

fn per_key(per_key: u32, overall: Option<u32>) -> Arc<Throttle<AgentName, u64>> {
    Throttle::new(
        "test refusals",
        Allowance { per_key, overall },
        Summary::PerKey(held),
    )
}

async fn open() -> (Database, AuditLog) {
    let dir = TempDir::new().unwrap();
    let pool = store::open(&dir.path().join("warden.db")).await.unwrap();
    let log = AuditLog::open(&pool).await.unwrap();
    (Database { _dir: dir, pool }, log)
}

/// A log whose database is gone.
async fn broken() -> AuditLog {
    let (database, log) = open().await;
    database.pool.close().await;
    log
}

struct Database {
    _dir: TempDir,
    pool: PgPool,
}

/// The `event` of every line written so far.
async fn entries(database: &Database) -> Vec<serde_json::Value> {
    crate::testkit::audit_entries(&database.pool)
        .await
        .into_iter()
        .map(|mut line| line["event"].take())
        .collect()
}

async fn of_type(database: &Database, kind: &str) -> Vec<serde_json::Value> {
    crate::testkit::audit_events(&database.pool, kind).await
}

async fn record(t: &Throttle<AgentName, u64>, log: &AuditLog, key: &AgentName, now: i64) {
    t.record(log, key, now, 1, refusal(key)).await;
}

#[tokio::test]
async fn per_key_allowance_writes_then_counts() {
    let (dir, log) = open().await;
    let t = per_key(30, None);
    let bot = agent("bot");
    for _ in 0..32 {
        record(&t, &log, &bot, 1000).await;
    }
    assert_eq!(of_type(&dir, "commit_signing_refused").await.len(), 30);
    t.flush(&log, 1030, false).await;
    assert_eq!(of_type(&dir, "commit_signing_refusals_held").await.len(), 0);
    t.flush(&log, 1060, false).await;
    let summaries = of_type(&dir, "commit_signing_refusals_held").await;
    assert_eq!(summaries.len(), 1);
    assert_eq!(summaries[0]["count"], 2);
    t.flush(&log, 1120, false).await;
    assert_eq!(of_type(&dir, "commit_signing_refusals_held").await.len(), 1);
}

#[tokio::test]
async fn another_key_has_its_own_allowance() {
    let (dir, log) = open().await;
    let t = per_key(1, None);
    let (bot, other) = (agent("bot"), agent("other"));
    for _ in 0..3 {
        record(&t, &log, &bot, 1000).await;
    }
    record(&t, &log, &other, 1000).await;
    assert_eq!(of_type(&dir, "commit_signing_refused").await.len(), 2);
    assert!(t.note(&bot, 1060, 1));
    assert!(!t.note(&other, 1059, 1));
}

#[tokio::test]
async fn overall_allowance_binds_across_keys() {
    let (dir, log) = open().await;
    let t = per_key(5, Some(10));
    for name in ["a", "b", "c"] {
        let key = agent(name);
        for _ in 0..5 {
            record(&t, &log, &key, 1000).await;
        }
    }
    assert_eq!(of_type(&dir, "commit_signing_refused").await.len(), 10);
    t.flush(&log, 1060, false).await;
    let total: u64 = of_type(&dir, "commit_signing_refusals_held")
        .await
        .iter()
        .map(|event| event["count"].as_u64().unwrap())
        .sum();
    assert_eq!(total, 5);
}

fn aggregate_throttle(
    max_keys: usize,
    per_key: u32,
    overall: Option<u32>,
) -> Arc<Throttle<u32, u64>> {
    Throttle::new(
        "test refusals",
        Allowance { per_key, overall },
        Summary::Aggregate {
            max_keys,
            event: aggregate,
        },
    )
}

#[tokio::test]
async fn aggregate_writes_one_summary_for_all_keys() {
    let (dir, log) = open().await;
    let t = aggregate_throttle(4, 1, Some(2));
    for key in 0..100 {
        t.record(&log, &key, 1000, 1, aggregate(0, 0)).await;
    }
    assert_eq!(entries(&dir).await.len(), 2);
    t.flush(&log, 1030, false).await;
    assert_eq!(entries(&dir).await.len(), 2);
    t.flush(&log, 1060, false).await;
    let events = entries(&dir).await;
    assert_eq!(events.len(), 3);
    assert_eq!(events[2]["message"], "5 98");
    t.flush(&log, 1120, false).await;
    assert_eq!(entries(&dir).await.len(), 3);
}

#[tokio::test]
async fn a_failed_flush_keeps_the_count() {
    let (dir, log) = open().await;

    let broken = broken().await;
    let t = per_key(1, None);
    let bot = agent("bot");
    for _ in 0..4 {
        record(&t, &log, &bot, 1000).await;
    }
    t.flush(&broken, 1060, false).await;
    assert_eq!(of_type(&dir, "commit_signing_refusals_held").await.len(), 0);
    t.flush(&log, 1061, false).await;
    let summaries = of_type(&dir, "commit_signing_refusals_held").await;
    assert_eq!(summaries.len(), 1);
    assert_eq!(summaries[0]["count"], 3);
    t.flush(&log, 1062, true).await;
    assert_eq!(of_type(&dir, "commit_signing_refusals_held").await.len(), 1);
}

#[tokio::test]
async fn a_failed_aggregate_flush_keeps_the_tally() {
    let (dir, log) = open().await;

    let broken = broken().await;
    let t = aggregate_throttle(4, 1, Some(2));
    for key in 0..100 {
        t.record(&log, &key, 1000, 1, aggregate(0, 0)).await;
    }
    t.flush(&broken, 1060, false).await;
    assert_eq!(entries(&dir).await.len(), 2);
    t.flush(&log, 1061, false).await;
    let events = entries(&dir).await;
    assert_eq!(events.len(), 3);
    assert_eq!(events[2]["message"], "5 98");
    t.flush(&log, 1062, true).await;
    assert_eq!(entries(&dir).await.len(), 3);
}

#[tokio::test]
async fn a_sustained_flood_writes_each_minutes_count_once_it_is_over() {
    let (dir, log) = open().await;
    let t = per_key(1, None);
    let bot = agent("bot");
    for now in 1000..=1200 {
        record(&t, &log, &bot, now).await;
        if now == 1090 {
            t.flush(&log, now, false).await;
            let summaries = of_type(&dir, "commit_signing_refusals_held").await;
            assert_eq!(summaries.len(), 1);
            assert_eq!(summaries[0]["count"], 59);
        }
    }
    t.flush(&log, 1201, true).await;
    // 201 records, and one written in each of the minutes from 1000, 1060, 1120
    // and 1180.
    let total: u64 = of_type(&dir, "commit_signing_refusals_held")
        .await
        .iter()
        .map(|event| event["count"].as_u64().unwrap())
        .sum();
    assert_eq!(total, 197);
    t.flush(&log, 1300, true).await;
    assert_eq!(of_type(&dir, "commit_signing_refusals_held").await.len(), 2);
}

#[tokio::test]
async fn a_sustained_aggregate_flood_writes_each_minutes_summary_once_it_is_over() {
    let (dir, log) = open().await;
    let t = aggregate_throttle(3, 1, Some(2));
    for now in 1000..=1200 {
        let key = u32::try_from(now).unwrap();
        t.record(&log, &key, now, 1, aggregate(0, 0)).await;
        assert!(t.lock().keys.len() <= 3);
        if now == 1090 {
            t.flush(&log, now, false).await;
            let events = entries(&dir).await;
            // Two written in each of two minutes, then the summary of the first
            // minute's other 58, for the three keys held and one more for the rest.
            assert_eq!(events.len(), 5);
            assert_eq!(events[4]["message"], "4 58");
        }
    }
    t.flush(&log, 1201, true).await;
    let tally: u64 = entries(&dir)
        .await
        .iter()
        .filter_map(|event| event["message"].as_str())
        .filter(|message| *message != "0 0")
        .map(|message| message.split(' ').nth(1).unwrap().parse::<u64>().unwrap())
        .sum();
    // 201 records, and two written in each of four minutes.
    assert_eq!(tally, 193);
}

#[tokio::test]
async fn flush_all_writes_counts_before_their_minute_is_over() {
    let (dir, log) = open().await;
    let t = per_key(1, None);
    let bot = agent("bot");
    for _ in 0..3 {
        record(&t, &log, &bot, 1000).await;
    }
    t.flush(&log, 1001, true).await;
    let summaries = of_type(&dir, "commit_signing_refusals_held").await;
    assert_eq!(summaries.len(), 1);
    assert_eq!(summaries[0]["count"], 2);
}

#[tokio::test]
async fn a_clock_set_back_starts_a_new_minute() {
    let t = per_key(2, None);
    let bot = agent("bot");
    assert!(t.note(&bot, 1000, 1));
    assert!(t.note(&bot, 1000, 1));
    assert!(!t.note(&bot, 1000, 1));
    assert!(t.note(&bot, 900, 1));
}

#[tokio::test]
async fn a_clock_set_back_starts_a_new_overall_minute() {
    let t = per_key(5, Some(2));
    let (a, b, c) = (agent("a"), agent("b"), agent("c"));
    assert!(t.note(&a, 1000, 1));
    assert!(t.note(&b, 1000, 1));
    assert!(!t.note(&c, 1000, 1));
    assert!(t.note(&c, 900, 1));
}

#[tokio::test]
async fn registry_flushes_every_registered_throttle() {
    let (dir, log) = open().await;
    let (first, second) = (per_key(1, None), per_key(1, None));
    let registry = AuditThrottles::default();
    registry.register(first.clone());
    registry.register(second.clone());
    let bot = agent("bot");
    for t in [&first, &second] {
        for _ in 0..2 {
            record(t, &log, &bot, 1000).await;
        }
    }
    registry.flush(&log, 1060, false).await;
    assert_eq!(of_type(&dir, "commit_signing_refusals_held").await.len(), 2);
}
