//! The daily use budget of a grant.

use std::path::Path;
use std::sync::Arc;

use warden_broker_proto::{AgentName, Id, SecretName};

use super::DailyUse;
use crate::audit::AuditLog;
use crate::notify::Notifier;
use crate::requests::{RequestError, Requests};
use crate::store;
use crate::testkit::{CapturingNotifier, FakeBackend, LongErrorNotifier, ManualClock};

const DAY: i64 = 86_400;

struct Fixture {
    requests: Requests,
    clock: Arc<ManualClock>,
    notifier: Arc<CapturingNotifier>,

    _dir: tempfile::TempDir,
}

async fn fixture(limit: u32) -> Fixture {
    let dir = tempfile::tempdir().unwrap();

    let clock = Arc::new(ManualClock::new(10 * DAY + 5));
    let notifier = Arc::new(CapturingNotifier::new());
    let requests = open(dir.path(), clock.clone(), notifier.clone())
        .await
        .with_proxy_calls_per_day(limit);
    Fixture {
        requests,
        clock,
        notifier,

        _dir: dir,
    }
}

async fn open(dir: &Path, clock: Arc<ManualClock>, notifier: Arc<dyn Notifier>) -> Requests {
    let pool = store::open(&dir.join("warden.db")).await.unwrap();
    let audit = Arc::new(AuditLog::open(&pool).await.unwrap());
    Requests::new(
        pool,
        audit,
        Arc::new(FakeBackend::new()),
        notifier,
        "https://warden.example.ts.net/".parse().unwrap(),
        clock,
        None,
    )
}

/// A bare grant row: its request and agent do not matter here.
async fn grant(requests: &Requests, id: &str) -> Id {
    let mut conn = requests.pool.acquire().await.unwrap();
    sqlx::query("SET session_replication_role = replica")
        .execute(&mut *conn)
        .await
        .unwrap();
    sqlx::query(
        "INSERT INTO grants (id, request_id, agent, window_secs, not_before, not_after, view) \
                 VALUES ($1, $2, 'a', 900, 0, 9999999999, '{}')",
    )
    .bind(id)
    .bind(format!("r{}", &id[1..]))
    .execute(&mut *conn)
    .await
    .unwrap();
    Id::try_from(id.to_owned()).unwrap()
}

fn call() -> DailyUse {
    DailyUse::ProxyCall {
        secret: SecretName::try_from("home-api".to_owned()).unwrap(),
    }
}

#[tokio::test]
async fn take_daily_use_stops_at_the_limit_and_resets_the_next_day() {
    let f = fixture(2).await;
    let grant = grant(&f.requests, "11111111111111111111111111111111").await;
    assert!(f.requests.take_daily_use(&grant, &call()).await.unwrap());
    assert!(f.requests.take_daily_use(&grant, &call()).await.unwrap());
    assert!(!f.requests.take_daily_use(&grant, &call()).await.unwrap());
    assert!(!f.requests.take_daily_use(&grant, &call()).await.unwrap());
    f.clock.advance(DAY);
    assert!(f.requests.take_daily_use(&grant, &call()).await.unwrap());
    assert!(f.requests.take_daily_use(&grant, &call()).await.unwrap());
    assert!(!f.requests.take_daily_use(&grant, &call()).await.unwrap());
}

#[tokio::test]
async fn take_daily_use_holds_for_concurrent_takes() {
    let f = fixture(3).await;
    let grant = grant(&f.requests, "11111111111111111111111111111111").await;
    let kind = call();
    let mut tasks = tokio::task::JoinSet::new();
    for _ in 0..5 {
        let (requests, grant, kind) = (f.requests.clone(), grant.clone(), kind.clone());
        tasks.spawn(async move { requests.take_daily_use(&grant, &kind).await });
    }
    let mut granted = 0;
    while let Some(done) = tasks.join_next().await {
        if done.unwrap().unwrap() {
            granted += 1;
        }
    }
    assert_eq!(granted, 3);
}

#[tokio::test]
async fn take_daily_use_counts_per_grant() {
    let f = fixture(1).await;
    let first = grant(&f.requests, "11111111111111111111111111111111").await;
    let second = grant(&f.requests, "22222222222222222222222222222222").await;
    assert!(f.requests.take_daily_use(&first, &call()).await.unwrap());
    assert!(!f.requests.take_daily_use(&first, &call()).await.unwrap());
    assert!(f.requests.take_daily_use(&second, &call()).await.unwrap());
}

/// A rule has columns and a limit of its own, whatever a grant with the same ID used.
#[tokio::test]
async fn a_rule_stops_at_its_own_limit_and_is_told_once_a_day() {
    let mut f = fixture(1).await;
    f.requests = f.requests.with_launch_calls_per_day(2);
    let rule = grant(&f.requests, "11111111111111111111111111111111").await;
    let mut conn = f.requests.pool.acquire().await.unwrap();
    sqlx::raw_sql(
        "SET session_replication_role = replica;
         INSERT INTO automatic_rules (id, agent, repository, extras, revision, state, generation)
         VALUES ('11111111111111111111111111111111', 'a', 'operation:x', '', 1, 'enabled', 1)",
    )
    .execute(&mut *conn)
    .await
    .unwrap();
    drop(conn);
    let kind = DailyUse::LaunchCall {
        target: "scheduler".parse().unwrap(),
    };
    assert!(f.requests.take_daily_use(&rule, &call()).await.unwrap());
    for left in [true, true, false, false] {
        let taken = f.requests.take_daily_use(&rule, &kind).await.unwrap();
        assert_eq!(taken, left);
    }
    assert_eq!(f.requests.secs_to_next_day(), 86_395);

    let agent = AgentName::try_from("build-agent".to_owned()).unwrap();
    for day in 1..=2 {
        for _ in 0..2 {
            f.requests.daily_limit_reached(&agent, &rule, &kind).await;
        }
        let bell = f.notifier.next().await;
        assert_eq!(
            bell.message,
            "An automatic approval rule was used for 2 of its calls to scheduler today, so \
             further calls of that type fail until 00:00 UTC. If you do not expect this many, \
             remove the rule, or pause it to be asked about each call. If you do, raise \
             WARDEN_LAUNCH_MAX_CALLS_PER_DAY on the server."
        );
        assert_eq!(bell.url.as_str(), "https://warden.example.ts.net/automatic");
        assert_eq!(f.notifier.rung().len(), day);
        let log = crate::testkit::audit_text(&f.requests.pool).await;
        assert_eq!(
            log.matches("launch_call_limit_reached").count(),
            day,
            "{log}"
        );
        f.clock.advance(DAY);
    }
    assert!(f.requests.take_daily_use(&rule, &kind).await.unwrap());
}

#[tokio::test]
async fn the_limit_is_recorded_and_told_once_a_day() {
    let f = fixture(7).await;
    let grant = grant(&f.requests, "11111111111111111111111111111111").await;
    let agent = AgentName::try_from("build-agent".to_owned()).unwrap();
    f.requests
        .daily_limit_reached(&agent, &grant, &call())
        .await;
    f.requests
        .daily_limit_reached(&agent, &grant, &call())
        .await;
    let bell = f.notifier.next().await;
    assert_eq!(bell.title, "warden: build-agent reached its API call limit");
    assert_eq!(
        bell.message,
        "It made 7 calls with home-api today, so its calls fail until 00:00 UTC. If you do \
         not expect this many, revoke its grant."
    );
    assert_eq!(bell.url.as_str(), "https://warden.example.ts.net/grants");
    assert_eq!(f.notifier.rung().len(), 1, "told once for the day");
    let log = crate::testkit::audit_text(&f.requests.pool).await;
    assert_eq!(log.matches("proxy_call_limit_reached").count(), 1, "{log}");

    f.clock.advance(DAY);
    f.requests
        .daily_limit_reached(&agent, &grant, &call())
        .await;
    let log = crate::testkit::audit_text(&f.requests.pool).await;
    assert_eq!(log.matches("proxy_call_limit_reached").count(), 2, "{log}");
}

#[tokio::test]
async fn the_budget_survives_a_restart() {
    let f = fixture(2).await;
    let grant = grant(&f.requests, "11111111111111111111111111111111").await;
    assert!(f.requests.take_daily_use(&grant, &call()).await.unwrap());
    assert!(f.requests.take_daily_use(&grant, &call()).await.unwrap());
    // A new `Requests` on the same database, as after a restart.
    let audit = Arc::new(AuditLog::open(&f.requests.pool).await.unwrap());
    let restarted = Requests::new(
        f.requests.pool.clone(),
        audit,
        Arc::new(FakeBackend::new()),
        f.notifier.clone(),
        "https://warden.example.ts.net/".parse().unwrap(),
        f.clock.clone(),
        None,
    )
    .with_proxy_calls_per_day(2);
    assert!(!restarted.take_daily_use(&grant, &call()).await.unwrap());
}

#[tokio::test]
async fn a_storage_error_refuses_the_use() {
    let f = fixture(2).await;
    let grant = grant(&f.requests, "11111111111111111111111111111111").await;
    f.requests.pool.close().await;
    let refused = f.requests.take_daily_use(&grant, &call()).await;
    assert!(matches!(refused, Err(RequestError::Db(_))), "{refused:?}");
}

#[tokio::test]
async fn a_long_notice_error_is_cut_in_its_entry() {
    let dir = tempfile::tempdir().unwrap();
    let clock = Arc::new(ManualClock::new(10 * DAY + 5));
    // Each quote takes 2 bytes once written as JSON.
    let notifier = Arc::new(LongErrorNotifier("\"".repeat(2000)));
    let requests = open(dir.path(), clock, notifier).await;
    let grant = grant(&requests, "11111111111111111111111111111111").await;
    let agent = AgentName::try_from("build-agent".to_owned()).unwrap();
    requests.notify_daily_limit(&agent, &grant, &call()).await;
    let log = crate::testkit::audit_text(&requests.pool).await;
    let entry = log
        .lines()
        .map(|l| serde_json::from_str::<serde_json::Value>(l).unwrap()["event"].clone())
        .find(|e| e["type"] == "error")
        .expect("an error entry");
    assert_eq!(entry["context"], "API call limit notice");
    let message = entry["message"].as_str().unwrap();
    let kept = message.strip_suffix(" (truncated)").expect("marked as cut");
    assert!(
        kept.starts_with(&format!("grant {grant}: long-error request failed: \"")),
        "{message}"
    );
    let written = serde_json::to_string(kept).unwrap().len() - 2;
    assert!((511..=512).contains(&written), "{written} bytes: {message}");
}
