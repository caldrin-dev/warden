use std::future::{Future as _, poll_fn};
use std::task::Poll;

use url::Url;
use warden_broker_proto::{AgentName, Window};

use super::super::insert::Attached;
use super::{
    AUDIT_EVERY_SECS, Asker, LimitRefusal, MINTS_AT_LIMIT, NEW_AT_LIMIT, NOTICE_EVERY_SECS,
    PENDING_AT_LIMIT, Refusals, RequestError, RequestLimits, Steps, Tally, check, due,
    history_link, wait_until,
};
use crate::requests::Clock as _;
use crate::requests::tests::{rows_read, seed_calls_of_a_rule};
use crate::store;
use crate::testkit::TestBroker;

fn agent(name: &str) -> AgentName {
    name.parse().unwrap()
}

const PENDING: LimitRefusal = LimitRefusal::Pending {
    max: 1,
    retry_after_secs: 1,
};
const RATE: LimitRefusal = LimitRefusal::Rate {
    max: 1,
    window_secs: 60,
    retry_after_secs: 1,
};

const fn tally(pending: u64, rate: u64) -> Tally {
    Tally { pending, rate }
}

#[test]
fn first_refusal_is_audited_and_told_then_held_back() {
    let refusals = Refusals::default();
    let bot = agent("bot");
    assert_eq!(
        refusals.note(&bot, PENDING, 1000),
        Steps {
            audit: Some(tally(1, 0)),
            notify: true
        }
    );
    for _ in 0..3 {
        assert_eq!(
            refusals.note(&bot, RATE, 1000 + AUDIT_EVERY_SECS - 1),
            Steps {
                audit: None,
                notify: false
            }
        );
    }
    assert_eq!(
        refusals.note(&bot, PENDING, 1000 + AUDIT_EVERY_SECS),
        Steps {
            audit: Some(tally(1, 3)),
            notify: false
        }
    );
}

#[test]
fn notice_is_due_again_only_after_an_hour() {
    let refusals = Refusals::default();
    let bot = agent("bot");
    assert!(refusals.note(&bot, RATE, 1000).notify);
    assert!(
        !refusals
            .note(&bot, RATE, 1000 + NOTICE_EVERY_SECS - 1)
            .notify
    );
    assert!(refusals.note(&bot, RATE, 1000 + NOTICE_EVERY_SECS).notify);
}

#[test]
fn one_agent_being_refused_changes_nothing_for_another() {
    let refusals = Refusals::default();
    assert!(refusals.note(&agent("bot"), RATE, 1000).notify);
    assert_eq!(
        refusals.note(&agent("other"), PENDING, 1000),
        Steps {
            audit: Some(tally(1, 0)),
            notify: true
        }
    );
}

#[test]
fn flush_takes_only_what_is_due_unless_asked_for_all() {
    let refusals = Refusals::default();
    let bot = agent("bot");
    let nothing: [(AgentName, Tally); 0] = [];
    refusals.note(&bot, RATE, 1000);
    // Recorded with the first refusal: nothing is held back.
    assert_eq!(refusals.take_due(1000 + AUDIT_EVERY_SECS, true), nothing);
    refusals.note(&bot, RATE, 1001);
    assert_eq!(refusals.take_due(1001, false), nothing);
    assert_eq!(
        refusals.take_due(1000 + AUDIT_EVERY_SECS, false),
        [(bot.clone(), tally(0, 1))]
    );
    assert_eq!(
        refusals.take_due(1000 + 2 * AUDIT_EVERY_SECS, false),
        nothing
    );
    refusals.note(&bot, PENDING, 1000 + AUDIT_EVERY_SECS + 1);
    assert_eq!(
        refusals.take_due(1000 + AUDIT_EVERY_SECS + 1, true),
        [(bot, tally(1, 0))]
    );
}

#[test]
fn a_clock_set_back_makes_things_due_rather_than_silent() {
    assert!(due(Some(1000), 999, 60));
    assert!(due(None, 0, 60));
    assert!(!due(Some(1000), 1059, 60));
    assert!(due(Some(1000), 1060, 60));
}

#[test]
fn waits_are_stated_within_bounds() {
    assert_eq!(wait_until(1100, 1000, 600), 100);
    assert_eq!(wait_until(1000, 1000, 600), 1);
    assert_eq!(wait_until(900, 1000, 600), 1);
    // A row dated far ahead of the clock.
    assert_eq!(wait_until(5000, 1000, 600), 600);
    assert_eq!(wait_until(i64::MAX, i64::MIN, 600), 600);
    assert_eq!(wait_until(i64::MIN, i64::MAX, 600), 1);
}

#[test]
fn refusals_say_what_to_do_and_when() {
    let pending = LimitRefusal::Pending {
        max: 5,
        retry_after_secs: 90,
    };
    assert_eq!(pending.retry_after_secs(), 90);
    assert_eq!(
        pending.to_string(),
        "too many pending requests: at most 5 per agent. Cancel one or wait for the owner; a slot frees within 90 s"
    );
    let rate = LimitRefusal::Rate {
        max: 10,
        window_secs: 600,
        retry_after_secs: 42,
    };
    assert_eq!(rate.retry_after_secs(), 42);
    assert_eq!(
        rate.to_string(),
        "too many new requests: at most 10 every 600 s, cancelled, refused and failed ones included. Try again in 42 s"
    );
    let mints = LimitRefusal::Mints {
        max: 10,
        window_secs: 600,
        retry_after_secs: 42,
    };
    assert_eq!(mints.retry_after_secs(), 42);
    assert_eq!(
        mints.to_string(),
        "too many GitHub token calls under an automatic approval: at most 10 every 600 s, refused and failed ones included. Try again in 42 s"
    );
    let calls = LimitRefusal::LaunchCalls {
        max: 7,
        retry_after_secs: 42,
    };
    assert_eq!(calls.retry_after_secs(), 42);
    assert_eq!(
        calls.to_string(),
        "the automatic approval rule for this call was used for 7 calls today, its limit; such calls fail until 00:00 UTC, in 42 s. warden tries once a day to notify the owner"
    );
}

#[test]
fn a_device_gets_ten_tokens_a_second() {
    assert_eq!(crate::requests::TOKEN_CALLS.get(), 600);
    let calls = LimitRefusal::TokenCalls {
        max: 600,
        period_secs: 60,
        retry_after_secs: 40,
    };
    assert_eq!(
        calls.to_string(),
        "too many GitHub token calls: at most 600 every 60 s for all of this agent's sessions. Try again in 40 s"
    );
}

#[test]
fn history_link_keeps_a_path_prefix() {
    let link = |base: &str| history_link(&Url::parse(base).unwrap()).unwrap();
    assert_eq!(
        link("https://warden.example.ts.net/").as_str(),
        "https://warden.example.ts.net/history"
    );
    assert_eq!(
        link("https://warden.example.ts.net/w/").as_str(),
        "https://warden.example.ts.net/w/history"
    );
}

#[tokio::test]
async fn a_database_that_cannot_be_read_refuses_the_request() {
    let dir = tempfile::tempdir().unwrap();
    let pool = store::open(&dir.path().join("warden.db")).await.unwrap();
    let mut conn = pool.acquire().await.unwrap();
    sqlx::query("ALTER TABLE requests RENAME TO requests_gone")
        .execute(&mut *conn)
        .await
        .unwrap();
    let got = check(
        &mut conn,
        &super::RequestOverrides::default(),
        &agent("bot"),
        Asker::Agent(None),
        "slot",
        1000,
    )
    .await;
    assert!(matches!(got, Err(RequestError::Db(_))), "{got:?}");
}

#[tokio::test]
async fn partial_override_cannot_conflict_with_an_edited_limit() {
    let broker = TestBroker::new().await;
    let state = broker.state();
    let overrides = super::RequestOverrides {
        max_pending: Some(8),
        ..Default::default()
    };
    let effective = overrides.check(&state.pool).await.unwrap();
    assert!(effective.contains("WARDEN_REQUEST_MAX_PENDING_PER_AGENT"));
    assert!(!effective.contains("WARDEN_REQUEST_MAX_NEW_PER_AGENT"));
    sqlx::query("UPDATE request_limits SET max_new=6")
        .execute(&state.pool)
        .await
        .unwrap();
    assert!(matches!(
        overrides.check(&state.pool).await,
        Err(RequestError::Corrupt(_))
    ));
}

#[tokio::test]
async fn live_request_limits_keep_the_github_window_independent() {
    let broker = TestBroker::new().await;
    broker.add_agent("bot").await;
    let bot = agent("bot");
    let state = broker.state();
    let start = broker.clock.now();
    for _ in 0..10 {
        state.requests.reserve_mint(&bot).await.unwrap();
    }
    for _ in 0..60 {
        state.requests.reserve_place(&bot).await.unwrap();
    }
    assert!(matches!(
        state.requests.reserve_place(&bot).await,
        Err(RequestError::Limited(LimitRefusal::Rate {
            retry_after_secs: 60,
            ..
        }))
    ));
    broker.clock.set(start + 60);
    state.requests.reserve_place(&bot).await.unwrap();
    assert!(matches!(
        state.requests.reserve_mint(&bot).await,
        Err(RequestError::Limited(LimitRefusal::Mints {
            retry_after_secs: 540,
            ..
        }))
    ));
    sqlx::query("UPDATE request_limits SET max_pending=1, max_new=1, mint_max_new=11")
        .execute(&state.pool)
        .await
        .unwrap();
    state.requests.reserve_mint(&bot).await.unwrap();
    assert!(matches!(
        state.requests.reserve_place(&bot).await,
        Err(RequestError::Limited(LimitRefusal::Rate { max: 1, .. }))
    ));
    sqlx::query("DELETE FROM request_limits")
        .execute(&state.pool)
        .await
        .unwrap();
    broker.clock.set(start + 3601);
    assert!(matches!(
        state.requests.reserve_place(&bot).await,
        Err(RequestError::Db(_))
    ));
    assert!(matches!(
        state.requests.reserve_mint(&bot).await,
        Err(RequestError::Db(_))
    ));
}

#[tokio::test]
async fn limit_lookups_read_through_the_agent_index() {
    let dir = tempfile::tempdir().unwrap();
    let pool = store::open(&dir.path().join("warden.db")).await.unwrap();
    crate::requests::tests::seed_history(&pool).await;
    // A busy agent with enough recent activity for the limit to matter.
    sqlx::raw_sql(
        "INSERT INTO agents(name,key_hash,created_at) VALUES('bot','bot-hash',-10000);
        UPDATE requests SET agent='bot', status='pending', expires_at=300 WHERE rowid BETWEEN 2000 AND 2250;
        UPDATE automatic_checks SET agent='bot' WHERE rowid BETWEEN 2000 AND 2250;
        ANALYZE requests; ANALYZE automatic_checks;",
    )
    .execute(&pool)
    .await
    .unwrap();
    // The historic rows are settled, allowing PostgreSQL index-only scans.
    sqlx::query("VACUUM (ANALYZE) requests, automatic_checks")
        .execute(&pool)
        .await
        .unwrap();
    for (sql, index) in [
        (PENDING_AT_LIMIT, "requests_pending_agent_created_at"),
        (NEW_AT_LIMIT, "automatic_checks_recent"),
        (MINTS_AT_LIMIT, "automatic_checks_recent"),
    ] {
        // Test-only: `sql` is one of this module's constant queries.
        let query = sqlx::query_scalar(sqlx::AssertSqlSafe(format!("EXPLAIN (FORMAT JSON) {sql}")))
            .bind("bot")
            .bind(-9_000_i64)
            .bind(0_i64)
            .bind(0_i64);
        let query = if sql == NEW_AT_LIMIT {
            query.bind(true).bind(None::<i64>)
        } else {
            query
        };
        let plan: sqlx::types::Json<serde_json::Value> = query.fetch_one(&pool).await.unwrap();
        let mut pending = vec![&plan[0]["Plan"]];
        let mut indexed = false;
        while let Some(step) = pending.pop() {
            indexed |= step["Index Name"] == index;
            // Merge Append lists a Sort Key even when both inputs are ordered.
            assert!(
                !matches!(
                    step["Node Type"].as_str().unwrap(),
                    "Sort" | "Incremental Sort" | "Seq Scan"
                ),
                "{plan:?}"
            );
            if let Some(children) = step["Plans"].as_array() {
                pending.extend(children);
            }
        }
        assert!(indexed, "{plan:?}");
    }
}

/// However many calls of rules the agent made in the window.
#[tokio::test]
async fn the_limit_is_checked_without_reading_the_calls_of_rules() {
    let dir = tempfile::tempdir().unwrap();
    let pool = store::open(&dir.path().join("warden.db")).await.unwrap();
    seed_calls_of_a_rule(&pool).await;
    sqlx::raw_sql(
        "INSERT INTO requests(id,agent,fingerprint,dedupe_key,body,approval_token_hash,status,
                              created_at,expires_at)
            SELECT 'asked-'||i,'bot','f','bot|'||i,'{}','t'||i,'approved',i*100,i*100+900
            FROM generate_series(1,20) i;
        ANALYZE agents, passkeys, automatic_rules, automatic_rule_versions, requests,
            history_repositories, proxy_operations, automatic_decisions;",
    )
    .execute(&pool)
    .await
    .unwrap();
    // Test-only: the statement is one of this module's constant queries.
    let explained = sqlx::AssertSqlSafe(format!("EXPLAIN (ANALYZE, FORMAT JSON) {NEW_AT_LIMIT}"));
    let query = sqlx::query_scalar(explained)
        .bind("bot")
        .bind(0_i64)
        .bind(9_i64)
        .bind(6_000_i64)
        .bind(true)
        .bind(None::<i64>);
    let read = rows_read(&pool, query).await;
    assert!(read < 20.0, "{read} rows");
}

#[tokio::test]
async fn places_are_taken_before_github_is_asked_even_if_no_grant_is_created() {
    let broker = TestBroker::with_request_limits(RequestLimits {
        max_pending: 1,
        max_new: 2,
        window_secs: 300,
    })
    .await;
    broker.add_agent("bot").await;
    broker.backend.set_api_secret(
        crate::testkit::FakeBackend::example_api_secret(),
        "not-a-real-secret",
    );
    let bot = agent("bot");
    let state = broker.state();
    let (a, b, c) = tokio::join!(
        state.requests.reserve_place(&bot),
        state.requests.reserve_place(&bot),
        state.requests.reserve_place(&bot),
    );
    let counted = [a, b, c];
    assert_eq!(counted.iter().filter(|result| result.is_ok()).count(), 2);
    assert_eq!(
        counted
            .iter()
            .filter(|result| matches!(
                result,
                Err(RequestError::Limited(LimitRefusal::Rate { .. }))
            ))
            .count(),
        1
    );
    broker.clock.advance(300);
    state.requests.reserve_place(&bot).await.unwrap();
    broker
        .create_request(
            "bot",
            TestBroker::api_request("github", "read status", Window::M15),
        )
        .await;
    let limited = state.requests.reserve_place(&bot).await;
    assert!(matches!(
        limited,
        Err(RequestError::Limited(LimitRefusal::Pending { .. }))
    ));
}

/// A clock that was wrong for a while must not hold back an agent until it catches
/// up.
#[tokio::test]
async fn places_dated_ahead_of_a_repaired_clock_do_not_count() {
    let broker = TestBroker::with_request_limits(RequestLimits {
        max_pending: 1,
        max_new: 1,
        window_secs: 300,
    })
    .await;
    broker.add_agent("bot").await;
    let bot = agent("bot");
    let state = broker.state();
    let now = broker.clock.now();
    broker.clock.set(crate::requests::FAR_FUTURE);
    state.requests.reserve_place(&bot).await.unwrap();
    state.requests.reserve_mint(&bot).await.unwrap();
    broker.clock.set(now);
    state.requests.reserve_place(&bot).await.unwrap();
    state.requests.reserve_mint(&bot).await.unwrap();
    assert!(matches!(
        state.requests.reserve_place(&bot).await,
        Err(RequestError::Limited(LimitRefusal::Rate { .. }))
    ));
    assert!(matches!(
        state.requests.reserve_mint(&bot).await,
        Err(RequestError::Limited(LimitRefusal::Mints { .. }))
    ));
    // Only the two that count are left.
    let left: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM automatic_checks")
        .fetch_one(&state.pool)
        .await
        .unwrap();
    assert_eq!(left, 2);
}

/// A create that queued for the write lock counts what was added while it
/// waited. If it read the clock before taking the lock, those rows would
/// look newer than itself, be taken for the work of a clock set back, and
/// go uncounted.
#[tokio::test]
async fn a_create_queued_for_the_write_lock_counts_what_it_waited_for() {
    let broker = TestBroker::with_request_limits(RequestLimits {
        max_pending: 10,
        max_new: 1,
        window_secs: 300,
    })
    .await;
    broker.add_agent("bot").await;
    let state = broker.state();

    let mut holder = state.pool.acquire().await.unwrap();
    sqlx::raw_sql("BEGIN; SELECT pg_advisory_xact_lock(hashtextextended(current_schema(), 0))")
        .execute(&mut *holder)
        .await
        .unwrap();

    // One poll runs everything up to the wait for the lock, which `holder`
    // keeps from being granted, so any earlier clock read happens now.
    let bot = agent("bot");
    let req = TestBroker::api_request("github", "triage issue 42", Window::M15);
    let create = state
        .requests
        .insert(&bot, &req, "subject", "slot", "token", Attached::default());
    tokio::pin!(create);
    poll_fn(|cx| {
        assert!(create.as_mut().poll(cx).is_pending());
        Poll::Ready(())
    })
    .await;

    broker.clock.advance(1);
    sqlx::query(
        "INSERT INTO requests (id, agent, fingerprint, dedupe_key, body, \
                 approval_token_hash, status, created_at, expires_at) \
                 VALUES ('earlier', 'bot', 'f', 'other-slot', '{}', 'h', 'pending', $1, $1 + 900)",
    )
    .bind(broker.clock.now())
    .execute(&mut *holder)
    .await
    .unwrap();
    sqlx::query("COMMIT").execute(&mut *holder).await.unwrap();

    assert!(matches!(
        create.await,
        Err(RequestError::Limited(LimitRefusal::Rate { .. }))
    ));
}
