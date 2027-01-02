//! What each filter by outcome finds among thousands of calls that a rule approved, and how much
//! it reads for that.

use std::sync::Arc;

use futures_util::future::join_all;
use sqlx::PgPool;

use super::{Filter, OUTCOMES, history_statement};
use crate::audit::AuditLog;
use crate::requests::Requests;
use crate::requests::tests::{rows_read, seed_calls_of_a_rule};
use crate::store;
use crate::testkit::{CapturingNotifier, FakeBackend, ManualClock};

/// When the pages are opened.
const NOW: i64 = 10_000;

/// Calls of the rule that did not end with an answer, and requests of every other kind. Each id
/// says what it is, padded to the length of an id.
async fn seed(pool: &PgPool) {
    seed_calls_of_a_rule(pool).await;
    sqlx::raw_sql(
        "UPDATE proxy_operations SET phase='approved', http_status=NULL
            WHERE operation IN ('op-10','op-20','op-30');
        UPDATE proxy_operations SET live_until=20000 WHERE operation IN ('op-20','op-30');
        UPDATE proxy_operations SET generation='closed' WHERE operation='op-30';
        INSERT INTO proxy_closed VALUES('agent:bot','closed');
        UPDATE proxy_operations SET phase='revoked', http_status=NULL, stopped=true,
            ended_by='launch closed' WHERE operation='op-40';
        UPDATE proxy_operations SET phase='revoked', http_status=NULL, stopped=true,
            ended_by='caller timeout' WHERE operation='op-50';
        UPDATE proxy_operations SET phase='consumed', http_status=NULL, stopped=true,
            ended_by='caller timeout' WHERE operation='op-60';
        UPDATE proxy_operations SET phase='consumed', http_status=NULL WHERE operation='op-70';
        INSERT INTO requests(id,agent,fingerprint,dedupe_key,body,approval_token_hash,status,
                             created_at,expires_at,ended_by)
            SELECT id,'other','f','other|'||id,
                '{\"access\":{\"kind\":\"release\",\"repository\":\"example/other\"}}',
                CASE WHEN id='reused' THEN 'automatic:' ELSE '' END||id,status,at,20000,ended_by
            FROM (VALUES ('pending','pending',15,NULL),
                         ('denied','denied',25,'owner'),
                         ('denied-later','denied',35,'owner'),
                         ('cancelled','cancelled',45,'agent'),
                         ('given-up','cancelled',55,'caller timeout'),
                         ('expired','expired',65,'no answer'),
                         ('failed','error',75,'not notified'),
                         ('refused','error',85,NULL),
                         ('granted','approved',95,NULL),
                         ('run-out','approved',105,NULL),
                         ('revoked','revoked',115,NULL),
                         ('reused','approved',125,NULL)) v(id,status,at,ended_by);
        INSERT INTO github_request_refusals VALUES('refused','not allowed');
        INSERT INTO grants(id,request_id,agent,window_secs,not_before,not_after,view,revoked_at)
            VALUES('g1','granted','other',900,95,20000,'{}',NULL),
                  ('g2','run-out','other',900,105,1005,'{}',NULL),
                  ('g3','revoked','other',900,115,20000,'{}',200);
        INSERT INTO automatic_decisions(request_id,rule_id,revision,grant_id,reused)
            VALUES('reused',repeat('a',32),1,'g1',1);
        ANALYZE agents, passkeys, automatic_rules, automatic_rule_versions, requests,
            history_repositories, proxy_operations, automatic_decisions, proxy_closed,
            github_request_refusals, grants;",
    )
    .execute(pool)
    .await
    .unwrap();
}

async fn requests(pool: &PgPool) -> Requests {
    Requests::new(
        pool.clone(),
        Arc::new(AuditLog::open(pool).await.unwrap()),
        Arc::new(FakeBackend::new()),
        Arc::new(CapturingNotifier::new()),
        "https://warden.example.ts.net/".parse().unwrap(),
        Arc::new(ManualClock::new(NOW)),
        None,
    )
}

/// The ids of what `filter` finds, newest first.
async fn found(requests: &Requests, filter: &Filter, limit: u32) -> Vec<String> {
    let (rows, _) = requests.history_rows(filter, limit).await.unwrap();
    rows.iter()
        .map(|row| sqlx::Row::get::<String, _>(row, "id"))
        .collect()
}

fn outcome(outcome: &str) -> Filter {
    Filter {
        outcome: outcome.to_owned(),
        ..Filter::default()
    }
}

/// What the owner finds under each outcome that is rare among calls of rules, newest first.
const RARE: [(&str, &[&str]); 9] = [
    ("reused", &["reused"]),
    ("refused", &["refused"]),
    ("pending", &["pending"]),
    ("denied", &["denied-later", "denied"]),
    ("cancelled", &["cancelled"]),
    ("caller_timeout", &["call-60", "given-up", "call-50"]),
    ("expired", &["run-out", "expired", "call-10"]),
    ("revoked", &["revoked", "call-50", "call-40", "call-30"]),
    ("error", &["failed"]),
];

#[tokio::test]
async fn each_outcome_finds_its_requests_among_the_calls_of_a_rule() {
    let dir = tempfile::tempdir().unwrap();
    let pool = store::open(&dir.path().join("warden.db")).await.unwrap();
    seed(&pool).await;
    let requests = &requests(&pool).await;
    // Nothing here changes what is stored, so a few sessions share the questions.
    let some = RARE.chunks(3).map(async |some| {
        for &(name, expected) in some {
            let got = found(requests, &outcome(name), 100).await;
            assert_eq!(got, expected, "{name}");

            for (agent, repository, prefix) in [
                ("bot", "", "call-"),
                ("", "EXAMPLE/service", "call-"),
                ("other", "example/other", ""),
            ] {
                let filter = Filter {
                    agent: agent.to_owned(),
                    repository: repository.to_owned(),
                    ..outcome(name)
                };
                let of_rule = prefix == "call-";
                let narrowed: Vec<_> = expected
                    .iter()
                    .filter(|id| id.starts_with("call-") == of_rule)
                    .copied()
                    .collect();
                let got = found(requests, &filter, 100).await;
                assert_eq!(got, narrowed, "{name}, {agent}, {repository}");
            }
        }
    });
    join_all(some).await;
    for name in ["", "automatic", "approved"] {
        let newest = found(requests, &outcome(name), 2).await;
        assert_eq!(newest, ["call-4000", "call-3999"], "{name}");
    }
    let limited = found(requests, &outcome("limited"), 100).await;
    assert_eq!(limited, Vec::<String>::new());
    let told = RARE.map(|(name, _)| name);
    let others = ["", "automatic", "approved", "limited"];
    let known = |name: &str| told.contains(&name) || others.contains(&name);
    assert!(OUTCOMES.iter().all(|(name, _)| known(name)));
}

/// The owner opens these pages on a small server that can hold a million calls of rules.
#[tokio::test]
async fn a_rare_outcome_is_found_without_reading_the_calls_of_rules() {
    let dir = tempfile::tempdir().unwrap();
    let pool = store::open(&dir.path().join("warden.db")).await.unwrap();
    seed(&pool).await;
    for (name, _) in RARE {
        for repository in [None, Some("example/other")] {
            let sql = history_statement(&outcome(name), repository.is_some());
            // Test-only: `sql` is one of this module's constant queries.
            let explained = sqlx::AssertSqlSafe(format!("EXPLAIN (ANALYZE, FORMAT JSON) {sql}"));
            let query = sqlx::query_scalar(explained)
                .bind(None::<&str>)
                .bind(repository)
                .bind(None::<&str>)
                .bind(None::<&str>)
                .bind(name)
                .bind(NOW)
                .bind(101_i64)
                .bind(None::<&str>)
                .bind(None::<Vec<String>>);
            let read = rows_read(&pool, query).await;
            assert!(read < 200.0, "{name}, {repository:?}: {read} rows");
        }
    }
}
