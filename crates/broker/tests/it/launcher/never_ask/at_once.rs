//! One nonce that is sent twice at once, as by an app that gives up waiting and tries again.

use sqlx::{Connection, PgConnection};
use tokio::sync::Notify;

use super::*;

/// Whether somebody waits now for what the transaction of `lock` has locked.
async fn is_blocking(lock: &mut PgConnection) -> bool {
    // Not `pg_stat_activity`: a transaction keeps the list of sessions of its first look there.
    let blocked = "SELECT EXISTS (SELECT 1 FROM pg_locks
                       WHERE NOT granted AND pg_backend_pid() = ANY(pg_blocking_pids(pid)))";
    sqlx::query_scalar(blocked).fetch_one(lock).await.unwrap()
}

/// Return once somebody waits for what the transaction of `lock` has locked.
async fn until_blocking(lock: &mut PgConnection) {
    within_hang("a call waiting for the rule", async {
        while !is_blocking(lock).await {
            tokio::task::yield_now().await;
        }
    })
    .await;
}

/// The pool may open a connection for the call that waits only after the first look.
#[tokio::test]
async fn a_session_that_connects_after_the_first_look_is_seen() {
    let broker = TestBroker::new().await;
    let mut lock = broker.operator().begin().await.unwrap();
    // The holder's process id as the key: no other session takes this one.
    let key: i32 =
        sqlx::query_scalar("SELECT pg_backend_pid() FROM pg_advisory_xact_lock(pg_backend_pid())")
            .fetch_one(&mut *lock)
            .await
            .unwrap();
    assert!(!is_blocking(&mut lock).await);
    let waiter = async {
        let options = broker.operator().connect_options();
        let mut late = PgConnection::connect_with(&options).await.unwrap();
        sqlx::query("SELECT pg_advisory_xact_lock($1)")
            .bind(i64::from(key))
            .execute(&mut late)
            .await
            .unwrap();
    };
    let holder = async {
        until_blocking(&mut lock).await;
        lock.rollback().await.unwrap();
    };
    tokio::join!(waiter, holder);
}

/// The second one finds the rule used up, by the first one. It is the same call all the same.
#[tokio::test]
async fn a_call_that_took_the_last_use_is_told_as_approved_to_both() {
    let upstream = HttpsUpstream::start().await;
    let broker = TestBroker::new().await;
    let (_app, launch) = reader(&broker, &upstream).await;
    let (asked, _) = reading(&launch);
    always(&broker, &launch, &asked, "session").await;
    assert!(passes(&broker, &launch, &but(&asked, &json!({}))).await);
    sqlx::query("UPDATE automatic_rules SET use_count = $1 - 1")
        .bind(LIMIT)
        .execute(broker.operator())
        .await
        .unwrap();
    let unasked = never(&asked);

    let reads = broker.backend.policy_reads();
    let held = broker.backend.hold_policy_reads();
    let is_approved = Notify::new();
    let first = async {
        let answer = create(&broker, &launch, &unasked).await;
        is_approved.notify_one();
        answer
    };
    let second = async {
        within_hang("the first one taking the last use", async {
            while broker.backend.policy_reads() == reads {
                tokio::task::yield_now().await;
            }
        })
        .await;
        // The second one found no call with its nonce, and comes no further than the rule until the
        // first one is approved.
        let mut lock = broker.operator().begin().await.unwrap();
        sqlx::query("SELECT 1 FROM automatic_rules FOR UPDATE")
            .execute(&mut *lock)
            .await
            .unwrap();
        let passing = async {
            until_blocking(&mut lock).await;
            drop(held);
            within_hang("the first one", is_approved.notified()).await;
            lock.rollback().await.unwrap();
        };
        tokio::join!(create(&broker, &launch, &unasked), passing).0
    };
    let (first, second) = tokio::join!(first, second);
    assert_eq!(first.json()["status"], "approved", "{}", first.body);
    answers(&second, &first.json());
    assert_eq!(
        broker.audit_events("calls_refused").await,
        Vec::<Value>::new()
    );
}

/// The nonce is taken by then, so it is not left free as it is after a refusal.
#[tokio::test]
async fn a_nonce_that_waits_for_the_owner_meanwhile_is_no_free_one() {
    let upstream = HttpsUpstream::start().await;
    let broker = TestBroker::new().await;
    let (_app, launch) = reader(&broker, &upstream).await;
    let (asked, _) = reading(&launch);
    always(&broker, &launch, &asked, "session").await;
    let rule = the_rule(&broker).await;
    let unasked = never(&asked);
    let asking = CreateCall {
        without_rule: WithoutRule::Ask,
        ..unasked.clone()
    };
    let change = async || {
        stop(&broker, &rule, "pause").await;
        // Only what is read from here on answers at once.
        drop(broker.backend.hold_policy_reads());
        assert!(!passes(&broker, &launch, &asking).await);
    };
    let answer = once_found(&broker, &launch, &unasked, change).await;
    refused(&answer, StatusCode::CONFLICT, "conflict");
}
