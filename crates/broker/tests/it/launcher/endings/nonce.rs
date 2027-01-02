//! Two calls can wait by one nonce, and the approval of one ends the other: who hears of it, what
//! stays, and what the broker still holds if it is not told.

use std::time::Duration;

use sqlx::AssertSqlSafe;
use warden_broker::testkit::break_audit_log;
use warden_broker_proto::Window;
use warden_broker_proto::launch::call::CreateCall;

use super::*;

/// Less than the 30 s for which a status waits at most, so that one which nothing woke fails.
const WOKEN: Duration = Duration::from_secs(20);

/// Two calls that wait by the same nonce.
struct Pair {
    broker: TestBroker,
    /// The launch of the other app, whose call is not approved.
    other: TestLaunch,
    asked: CreateCall,
    operation: Id,
    /// The link to the call that is approved.
    link: String,
}

async fn pair() -> Pair {
    // One test holds a session while two others wait for what it does.
    let (broker, _) = TestBroker::with_sessions(3, at_github(10)).await;
    let (_, launch) = launcher(&broker, APP, &["issues:write"]).await;
    let (_, other) = launcher(&broker, "other-app", &["issues:write"]).await;
    let first = launch.asking(&broker, &issue("a new one")).await;
    let mut asked = other.asking(&broker, &issue("a new one")).await;
    asked.nonce = first.nonce.clone();
    let (_, link) = wait_for_owner(&broker, &launch, &first).await;
    let (operation, _) = wait_for_owner(&broker, &other, &asked).await;
    Pair {
        broker,
        other,
        asked,
        operation,
        link,
    }
}

impl Pair {
    /// What the other app is told of its call, by a status that waits, once `change` is made after
    /// the broker heard it wait.
    async fn told_after(&self, change: impl Future<Output = ()>) -> TestResponse {
        let named = json!({"generation": self.other.generation, "operation": self.operation,
                           "wait": 30});
        let status = self.other.post(&self.broker, "/v1/launch/status", &named);
        let change = async {
            let is_heard = "SELECT listened FROM requests WHERE call_nonce = $1
                                AND launcher_app = (SELECT id FROM trusted_apps
                                                    WHERE name = 'other-app')";
            while !sqlx::query_scalar::<_, bool>(is_heard)
                .bind(self.asked.nonce.as_str())
                .fetch_one(&self.broker.state().pool)
                .await
                .unwrap()
            {
                tokio::task::yield_now().await;
            }
            change.await;
        };
        let both = async { tokio::join!(status, change) };
        let (answer, ()) = tokio::time::timeout(WOKEN, both).await.expect("woken");
        answer
    }

    async fn asks_again(&self) -> TestResponse {
        let body = json!(self.asked);
        self.other
            .post(&self.broker, "/v1/launch/create", &body)
            .await
    }
}

#[tokio::test]
async fn an_app_that_waits_hears_at_once_that_its_nonce_was_used() {
    let pair = pair().await;
    let answer = pair
        .told_after(Box::pin(approve(&pair.broker, &pair.link)))
        .await;
    let status = answer.json();
    assert_eq!(status["status"], "cancelled", "{status}");
    assert_eq!(status["ended"]["by"], "nonce used", "{status}");
    let history = pair.broker.get("/history?agent=other-app").await.body;
    let words = "Another call with its nonce was approved, so this one could not be.";
    assert_eq!(history.matches(words).count(), 1, "{history}");
}

/// Its own cancel is what ended this one, whoever used the nonce after that.
#[tokio::test]
async fn a_call_that_was_withdrawn_before_its_nonce_was_used_says_so() {
    let pair = pair().await;
    let named = json!({"generation": pair.other.generation, "operation": pair.operation});
    let answer = pair.other.post(&pair.broker, "/v1/launch/cancel", &named);
    assert_eq!(answer.await.status, StatusCode::OK);
    approve(&pair.broker, &pair.link).await;
    let answer = pair.asks_again().await;
    refused(&answer, StatusCode::CONFLICT, "decided");
    let why = "does not wait any more (cancelled)";
    assert!(answer.body.contains(why), "{}", answer.body);
}

/// No request of an agent has a nonce in its row, so none is found by one.
#[tokio::test]
async fn the_request_of_an_agent_waits_on() {
    let pair = pair().await;
    let key = pair.broker.add_agent("other-agent").await;
    let request = TestBroker::pi_request("nightly run", Window::M15);
    let request = serde_json::to_value(request).unwrap();
    let asked = pair.broker.api_post_json(&key, "/v1/requests", &request);
    assert_eq!(asked.await.status, StatusCode::CREATED);
    let pool = &pair.broker.state().pool;
    let planted = sqlx::query("UPDATE requests SET call_nonce = $1 WHERE agent = 'other-agent'")
        .bind(pair.asked.nonce.as_str())
        .execute(pool)
        .await
        .unwrap_err();
    let refused = planted.into_database_error().unwrap();
    assert_eq!(refused.constraint(), Some("requests_call"));

    approve(&pair.broker, &pair.link).await;
    let status: String =
        sqlx::query_scalar("SELECT status FROM requests WHERE agent = 'other-agent'")
            .fetch_one(pool)
            .await
            .unwrap();
    assert_eq!(status, "pending");
}

#[tokio::test]
async fn a_call_waits_on_if_the_approval_of_the_other_is_not_committed() {
    let pair = pair().await;
    let approval = pair.broker.approve(&pair.link, Window::M15);
    let answer = overtaken(&pair.broker, approval, async |_| {
        break_audit_log(&pair.broker.state().pool).await;
    })
    .await;
    assert!(answer.status.is_server_error(), "{}", answer.body);
    let waits = ("pending".to_owned(), None);
    assert_eq!(stored(&pair.broker, &pair.operation).await, waits);
    let status = told(&pair.broker, &pair.other, &pair.operation).await;
    assert_eq!(status["status"], "pending", "{status}");
    let again = pair.asks_again().await;
    assert_eq!(again.json()["status"], "waiting", "{}", again.body);
}

/// The end of a request can be committed without the broker being told, and it holds the call then.
#[tokio::test]
async fn the_sweep_forgets_a_call_that_does_not_wait_any_more() {
    let pair = pair().await;
    let denied = pair.broker.deny(&pair.link).await;
    assert_eq!(denied.status, StatusCode::OK, "{}", denied.body);
    assert!(pair.broker.holds_calls());
    let answer = pair
        .told_after(Box::pin(async {
            sqlx::query(
                "UPDATE requests SET status = 'cancelled', ended_by = 'nonce used'
             WHERE status = 'pending'",
            )
            .execute(pair.broker.operator())
            .await
            .unwrap();
            assert_eq!(sweep(&pair.broker).await, 0);
        }))
        .await;
    assert_eq!(answer.json()["status"], "cancelled", "{}", answer.body);
    assert!(!pair.broker.holds_calls());
}

/// The end of such a launch has no row, by which the broker would find what it holds of it.
#[tokio::test]
async fn the_sweep_forgets_the_calls_of_a_damaged_launch_whose_app_is_gone() {
    let (broker, _) = TestBroker::with_sessions(2, at_github(10)).await;
    let (launcher, launch) = launcher(&broker, APP, &["issues:write"]).await;
    let cause = Cause::AppRemovedByCommand;
    let operation = asked_until(State::Waiting, &broker, &launch).await;
    sqlx::query("UPDATE proxy_launches SET generation = 'damaged'")
        .execute(broker.operator())
        .await
        .unwrap();
    happen(cause, &launcher, &broker, (&launch, &operation), None).await;
    let ended = ("cancelled".to_owned(), CLOSED.map(str::to_owned));
    assert_eq!(stored(&broker, &operation).await, ended);
    assert!(!broker.holds_calls());
}

/// The audit log has an entry for a request that was cancelled, also if it cannot name it.
#[tokio::test]
async fn a_request_with_a_damaged_id_is_not_cancelled_without_a_trace() {
    let pair = pair().await;
    let broker = &pair.broker;
    for (at, by_nonce) in [true, false].into_iter().enumerate() {
        if !by_nonce {
            // Another call of the app, which the end of the first left it room for.
            let asked = pair.other.asking(broker, &issue("a new one")).await;
            wait_for_owner(broker, &pair.other, &asked).await;
        }
        let mut conn = broker.state().pool.acquire().await.unwrap();
        // As damage does, which keeps to no foreign key.
        let damaged = sqlx::raw_sql(AssertSqlSafe(format!(
            "SET session_replication_role = replica;
                     UPDATE requests SET id = 'planted-{at}' WHERE status = 'pending' AND launcher_app =
                         (SELECT id FROM trusted_apps WHERE name = 'other-app');
                     SET session_replication_role = origin",
        )));
        damaged.execute(&mut *conn).await.unwrap();
        drop(conn);
        if by_nonce {
            approve(broker, &pair.link).await;
        } else {
            let (name, now) = ("other-app".parse().unwrap(), broker.clock.now());
            let removed = remove_app(&broker.state().pool, &name, None, now).await;
            assert!(removed.is_ok());
            broker.state().requests.flush_waiting_entries().await;
        }
        let status: String = sqlx::query_scalar("SELECT status FROM requests WHERE id = $1")
            .bind(format!("planted-{at}"))
            .fetch_one(&broker.state().pool)
            .await
            .unwrap();
        assert_eq!(status, "cancelled");
        let entries = broker.audit_events("error").await;
        let count = at + 1;
        assert_eq!(
            entries.len(),
            count,
            "by the nonce: {by_nonce}: {entries:?}"
        );
        let message = "a request for a call was cancelled, but its id is damaged";
        assert_eq!(entries[at]["message"], message);
    }
}
