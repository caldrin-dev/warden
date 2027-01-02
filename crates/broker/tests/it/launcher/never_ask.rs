//! Calls that are never asked about: without a rule that approves one, it is refused at once.

use serde_json::{Value, json};
use warden_broker::testkit::wait::within_hang;
use warden_broker::testkit::{HttpsUpstream, TestBroker, TestLaunch, TestLauncher, TestResponse};
use warden_broker_proto::Id;
use warden_broker_proto::launch::call::{CreateCall, Decided, WithoutRule};

use super::StatusCode;
use super::launches::refused;
use super::rules::{APP, LIMIT, always, but, passes, rung_in_the_end, state_of, stop, the_rule};
use super::services::{may_call, reading, serves};

mod at_once;
mod bounds;
mod checking;

const CREATE: &str = "/v1/launch/create";

/// `asked` as another call, about which nobody is asked.
fn never(asked: &CreateCall) -> CreateCall {
    CreateCall {
        without_rule: WithoutRule::Refuse,
        ..but(asked, &json!({}))
    }
}

fn no_rule() -> Value {
    json!({"status": "refused", "reason": "no_rule"})
}

async fn create(broker: &TestBroker, launch: &TestLaunch, asked: &CreateCall) -> TestResponse {
    launch.post(broker, CREATE, &json!(asked)).await
}

#[track_caller]
fn answers(answer: &TestResponse, expected: &Value) {
    assert_eq!(answer.status, StatusCode::OK, "{}", answer.body);
    assert_eq!(answer.json(), *expected);
}

/// The launcher whose project may read the service at `upstream`, and one launch of it.
async fn reader<'a>(
    broker: &'a TestBroker,
    upstream: &HttpsUpstream,
) -> (TestLauncher<'a>, TestLaunch) {
    serves(broker, upstream);
    let app = TestLauncher::stored(broker, APP, &may_call(&[("GET", "/v1/status")])).await;
    let launch = app.register(&Id::random()).await;
    (app, launch)
}

/// What asking for a call can leave behind.
#[derive(Debug, PartialEq)]
struct Left {
    requests: i64,
    operations: i64,
    rung: usize,
    holds_calls: bool,
}

async fn left(broker: &TestBroker) -> Left {
    let (requests, operations) = sqlx::query_as(
        "SELECT (SELECT count(*) FROM requests), (SELECT count(*) FROM proxy_operations)",
    )
    .fetch_one(&broker.state().pool)
    .await
    .unwrap();
    Left {
        requests,
        operations,
        rung: rung_in_the_end(broker).await,
        holds_calls: broker.holds_calls(),
    }
}

#[tokio::test]
async fn a_caller_that_never_asks_is_refused_at_once() {
    let upstream = HttpsUpstream::start().await;
    let broker = TestBroker::new().await;
    let (app, launch) = reader(&broker, &upstream).await;
    let (asked, _) = reading(&launch);
    let before = left(&broker).await;
    let reads = broker.backend.policy_reads();
    // More than can wait for one launch.
    for _ in 0..9 {
        let answer = create(&broker, &launch, &never(&asked)).await;
        answers(&answer, &no_rule());
    }
    assert_eq!(left(&broker).await, before);
    assert_eq!(broker.backend.policy_reads(), reads);
    // The first of a minute and the count of the rest, as for any refused call.
    let app_id = app.id().await;
    let entry = |count: u64| {
        json!({"type": "calls_refused", "app_id": app_id, "app": APP, "not_enrolled": 0,
               "waiting": 0, "room": 0, "lookups": 0, "rate": 0, "no_rule": count})
    };
    let entries = broker.audit_events("calls_refused").await;
    assert_eq!(entries, [entry(1), entry(8)]);
    // None of them took a place of those that wait.
    for _ in 0..8 {
        assert!(!passes(&broker, &launch, &but(&asked, &json!({}))).await);
    }
}

/// A refused call leaves its nonce free, so the same call can be asked for again once there is a
/// rule.
#[tokio::test]
async fn a_rule_approves_a_call_that_nobody_would_be_asked_about() {
    let upstream = HttpsUpstream::start().await;
    let broker = TestBroker::new().await;
    let (_app, launch) = reader(&broker, &upstream).await;
    let (asked, _) = reading(&launch);
    let unasked = never(&asked);
    answers(&create(&broker, &launch, &unasked).await, &no_rule());
    always(&broker, &launch, &asked, "session").await;
    let rule = the_rule(&broker).await;
    let rung = rung_in_the_end(&broker).await;
    let answer = create(&broker, &launch, &unasked).await;
    let decided: Decided = serde_json::from_value(answer.json()).unwrap();
    let Decided::Approved { rule: by, .. } = &decided else {
        panic!("not approved: {decided:?}");
    };
    assert_eq!(*by, Some(rule));
    // Asked again, it is the same call.
    answers(&create(&broker, &launch, &unasked).await, &answer.json());
    assert_eq!(rung_in_the_end(&broker).await, rung);
}

/// The answer to `asked` if `change` happens once a rule was found for it, before the broker knows
/// where the call goes.
async fn once_found(
    broker: &TestBroker,
    launch: &TestLaunch,
    asked: &CreateCall,
    change: impl AsyncFnOnce(),
) -> TestResponse {
    let before = broker.backend.policy_reads();
    let release = broker.backend.hold_policy_reads();
    let changing = async {
        within_hang("the look at the service", async {
            while broker.backend.policy_reads() == before {
                tokio::task::yield_now().await;
            }
        })
        .await;
        change().await;
        drop(release);
    };
    tokio::join!(create(broker, launch, asked), changing).0
}

#[tokio::test]
async fn a_rule_that_is_stopped_once_it_was_found_leaves_nothing_waiting() {
    let _few = warden_broker::testkit::few_sessions();
    let (upstream, elsewhere) = (HttpsUpstream::start().await, HttpsUpstream::start().await);
    let broker = TestBroker::new().await;
    let (_app, launch) = reader(&broker, &upstream).await;
    let (asked, _) = reading(&launch);
    always(&broker, &launch, &asked, "session").await;
    let rule = the_rule(&broker).await;
    let mut scenes = broker.into_scenes().await;
    for (how, state) in [
        ("pause", "paused"),
        ("delete", "deleted"),
        ("another destination", "needs_review"),
    ] {
        let broker = scenes.next().await;
        let before = left(&broker).await;
        let change = async || match state {
            "needs_review" => serves(&broker, &elsewhere),
            _ => stop(&broker, &rule, how).await,
        };
        let answer = once_found(&broker, &launch, &never(&asked), change).await;
        answers(&answer, &no_rule());
        assert_eq!(state_of(&broker, &rule).await, state);
        assert_eq!(left(&broker).await, before, "{how}");
    }
}

#[tokio::test]
async fn a_rule_that_is_used_up_for_today_leaves_nothing_waiting() {
    let upstream = HttpsUpstream::start().await;
    let broker = TestBroker::new().await;
    let (_app, launch) = reader(&broker, &upstream).await;
    let (asked, _) = reading(&launch);
    always(&broker, &launch, &asked, "session").await;
    assert!(passes(&broker, &launch, &but(&asked, &json!({}))).await);
    sqlx::query("UPDATE automatic_rules SET use_count = $1")
        .bind(LIMIT)
        .execute(broker.operator())
        .await
        .unwrap();
    let before = left(&broker).await;
    let answer = create(&broker, &launch, &never(&asked)).await;
    answers(&answer, &no_rule());
    let after = left(&broker).await;
    assert_eq!(after.requests, before.requests);
    // That the rule is used up, as for every caller.
    assert_eq!(after.rung, before.rung + 1);
}

#[tokio::test]
async fn what_the_project_may_not_ask_for_is_refused_as_that() {
    let upstream = HttpsUpstream::start().await;
    let broker = TestBroker::new().await;
    let (_app, launch) = reader(&broker, &upstream).await;
    let (asked, _) = reading(&launch);
    let other = never(&but(&asked, &json!({"method": "POST"})));
    let answer = create(&broker, &launch, &other).await;
    let not_enrolled = json!({"status": "refused", "reason": "not_enrolled"});
    answers(&answer, &not_enrolled);
}

/// The field is a part of the call that a nonce names, so nobody gets another answer by it than by
/// the field that was sent.
#[tokio::test]
async fn one_nonce_is_not_for_both_ways_to_ask() {
    let upstream = HttpsUpstream::start().await;
    let broker = TestBroker::new().await;
    let (_app, launch) = reader(&broker, &upstream).await;
    let (asked, _) = reading(&launch);
    assert!(!passes(&broker, &launch, &asked).await);
    let mut body = json!(asked);
    assert_eq!(body.get("without_rule"), None);
    // Said or not, it is the same.
    body["without_rule"] = json!("ask");
    let answer = launch.post(&broker, CREATE, &body).await;
    assert_eq!(answer.json()["status"], "waiting", "{}", answer.body);
    body["without_rule"] = json!("refuse");
    let answer = launch.post(&broker, CREATE, &body).await;
    refused(&answer, StatusCode::CONFLICT, "conflict");
    body["without_rule"] = json!("never");
    let answer = launch.post(&broker, CREATE, &body).await;
    refused(&answer, StatusCode::BAD_REQUEST, "invalid");
}
