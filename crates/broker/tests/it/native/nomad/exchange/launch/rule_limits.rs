//! What the calls that a rule approves count against: a daily limit of the rule, and not the
//! agent's limit on requests, which protects the owner from being rung.

use futures_util::future::join_all;
use warden_broker::requests::Clock as _;

use super::deploy::execute;
use super::rules::{always, asked, call, deployment, project, proposal, relaunch, state};
use super::{Fixture, StatusCode, TestResponse, Value, device, json, request};

const DAY: i64 = 86_400;

/// What one rule approves in a day, as `docs/configuration.md` says.
const LIMIT: i64 = 100_000;

/// The requests that an agent can make in the tests that count them: no fewer than can wait.
const MOST: usize = 5;

/// A launch of an agent that can make ten requests.
pub(super) async fn limited_fixture() -> Fixture {
    limited_to(10).await
}

/// A launch of an agent that can make `most` requests in a window that the test never leaves.
async fn limited_to(most: usize) -> Fixture {
    let f = Fixture::new().await;
    sqlx::query("UPDATE request_limits SET max_new=$1, window_secs=600")
        .bind(i32::try_from(most).unwrap())
        .execute(&f.broker.state().pool)
        .await
        .unwrap();
    f
}

/// A call that no rule of these tests covers.
fn uncovered() -> Value {
    call("GET", "/v1/job/web", "")
}

/// Ask for `raw`, which takes one of the agent's requests, and cancel it if it was stored.
async fn ordinary(f: &Fixture, raw: &Value) -> TestResponse {
    let answer = f.post("create", &proposal(f, raw)).await;
    if answer.status == StatusCode::OK {
        assert_eq!(answer.json()["status"], "pending", "{}", answer.body);
        let reference = json!({"operation_b64":answer.json()["operation_b64"]});
        let cancelled = f.post("cancel", &reference).await;
        assert_eq!(cancelled.json()["status"], "cancelled");
    }
    answer
}

/// Make the call of `body` `times` times, each of which the rule must approve. Several at
/// once, as nothing here depends on their order.
async fn approved(f: &Fixture, body: &Value, times: usize) {
    for first in (0..times).step_by(10) {
        let some = (first..times.min(first + 10)).map(async |nth| {
            assert_eq!(asked(f, "create", body).await, "approved", "{nth}");
        });
        join_all(some).await;
    }
}

/// Assert that the agent can make `left` more requests and no other.
async fn assert_requests_left(f: &Fixture, left: usize) {
    // An agent can have five that wait.
    for first in (0..left).step_by(5) {
        let some = (first..left.min(first + 5)).map(async |nth| {
            let answer = ordinary(f, &uncovered()).await;
            assert_eq!(answer.status, StatusCode::OK, "{nth}: {}", answer.body);
        });
        join_all(some).await;
    }
    let refused = ordinary(f, &uncovered()).await;
    assert_eq!(refused.status, StatusCode::TOO_MANY_REQUESTS);
    assert!(
        refused.body.contains("too many new requests"),
        "{}",
        refused.body
    );
}

/// The calls that the one rule approved today.
async fn used(f: &Fixture) -> i64 {
    sqlx::query_scalar("SELECT use_count FROM automatic_rules")
        .fetch_one(&f.broker.state().pool)
        .await
        .unwrap()
}

/// How many requests are stored.
async fn requests(f: &Fixture) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM requests")
        .fetch_one(&f.broker.state().pool)
        .await
        .unwrap()
}

/// As if the one rule had approved all but `left` of the calls it can today.
pub(super) async fn leave(f: &Fixture, left: i64) {
    sqlx::query("UPDATE automatic_rules SET use_day = $1, use_count = $2")
        .bind(f.broker.clock.now().div_euclid(DAY))
        .bind(LIMIT - left)
        .execute(&f.broker.state().pool)
        .await
        .unwrap();
}

#[tokio::test]
async fn calls_of_a_rule_take_no_place_among_the_requests() {
    let f = limited_to(MOST).await;
    let body = proposal(&f, &request());
    // The first asks the owner, so it is one of them.
    always(&f, "create", &body).await;
    approved(&f, &body, 3 * MOST).await;
    assert_requests_left(&f, MOST - 1).await;
    // Nor does the limit on requests stop the calls of the rule.
    assert_eq!(asked(&f, "create", &body).await, "approved");
}

#[tokio::test]
async fn a_mixed_run_counts_only_the_calls_that_ask_the_owner() {
    let f = limited_to(MOST).await;
    let body = proposal(&f, &request());
    always(&f, "create", &body).await;
    for nth in 1..MOST {
        let other = uncovered();
        let ((), answer) = tokio::join!(approved(&f, &body, 3), ordinary(&f, &other));
        assert_eq!(answer.status, StatusCode::OK, "{nth}: {}", answer.body);
    }
    assert_requests_left(&f, 0).await;
    assert_eq!(used(&f).await, 12);
}

/// Neither do requests that wait, of which an agent can have five.
#[tokio::test]
async fn waiting_requests_do_not_stop_the_calls_of_a_rule() {
    let f = limited_fixture().await;
    let body = proposal(&f, &request());
    always(&f, "create", &body).await;
    let other = proposal(&f, &uncovered());
    for nth in 0..5 {
        assert_eq!(asked(&f, "create", &other).await, "pending", "{nth}");
    }
    let refused = f.post("create", &other).await;
    assert!(
        refused.body.contains("too many pending requests"),
        "{}",
        refused.body
    );
    assert_eq!(asked(&f, "create", &body).await, "approved");
}

/// A rule whose launcher policy was replaced stops for review. The call that found this out
/// asks the owner, so it is one of its requests.
#[tokio::test]
async fn a_call_whose_rule_needs_review_counts_as_a_request() {
    let mut f = limited_to(MOST).await;
    always(&f, "create", &proposal(&f, &request())).await;
    let project = project(&f).await;
    sqlx::query(
        "WITH old AS (DELETE FROM proxy_launcher_policy RETURNING *)
         INSERT INTO proxy_launcher_policy(agent,fingerprint,project,repository,target,origin)
         SELECT agent,fingerprint,project,repository,target,origin FROM old",
    )
    .execute(&f.broker.state().pool)
    .await
    .unwrap();
    relaunch(&mut f, &project, "example/service").await;
    let answer = ordinary(&f, &request()).await;
    assert_eq!(answer.status, StatusCode::OK, "{}", answer.body);
    assert_eq!(state(&f).await, "needs_review");
    // The charge stays: it paid for the look at the target.
    assert_eq!(used(&f).await, 1);
    assert_requests_left(&f, MOST - 2).await;
}

/// The rule is paused once it was charged, so when the call is stored it stands no more.
#[tokio::test]
async fn a_call_whose_rule_stops_meanwhile_counts_as_a_request() {
    let f = limited_to(MOST).await;
    always(&f, "create", &proposal(&f, &request())).await;
    sqlx::raw_sql(
        "CREATE FUNCTION test_pause() RETURNS trigger LANGUAGE plpgsql AS $$
         BEGIN NEW.state = 'paused'; NEW.generation = OLD.generation + 1; RETURN NEW; END $$;
         CREATE TRIGGER test_pause BEFORE UPDATE OF use_count ON automatic_rules
         FOR EACH ROW EXECUTE FUNCTION test_pause()",
    )
    .execute(&f.broker.state().pool)
    .await
    .unwrap();
    let answer = ordinary(&f, &request()).await;
    assert_eq!(answer.status, StatusCode::OK, "{}", answer.body);
    assert_eq!(state(&f).await, "paused");
    assert_requests_left(&f, MOST - 2).await;
}

#[tokio::test]
async fn a_rule_at_its_daily_limit_refuses_until_the_next_day_and_tells_the_owner_once() {
    let mut f = limited_fixture().await;
    let body = proposal(&f, &request());
    let (rule, ..) = always(&f, "create", &body).await;
    leave(&f, 1).await;
    assert_eq!(asked(&f, "create", &body).await, "approved");
    let rung = f.broker.capture.rung().len();
    let reads = f.catalog.received_requests().await.unwrap().len();
    let left = DAY - f.broker.clock.now().rem_euclid(DAY);
    let stored = requests(&f).await;
    for _ in 0..3 {
        let refused = f.post("create", &body).await;
        assert_eq!(refused.status, StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(refused.headers["retry-after"], left.to_string().as_str());
        for said in ["100000 calls today", "until 00:00 UTC"] {
            assert!(refused.body.contains(said), "{said}: {}", refused.body);
        }
    }
    assert_eq!(requests(&f).await, stored, "a refused call is not stored");
    let told = f.broker.capture.next().await;
    assert_eq!(
        told.title,
        "warden: launcher reached the daily limit of a rule"
    );
    assert!(told.message.contains("to scheduler"), "{}", told.message);
    assert_eq!(told.url.path(), "/automatic");
    // It did not even look at the target.
    let after = f.catalog.received_requests().await.unwrap().len();
    assert_eq!(after, reads);
    let reached = f.broker.audit_events("launch_call_limit_reached").await;
    assert_eq!(reached.len(), 1, "{reached:?}");
    assert_eq!(reached[0]["rule_id"], json!(rule));
    assert_eq!(reached[0]["limit"], LIMIT);

    // A call that no rule covers asks the owner as ever.
    let other = ordinary(&f, &uncovered()).await;
    assert_eq!(other.status, StatusCode::OK, "{}", other.body);
    assert_eq!(
        f.broker.capture.next().await.url.path().split('/').nth(1),
        Some("approve")
    );
    assert_eq!(f.broker.capture.rung().len(), rung + 2);

    f.broker.clock.advance(left);
    let project = project(&f).await;
    relaunch(&mut f, &project, "example/service").await;
    let body = proposal(&f, &request());
    assert_eq!(asked(&f, "create", &body).await, "approved");
    assert_eq!(used(&f).await, 1);
}

/// A rule for deployments with a log also covers one without. While one of the two rules has
/// room, the owner's choice stands, and nobody is told of a limit.
#[tokio::test]
async fn a_rule_with_room_approves_what_a_used_up_one_covers_too() {
    let mut f = limited_fixture().await;
    let project = project(&f).await;
    for logs in [false, true] {
        always(&f, "deploy", &deployment(&f, "web:1", logs)).await;
        relaunch(&mut f, &project, "example/service").await;
    }
    let left = async |f: &Fixture| -> Vec<i64> {
        sqlx::query_scalar(
            "SELECT $1 - r.use_count FROM automatic_rules r
             JOIN automatic_rule_versions v ON (v.rule_id, v.revision) = (r.id, r.revision)
             ORDER BY v.scope LIKE '%\"logs\":true%'",
        )
        .bind(LIMIT)
        .fetch_all(&f.broker.state().pool)
        .await
        .unwrap()
    };
    leave(&f, 1).await;
    let rung = f.broker.capture.rung().len();
    for expected in [[0, 1], [0, 0]] {
        let body = deployment(&f, "web:2", false);
        assert_eq!(asked(&f, "deploy", &body).await, "approved");
        assert_eq!(left(&f).await, expected, "one of the two is charged");
        relaunch(&mut f, &project, "example/service").await;
    }
    let reached = f.broker.audit_events("launch_call_limit_reached").await;
    assert_eq!(reached.len(), 0, "{reached:?}");
    assert_eq!(f.broker.capture.rung().len(), rung);

    let body = deployment(&f, "web:2", false);
    for _ in 0..2 {
        let refused = f.post("deploy", &body).await;
        assert_eq!(refused.status, StatusCode::TOO_MANY_REQUESTS);
    }
    let reached = f.broker.audit_events("launch_call_limit_reached").await;
    assert_eq!(reached.len(), 2, "one for each rule: {reached:?}");
    assert_ne!(reached[0]["rule_id"], reached[1]["rule_id"]);
}

/// The tool gives up on a call that the rule approved, before it was sent.
#[tokio::test]
async fn a_call_of_a_rule_that_ends_as_a_caller_timeout_takes_no_place() {
    let f = limited_to(MOST).await;
    let body = proposal(&f, &request());
    always(&f, "create", &body).await;
    join_all((0..MOST).map(async |nth| {
        let made = f.post("create", &body).await.json();
        assert_eq!(made["status"], "approved", "{nth}");
        let call = json!({"operation_b64":made["operation_b64"]});
        let left = f.post("abandon", &call).await.json();
        assert_eq!(left["ended"]["by"], "caller timeout", "{nth}: {left}");
    }))
    .await;
    assert_requests_left(&f, MOST - 1).await;
}

#[tokio::test]
async fn two_calls_at_once_cannot_share_the_last_one_of_the_day() {
    let f = limited_fixture().await;
    let body = proposal(&f, &request());
    always(&f, "create", &body).await;
    leave(&f, 1).await;
    let (one, two) = tokio::join!(f.post("create", &body), f.post("create", &body));
    let mut got = [one.status, two.status];
    got.sort_unstable();
    assert_eq!(got, [StatusCode::OK, StatusCode::TOO_MANY_REQUESTS]);
    assert_eq!(used(&f).await, LIMIT);
}

/// A rule lets one agent hold as many calls as it has places for, and no more.
#[tokio::test]
async fn the_calls_of_a_rule_leave_room_for_other_agents() {
    let mut f = limited_fixture().await;
    let body = proposal(&f, &request());
    always(&f, "create", &body).await;
    // With the one above, 40 calls.
    let _held = f.broker.hold_room("launcher", 36, 0);
    approved(&f, &body, 3).await;
    let refused = f.post("create", &body).await;
    assert_eq!(refused.status, StatusCode::TOO_MANY_REQUESTS);
    assert!(
        refused.body.contains("holds too many calls"),
        "{}",
        refused.body
    );
    assert_eq!(used(&f).await, 3, "a call that was not held is not charged");

    let project = project(&f).await;
    device::enroll(&f).await;
    device::allow(&f).await;
    f.is_device = true;
    relaunch(&mut f, &project, "example/service").await;
    let other = proposal(&f, &request());
    assert_eq!(asked(&f, "create", &other).await, "pending");
}

/// Each completed call must return the last place at both limits.
#[tokio::test]
async fn calls_that_are_over_free_their_places() {
    let f = limited_fixture().await;
    let body = proposal(&f, &request());
    let (.., first) = always(&f, "create", &body).await;
    let sent = execute(&f, &first["operation_b64"], &request(), json!([])).await;
    assert_eq!(sent, StatusCode::OK);
    let held = f.broker.hold_call_places("launcher", 1);
    for nth in 1..=2 {
        let made = f.post("create", &body).await;
        assert_eq!(made.status, StatusCode::OK, "{nth}: {}", made.body);
        assert_eq!(made.json()["status"], "approved", "{nth}");
        let sent = execute(&f, &made.json()["operation_b64"], &request(), json!([])).await;
        assert_eq!(sent, StatusCode::OK, "{nth}");
        assert_eq!(used(&f).await, nth);
    }
    assert!(!f.broker.holds_calls());
    drop(held);
    let _all = f.broker.hold_call_places("launcher", 0);
}

/// The rules of another agent are never found, so they say nothing: the call counts and asks
/// like one for which nobody has a rule.
#[tokio::test]
async fn an_agent_neither_uses_nor_charges_the_rule_of_another() {
    let mut f = limited_to(MOST).await;
    always(&f, "create", &proposal(&f, &request())).await;
    leave(&f, 0).await;
    let project = project(&f).await;
    device::enroll(&f).await;
    device::allow(&f).await;
    f.is_device = true;
    relaunch(&mut f, &project, "example/service").await;
    let answer = ordinary(&f, &request()).await;
    assert_eq!(answer.status, StatusCode::OK, "{}", answer.body);
    assert_eq!(used(&f).await, LIMIT);
    assert_requests_left(&f, MOST - 1).await;
}
