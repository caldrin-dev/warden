//! A launcher pauses and removes the rules for its own calls. That only ends access: nothing that
//! it can send resumes, edits or adds a rule, or reaches the rule of anybody else.

use futures_util::StreamExt as _;
use futures_util::stream::FuturesUnordered;
use serde_json::{Value, json};
use warden_broker::load::OWN_PER_APP;
use warden_broker::requests::revocation::unwritten_entries;
use warden_broker::requests::{Clock as _, FAR_FUTURE, remove_app};
use warden_broker::testkit::wait::within_hang;
use warden_broker::testkit::{
    TestBroker, TestLauncher, TestResponse, TrustedAppKey, break_audit_log, hold_write_lock,
    repair_audit_log,
};
use warden_broker_proto::{AppRole, Id, Window};

use super::StatusCode;
use super::git::cut::ends_in_error;
use super::git::{ADVERTISE, Held, START, answers, fetch, fetcher, fetching, ledger, started};
use super::github::{approve, at_github, issue, may, told};
use super::launches::refused;
use super::read::a_rule_of_an_agent;
use super::rules::{always, ask, passed, the_rule};

const APP: &str = "desk-app";
const RULES: &str = "/v1/launch/rules";

/// An app as it signs: its name, which its key does not tell, and its key.
type Signer<'a> = (&'a str, &'a TrustedAppKey);

async fn post(
    broker: &TestBroker,
    (name, app): Signer<'_>,
    path: &str,
    body: &Value,
) -> TestResponse {
    let body = body.to_string();
    broker
        .api_signed(&app.key, name, "POST", path, body.as_bytes())
        .await
}

/// What the app gets for `change`, which is `pause` or `remove`, of the rule `rule`.
async fn stop(broker: &TestBroker, app: Signer<'_>, rule: &str, change: &str) -> StatusCode {
    let path = format!("{RULES}/{rule}/{change}");
    post(broker, app, &path, &json!({})).await.status
}

/// Every rule as it is stored: its ID, its state and how often it changed.
async fn stored(broker: &TestBroker) -> Vec<(String, String, i64)> {
    sqlx::query_as("SELECT id, state, generation FROM automatic_rules ORDER BY id")
        .fetch_all(&broker.state().pool)
        .await
        .unwrap()
}

async fn state_of(broker: &TestBroker, rule: &Id) -> String {
    sqlx::query_scalar("SELECT state FROM automatic_rules WHERE id = $1")
        .bind(rule.as_str())
        .fetch_one(&broker.state().pool)
        .await
        .unwrap()
}

/// The entries of stopped rules: whose app stopped each, and whether it was removed.
async fn stops(broker: &TestBroker) -> Vec<(Value, Value)> {
    let entries = broker.audit_events("automatic_rule_stopped").await;
    let said = |entry: &Value| (entry["app"].clone(), entry["deleted"].clone());
    entries.iter().map(said).collect()
}

#[tokio::test]
async fn a_launcher_pauses_and_removes_a_rule_and_its_calls_end() {
    let _few = warden_broker::testkit::few_sessions();
    let _sooner = warden_broker::testkit::look_at_calls_every(50);
    let (broker, upstream) = at_github(10).await;
    let (app, launch) = fetcher(&broker, APP).await;
    let me = (APP, &app.app);
    let asked = fetching(&launch, ADVERTISE);
    always(&broker, &launch, &asked, "session").await;
    let rule = the_rule(&broker).await;

    // One fetch of the rule runs, and another waits to be sent.
    let (running, _) = passed(&broker, &launch, &fetching(&launch, ADVERTISE)).await;
    let (unsent, _) = passed(&broker, &launch, &fetching(&launch, ADVERTISE)).await;
    let held = Held::endless();
    answers(&broker, &upstream, held.answer(START, "b"));
    let body = started(fetch(&broker, &launch, &running, ADVERTISE).await).await;

    assert_eq!(
        stop(&broker, me, rule.as_str(), "pause").await,
        StatusCode::NO_CONTENT
    );
    within_hang("the end of the connection to git", held.done.opened()).await;
    within_hang("the end of the stream", ends_in_error(body)).await;
    assert_eq!(
        ledger(&broker, &running).await,
        ("consumed".to_owned(), None)
    );
    assert_eq!(told(&broker, &launch, &unsent).await["status"], "revoked");
    assert_eq!(state_of(&broker, &rule).await, "paused");
    assert_eq!(stops(&broker).await, [(json!(APP), json!(false))]);
    let entry = &broker.audit_events("automatic_rule_stopped").await[0];
    assert_eq!(entry["app_id"], json!(app.id().await));

    // Once more changes nothing, and says nothing.
    let paused = stored(&broker).await;
    assert_eq!(
        stop(&broker, me, rule.as_str(), "pause").await,
        StatusCode::NO_CONTENT
    );
    assert_eq!(stored(&broker).await, paused);
    assert_eq!(stops(&broker).await.len(), 1);

    // The next call asks, and only the passkey that approves it turns the rule on again.
    always(&broker, &launch, &fetching(&launch, ADVERTISE), "session").await;
    assert_eq!(the_rule(&broker).await, rule);
    assert_eq!(state_of(&broker, &rule).await, "enabled");
    passed(&broker, &launch, &fetching(&launch, ADVERTISE)).await;

    // A rule that waits for the owner's review approves nothing already, and stays as it is.
    sqlx::query("UPDATE automatic_rules SET state = 'needs_review'")
        .execute(&broker.state().pool)
        .await
        .unwrap();
    let in_review = stored(&broker).await;
    assert_eq!(
        stop(&broker, me, rule.as_str(), "pause").await,
        StatusCode::NO_CONTENT
    );
    assert_eq!(stored(&broker).await, in_review);
    let path = format!("{RULES}/{rule}/remove");
    let refusal = post(&broker, me, &path, &json!({})).await;
    refused(&refusal, StatusCode::CONFLICT, "rule_stopped");
    assert_eq!(stored(&broker).await, in_review);
    assert_eq!(stops(&broker).await.len(), 1);

    // Enabled again by the passkey, it is the app's to remove, once and for good.
    always(&broker, &launch, &fetching(&launch, ADVERTISE), "session").await;
    assert_eq!(state_of(&broker, &rule).await, "enabled");
    for _ in 0..2 {
        assert_eq!(
            stop(&broker, me, rule.as_str(), "remove").await,
            StatusCode::NO_CONTENT
        );
        assert_eq!(state_of(&broker, &rule).await, "deleted");
    }
    assert_eq!(
        stops(&broker).await,
        [(json!(APP), json!(false)), (json!(APP), json!(true))]
    );
    // There is no rule any more to pause.
    assert_eq!(
        stop(&broker, me, rule.as_str(), "pause").await,
        StatusCode::NOT_FOUND
    );
    let listed = broker
        .api_signed(&app.app.key, APP, "GET", RULES, b"")
        .await;
    assert_eq!(listed.json(), json!({"rules": []}), "{}", listed.body);
}

#[tokio::test]
async fn a_launcher_reaches_no_other_rules() {
    let _few = warden_broker::testkit::few_sessions();
    let (broker, _upstream) = at_github(10).await;
    let rights = may(&["issues:write"]);
    let agents = a_rule_of_an_agent(&broker).await;
    let earlier = TestLauncher::stored(&broker, APP, &rights).await;
    let other = TestLauncher::stored(&broker, "other-app", &rights).await;
    let mut theirs = vec![agents.to_string()];
    for app in [&earlier, &other] {
        let launch = app.register(&Id::random()).await;
        let asked = launch.asking(&broker, &issue("theirs")).await;
        always(&broker, &launch, &asked, "session").await;
        // Taken, so that the next link to ring is that of the next request for trust.
        broker.capture.next().await;
        let added: String = sqlx::query_scalar(
            "SELECT id FROM automatic_rules WHERE launcher_app IS NOT NULL AND id <> ALL($1)",
        )
        .bind(&theirs)
        .fetch_one(&broker.state().pool)
        .await
        .unwrap();
        theirs.push(added);
    }
    let now = broker.clock.now();
    remove_app(&broker.state().pool, &APP.parse().unwrap(), None, now)
        .await
        .unwrap();
    let app = TestLauncher::stored(&broker, APP, &rights).await;

    let before = stored(&broker).await;
    assert_eq!(before.len(), 3);
    let unknown = Id::random().to_string();
    for rule in theirs.iter().map(String::as_str).chain([&unknown, "x"]) {
        for change in ["pause", "remove"] {
            let status = stop(&broker, (APP, &app.app), rule, change).await;
            assert_eq!(status, StatusCode::NOT_FOUND, "{change} {rule}");
        }
    }
    assert_eq!(stored(&broker).await, before);
    assert_eq!(stops(&broker).await, []);
}

#[tokio::test]
async fn nothing_here_gives_access() {
    let (broker, _upstream) = at_github(10).await;
    let app = TestLauncher::stored(&broker, APP, &may(&["issues:write"])).await;
    let launch = app.register(&Id::random()).await;
    let asked = launch.asking(&broker, &issue("mine")).await;
    always(&broker, &launch, &asked, "session").await;
    let rule = the_rule(&broker).await;
    // Taken, so that the next link to ring is that of the request for trust.
    broker.capture.next().await;
    let screen = TrustedAppKey::new(&broker, "screen-app");
    let request = screen.ask(AppRole::ApprovalScreen, Window::D1);
    let (_, link) = broker.create_request("build-agent", request).await;
    approve(&broker, &link).await;
    let me = (APP, &app.app);
    assert_eq!(
        stop(&broker, me, rule.as_str(), "pause").await,
        StatusCode::NO_CONTENT
    );
    let paused = stored(&broker).await;

    let added = post(&broker, me, RULES, &json!({})).await;
    assert_eq!(added.status, StatusCode::METHOD_NOT_ALLOWED);
    for change in ["resume", "enable", "edit", "add"] {
        let status = stop(&broker, me, rule.as_str(), change).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{change}");
    }
    let one = format!("{RULES}/{rule}");
    let edited = post(&broker, me, &one, &json!({})).await;
    assert_eq!(edited.status, StatusCode::NOT_FOUND);
    let path = format!("{one}/pause");
    let more = post(&broker, me, &path, &json!({"state": "enabled"})).await;
    assert_eq!(more.status, StatusCode::BAD_REQUEST, "{}", more.body);

    for change in ["pause", "remove"] {
        let path = format!("{one}/{change}");
        let by_launch = broker
            .api_send(launch.call("POST", &path, &json!({})))
            .await;
        assert_eq!(by_launch.status, StatusCode::UNAUTHORIZED, "{change}");
        let status = stop(&broker, ("screen-app", &screen), rule.as_str(), change).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{change}");
    }
    assert_eq!(stored(&broker).await, paused);
    let asked = launch.asking(&broker, &issue("mine")).await;
    let decided = ask(&broker, &launch, &asked).await;
    assert!(
        matches!(
            decided,
            warden_broker_proto::launch::call::Decided::Waiting { .. }
        ),
        "{decided:?}"
    );
}

#[tokio::test]
async fn a_rule_is_removed_while_the_audit_log_is_unusable() {
    let _few = warden_broker::testkit::few_sessions();
    for (change, state) in [("pause", "paused"), ("remove", "deleted")] {
        let (broker, _upstream) = at_github(10).await;
        let app = TestLauncher::stored(&broker, APP, &may(&["issues:write"])).await;
        let launch = app.register(&Id::random()).await;
        let asked = launch.asking(&broker, &issue("mine")).await;
        always(&broker, &launch, &asked, "session").await;
        let rule = the_rule(&broker).await;
        let pool = &broker.state().pool;

        break_audit_log(pool).await;
        let status = stop(&broker, (APP, &app.app), rule.as_str(), change).await;
        assert_eq!(status, StatusCode::NO_CONTENT, "{change}");
        assert_eq!(state_of(&broker, &rule).await, state);
        let waiting = unwritten_entries(pool).await.unwrap();
        let waiting = serde_json::to_value(waiting).unwrap();
        let by_app = waiting
            .as_array()
            .unwrap()
            .iter()
            .filter(|entry| entry["type"] == "automatic_rule_stopped" && entry["app"] == APP);
        assert_eq!(by_app.count(), 1, "{waiting}");
        repair_audit_log(pool).await;
    }
}

/// Reading and stopping are counted apart, so an app that does one can still do the other.
#[tokio::test]
async fn an_app_has_two_lists_and_two_stops_under_way() {
    let (broker, _upstream) = at_github(10).await;
    let app = TestLauncher::stored(&broker, APP, &may(&["issues:write"])).await;
    let me = (APP, &app.app);
    let list = async || {
        broker
            .api_signed(&app.app.key, APP, "GET", RULES, b"")
            .await
    };
    let path = format!("{RULES}/{}/remove", Id::random());
    let nothing = json!({});

    let lock = hold_write_lock(&broker.state().pool).await;
    let mut stops: FuturesUnordered<_> = (0..=OWN_PER_APP)
        .map(|_| post(&broker, me, &path, &nothing))
        .collect();
    let next = within_hang("a refusal while the others wait", stops.next()).await;
    refused(&next.unwrap(), StatusCode::TOO_MANY_REQUESTS, "busy");
    assert_eq!(list().await.status, StatusCode::OK);
    lock.rollback().await.unwrap();
    while let Some(answer) = stops.next().await {
        refused(&answer, StatusCode::NOT_FOUND, "not_found");
    }

    let mut lock = broker.operator().begin().await.unwrap();
    sqlx::query("LOCK TABLE automatic_rules IN ACCESS EXCLUSIVE MODE")
        .execute(&mut *lock)
        .await
        .unwrap();
    let mut lists: FuturesUnordered<_> = (0..=OWN_PER_APP).map(|_| list()).collect();
    let next = within_hang("a refusal while the others wait", lists.next()).await;
    refused(&next.unwrap(), StatusCode::TOO_MANY_REQUESTS, "busy");
    lock.rollback().await.unwrap();
    while let Some(answer) = lists.next().await {
        assert_eq!(answer.status, StatusCode::OK, "{}", answer.body);
    }
    let answer = post(&broker, me, &path, &nothing).await;
    refused(&answer, StatusCode::NOT_FOUND, "not_found");
}

/// A signature cannot be judged by such a clock, so the app is refused. The owner's page does not
/// need it.
#[tokio::test]
async fn an_unusable_clock_refuses_the_app_and_leaves_the_rule_to_the_owner() {
    let (broker, _upstream) = at_github(10).await;
    let app = TestLauncher::stored(&broker, APP, &may(&["issues:write"])).await;
    let launch = app.register(&Id::random()).await;
    let asked = launch.asking(&broker, &issue("mine")).await;
    always(&broker, &launch, &asked, "session").await;
    let rule = the_rule(&broker).await;
    let before = stored(&broker).await;

    let now = broker.clock.now();
    broker.clock.set(FAR_FUTURE);
    for change in ["pause", "remove"] {
        let status = stop(&broker, (APP, &app.app), rule.as_str(), change).await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{change}");
    }
    assert_eq!(stored(&broker).await, before);
    let path = format!("/automatic/{rule}/delete");
    let removed = broker.post_json(&path, &json!({})).await;
    assert_eq!(removed.status, StatusCode::OK, "{}", removed.body);
    broker.clock.set(now);
    assert_eq!(state_of(&broker, &rule).await, "deleted");
}
