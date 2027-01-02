//! The owner's automatic approval rules for the calls of a trusted app: what one covers, and what
//! stops it.

use serde_json::{Value, json};
use warden_broker::requests::Clock as _;
use warden_broker::testkit::upstream::Scripted;
use warden_broker::testkit::wait::{HANG, within_hang};
use warden_broker::testkit::{
    CapturingNotifier, HttpsUpstream, TestBroker, TestLaunch, TestLauncher, github_payload,
};
use warden_broker_proto::launch::call::{CreateCall, Decided};
use warden_broker_proto::{Access, CreateRequest, Id};

use super::StatusCode;
use super::git::cut::ends_in_error;
use super::git::{ADVERTISE, Held, START, answers, fetch, fetcher, fetching, started};
use super::github::{
    ISSUES, REPOSITORY, approve, at_github, comment, hand_over, issue, launcher, may, mints, told,
    use_call,
};
use super::launches::{OTHER_PROJECT, PROJECT, refused};
use super::push::{is_not_enrolled, listing, may_push, pack, pusher, pushing};
use super::services::{may_call, reading, serves};
use super::signing::a_commit;
use super::ssh::{OTHER_TARGET, a_command, command_asker, may_run};
use crate::common::saved_rule::save;

mod bounds;
mod endings;
mod enrolled;
mod forms;
mod found;
mod named;
mod pages;
mod race;
mod reach;

pub(super) const APP: &str = "desk-app";
const DAY: i64 = 86_400;

/// What one rule approves in a day, as `docs/configuration.md` says.
pub(super) const LIMIT: i32 = 100_000;

/// What becomes of `asked`. If it waits, the owner was rung for it.
pub(super) async fn ask(broker: &TestBroker, launch: &TestLaunch, asked: &CreateCall) -> Decided {
    let before = broker.capture.rung().len();
    let answer = launch
        .post(broker, "/v1/launch/create", &json!(asked))
        .await;
    assert_eq!(answer.status, StatusCode::OK, "{}", answer.body);
    let decided = serde_json::from_value(answer.json()).unwrap();
    if matches!(decided, Decided::Waiting { .. }) {
        within_hang(
            "the phone of the owner",
            broker.capture.wait_for_rings(before + 1),
        )
        .await;
    }
    decided
}

/// Whether a rule approves `asked`, so that nobody is asked.
pub(super) async fn passes(broker: &TestBroker, launch: &TestLaunch, asked: &CreateCall) -> bool {
    match ask(broker, launch, asked).await {
        Decided::Approved { rule, .. } => {
            assert!(rule.is_some(), "the owner approved it");
            true
        }
        Decided::Waiting { .. } => false,
        Decided::Refused { .. } => panic!("it is refused"),
    }
}

/// The operation of `asked`, which a rule approves, and the rule.
pub(super) async fn passed(
    broker: &TestBroker,
    launch: &TestLaunch,
    asked: &CreateCall,
) -> (Id, Id) {
    let decided = ask(broker, launch, asked).await;
    let Decided::Approved {
        operation,
        rule: Some(rule),
        ..
    } = decided
    else {
        panic!("no rule approved it: {decided:?}");
    };
    (operation, rule)
}

/// Have the owner approve `asked`, and with that save a rule for it that reaches as far as `reach`.
pub(super) async fn always(
    broker: &TestBroker,
    launch: &TestLaunch,
    asked: &CreateCall,
    reach: &str,
) {
    always_until(broker, launch, asked, (reach, None)).await;
}

/// What saves a rule of the app `name` with the approval of the call behind `link`.
pub(super) fn saving(name: &str, link: &str, reach: &str, expires_at: Option<i64>) -> Value {
    json!({
        "rule": {"agent": name, "repositories": [], "extras": null, "cap": "15m",
                 "expires_at": expires_at, "replace": null, "reach": reach},
        "approval": {"token": link, "window": "15m"},
    })
}

/// As [`always`], for a rule that ends at `expires_at`. Returns the operation, which the owner
/// approved.
pub(super) async fn always_until(
    broker: &TestBroker,
    launch: &TestLaunch,
    asked: &CreateCall,
    (reach, expires_at): (&str, Option<i64>),
) -> Id {
    let Decided::Waiting { operation, .. } = ask(broker, launch, asked).await else {
        panic!("it does not wait");
    };
    let link = CapturingNotifier::token(broker.capture.rung().last().unwrap());
    let name: String = sqlx::query_scalar(
        "SELECT a.name FROM trusted_apps a JOIN proxy_launches l ON l.launcher_app = a.id
         WHERE l.generation = $1",
    )
    .bind(launch.generation.as_str())
    .fetch_one(&broker.state().pool)
    .await
    .unwrap();
    let input = saving(&name, &link, reach, expires_at);
    let end = expires_at.map_or_else(String::new, |end| format!("&expires_at={end}"));
    let path = format!("/approve/{link}/automatic?reach={reach}{end}");
    let review = save(broker, &path, &input).await;
    assert!(review.body.contains(&name), "{}", review.body);
    let status = told(broker, launch, &operation).await;
    assert_eq!(status["status"], "approved");
    assert!(status["rule"].is_null(), "the owner approved this one");
    operation
}

/// How often the owner was rung, once the broker has done all that it does in the background, such as
/// ringing.
pub(super) async fn rung_in_the_end(broker: &TestBroker) -> usize {
    let deadline = tokio::time::Instant::now() + HANG;
    let requests = &broker.state().requests;
    within_hang("the background", requests.finish_at_shutdown(deadline)).await;
    broker.capture.rung().len()
}

/// The one rule that the owner did not remove.
pub(super) async fn the_rule(broker: &TestBroker) -> Id {
    let rule: String =
        sqlx::query_scalar("SELECT id FROM automatic_rules WHERE state <> 'deleted'")
            .fetch_one(&broker.state().pool)
            .await
            .unwrap();
    rule.parse().unwrap()
}

/// `asked` as another call, with `fields` of what it does changed.
pub(super) fn but(asked: &CreateCall, fields: &Value) -> CreateCall {
    let mut asked = json!(asked);
    asked["nonce"] = json!(Id::random());
    for (field, value) in fields.as_object().unwrap() {
        asked["call"][field] = value.clone();
    }
    serde_json::from_value(asked).unwrap()
}

/// Have the owner pause (`pause`) or remove (`delete`) the rule.
pub(super) async fn stop(broker: &TestBroker, rule: &Id, how: &str) {
    let path = format!("/automatic/{rule}/{how}");
    let answer = broker.post_json(&path, &json!({})).await;
    assert!(answer.status.is_success(), "{}", answer.body);
}

/// Have the owner remove every rule, so that none is for a later call.
async fn remove_all(broker: &TestBroker) {
    let rules = "SELECT id FROM automatic_rules WHERE state <> 'deleted'";
    let rules: Vec<String> = sqlx::query_scalar(rules)
        .fetch_all(&broker.state().pool)
        .await
        .unwrap();
    for rule in rules {
        stop(broker, &rule.parse().unwrap(), "delete").await;
    }
}

pub(super) async fn state_of(broker: &TestBroker, rule: &Id) -> String {
    sqlx::query_scalar("SELECT state FROM automatic_rules WHERE id = $1")
        .bind(rule.as_str())
        .fetch_one(&broker.state().pool)
        .await
        .unwrap()
}

#[tokio::test]
async fn a_saved_rule_approves_the_next_call() {
    let (broker, upstream) = at_github(10).await;
    let (app, launch) = launcher(&broker, APP, &["issues:write"]).await;
    let first = launch.asking(&broker, &issue("First")).await;
    always(&broker, &launch, &first, "session").await;

    let rung = rung_in_the_end(&broker).await;
    let second = issue("Second");
    let asked = launch.asking(&broker, &second).await;
    let (operation, rule) = passed(&broker, &launch, &asked).await;
    assert_eq!(rung_in_the_end(&broker).await, rung, "nobody is told");
    let of_app: (Option<String>, Option<String>) =
        sqlx::query_as("SELECT launcher_app, agent_ref FROM automatic_rules")
            .fetch_one(&broker.state().pool)
            .await
            .unwrap();
    let app = app.id().await.to_string();
    assert_eq!(of_app, (Some(app), None));
    // The ledger has whoever saved the rule, and that the rule decided.
    let stored: (String, bool, bool) = sqlx::query_as(
        "SELECT d.rule_id, o.passkey_id = v.passkey_id AND o.approver_device_id IS NULL,
                starts_with(r.approval_token_hash, 'automatic:')
         FROM proxy_operations o JOIN requests r ON r.id = o.request_id
         JOIN automatic_decisions d ON d.request_id = r.id AND d.operation = o.operation
         JOIN automatic_rule_versions v ON (v.rule_id, v.revision) = (d.rule_id, d.revision)
         WHERE o.operation = $1",
    )
    .bind(operation.as_str())
    .fetch_one(&broker.state().pool)
    .await
    .unwrap();
    assert_eq!(stored, (rule.to_string(), true, true));
    let status = told(&broker, &launch, &operation).await;
    assert_eq!(status["status"], "approved");
    assert_eq!(status["rule"], json!(rule));
    // Asked again, it is the same call by the same rule.
    let again = passed(&broker, &launch, &asked).await;
    assert_eq!(again, (operation.clone(), rule.clone()));

    let approved = broker.audit_events("proxy_operation").await;
    let by_rule = approved
        .iter()
        .filter(|event| event["rule_id"] == json!(rule));
    assert_eq!(by_rule.count(), 1, "{approved:?}");
    let history = broker.get("/history").await;
    let version = format!("/automatic/{rule}/versions/1");
    assert!(history.body.contains(&version), "{}", history.body);

    mints(&broker, &upstream, &[("issues", "write")]);
    upstream.script_route(ISSUES, Scripted::with_body(201, "{}"));
    let used = use_call(&broker, &launch, &operation, &second).await;
    assert_eq!(used.json()["status"], 201, "{}", used.body);
    let entries = broker.audit_events("proxy_operation").await;
    let spent = entries.iter().find(|entry| entry["outcome"] == "consumed");
    let spent = spent.map(|entry| (&entry["rule_id"], &entry["revision"]));
    assert_eq!(spent, Some((&json!(rule), &json!(1))), "{entries:?}");
    let used = use_call(&broker, &launch, &operation, &second).await;
    refused(&used, StatusCode::CONFLICT, "conflict");
}

/// Leave to sign commits in each of `places`, a project and a repository.
pub(super) fn signs_in(places: &[(&str, &str)]) -> Value {
    let entries = places.iter().map(|(project, repository)| {
        json!({"project": project, "repository": repository, "permission": {"kind": "commit"}})
    });
    entries.collect()
}

#[tokio::test]
async fn a_rule_reaches_what_it_says_and_no_further() {
    let _few = warden_broker::testkit::few_sessions();
    let other = "example/other";
    let places = [
        (PROJECT, REPOSITORY),
        (PROJECT, other),
        (OTHER_PROJECT, REPOSITORY),
    ];
    let broker = TestBroker::new().await;
    let app = TestLauncher::stored(&broker, APP, &signs_in(&places)).await;
    let another = TestLauncher::stored(&broker, "other-app", &signs_in(&places)).await;
    let session = Id::random();
    let first = app.register(&session).await;
    for (reach, reached) in [
        ("session", [true, false, false, false, false, false]),
        ("repository", [true, true, false, false, false, false]),
        ("project", [true, true, true, true, false, false]),
        ("all_sessions", [true, true, true, true, true, false]),
    ] {
        always(&broker, &first, &a_commit(&first).0, reach).await;

        let resumed = app.register(&session).await;
        let forked = app.register(&Id::random()).await;
        let mut elsewhere = app.registration(&session);
        elsewhere["project"] = json!(OTHER_PROJECT);
        elsewhere["session"] = json!(Id::random());
        let elsewhere = app.register_as(&elsewhere).await;

        let of_another = another.register(&Id::random()).await;
        let in_other = |launch: &TestLaunch| -> CreateCall {
            let mut asked = json!(a_commit(launch).0);
            asked["repository"] = json!(other);
            serde_json::from_value(asked).unwrap()
        };

        let passing = [
            passes(&broker, &resumed, &a_commit(&resumed).0).await,
            passes(&broker, &forked, &a_commit(&forked).0).await,
            passes(&broker, &resumed, &in_other(&resumed)).await,
            passes(&broker, &forked, &in_other(&forked)).await,
            passes(&broker, &elsewhere, &a_commit(&elsewhere).0).await,
            passes(&broker, &of_another, &a_commit(&of_another).0).await,
        ];
        assert_eq!(passing, reached, "{reach}");
        // Removed, it is for no call of the next one.
        stop(&broker, &the_rule(&broker).await, "delete").await;
    }
}

#[tokio::test]
async fn a_right_is_covered_at_exactly_its_level() {
    let _few = warden_broker::testkit::few_sessions();
    let pulls = "/repos/example/service/pulls";
    let reads = github_payload("GET", pulls, "", "");
    let body = json!({"title": "Fix it", "head": "topic/a", "base": "main"}).to_string();
    let writes = github_payload("POST", pulls, "", &body);
    let (broker, _upstream) = at_github(10).await;
    let rights = ["pull_requests:read", "pull_requests:write"];
    let (_launcher, launch) = launcher(&broker, APP, &rights).await;
    let mut scenes = broker.into_scenes().await;
    for (saved, other) in [(&reads, &writes), (&writes, &reads)] {
        let broker = scenes.next().await;
        let asked = launch.asking(&broker, saved).await;
        always(&broker, &launch, &asked, "session").await;
        let same = launch.asking(&broker, saved).await;
        assert!(passes(&broker, &launch, &same).await, "{saved}");
        let other = launch.asking(&broker, other).await;
        assert!(!passes(&broker, &launch, &other).await, "{saved}");
    }
}

#[tokio::test]
async fn a_service_call_is_covered_by_its_method_and_whole_path() {
    let upstream = HttpsUpstream::start().await;
    let broker = TestBroker::new().await;
    serves(&broker, &upstream);
    let entries = may_call(&[("GET", "/v1/status"), ("POST", "/v1/status")]);
    let app = TestLauncher::stored(&broker, APP, &entries).await;
    let launch = app.register(&Id::random()).await;
    let (asked, _) = reading(&launch);
    always(&broker, &launch, &asked, "session").await;
    assert!(passes(&broker, &launch, &but(&asked, &json!({}))).await);
    for other in [
        json!({"path": "/v1/status/a/b"}),
        json!({"path": "/v1/status"}),
        json!({"method": "POST"}),
    ] {
        let asked = but(&asked, &other);
        assert!(!passes(&broker, &launch, &asked).await, "{other}");
    }
}

#[tokio::test]
async fn a_command_is_covered_by_its_target_and_user() {
    let broker = TestBroker::new().await;
    let (app, launch) = command_asker(&broker).await;
    let (asked, _) = a_command(&launch);
    let mut elsewhere = may_run("deploy");
    elsewhere["permission"]["target"] = json!(OTHER_TARGET);
    app.enrol(&json!([may_run("deploy"), may_run("admin"), elsewhere]))
        .await;
    always(&broker, &launch, &asked, "session").await;
    let other_target = but(&asked, &json!({"target": OTHER_TARGET}));
    assert!(!passes(&broker, &launch, &other_target).await);
    let other_command = but(&asked, &json!({"command": "uname -a"}));
    assert!(passes(&broker, &launch, &other_command).await);
    let other_user = but(&asked, &json!({"user": "admin"}));
    assert!(!passes(&broker, &launch, &other_user).await);
}

#[tokio::test]
async fn a_new_enrolled_prefix_does_not_widen_a_saved_rule() {
    let (broker, _upstream) = at_github(10).await;
    let (app, launch) = pusher(&broker, APP).await;
    let asked = pushing(&launch, &pack());
    always(&broker, &launch, &asked, "repository").await;
    let in_fix = json!({"branch": "fix/a"});
    app.enrol(&may_push(&["topic/", "fix/"])).await;
    assert!(passes(&broker, &launch, &but(&asked, &json!({}))).await);
    assert!(passes(&broker, &launch, &listing(&launch)).await);
    assert!(!passes(&broker, &launch, &but(&asked, &in_fix)).await);

    app.enrol(&may_push(&["fix/"])).await;
    let withdrawn = but(&asked, &json!({}));
    let answer = ask(&broker, &launch, &withdrawn).await;
    let expected = json!({"status": "refused", "reason": "not_enrolled"});
    assert_eq!(json!(answer), expected);
}

#[tokio::test]
async fn a_rule_never_goes_beyond_the_enrolment() {
    let (broker, _upstream) = at_github(10).await;
    let (app, launch) = launcher(&broker, APP, &["issues:write"]).await;
    let asked = launch.asking(&broker, &issue("First")).await;
    always(&broker, &launch, &asked, "all_sessions").await;
    app.enrol(&may(&["pull_requests:read"])).await;
    let rung = rung_in_the_end(&broker).await;
    let again = but(&asked, &json!({}));
    is_not_enrolled(&broker, &launch, &again).await;
    assert_eq!(rung_in_the_end(&broker).await, rung);

    // The rule is for wherever the permission is enrolled, which it is here again.
    app.enrol(&may(&["issues:write"])).await;
    assert!(passes(&broker, &launch, &but(&asked, &json!({}))).await);
}

#[tokio::test]
async fn an_app_with_an_old_name_gets_nothing_of_the_old_one() {
    let (broker, _upstream) = at_github(10).await;
    let rights = ["issues:write", "pull_requests:read"];
    let (old, launch) = launcher(&broker, APP, &rights).await;
    let reads = github_payload("GET", "/repos/example/service/pulls", "", "");
    let asked = launch.asking(&broker, &issue("First")).await;
    always(&broker, &launch, &asked, "all_sessions").await;
    let again = launch.asking(&broker, &issue("Second")).await;
    let (operation, rule) = passed(&broker, &launch, &again).await;
    let waiting = launch.asking(&broker, &reads).await;
    let waited = ask(&broker, &launch, &waiting).await;
    let old_launch = launch;
    let path = format!("/apps/{}/remove", old.id().await);
    let removed = broker.post_json(&path, &json!({})).await;
    assert!(removed.status.is_success(), "{}", removed.body);
    let phase: String =
        sqlx::query_scalar("SELECT phase FROM proxy_operations WHERE operation = $1")
            .bind(operation.as_str())
            .fetch_one(&broker.state().pool)
            .await
            .unwrap();
    assert_ne!(phase, "approved");

    // After those about its two calls, the next message is the one about the new app.
    broker.capture.next().await;
    broker.capture.next().await;
    let (_new, launch) = launcher(&broker, APP, &["issues:write"]).await;
    let asked = launch.asking(&broker, &issue("Third")).await;
    assert!(!passes(&broker, &launch, &asked).await);
    // The page lists the rule of the app that is gone as one that can only be removed.
    let page = broker.get("/automatic").await;
    assert_eq!(page.status, StatusCode::OK, "{}", page.body);
    let (listed, edits) = (
        format!("data-remove-rule=\"{rule}\""),
        format!("/automatic?edit={rule}"),
    );
    assert!(page.body.contains(&listed), "{}", page.body);
    assert!(!page.body.contains(&edits), "{}", page.body);
    assert!(page.body.contains("App removed"), "{}", page.body);
    assert!(!page.body.contains("Agent revoked"), "{}", page.body);

    // Its launch is over, and to the new app its operation is one that never was.
    let status = async |by: &TestLaunch, of: &TestLaunch, operation: &Id| {
        let named = json!({"generation": of.generation, "operation": operation});
        let answer = by.post(&broker, "/v1/launch/status", &named).await;
        (answer.status, answer.body)
    };
    let gone = status(&old_launch, &old_launch, &operation).await;
    assert_eq!(gone.0, StatusCode::GONE, "{}", gone.1);
    let unknown = status(&launch, &launch, &Id::random()).await;
    assert!(unknown.0.is_client_error(), "{}", unknown.1);
    assert_eq!(status(&launch, &launch, &operation).await, unknown);
    let of_old = status(&launch, &old_launch, &operation).await;
    assert!(of_old.0.is_client_error(), "{}", of_old.1);
    // By the nonce of a call that the old app has, the new one asks for a call of its own.
    let mut same_nonce = json!(launch.asking(&broker, &issue("Fourth")).await);
    same_nonce["nonce"] = json!(waiting.nonce);
    let same_nonce = serde_json::from_value(same_nonce).unwrap();
    let (Decided::Waiting { request, .. }, Decided::Waiting { request: old, .. }) =
        (ask(&broker, &launch, &same_nonce).await, waited)
    else {
        panic!("both wait for the owner");
    };
    assert_ne!(request, old);
}

#[tokio::test]
async fn a_rule_that_is_stopped_ends_what_it_approved() {
    let _few = warden_broker::testkit::few_sessions();
    let _sooner = warden_broker::testkit::look_at_calls_every(50);
    let (broker, upstream) = at_github(10).await;
    let (_app, launch) = fetcher(&broker, APP).await;
    let asked = fetching(&launch, ADVERTISE);
    always(&broker, &launch, &asked, "session").await;
    let mut scenes = broker.into_scenes().await;
    for how in ["pause", "delete"] {
        let broker = scenes.next().await;
        upstream.forget();
        let unsent = passed(&broker, &launch, &fetching(&launch, ADVERTISE)).await;
        let (running, rule) = passed(&broker, &launch, &fetching(&launch, ADVERTISE)).await;
        assert_eq!(unsent.1, rule);
        let held = Held::endless();
        answers(&broker, &upstream, held.answer(START, "b"));
        let body = started(fetch(&broker, &launch, &running, ADVERTISE).await).await;

        stop(&broker, &rule, how).await;
        within_hang("the end of the stream", ends_in_error(body)).await;
        within_hang("the end of the connection", held.done.opened()).await;
        let status = told(&broker, &launch, &unsent.0).await;
        assert_eq!(status["status"], "revoked", "{how}: {status}");
        let late = fetch(&broker, &launch, &unsent.0, ADVERTISE).await;
        assert_eq!(late.status(), StatusCode::CONFLICT, "{how}");
        let next = fetching(&launch, ADVERTISE);
        assert!(!passes(&broker, &launch, &next).await, "{how}");
    }
}

#[tokio::test]
async fn a_changed_destination_stops_the_rule_for_review() {
    let upstream = HttpsUpstream::start().await;
    let broker = TestBroker::new().await;
    serves(&broker, &upstream);
    let app = TestLauncher::stored(&broker, APP, &may_call(&[("GET", "/v1/status")])).await;
    let launch = app.register(&Id::random()).await;
    let (asked, _) = reading(&launch);
    always(&broker, &launch, &asked, "session").await;
    let (_, rule) = passed(&broker, &launch, &but(&asked, &json!({}))).await;

    let elsewhere = HttpsUpstream::start().await;
    serves(&broker, &elsewhere);
    assert!(!passes(&broker, &launch, &but(&asked, &json!({}))).await);
    assert_eq!(state_of(&broker, &rule).await, "needs_review");
    // It does not come back by itself.
    serves(&broker, &upstream);
    assert!(!passes(&broker, &launch, &but(&asked, &json!({}))).await);
    assert_eq!(state_of(&broker, &rule).await, "needs_review");
    // Saved again with a new call, it is a new version of the same rule.
    always(&broker, &launch, &but(&asked, &json!({})), "session").await;
    let (_, renewed) = passed(&broker, &launch, &but(&asked, &json!({}))).await;
    assert_eq!(renewed, rule);
}

#[tokio::test]
async fn a_rule_has_its_calls_of_a_day() {
    let (broker, _upstream) = at_github(10).await;
    let (_app, launch) = launcher(&broker, APP, &["issues:write"]).await;
    let asked = launch.asking(&broker, &issue("First")).await;
    always(&broker, &launch, &asked, "session").await;
    assert!(passes(&broker, &launch, &but(&asked, &json!({}))).await);
    sqlx::query("UPDATE automatic_rules SET use_count = $1")
        .bind(LIMIT - 1)
        .execute(broker.operator())
        .await
        .unwrap();
    assert!(passes(&broker, &launch, &but(&asked, &json!({}))).await);
    let over = but(&asked, &json!({}));
    assert!(!passes(&broker, &launch, &over).await);
    assert!(!passes(&broker, &launch, &but(&asked, &json!({}))).await);
    let is_notice = |title: &str| title == "warden: desk-app reached the daily limit of a rule";
    let notices = || {
        let rung = broker.capture.rung();
        rung.iter().filter(|bell| is_notice(&bell.title)).count()
    };
    within_hang("the notice", async {
        while notices() == 0 {
            tokio::task::yield_now().await;
        }
    })
    .await;
    assert_eq!(notices(), 1);
    let reached = broker.audit_events("launch_call_limit_reached").await;
    assert_eq!(reached.len(), 1, "{reached:?}");
}

/// The day of a rule is one of the clock's, in UTC.
#[tokio::test]
async fn the_next_day_has_its_own_calls() {
    let broker = TestBroker::new().await;
    let app = TestLauncher::stored(&broker, APP, &signs_in(&[(PROJECT, REPOSITORY)])).await;
    let launch = app.register(&Id::random()).await;
    always(&broker, &launch, &a_commit(&launch).0, "project").await;
    sqlx::query("UPDATE automatic_rules SET use_count = $1, use_day = $2")
        .bind(LIMIT)
        .bind(broker.clock.now().div_euclid(DAY) - 1)
        .execute(broker.operator())
        .await
        .unwrap();
    assert!(passes(&broker, &launch, &a_commit(&launch).0).await);
}

#[tokio::test]
async fn an_agent_cannot_use_or_ask_for_such_a_rule() {
    let broker = TestBroker::new().await;
    let app = TestLauncher::stored(&broker, APP, &signs_in(&[(PROJECT, REPOSITORY)])).await;
    let launch = app.register(&Id::random()).await;
    let (asked, _) = a_commit(&launch);
    always(&broker, &launch, &asked, "all_sessions").await;
    let agent = broker.add_agent("test-agent").await;
    // The very request that the rule was saved with, and a call that the rule covers.
    let stored: String = sqlx::query_scalar("SELECT body FROM requests WHERE call_nonce = $1")
        .bind(asked.nonce.as_str())
        .fetch_one(&broker.state().pool)
        .await
        .unwrap();
    let wanted: CreateRequest = serde_json::from_str(&stored).unwrap();
    assert!(matches!(wanted.access, Access::Call(_)), "{stored}");
    let needs = json!([{"access": wanted.access, "secs": 900}]);
    let ahead = json!({"goal": "sign it", "needs": needs});
    let rung = rung_in_the_end(&broker).await;
    for (path, body) in [
        ("/v1/requests", json!(wanted)),
        ("/v1/permissions/request", ahead),
    ] {
        let answer = broker.api_post_json(&agent, path, &body).await;
        assert_eq!(answer.status, StatusCode::BAD_REQUEST, "{}", answer.body);
        let why = "a call is asked for by a trusted app, for its launch";
        assert!(answer.body.contains(why), "{path}: {}", answer.body);
    }
    assert_eq!(rung_in_the_end(&broker).await, rung);
    let found: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM automatic_rules r JOIN agent_identities i ON i.name = r.agent",
    )
    .fetch_one(&broker.state().pool)
    .await
    .unwrap();
    assert_eq!(found, 0);
}

/// An owner who only approves saves no rule.
#[tokio::test]
async fn an_ordinary_approval_covers_no_other_call() {
    let broker = TestBroker::new().await;
    let app = TestLauncher::stored(&broker, APP, &signs_in(&[(PROJECT, REPOSITORY)])).await;
    let launch = app.register(&Id::random()).await;
    assert!(!passes(&broker, &launch, &a_commit(&launch).0).await);
    let link = CapturingNotifier::token(broker.capture.rung().last().unwrap());
    approve(&broker, &link).await;
    assert!(!passes(&broker, &launch, &a_commit(&launch).0).await);
}
