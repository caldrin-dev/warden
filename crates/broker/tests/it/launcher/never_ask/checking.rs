//! What a launcher is told ahead of its calls: the same as when it asks for them, and nobody is asked.

use std::slice;

use warden_broker::requests::{Clock as _, remove_app};
use warden_broker::testkit::github_app_key;
use warden_broker_proto::AppRole;
use warden_broker_proto::launch::call::{Call, CallAction, CheckedCall, RefusedCall};

use super::super::git::{ADVERTISE, fetching, may_fetch};
use super::super::github::{REPOSITORY, at_github, issue, launcher, may};
use super::super::launches::{OTHER_PROJECT, PROJECT};
use super::super::push::{listing, may_push, pack, pushing};
use super::super::rules::signs_in;
use super::super::signing::a_commit;
use super::super::ssh::{a_command, has_targets, may_run};
use super::*;
use crate::common::logs::Logs;

pub(super) const CHECK: &str = "/v1/launch/check";

/// What checks `calls` for `launch`.
pub(super) fn checking(launch: &TestLaunch, calls: &[CallAction]) -> Value {
    json!({"project": PROJECT, "session": launch.session, "repository": REPOSITORY, "calls": calls})
}

/// What `app` is told of `body`, which leaves everything as it was.
pub(super) async fn told_of(
    broker: &TestBroker,
    app: &TestLauncher<'_>,
    body: &Value,
) -> Vec<CheckedCall> {
    let before = everything(broker).await;
    let answer = app.post(CHECK, body).await;
    assert_eq!(answer.status, StatusCode::OK, "{}", answer.body);
    assert_eq!(everything(broker).await, before, "the check left something");
    serde_json::from_value(answer.json()).unwrap()
}

/// All that asking for a call can change.
async fn everything(broker: &TestBroker) -> (Left, Vec<String>, usize) {
    // First, as it ends what is still to be written.
    let left = left(broker).await;
    let rules = "SELECT row_to_json(r)::text FROM automatic_rules r ORDER BY id";
    let rules = sqlx::query_scalar(rules).fetch_all(&broker.state().pool);
    (
        left,
        rules.await.unwrap(),
        broker.audit_entries().await.len(),
    )
}

pub(super) fn covered_by(rule: &Id) -> CheckedCall {
    CheckedCall {
        covered: true,
        rule: Some(rule.clone()),
        reason: None,
    }
}

pub(super) fn uncovered(reason: Option<RefusedCall>) -> CheckedCall {
    CheckedCall {
        covered: false,
        rule: None,
        reason,
    }
}

/// What `app` is told of `asked`, which is what then becomes of it.
async fn told_truly(
    broker: &TestBroker,
    (app, launch): (&TestLauncher<'_>, &TestLaunch),
    asked: &CreateCall,
) -> CheckedCall {
    let checked = told_of(broker, app, &checking(launch, &[asked.call.action()])).await;
    let answer = create(broker, launch, &never(asked)).await;
    assert_eq!(answer.status, StatusCode::OK, "{}", answer.body);
    let became = match serde_json::from_value(answer.json()).unwrap() {
        Decided::Approved { rule, .. } => covered_by(&rule.unwrap()),
        Decided::Refused { reason } => uncovered(Some(reason)),
        Decided::Waiting { .. } => panic!("the owner is asked"),
    };
    assert_eq!(checked, slice::from_ref(&became), "{}", answer.body);
    became
}

/// As [`told_truly`], for what is not taken at all: asking for it gives an error with this status and
/// code.
async fn told_as_not_taken(
    broker: &TestBroker,
    (app, launch): (&TestLauncher<'_>, &TestLaunch),
    asked: &CreateCall,
    (status, code): (StatusCode, &str),
) {
    let checked = told_of(broker, app, &checking(launch, &[asked.call.action()])).await;
    assert_eq!(checked, [uncovered(None)]);
    let answer = create(broker, launch, &never(asked)).await;
    refused(&answer, status, code);
}

#[tokio::test]
async fn a_check_says_what_create_would_and_asks_nobody() {
    let upstream = HttpsUpstream::start().await;
    let broker = TestBroker::new().await;
    let (app, launch) = reader(&broker, &upstream).await;
    let (asked, _) = reading(&launch);
    let other_path = but(&asked, &json!({"path": "/v1/status/b"}));
    let other_method = but(&asked, &json!({"method": "POST"}));
    let of = (&app, &launch);
    let none = uncovered(Some(RefusedCall::NoRule));
    assert_eq!(told_truly(&broker, of, &asked).await, none);

    always(&broker, &launch, &asked, "session").await;
    let rule = covered_by(&the_rule(&broker).await);
    assert_eq!(told_truly(&broker, of, &asked).await, rule);
    assert_eq!(told_truly(&broker, of, &other_path).await, none);
    let not_enrolled = uncovered(Some(RefusedCall::NotEnrolled));
    let told = told_truly(&broker, of, &other_method).await;
    assert_eq!(told, not_enrolled);

    // Each by itself, in the order in which they are named.
    let calls = [&other_path, &asked, &other_method, &asked].map(|asked| asked.call.action());
    let told = told_of(&broker, &app, &checking(&launch, &calls)).await;
    assert_eq!(told, [none, rule.clone(), not_enrolled, rule]);
}

#[tokio::test]
async fn every_kind_of_call_is_checked_as_it_is_asked_for() {
    let _few = warden_broker::testkit::few_sessions();
    let (broker, _upstream) = at_github(10).await;
    has_targets(&broker);
    let commits = signs_in(&[(PROJECT, REPOSITORY)]);
    let app = TestLauncher::stored(&broker, APP, &commits).await;
    let launch = app.register(&Id::random()).await;
    let issues = launch.asking(&broker, &issue("First")).await;
    for (entries, asked) in [
        (commits, a_commit(&launch).0),
        (json!([may_run("deploy")]), a_command(&launch).0),
        (may(&["issues:write"]), issues),
        (may_fetch(), fetching(&launch, ADVERTISE)),
        (may_push(&["topic/"]), pushing(&launch, &pack())),
    ] {
        if matches!(asked.call, Call::Github { .. }) {
            // This one and those after it take the GitHub App, which the others do without.
            broker.backend.set_github_app(Some(github_app_key().0));
        } else if matches!(asked.call, Call::Commit { .. }) {
            broker.backend.set_github_app(None);
        }
        app.enrol(&entries).await;
        covered_once_saved(&broker, (&app, &launch), &asked).await;
        if matches!(asked.call, Call::Push { .. }) {
            // The list of branches before it is by the same rule.
            let rule = covered_by(&the_rule(&broker).await);
            let told = told_truly(&broker, (&app, &launch), &listing(&launch)).await;
            assert_eq!(told, rule);
        }
        // Removed, it is for no call of the next one.
        stop(&broker, &the_rule(&broker).await, "delete").await;
    }
}

async fn covered_once_saved(
    broker: &TestBroker,
    of: (&TestLauncher<'_>, &TestLaunch),
    asked: &CreateCall,
) {
    let told = told_truly(broker, of, asked).await;
    assert_eq!(told, uncovered(Some(RefusedCall::NoRule)));
    always(broker, of.1, asked, "session").await;
    let told = told_truly(broker, of, asked).await;
    assert_eq!(told, covered_by(&the_rule(broker).await));
}

/// A rule that does not hold any more is stopped once the call is asked for, and not by a check.
#[tokio::test]
async fn a_rule_that_does_not_hold_any_more_covers_nothing_and_is_left_as_it_is() {
    let _few = warden_broker::testkit::few_sessions();
    let (upstream, elsewhere) = (HttpsUpstream::start().await, HttpsUpstream::start().await);
    let broker = TestBroker::new().await;
    let (app, launch) = reader(&broker, &upstream).await;
    let (asked, _) = reading(&launch);
    always(&broker, &launch, &asked, "session").await;
    let rule = the_rule(&broker).await;
    let app = app.kept();
    let mut scenes = broker.into_scenes().await;
    for change in ["paused", "used up", "another destination", "given again"] {
        let broker = scenes.next().await;
        let app = app.on(&broker);
        match change {
            "paused" => stop(&broker, &rule, "pause").await,
            "used up" => {
                assert!(passes(&broker, &launch, &but(&asked, &json!({}))).await);
                sqlx::query("UPDATE automatic_rules SET use_count = $1")
                    .bind(LIMIT)
                    .execute(broker.operator())
                    .await
                    .unwrap();
            }
            "another destination" => serves(&broker, &elsewhere),
            _ => {
                app.enrol(&json!([])).await;
                app.enrol(&may_call(&[("GET", "/v1/status")])).await;
            }
        }
        let told = told_truly(&broker, (&app, &launch), &asked).await;
        assert_eq!(told, uncovered(Some(RefusedCall::NoRule)), "{change}");
    }
}

#[tokio::test]
async fn a_rule_for_one_session_is_told_only_to_that_session() {
    let upstream = HttpsUpstream::start().await;
    let broker = TestBroker::new().await;
    let (app, launch) = reader(&broker, &upstream).await;
    let app = app.kept();
    let mut scenes = broker.into_scenes().await;
    for (reach, everywhere) in [("session", false), ("repository", true)] {
        let broker = scenes.next().await;
        let app = app.on(&broker);
        let (asked, _) = reading(&launch);
        always(&broker, &launch, &asked, reach).await;
        let rule = covered_by(&the_rule(&broker).await);
        let elsewhere = if everywhere {
            rule.clone()
        } else {
            uncovered(Some(RefusedCall::NoRule))
        };
        let mut body = checking(&launch, &[asked.call.action()]);
        assert_eq!(told_of(&broker, &app, &body).await, [rule], "{reach}");
        body["session"] = json!(Id::random());
        let told = told_of(&broker, &app, &body).await;
        assert_eq!(told, slice::from_ref(&elsewhere), "{reach}");
        body.as_object_mut().unwrap().remove("session");
        assert_eq!(told_of(&broker, &app, &body).await, [elsewhere], "{reach}");
    }
}

#[tokio::test]
async fn a_launcher_learns_nothing_of_another_one() {
    let logs = Logs::capture();
    let upstream = HttpsUpstream::start().await;
    let broker = TestBroker::new().await;
    let (app, launch) = reader(&broker, &upstream).await;
    let mut elsewhere = may_call(&[("GET", "/v1/status")]);
    elsewhere[0]["project"] = json!(OTHER_PROJECT);
    let other = TestLauncher::stored(&broker, "other-app", &elsewhere).await;
    let (asked, _) = reading(&launch);
    always(&broker, &launch, &asked, "all_sessions").await;

    let mut body = checking(&launch, &[asked.call.action()]);
    let of_another = other.post(CHECK, &body).await;
    refused(&of_another, StatusCode::FORBIDDEN, "not_enrolled");
    // A check that is refused is in the server's log too, without what it asked about.
    let line = logs.line_with("calls of a trusted app checked").unwrap();
    let project = format!("project={PROJECT}");
    for part in ["app=other-app", &project, "calls=1", "enrolled=false"] {
        assert!(line.contains(part), "{line}");
    }
    assert!(!line.contains("/v1/status"), "{line}");
    body["project"] = json!(Id::random());
    let of_nobody = other.post(CHECK, &body).await;
    assert_eq!(of_nobody.status, of_another.status);
    assert_eq!(of_nobody.body, of_another.body);

    // In a project that both have, a rule is only for the calls of its app.
    other.enrol(&may_call(&[("GET", "/v1/status")])).await;
    body["project"] = json!(PROJECT);
    let told = told_of(&broker, &other, &body).await;
    assert_eq!(told, [uncovered(Some(RefusedCall::NoRule))]);
    let rule = covered_by(&the_rule(&broker).await);
    assert_eq!(told_of(&broker, &app, &body).await, [rule]);

    // The key of the app asks, and not a launch.
    let by_launch = launch.post(&broker, CHECK, &body).await;
    assert_eq!(by_launch.status, StatusCode::UNAUTHORIZED);
}

/// What warden would not take from anybody has no reason that a rule could change.
#[tokio::test]
async fn a_call_that_is_not_taken_at_all_has_no_reason() {
    let _few = warden_broker::testkit::few_sessions();
    let upstream = HttpsUpstream::start().await;
    let broker = TestBroker::new().await;
    let (app, launch) = reader(&broker, &upstream).await;
    let (asked, _) = reading(&launch);
    always(&broker, &launch, &asked, "session").await;
    broker.backend.remove_api_secret("status-api");
    let error = (StatusCode::BAD_REQUEST, "not_configured");
    told_as_not_taken(&broker, (&app, &launch), &asked, error).await;

    let (broker, _upstream) = at_github(10).await;
    let (app, launch) = launcher(&broker, APP, &["issues:write"]).await;
    let asked = launch.asking(&broker, &issue("First")).await;
    always(&broker, &launch, &asked, "session").await;
    // The rule and the enrolment are for this right, which is not the one that the call needs.
    let false_right = but(&asked, &json!({"path": "/repos/example/service/pulls"}));
    let error = (StatusCode::FORBIDDEN, "denied");
    told_as_not_taken(&broker, (&app, &launch), &false_right, error).await;
}

/// The key of a trusted app alone is not enough. As on every route, that has no code.
#[tokio::test]
async fn only_a_launcher_can_check() {
    let upstream = HttpsUpstream::start().await;
    let broker = TestBroker::new().await;
    let (app, launch) = reader(&broker, &upstream).await;
    let body = checking(&launch, &[reading(&launch).0.call.action()]);
    told_of(&broker, &app, &body).await;
    let (pool, now) = (&broker.state().pool, broker.clock.now());
    remove_app(pool, &APP.parse().unwrap(), Some(AppRole::Launcher), now)
        .await
        .unwrap();
    // It is an approval screen still.
    let answer = app.post(CHECK, &body).await;
    assert_eq!(answer.status, StatusCode::FORBIDDEN, "{}", answer.body);
    assert_eq!(answer.json(), json!({"error": "forbidden"}));
}

/// 20 calls with the longest paths and rights are longer than the bodies of other routes can be.
#[tokio::test]
async fn a_check_has_room_for_64_kib() {
    let upstream = HttpsUpstream::start().await;
    let broker = TestBroker::new().await;
    let (app, launch) = reader(&broker, &upstream).await;
    let mut longest = json!(reading(&launch).0.call.action());
    longest["path"] = json!(format!("/v1/status/{}", "a".repeat(501)));
    let longest: CallAction = serde_json::from_value(longest).unwrap();
    let body = checking(&launch, &vec![longest; 20]).to_string();
    for (bytes, status) in [
        (64 * 1024, StatusCode::OK),
        (64 * 1024 + 1, StatusCode::PAYLOAD_TOO_LARGE),
    ] {
        // Space after the body is a part of it.
        let sent = body.clone() + &" ".repeat(bytes - body.len());
        let answer = broker
            .api_signed(&app.app.key, APP, "POST", CHECK, sent.as_bytes())
            .await;
        assert_eq!(answer.status, status, "{}", answer.body);
    }
}

/// A check of what a rule covers reads where the call goes, as asking does, so it takes from the same
/// lookups. One of what no rule covers reads nothing.
#[tokio::test]
async fn a_check_cannot_have_the_backend_read_without_bound() {
    let upstream = HttpsUpstream::start().await;
    let broker = TestBroker::new().await;
    let (app, launch) = reader(&broker, &upstream).await;
    let (asked, _) = reading(&launch);
    let body = checking(&launch, &vec![asked.call.action(); 20]);
    let reads = broker.backend.policy_reads();
    let told = told_of(&broker, &app, &body).await;
    assert_eq!(told, vec![uncovered(Some(RefusedCall::NoRule)); 20]);
    assert_eq!(broker.backend.policy_reads(), reads);

    always(&broker, &launch, &asked, "session").await;
    let rule = covered_by(&the_rule(&broker).await);
    assert_eq!(told_of(&broker, &app, &body).await, vec![rule; 20]);
    let id = app.id().await;
    let lookups = &broker.api_load().lookups;
    while lookups.begin(&id, broker.clock.now()).is_ok() {}
    let reads = broker.backend.policy_reads();
    let answer = app.post(CHECK, &body).await;
    refused(&answer, StatusCode::TOO_MANY_REQUESTS, "busy");
    assert_eq!(broker.backend.policy_reads(), reads);
    // As asking for the call is now.
    let answer = create(&broker, &launch, &never(&asked)).await;
    refused(&answer, StatusCode::TOO_MANY_REQUESTS, "busy");
}

#[tokio::test]
async fn a_check_that_cannot_be_made_says_nothing_of_any_call() {
    let upstream = HttpsUpstream::start().await;
    let broker = TestBroker::new().await;
    let (app, launch) = reader(&broker, &upstream).await;
    let (asked, _) = reading(&launch);
    always(&broker, &launch, &asked, "session").await;
    let action = asked.call.action();
    broker.backend.set_api_outage(Some("the backend is down"));
    let answer = app
        .post(CHECK, &checking(&launch, slice::from_ref(&action)))
        .await;
    refused(&answer, StatusCode::SERVICE_UNAVAILABLE, "unavailable");
    broker.backend.set_api_outage(None);

    for count in [0, 21] {
        let body = checking(&launch, &vec![action.clone(); count]);
        let answer = app.post(CHECK, &body).await;
        refused(&answer, StatusCode::BAD_REQUEST, "invalid");
    }
    let mut body = checking(&launch, &vec![action; 20]);
    told_of(&broker, &app, &body).await;
    body["note"] = json!("more");
    let answer = app.post(CHECK, &body).await;
    refused(&answer, StatusCode::BAD_REQUEST, "invalid");
}
