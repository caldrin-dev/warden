//! A device saves no rule that could approve a call which a stopped rule of the app is for, whatever
//! call it is saved with. Any call is one that the launcher can make.

use futures_util::future::join_all;
use warden_broker::testkit::github_payload;

use super::super::github::comment;
use super::super::launches::OTHER_PROJECT;
use super::super::overtaken;
use super::super::rules::but;
use super::*;

const EVERY: &str = "once,session,repository,project";
const OTHER: &str = "example/other";

/// Stop `rule` as the owner does (`paused`), or as the broker does (`needs_review`).
async fn stopped(broker: &TestBroker, rule: &Id, state: &str) {
    if state == "paused" {
        stop(broker, rule, "pause").await;
    } else {
        let set =
            "UPDATE automatic_rules SET state = $1, generation = generation + 1 WHERE id = $2";
        let set = sqlx::query(set).bind(state).bind(rule.as_str());
        let set = set.execute(broker.operator()).await.unwrap();
        assert_eq!(set.rows_affected(), 1);
    }
    assert_eq!(state_of(broker, rule).await, state);
}

/// The launch of a new session of `app` in `project`.
async fn in_project(app: &TestLauncher<'_>, project: &str) -> TestLaunch {
    let mut body = app.registration(&Id::random());
    body["project"] = json!(project);
    app.register_as(&body).await
}

/// A commit in `repository`.
fn a_commit_in(launch: &TestLaunch, repository: &str) -> CreateCall {
    let mut asked = json!(a_commit(launch).0);
    asked["repository"] = json!(repository);
    serde_json::from_value(asked).unwrap()
}

/// A push to a branch of the prefix `fix/`.
fn a_fix(launch: &TestLaunch) -> CreateCall {
    but(&pushing(launch, &pack()), &json!({"branch": "fix/a"}))
}

/// The call needs one right more than the stopped rule has, so that would not cover it. A rule saved
/// with the call has both, and would approve what was stopped.
#[tokio::test]
async fn a_call_with_a_right_more_brings_no_stopped_right_back() {
    let (broker, _github) = TestBroker::with_sessions(2, at_github(10)).await;
    let rights = ["issues:write", "pull_requests:read"];
    let (app, launch) = launcher(&broker, APP, &rights).await;
    let phone = Phone::enrol(&broker, &app.app).await;
    let first = launch.asking(&broker, &issue("First")).await;
    always(&broker, &launch, &first, "session").await;
    let rule = the_rule(&broker).await;
    for state in ["paused", "needs_review"] {
        stopped(&broker, &rule, state).await;

        let both = launch.asking(&broker, &comment()).await;
        assert_eq!(
            json!(both)["call"]["right"],
            "issues:write,pull_requests:read"
        );
        let (request, _) = waiting(&broker, &launch, &both).await;
        offers(&broker, (&app.app, &phone), &request, "once").await;
        choose(&broker, (&app.app, &phone), (&request, "once")).await;
        let second = launch.asking(&broker, &issue("Second")).await;
        assert!(!passes(&broker, &launch, &second).await, "{state}");
    }
}

/// The prefix `fix/` was allowed after the stopped rule was saved. A rule for a push is for every
/// prefix of the project, so a push there would bring `topic/` back.
#[tokio::test]
async fn a_push_to_a_later_prefix_brings_no_stopped_prefix_back() {
    let (broker, _github) = TestBroker::with_sessions(2, at_github(10)).await;
    let (app, launch) = pusher(&broker, APP).await;
    let phone = Phone::enrol(&broker, &app.app).await;
    let topic = pushing(&launch, &pack());
    always(&broker, &launch, &topic, "session").await;
    let rule = the_rule(&broker).await;
    app.enrol(&may_push(&["topic/", "fix/"])).await;
    stopped(&broker, &rule, "paused").await;

    // Both of them read the list of branches, also by a rule for fetching.
    for asked in [a_fix(&launch), listing(&launch), fetching(&launch, b"0000")] {
        let (request, _) = waiting(&broker, &launch, &asked).await;
        offers(&broker, (&app.app, &phone), &request, "once").await;
    }
    assert!(!passes(&broker, &launch, &but(&topic, &json!({}))).await);

    // In another session there is nothing to bring back.
    let fork = app.register(&Id::random()).await;
    let (request, _) = waiting(&broker, &fork, &a_fix(&fork)).await;
    offers(&broker, (&app.app, &phone), &request, "once,session").await;
}

/// What is on offer for a call of another session, for the reach of the stopped rule and for where
/// that session is. Each rule is removed in the end, so that only the next one counts after it. The
/// three calls of a rule have nothing to do with each other, so they are looked at together.
#[tokio::test]
async fn a_scope_that_reaches_where_a_rule_was_stopped_is_not_on_offer() {
    let apart = "once,session";
    let places = [
        (PROJECT, REPOSITORY),
        (PROJECT, OTHER),
        (OTHER_PROJECT, REPOSITORY),
    ];
    let broker = TestBroker::with_sessions(3, TestBroker::new()).await;
    let app = TestLauncher::stored(&broker, APP, &signs_in(&places)).await;
    let phone = Phone::enrol(&broker, &app.app).await;
    let launch = app.register(&Id::random()).await;
    let mut others = Vec::new();
    for (project, repository) in places {
        others.push((in_project(&app, project).await, repository));
    }
    for (reach, state, offered) in [
        (
            "session",
            "paused",
            [apart, "once,session,repository", EVERY],
        ),
        (
            "session",
            "needs_review",
            [apart, "once,session,repository", EVERY],
        ),
        (
            "repository",
            "paused",
            ["once", "once,session,repository", EVERY],
        ),
        ("project", "needs_review", ["once", "once", EVERY]),
        ("all_sessions", "paused", ["once"; 3]),
        ("all_sessions", "needs_review", ["once"; 3]),
    ] {
        always(&broker, &launch, &a_commit(&launch).0, reach).await;
        let rule = the_rule(&broker).await;
        stopped(&broker, &rule, state).await;

        let asked = others.iter().map(async |(other, repository)| {
            let asked = a_commit_in(other, repository);
            waiting(&broker, other, &asked).await.0
        });
        // All of them, before one is looked at: that also counts the calls.
        let requests = join_all(asked).await;
        // Each waited for one more ring, which can be that of another.
        rung_in_the_end(&broker).await;
        let on_offer_now = requests
            .iter()
            .zip(offered)
            .map(|(request, scopes)| offers(&broker, (&app.app, &phone), request, scopes));
        join_all(on_offer_now).await;

        // Once the owner removed it, nothing is in the way.
        stop(&broker, &rule, "delete").await;
        let shown = requests
            .iter()
            .map(|request| on_offer(&broker, &app.app, request));
        for (_, scopes) in join_all(shown).await {
            assert_eq!(scopes, EVERY, "{reach} {state}");
        }
    }
}

/// A stopped rule of another app, and one for something else, are in no way.
#[tokio::test]
async fn a_stopped_rule_for_other_calls_is_in_no_way() {
    let upstream = HttpsUpstream::start().await;
    let (broker, _github) = TestBroker::with_sessions(2, at_github(10)).await;
    serves(&broker, &upstream);
    has_targets(&broker);
    let rights = may(&["issues:write", "pull_requests:read"]);
    let commands = json!([may_run("deploy"), may_run("admin")]);
    let all = [rights, commands, may_call(&[("GET", "/v1/status")])];
    let all = json!(
        all.each_ref()
            .map(|list| list.as_array().unwrap().clone())
            .concat()
    );
    let app = TestLauncher::stored(&broker, APP, &all).await;
    let phone = Phone::enrol(&broker, &app.app).await;
    let theirs = TestLauncher::stored(&broker, "their-app", &may(&["issues:write"])).await;
    for other in ["app", "user", "path", "right"] {
        // The stopped rule is for a call of `first`, and the other call is of `launch` after that.
        let of_first = if other == "app" { &theirs } else { &app };
        let first = of_first.register(&Id::random()).await;
        let launch = app.register(&first.session).await;
        let (stops, asked) = match other {
            "app" => (
                first.asking(&broker, &issue("First")).await,
                launch.asking(&broker, &issue("Second")).await,
            ),
            "user" => (
                a_command(&first).0,
                but(&a_command(&launch).0, &json!({"user": "admin"})),
            ),
            "path" => (
                reading(&first).0,
                but(&reading(&launch).0, &json!({"path": "/v1/status/b"})),
            ),
            _ => {
                let pulls = github_payload("GET", "/repos/example/service/pulls", "", "");
                (
                    first.asking(&broker, &issue("First")).await,
                    launch.asking(&broker, &pulls).await,
                )
            }
        };
        always(&broker, &first, &stops, "project").await;
        let rule = the_rule(&broker).await;
        stopped(&broker, &rule, "paused").await;
        let (request, _) = waiting(&broker, &launch, &asked).await;
        let (_, scopes) = on_offer(&broker, &app.app, &request).await;
        assert_eq!(scopes, EVERY, "{other}");
        let outcome = choose(&broker, (&app.app, &phone), (&request, "project")).await;
        assert_eq!(state_of(&broker, &rule).await, "paused", "{other}");
        // Removed, neither rule is for a call of the next one.
        stop(&broker, &rule, "delete").await;
        stop(&broker, &line(&outcome, "rule").parse().unwrap(), "delete").await;
    }
}

/// The rule is stopped once the device was given a challenge, or right before the other rule is
/// stored. It would cover none of these calls.
#[tokio::test]
async fn a_rule_stopped_during_the_decision_is_not_brought_back_by_another_call() {
    let (broker, _github) = TestBroker::with_sessions(2, at_github(10)).await;
    let app = TestLauncher::stored(&broker, APP, &may(&["issues:write"])).await;
    let phone = Phone::enrol(&broker, &app.app).await;
    for (kind, scope) in [
        ("right", "session"),
        ("prefix", "session"),
        ("session", "repository"),
    ] {
        // The rule is for the first call, and the second one is approved after that.
        let entries = match kind {
            "right" => may(&["issues:write", "pull_requests:read"]),
            "prefix" => may_push(&["topic/"]),
            _ => signs_in(&[(PROJECT, REPOSITORY)]),
        };
        app.enrol(&entries).await;
        let launch = app.register(&Id::random()).await;
        let (first, asked) = match kind {
            "right" => {
                let first = launch.asking(&broker, &issue("First")).await;
                ((None, first), launch.asking(&broker, &comment()).await)
            }
            "prefix" => ((None, pushing(&launch, &pack())), a_fix(&launch)),
            _ => {
                let other = app.register(&Id::random()).await;
                let first = a_commit(&other).0;
                ((Some(other), first), a_commit(&launch).0)
            }
        };
        let of = first.0.as_ref().unwrap_or(&launch);
        always(&broker, of, &first.1, "session").await;
        let rule = the_rule(&broker).await;
        if kind == "prefix" {
            app.enrol(&may_push(&["topic/", "fix/"])).await;
        }
        let (request, operation) = waiting(&broker, &launch, &asked).await;
        let before = saved(&broker).await;

        let begun = begin_for(&broker, &app.app, &phone, (&request, "none", scope)).await;
        let deciding = decide(&broker, &app.app, &phone, &begun);
        let answer = overtaken(&broker, deciding, async |conn| {
            let stop = "UPDATE automatic_rules SET state = 'paused', generation = generation + 1
                        WHERE id = $1";
            let stop = sqlx::query(stop)
                .bind(rule.as_str())
                .execute(conn)
                .await
                .unwrap();
            assert_eq!(stop.rows_affected(), 1);
        })
        .await;
        assert_refused_with(&phone, &begun, &answer, "nothing was saved");
        assert_eq!(saved(&broker).await, before, "{kind}");

        let on = sqlx::query("UPDATE automatic_rules SET state = 'enabled' WHERE id = $1");
        on.bind(rule.as_str())
            .execute(broker.operator())
            .await
            .unwrap();
        let begun = begin_for(&broker, &app.app, &phone, (&request, "none", scope)).await;
        stopped(&broker, &rule, "paused").await;
        let answer = decide(&broker, &app.app, &phone, &begun).await;
        assert_refused_with(&phone, &begun, &answer, "reads differently now");
        assert_eq!(saved(&broker).await, before, "{kind}");
        let status = told(&broker, &launch, &operation).await;
        assert_eq!(status["status"], "pending", "{status}");
        // Removed, it is for no call of the next one.
        stop(&broker, &rule, "delete").await;
    }
}
