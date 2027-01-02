//! The owner saves a rule for the calls of a trusted app on an approver device, with the approval of
//! one of them.

use serde_json::{Value, json};
use warden_broker::testkit::{
    HttpsUpstream, TestBroker, TestLaunch, TestLauncher, TestResponse, TrustedAppKey,
};
use warden_broker_proto::Id;
use warden_broker_proto::approver::{DecidedWindow, DecisionScope};
use warden_broker_proto::launch::call::{CreateCall, Decided};

use super::StatusCode;
use super::git::{fetcher, fetching};
use super::github::{REPOSITORY, at_github, issue, launcher, told};
use super::launches::{PROJECT, refused};
use super::push::{listing, may_push, pack, pusher, pushing};
use super::rules::{
    always, ask, passed, passes, rung_in_the_end, signs_in, state_of, stop, the_rule,
};
use super::services::{may_call, reading, serves};
use super::signing::a_commit;
use super::ssh::{a_command, command_asker};
use crate::approver_decisions::{
    Begun, Phone, assert_refused_with, begin, begin_for, decide, forced_for, receipt, send,
};
use crate::approver_display::{challenge, display_line, line, show, shown, text};

mod changed;
mod overlap;
mod removed;
mod undone;
mod unshown;

const APP: &str = "desk-app";

/// Each scope of a decision that saves a rule, the narrowest first.
const SAVING: [&str; 3] = ["session", "repository", "project"];

/// The request of `asked`, which waits for the owner, and its operation.
async fn waiting(broker: &TestBroker, launch: &TestLaunch, asked: &CreateCall) -> (Id, Id) {
    match ask(broker, launch, asked).await {
        Decided::Waiting {
            request, operation, ..
        } => (request, operation),
        other => panic!("it does not wait: {other:?}"),
    }
}

/// The text that a device shows of `request`, and the scopes of its statement.
async fn on_offer(broker: &TestBroker, app: &TrustedAppKey, request: &Id) -> (String, String) {
    offered_in(&shown(&show(broker, app, request).await))
}

fn offered_in(answer: &Value) -> (String, String) {
    let scopes = line(text(answer, "statement"), "scopes").to_owned();
    (text(answer, "display").to_owned(), scopes)
}

/// `request` waits and is offered with exactly `scopes`. It takes no other one that is forced on it.
async fn offers(
    broker: &TestBroker,
    (app, phone): (&TrustedAppKey, &Phone),
    request: &Id,
    scopes: &str,
) {
    let answer = shown(&show(broker, app, request).await);
    let (display, offered) = offered_in(&answer);
    assert_eq!(offered, scopes);
    let hash = hash_in(&answer);
    let before = saved(broker).await;
    for (word, scope) in [
        ("session", DecisionScope::Session),
        ("repository", DecisionScope::Repository),
        ("project", DecisionScope::Project),
    ] {
        let is_offered = scopes.split(',').any(|offered| offered == word);
        let is_said = display.contains(&format!("allow for this {word}: "));
        assert_eq!(is_said, is_offered, "{display}");
        if is_offered {
            continue;
        }
        let asked = json!({"device": phone.id, "request": request, "window": "none",
                           "scope": word, "display": hex::encode(hash)});
        let answer = challenge(broker, app, &asked).await;
        refused(&answer, StatusCode::BAD_REQUEST, "unsupported_scope");
        let forced = (request, (DecidedWindow::None, scope), hash);
        let (begun, answer) = forced_for(broker, app, phone, forced, || ()).await;
        assert_refused_with(phone, &begun, &answer, "does not offer");
    }
    assert_eq!(saved(broker).await, before);
    let status: String = sqlx::query_scalar("SELECT status FROM requests WHERE id = $1")
        .bind(request.as_str())
        .fetch_one(&broker.state().pool)
        .await
        .unwrap();
    assert_eq!(status, "pending");
}

/// Approve `request` with `phone` for `scope`, through `app`. Returns the outcome.
pub(super) async fn choose(
    broker: &TestBroker,
    (app, phone): (&TrustedAppKey, &Phone),
    (request, scope): (&Id, &str),
) -> String {
    let begun = begin_for(broker, app, phone, (request, "none", scope)).await;
    let answer = decide(broker, app, phone, &begun).await;
    let (outcome, _) = receipt(phone, &begun, &answer);
    assert_eq!(line(&outcome, "outcome"), "approved", "{outcome}");
    outcome
}

/// How many rules, versions of rules and approved calls there are.
async fn saved(broker: &TestBroker) -> (i64, i64, i64) {
    sqlx::query_as(
        "SELECT (SELECT count(*) FROM automatic_rules),
                (SELECT count(*) FROM automatic_rule_versions),
                (SELECT count(*) FROM proxy_operations)",
    )
    .fetch_one(&broker.state().pool)
    .await
    .unwrap()
}

/// How many notices the owner got of a rule that a phone saved, once all are delivered.
async fn notices(broker: &TestBroker) -> usize {
    rung_in_the_end(broker).await;
    let rung = broker.capture.rung();
    rung.iter()
        .filter(|bell| bell.title == "warden: a phone saved a rule")
        .count()
}

/// The hash of the text that a device shows of `request` now.
async fn hash_of(broker: &TestBroker, app: &TrustedAppKey, request: &Id) -> [u8; 32] {
    hash_in(&shown(&show(broker, app, request).await))
}

fn hash_in(answer: &Value) -> [u8; 32] {
    let display = hex::decode(display_line(answer)).unwrap();
    display.try_into().unwrap()
}

#[tokio::test]
async fn a_device_saves_a_rule_with_the_scope_it_signed() {
    let other = "example/other";
    // What the launcher calls the session cannot close the quotes of the notice.
    let named = r#"Only in the session "fix \u{22}it\u{22}" (from the launcher)."#;
    let of_project = r#"Any session of the project "service" (from the launcher)"#;
    let broker = TestBroker::new().await;
    let places = signs_in(&[(PROJECT, REPOSITORY), (PROJECT, other)]);
    let app = TestLauncher::stored(&broker, APP, &places).await;
    let phone = Phone::enrol(&broker, &app.app).await;
    let app = app.kept();
    let mut scenes = broker.into_scenes().await;
    for (scope, where_, card, reached) in [
        (
            "session",
            "in this session",
            named.to_owned(),
            [true, false, false],
        ),
        (
            "repository",
            "in any session of this project that works on example/service",
            format!("{of_project} on example/service."),
            [true, true, false],
        ),
        (
            "project",
            "in any session of this project, also for repositories added later",
            format!("{of_project}."),
            [true, true, true],
        ),
    ] {
        let broker = scenes.next().await;
        let app = app.on(&broker);
        let session = Id::random();
        let mut body = app.registration(&session);
        body["labels"]["session"] = json!(r#"fix "it""#);
        let launch = app.register_as(&body).await;
        let (request, operation) = waiting(&broker, &launch, &a_commit(&launch).0).await;
        let (display, scopes) = on_offer(&broker, &app.app, &request).await;
        assert_eq!(scopes, "once,session,repository,project");
        let words = format!("desk-app can have any commit signed {where_}");
        let shown = line(&display, &format!("allow for this {scope}"));
        assert!(
            shown.starts_with(&format!("{words}. Until you remove it. ")),
            "{shown}"
        );

        let begun = begin_for(&broker, &app.app, &phone, (&request, "none", scope)).await;
        let answer = decide(&broker, &app.app, &phone, &begun).await;
        let (outcome, message) = receipt(&phone, &begun, &answer);
        let rule = the_rule(&broker).await;
        for (name, value) in [
            ("outcome", "approved"),
            ("scope", scope),
            ("rule", rule.as_str()),
            ("until", "none"),
        ] {
            assert_eq!(line(&outcome, name), value, "{outcome}");
        }
        assert_eq!(message, "Approved, and the rule is saved.");
        let status = told(&broker, &launch, &operation).await;
        assert_eq!(status["status"], "approved", "{status}");
        assert!(status["rule"].is_null(), "the owner approved this one");
        is_the_phones(&broker, &phone, &rule).await;

        // The owner is told once, in the words of the rule and with what its card names.
        assert_eq!(notices(&broker).await, 1);
        let rung = broker.capture.rung();
        let notice = rung.last().unwrap();
        let said = format!(
            "If this was not you, pause the rule, remove the phone, then look at Access again. \
             {words}, with no end date. {card}"
        );
        assert_eq!(notice.message, said);
        assert_eq!(notice.url.path(), "/grants");
        let page = broker.get("/automatic").await.body;
        assert!(page.contains(rule.as_str()), "{page}");

        let resumed = app.register(&session).await;
        let forked = app.register(&Id::random()).await;
        let mut elsewhere = json!(a_commit(&forked).0);
        elsewhere["repository"] = json!(other);
        let elsewhere = serde_json::from_value(elsewhere).unwrap();
        let (_, by) = passed(&broker, &resumed, &a_commit(&resumed).0).await;
        assert_eq!(by, rule, "{scope}");
        let passing = [
            true,
            passes(&broker, &forked, &a_commit(&forked).0).await,
            passes(&broker, &forked, &elsewhere).await,
        ];
        assert_eq!(passing, reached, "{scope}");
        assert_eq!(notices(&broker).await, 1, "a use of the rule tells nobody");
    }
}

/// The rule, the approval and what the audit log has of both name `phone`, and no passkey.
async fn is_the_phones(broker: &TestBroker, phone: &Phone, rule: &Id) {
    let pool = &broker.state().pool;
    for table in ["automatic_rule_versions", "proxy_operations"] {
        let by = format!("SELECT passkey_id, approver_device_id FROM {table}");
        let by: Vec<(Option<String>, Option<String>)> =
            sqlx::query_as(sqlx::AssertSqlSafe(by.as_str()))
                .fetch_all(pool)
                .await
                .unwrap();
        assert_eq!(by, [(None, Some(phone.id.to_string()))], "{table}");
    }
    let linked: Vec<String> = sqlx::query_scalar("SELECT rule_id FROM automatic_decisions")
        .fetch_all(pool)
        .await
        .unwrap();
    assert_eq!(linked, [rule.to_string()]);
    let enabled = broker.audit_events("automatic_rule_enabled").await;
    assert_eq!(enabled.len(), 1, "{enabled:?}");
    assert_eq!(enabled[0]["rule_id"], json!(rule));
    assert_eq!(enabled[0]["approver_device_id"], json!(phone.id));
    assert_eq!(enabled[0]["passkey_id"], Value::Null);
    assert_eq!(broker.audit_events("device_decision").await.len(), 1);
}

/// A push stays in its repository, and a command says that it is not only this one. For every other
/// kind there are three scopes.
#[tokio::test]
async fn each_kind_of_call_offers_the_scopes_of_its_page_but_all_sessions() {
    let all = "once,session,repository,project";
    let upstream = HttpsUpstream::start().await;
    let (broker, _github) = at_github(10).await;
    serves(&broker, &upstream);
    let mut scenes = broker.into_scenes().await;
    for kind in ["github", "fetch", "refs", "push", "service", "ssh"] {
        let broker = scenes.next().await;
        let (app, launch) = match kind {
            "github" => launcher(&broker, APP, &["issues:write"]).await,
            "fetch" => fetcher(&broker, APP).await,
            "refs" | "push" => pusher(&broker, APP).await,
            "ssh" => command_asker(&broker).await,
            _ => {
                let entries = may_call(&[("GET", "/v1/status")]);
                let app = TestLauncher::stored(&broker, APP, &entries).await;
                let launch = app.register(&Id::random()).await;
                (app, launch)
            }
        };
        let (asked, scopes, said) = match kind {
            "github" => (
                launch.asking(&broker, &issue("First")).await,
                all,
                "change issues of example/service in this session. Until you remove it. Any \
                 change that this GitHub permission allows, not only this one.",
            ),
            "fetch" => (
                fetching(&launch, b"0000"),
                all,
                "fetch example/service in this session",
            ),
            "refs" => (
                listing(&launch),
                "once,session,repository",
                "push to topic/ branches of example/service",
            ),
            "push" => (
                pushing(&launch, &pack()),
                "once,session,repository",
                "push to topic/ branches of example/service",
            ),
            "ssh" => (
                a_command(&launch).0,
                all,
                "run any command on build-host as deploy in this session. Until you remove it. \
                 Any command, not only this one. It can do all that deploy can do there.",
            ),
            _ => (reading(&launch).0, all, "send GET /v1/status"),
        };
        let (request, _) = waiting(&broker, &launch, &asked).await;
        let (display, offered) = on_offer(&broker, &app.app, &request).await;
        assert_eq!(offered, scopes, "{kind}");
        let first = line(&display, "allow for this session");
        assert!(
            first.contains(&format!("-app can {said}")),
            "{kind}: {first}"
        );
        let (starts, is_push) = (
            "You will not see what it pushes. A push can start the workflows of the repository.",
            matches!(kind, "refs" | "push"),
        );
        assert_eq!(display.matches(starts).count(), if is_push { 2 } else { 0 });
        let lines = display.lines().filter(|line| line.starts_with("allow for"));
        assert_eq!(lines.count(), scopes.split(',').count() - 1, "{display}");
    }
}

#[tokio::test]
async fn a_scope_that_was_not_offered_is_refused() {
    let (broker, _github) = at_github(10).await;
    let (app, launch) = pusher(&broker, APP).await;
    let phone = Phone::enrol(&broker, &app.app).await;
    let (push, _) = waiting(&broker, &launch, &pushing(&launch, &pack())).await;
    broker.add_agent("bot").await;
    let grant = TestBroker::pi_request("Check disks", warden_broker_proto::Window::M15);
    let grant = broker.create_request("bot", grant).await.0.id;
    let (_, offered) = on_offer(&broker, &app.app, &grant).await;
    assert_eq!(offered, "once");

    let before = saved(&broker).await;
    // A scope that the statement of this request does not have, or a word that is no scope.
    let words = ["all_sessions", "always", "", "Session"];
    for (request, window, scopes) in [
        (&push, "none", &["project"][..]),
        (&grant, "15m", &["session", "repository", "project"][..]),
    ] {
        let display = display_line(&shown(&show(&broker, &app.app, request).await));
        for scope in scopes.iter().chain(&words) {
            let asked = json!({"device": phone.id, "request": request, "window": window,
                               "scope": scope, "display": display});
            let answer = challenge(&broker, &app.app, &asked).await;
            refused(&answer, StatusCode::BAD_REQUEST, "unsupported_scope");
        }
    }
    // Nor if it was given a challenge for one, and signed that well over the right text.
    let m15 = DecidedWindow::For(warden_broker_proto::Window::M15);
    for (request, window, scope) in [
        (&push, DecidedWindow::None, DecisionScope::Project),
        (&grant, m15, DecisionScope::Session),
        (&grant, m15, DecisionScope::Repository),
        (&grant, m15, DecisionScope::Project),
    ] {
        let hash = hash_of(&broker, &app.app, request).await;
        let forced = (request, (window, scope), hash);
        let (begun, answer) = forced_for(&broker, &app.app, &phone, forced, || ()).await;
        assert_refused_with(&phone, &begun, &answer, "does not offer what was chosen");
    }
    assert_eq!(saved(&broker).await, before);
    assert_eq!(notices(&broker).await, 0);
    // Both can still be approved.
    begin(&broker, &app.app, &phone, (&push, "none")).await;
    begin(&broker, &app.app, &phone, (&grant, "15m")).await;
}

/// Whoever carries a decision cannot make more of it, or less.
#[tokio::test]
async fn a_signature_for_once_never_saves_a_rule() {
    let broker = TestBroker::new().await;
    let app = TestLauncher::stored(&broker, APP, &signs_in(&[(PROJECT, REPOSITORY)])).await;
    let phone = Phone::enrol(&broker, &app.app).await;
    let launch = app.register(&Id::random()).await;
    let (request, operation) = waiting(&broker, &launch, &a_commit(&launch).0).await;
    let now = warden_broker::requests::Clock::now(&*broker.clock);
    for (signed, sent) in SAVING
        .map(|scope| ("once", scope))
        .into_iter()
        .chain(SAVING.map(|scope| (scope, "once")))
        .chain([("session", "project"), ("session", "all_sessions")])
    {
        // The broker has the challenge for one scope, and the device signed another one.
        let wanted = if sent == "all_sessions" { signed } else { sent };
        let begun = begin_for(&broker, &app.app, &phone, (&request, "none", wanted)).await;
        let other = if wanted == sent { signed } else { sent };
        let message = begun.with("scope", other).message(now);
        let answer = send(&broker, &app.app, &begun, now, (&phone, &message)).await;
        refused(&answer, StatusCode::FORBIDDEN, "bad_signature");
    }
    assert_eq!(saved(&broker).await, (0, 0, 0));

    let outcome = choose(&broker, (&app.app, &phone), (&request, "once")).await;
    assert_eq!(line(&outcome, "rule"), "none", "{outcome}");
    assert_eq!(saved(&broker).await, (0, 0, 1));
    let status = told(&broker, &launch, &operation).await;
    assert_eq!(status["status"], "approved", "{status}");
    assert_eq!(notices(&broker).await, 0);
    assert!(!passes(&broker, &launch, &a_commit(&launch).0).await);
}
