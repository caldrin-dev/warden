//! A device never enables a rule again that was stopped, and what a failure leaves.

use warden_broker::testkit::{break_audit_log, repair_audit_log};

use super::super::overtaken;
use super::*;
use crate::unconfirmed::confirm_no_commit;

/// A call that waits, and the rule for one session that covers it and that the owner saved since.
struct Ruled<'a> {
    app: TestLauncher<'a>,
    phone: Phone,
    launch: TestLaunch,
    request: Id,
    rule: Id,
}

async fn ruled(broker: &TestBroker) -> Ruled<'_> {
    let app = TestLauncher::new(broker, APP, &signs_in(&[(PROJECT, REPOSITORY)])).await;
    let phone = Phone::enrol(broker, &app.app).await;
    let launch = app.register(&Id::random()).await;
    let (request, _) = waiting(broker, &launch, &a_commit(&launch).0).await;
    always(broker, &launch, &a_commit(&launch).0, "session").await;
    let rule = the_rule(broker).await;
    Ruled {
        app,
        phone,
        launch,
        request,
        rule,
    }
}

impl Ruled<'_> {
    async fn is(&self, broker: &TestBroker, state: &'static str) {
        let set = "UPDATE automatic_rules SET state = $1, generation = generation + 1";
        let set = sqlx::query(set).bind(state).execute(broker.operator());
        assert_eq!(set.await.unwrap().rows_affected(), 1);
    }

    async fn begins(&self, broker: &TestBroker, scope: &str) -> Begun {
        let of = (&self.request, "none", scope);
        begin_for(broker, &self.app.app, &self.phone, of).await
    }

    async fn decides(&self, broker: &TestBroker, begun: &Begun) -> TestResponse {
        decide(broker, &self.app.app, &self.phone, begun).await
    }
}

#[tokio::test]
async fn a_device_does_not_bring_back_a_stopped_rule() {
    for state in ["paused", "needs_review"] {
        let broker = TestBroker::new().await;
        let ruled = ruled(&broker).await;
        let app = &ruled.app.app;
        let before = saved(&broker).await;

        // Stopped once the challenge was given.
        let begun = ruled.begins(&broker, "session").await;
        ruled.is(&broker, state).await;
        let answer = ruled.decides(&broker, &begun).await;
        assert_refused_with(&ruled.phone, &begun, &answer, "reads differently now");

        // Right before the rule is stored.
        ruled.is(&broker, "enabled").await;
        let begun = ruled.begins(&broker, "session").await;
        let deciding = ruled.decides(&broker, &begun);
        let answer = overtaken(&broker, deciding, async |conn| {
            let stop = "UPDATE automatic_rules SET state = $1, generation = generation + 1";
            let stop = sqlx::query(stop).bind(state).execute(conn);
            assert_eq!(stop.await.unwrap().rows_affected(), 1);
        })
        .await;
        assert_refused_with(&ruled.phone, &begun, &answer, "nothing was saved");
        assert_eq!(saved(&broker).await, before, "{state}");
        assert_eq!(state_of(&broker, &ruled.rule).await, state);

        // It is not on offer, and not to be had by force.
        let (display, scopes) = on_offer(&broker, app, &ruled.request).await;
        assert_eq!(scopes, "once,repository,project", "{state}");
        assert!(!display.contains("allow for this session"), "{display}");
        let hash = hash_of(&broker, app, &ruled.request).await;
        let asked = json!({"device": ruled.phone.id, "request": ruled.request, "window": "none",
                           "scope": "session", "display": hex::encode(hash)});
        let answer = challenge(&broker, app, &asked).await;
        refused(&answer, StatusCode::BAD_REQUEST, "not_offered");
        let chosen = (DecidedWindow::None, DecisionScope::Session);
        let forced = (&ruled.request, chosen, hash);
        let (begun, answer) = forced_for(&broker, app, &ruled.phone, forced, || ()).await;
        assert_refused_with(&ruled.phone, &begun, &answer, "does not offer");
        assert_eq!(saved(&broker).await, before, "{state}");

        // The call can be approved all the same, and the rule stays as it was.
        choose(&broker, (app, &ruled.phone), (&ruled.request, "once")).await;
        assert_eq!(state_of(&broker, &ruled.rule).await, state);
        assert_eq!(notices(&broker).await, 0);
    }
}

/// A rule that is on is saved again as a new version, and the device says so.
#[tokio::test]
async fn a_rule_that_is_on_is_replaced_by_the_one_that_was_shown() {
    let broker = TestBroker::new().await;
    let ruled = ruled(&broker).await;
    let (display, scopes) = on_offer(&broker, &ruled.app.app, &ruled.request).await;
    assert_eq!(scopes, "once,session,repository,project");
    let replaces = " This replaces your rule for the same calls, which has no end date. Calls that \
                    it approved and that have not finished end.";
    let session = line(&display, "allow for this session");
    assert!(session.ends_with(replaces), "{session}");
    let project = line(&display, "allow for this project");
    assert!(!project.contains("replaces"), "{project}");

    let chosen = (&ruled.request, "session");
    let outcome = choose(&broker, (&ruled.app.app, &ruled.phone), chosen).await;
    assert_eq!(line(&outcome, "rule"), ruled.rule.as_str(), "{outcome}");
    let by: Vec<(i64, bool)> = sqlx::query_as(
        "SELECT revision, passkey_id IS NULL FROM automatic_rule_versions ORDER BY revision",
    )
    .fetch_all(&broker.state().pool)
    .await
    .unwrap();
    assert_eq!(by, [(1, false), (2, true)]);
    let (_, rule) = passed(&broker, &ruled.launch, &a_commit(&ruled.launch).0).await;
    assert_eq!(rule, ruled.rule);
}

/// What cannot be read keeps no other scope from being offered, and no call from being approved.
#[tokio::test]
async fn a_rule_that_cannot_be_read_takes_only_its_own_scope() {
    let broker = TestBroker::new().await;
    let ruled = ruled(&broker).await;
    let damaged = sqlx::query("UPDATE automatic_rule_versions SET scope = '{}'")
        .execute(broker.operator())
        .await
        .unwrap();
    assert_eq!(damaged.rows_affected(), 1);
    let (_, scopes) = on_offer(&broker, &ruled.app.app, &ruled.request).await;
    assert_eq!(scopes, "once,repository,project");
    let chosen = (&ruled.request, "once");
    choose(&broker, (&ruled.app.app, &ruled.phone), chosen).await;
}

#[tokio::test]
async fn a_failed_notice_keeps_the_rule_and_a_failed_audit_keeps_neither() {
    let broker = TestBroker::new().await;
    let app = TestLauncher::new(&broker, APP, &signs_in(&[(PROJECT, REPOSITORY)])).await;
    let phone = Phone::enrol(&broker, &app.app).await;
    let launch = app.register(&Id::random()).await;
    let (request, operation) = waiting(&broker, &launch, &a_commit(&launch).0).await;
    let of = (&request, "none", "session");
    let begun = begin_for(&broker, &app.app, &phone, of).await;
    rung_in_the_end(&broker).await;
    broker.wait_for_audit_kind("notified", 1).await;
    let pool = &broker.state().pool;
    break_audit_log(pool).await;
    let answer = decide(&broker, &app.app, &phone, &begun).await;
    repair_audit_log(pool).await;
    assert_refused_with(&phone, &begun, &answer, "audit log");
    assert_eq!(saved(&broker).await, (0, 0, 0));
    let status = told(&broker, &launch, &operation).await;
    assert_eq!(status["status"], "pending", "{status}");
    assert_eq!(notices(&broker).await, 0);

    let begun = begin_for(&broker, &app.app, &phone, of).await;
    broker.capture.set_outage(true);
    let answer = decide(&broker, &app.app, &phone, &begun).await;
    let (outcome, _) = receipt(&phone, &begun, &answer);
    assert_eq!(line(&outcome, "outcome"), "approved", "{outcome}");
    rung_in_the_end(&broker).await;
    let rule = the_rule(&broker).await;
    assert_eq!(line(&outcome, "rule"), rule.as_str(), "{outcome}");
    let (_, by) = passed(&broker, &launch, &a_commit(&launch).0).await;
    assert_eq!(by, rule);
}

/// The rule may be there, and lasts, so the owner is told to look.
#[tokio::test]
async fn the_owner_is_told_of_a_rule_for_calls_whose_commit_was_not_confirmed() {
    let broker = TestBroker::new().await;
    let app = TestLauncher::new(&broker, APP, &signs_in(&[(PROJECT, REPOSITORY)])).await;
    let phone = Phone::enrol(&broker, &app.app).await;
    let launch = app.register(&Id::random()).await;
    let (request, _) = waiting(&broker, &launch, &a_commit(&launch).0).await;
    let of = (&request, "none", "project");
    let begun = begin_for(&broker, &app.app, &phone, of).await;
    rung_in_the_end(&broker).await;
    confirm_no_commit(&broker).await;
    let answer = decide(&broker, &app.app, &phone, &begun).await;
    assert_eq!(answer.status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(answer.json().get("receipt"), None);
    rung_in_the_end(&broker).await;
    let rung = broker.capture.rung();
    let last = rung.last().unwrap();
    assert_eq!(last.title, "warden: a phone may have saved a rule");
    let said = "desk-app can have any commit signed in any session of this project";
    assert!(last.message.contains(said), "{}", last.message);
}
