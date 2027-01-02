//! A device never enables a rule again that was stopped, and what a failure leaves.

use warden_broker::testkit::{KeptLauncher, break_audit_log, repair_audit_log};

use super::super::overtaken;
use super::super::rules::always_until;
use super::*;
use crate::unconfirmed::confirm_no_commit;

/// A call that waits, and the rule that covers it and that the owner saved since.
struct Ruled<'a> {
    app: TestLauncher<'a>,
    phone: &'a Phone,
    launch: &'a TestLaunch,
    request: Id,
    rule: Id,
}

/// The app, the phone and the launch of several [`Ruled`].
struct Signing {
    app: KeptLauncher,
    phone: Phone,
    launch: TestLaunch,
}

async fn signing(broker: &TestBroker) -> Signing {
    let app = TestLauncher::stored(broker, APP, &signs_in(&[(PROJECT, REPOSITORY)])).await;
    let phone = Phone::enrol(broker, &app.app).await;
    let launch = app.register(&Id::random()).await;
    Signing {
        app: app.kept(),
        phone,
        launch,
    }
}

async fn ruled<'a>(broker: &'a TestBroker, signing: &'a Signing, reach: &str) -> Ruled<'a> {
    let app = signing.app.on(broker);
    let (phone, launch) = (&signing.phone, &signing.launch);
    let (request, _) = waiting(broker, launch, &a_commit(launch).0).await;
    always(broker, launch, &a_commit(launch).0, reach).await;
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
        let set =
            "UPDATE automatic_rules SET state = $1, generation = generation + 1 WHERE id = $2";
        let set = sqlx::query(set).bind(state).bind(self.rule.as_str());
        let set = set.execute(broker.operator());
        assert_eq!(set.await.unwrap().rows_affected(), 1);
    }

    async fn begins(&self, broker: &TestBroker, scope: &str) -> Begun {
        let of = (&self.request, "none", scope);
        begin_for(broker, &self.app.app, self.phone, of).await
    }

    async fn decides(&self, broker: &TestBroker, begun: &Begun) -> TestResponse {
        decide(broker, &self.app.app, self.phone, begun).await
    }

    /// The waiting call is offered with no rule, and takes none that is forced on it.
    async fn offers_once_only(&self, broker: &TestBroker) {
        let by = (&self.app.app, self.phone);
        offers(broker, by, &self.request, "once").await;
    }
}

/// Whatever the reach of the stopped rule is: one that would cover the call if it were on keeps a
/// device from saving any rule for it. Once the owner removed it, every scope is on offer again.
#[tokio::test]
async fn a_stopped_rule_that_would_cover_the_call_leaves_only_once() {
    let _few = warden_broker::testkit::few_sessions();
    let broker = TestBroker::new().await;
    let signing = signing(&broker).await;
    for (reach, state) in [
        ("session", "paused"),
        ("session", "needs_review"),
        ("repository", "paused"),
        ("project", "needs_review"),
        ("all_sessions", "paused"),
    ] {
        let ruled = ruled(&broker, &signing, reach).await;
        if state == "paused" {
            stop(&broker, &ruled.rule, "pause").await;
        } else {
            ruled.is(&broker, state).await;
        }
        assert_eq!(state_of(&broker, &ruled.rule).await, state, "{reach}");
        let before = saved(&broker).await;
        ruled.offers_once_only(&broker).await;
        assert_eq!(saved(&broker).await, before, "{reach} {state}");

        stop(&broker, &ruled.rule, "delete").await;
        let (_, scopes) = on_offer(&broker, &ruled.app.app, &ruled.request).await;
        assert_eq!(scopes, "once,session,repository,project", "{reach} {state}");
    }
}

/// The app cannot do that in the owner's place, whoever stopped the rule: removed, the rule would no
/// longer keep a device from saving one for the same calls.
#[tokio::test]
async fn an_app_takes_no_stopped_rule_out_of_the_way() {
    let _few = warden_broker::testkit::few_sessions();
    let broker = TestBroker::new().await;
    let signing = signing(&broker).await;
    for by in ["owner", "app", "review"] {
        let ruled = ruled(&broker, &signing, "session").await;
        let path = |change: &str| format!("/v1/launch/rules/{}/{change}", ruled.rule);
        let state = match by {
            "owner" => {
                stop(&broker, &ruled.rule, "pause").await;
                "paused"
            }
            "app" => {
                let paused = ruled.app.post(&path("pause"), &json!({})).await;
                assert_eq!(paused.status, StatusCode::NO_CONTENT, "{}", paused.body);
                "paused"
            }
            _ => {
                ruled.is(&broker, "needs_review").await;
                "needs_review"
            }
        };
        let answer = ruled.app.post(&path("remove"), &json!({})).await;
        refused(&answer, StatusCode::CONFLICT, "rule_stopped");
        assert_eq!(state_of(&broker, &ruled.rule).await, state, "{by}");
        ruled.offers_once_only(&broker).await;

        // The owner does, and then it is removed for the app too.
        stop(&broker, &ruled.rule, "delete").await;
        let answer = ruled.app.post(&path("remove"), &json!({})).await;
        assert_eq!(answer.status, StatusCode::NO_CONTENT, "{}", answer.body);
        assert_eq!(state_of(&broker, &ruled.rule).await, "deleted", "{by}");
    }
}

/// Its end date passes, and what the owner stopped stays stopped. Only the owner takes it out of the
/// way, by removing it.
#[tokio::test]
async fn a_stopped_rule_that_has_ended_still_leaves_only_once() {
    let broker = TestBroker::new().await;
    let app = TestLauncher::stored(&broker, APP, &signs_in(&[(PROJECT, REPOSITORY)])).await;
    let phone = Phone::enrol(&broker, &app.app).await;
    let launch = app.register(&Id::random()).await;
    let (request, _) = waiting(&broker, &launch, &a_commit(&launch).0).await;
    let ends = warden_broker::requests::Clock::now(&*broker.clock) + 60;
    let asked = a_commit(&launch).0;
    always_until(&broker, &launch, &asked, ("session", Some(ends))).await;
    let rule = the_rule(&broker).await;
    stop(&broker, &rule, "pause").await;
    broker.clock.advance(61);
    offers(&broker, (&app.app, &phone), &request, "once").await;
    assert_eq!(state_of(&broker, &rule).await, "paused");
    stop(&broker, &rule, "delete").await;
    choose(&broker, (&app.app, &phone), (&request, "session")).await;
}

/// The rule that is stopped need not be the one that the device saves.
#[tokio::test]
async fn a_rule_stopped_right_before_another_scope_is_stored_saves_nothing() {
    let _few = warden_broker::testkit::few_sessions();
    let broker = TestBroker::new().await;
    let signing = signing(&broker).await;
    let mut scenes = broker.into_scenes().await;
    for state in ["paused", "needs_review"] {
        let broker = scenes.next().await;
        let ruled = ruled(&broker, &signing, "session").await;
        let before = saved(&broker).await;
        let begun = ruled.begins(&broker, "repository").await;
        let deciding = ruled.decides(&broker, &begun);
        let answer = overtaken(&broker, deciding, async |conn| {
            let stop = "UPDATE automatic_rules SET state = $1, generation = generation + 1";
            let stop = sqlx::query(stop).bind(state).execute(conn);
            assert_eq!(stop.await.unwrap().rows_affected(), 1);
        })
        .await;
        assert_refused_with(ruled.phone, &begun, &answer, "nothing was saved");
        assert_eq!(saved(&broker).await, before, "{state}");
    }
}

#[tokio::test]
async fn a_device_does_not_bring_back_a_stopped_rule() {
    let _few = warden_broker::testkit::few_sessions();
    let broker = TestBroker::new().await;
    let signing = signing(&broker).await;
    for state in ["paused", "needs_review"] {
        let ruled = ruled(&broker, &signing, "session").await;
        let app = &ruled.app.app;
        let before = saved(&broker).await;

        // Stopped once the challenge was given.
        let begun = ruled.begins(&broker, "session").await;
        ruled.is(&broker, state).await;
        let answer = ruled.decides(&broker, &begun).await;
        assert_refused_with(ruled.phone, &begun, &answer, "reads differently now");

        // Right before the rule is stored.
        ruled.is(&broker, "enabled").await;
        let begun = ruled.begins(&broker, "session").await;
        let deciding = ruled.decides(&broker, &begun);
        let answer = overtaken(&broker, deciding, async |conn| {
            let stop = "UPDATE automatic_rules SET state = $1, generation = generation + 1
                        WHERE state <> 'deleted'";
            let stop = sqlx::query(stop).bind(state).execute(conn);
            assert_eq!(stop.await.unwrap().rows_affected(), 1);
        })
        .await;
        assert_refused_with(ruled.phone, &begun, &answer, "nothing was saved");
        assert_eq!(saved(&broker).await, before, "{state}");
        assert_eq!(state_of(&broker, &ruled.rule).await, state);

        // Nothing is on offer that covers the call, and none is to be had by force.
        ruled.offers_once_only(&broker).await;
        assert_eq!(saved(&broker).await, before, "{state}");

        // The call can be approved all the same, and the rule stays as it was.
        choose(&broker, (app, ruled.phone), (&ruled.request, "once")).await;
        assert_eq!(state_of(&broker, &ruled.rule).await, state);
        assert_eq!(notices(&broker).await, 0);
        // Removed, it is for no call of the next one.
        stop(&broker, &ruled.rule, "delete").await;
    }
}

/// A rule that is on is saved again as a new version, and the device says so.
#[tokio::test]
async fn a_rule_that_is_on_is_replaced_by_the_one_that_was_shown() {
    let broker = TestBroker::new().await;
    let signing = signing(&broker).await;
    let ruled = ruled(&broker, &signing, "session").await;
    let (display, scopes) = on_offer(&broker, &ruled.app.app, &ruled.request).await;
    assert_eq!(scopes, "once,session,repository,project");
    let replaces = " This replaces your rule for the same calls, which has no end date. Calls that \
                    it approved and that have not finished end.";
    let session = line(&display, "allow for this session");
    assert!(session.ends_with(replaces), "{session}");
    let project = line(&display, "allow for this project");
    assert!(!project.contains("replaces"), "{project}");

    let chosen = (&ruled.request, "session");
    let outcome = choose(&broker, (&ruled.app.app, ruled.phone), chosen).await;
    assert_eq!(line(&outcome, "rule"), ruled.rule.as_str(), "{outcome}");
    let by: Vec<(i64, bool)> = sqlx::query_as(
        "SELECT revision, passkey_id IS NULL FROM automatic_rule_versions ORDER BY revision",
    )
    .fetch_all(&broker.state().pool)
    .await
    .unwrap();
    assert_eq!(by, [(1, false), (2, true)]);
    let (_, rule) = passed(&broker, ruled.launch, &a_commit(ruled.launch).0).await;
    assert_eq!(rule, ruled.rule);
}

/// A stopped rule that cannot be read may be one that covers the call.
#[tokio::test]
async fn a_stopped_rule_that_cannot_be_read_leaves_only_once() {
    let broker = TestBroker::new().await;
    let signing = signing(&broker).await;
    let ruled = ruled(&broker, &signing, "session").await;
    stop(&broker, &ruled.rule, "pause").await;
    let damaged = sqlx::query("UPDATE automatic_rule_versions SET scope = '{}'")
        .execute(broker.operator())
        .await
        .unwrap();
    assert_eq!(damaged.rows_affected(), 1);
    ruled.offers_once_only(&broker).await;
}

/// What cannot be read keeps no other scope from being offered, and no call from being approved.
#[tokio::test]
async fn a_rule_that_cannot_be_read_takes_only_its_own_scope() {
    let broker = TestBroker::new().await;
    let signing = signing(&broker).await;
    let ruled = ruled(&broker, &signing, "session").await;
    let damaged = sqlx::query("UPDATE automatic_rule_versions SET scope = '{}'")
        .execute(broker.operator())
        .await
        .unwrap();
    assert_eq!(damaged.rows_affected(), 1);
    let (_, scopes) = on_offer(&broker, &ruled.app.app, &ruled.request).await;
    assert_eq!(scopes, "once,repository,project");
    let chosen = (&ruled.request, "once");
    choose(&broker, (&ruled.app.app, ruled.phone), chosen).await;
}

#[tokio::test]
async fn a_failed_notice_keeps_the_rule_and_a_failed_audit_keeps_neither() {
    let broker = TestBroker::new().await;
    let app = TestLauncher::stored(&broker, APP, &signs_in(&[(PROJECT, REPOSITORY)])).await;
    let phone = Phone::enrol(&broker, &app.app).await;
    let launch = app.register(&Id::random()).await;
    let (request, operation) = waiting(&broker, &launch, &a_commit(&launch).0).await;
    let of = (&request, "none", "session");
    let begun = begin_for(&broker, &app.app, &phone, of).await;
    rung_in_the_end(&broker).await;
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
    assert_eq!(state_of(&broker, &rule).await, "enabled");
    let (_, by) = passed(&broker, &launch, &a_commit(&launch).0).await;
    assert_eq!(by, rule);
}

/// The rule may be there, and lasts, so the owner is told to look.
#[tokio::test]
async fn the_owner_is_told_of_a_rule_for_calls_whose_commit_was_not_confirmed() {
    let broker = TestBroker::new().await;
    let app = TestLauncher::stored(&broker, APP, &signs_in(&[(PROJECT, REPOSITORY)])).await;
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
