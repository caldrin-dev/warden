//! What ends a pass before it is used, or refuses it: it lasts no longer than what let the app ask and
//! than the trust in whoever answered.

use warden_broker::requests::{Clock as _, FAR_FUTURE, remove_app};

use super::super::endings::{Cause, happen};
use super::super::github::approver::Approver;
use super::super::overtaken;
use super::*;

/// A pass of a call that its command left, and what it is for.
struct Given<'a> {
    app: TestLauncher<'a>,
    launch: TestLaunch,
    asked: CreateCall,
    call: Asked,
}

async fn given<'a>(broker: &'a TestBroker, upstream: &HttpsUpstream) -> Given<'a> {
    let (app, launch) = asker(broker, upstream).await;
    given_to(broker, app, launch).await
}

async fn asker<'a>(
    broker: &'a TestBroker,
    upstream: &HttpsUpstream,
) -> (TestLauncher<'a>, TestLaunch) {
    serves(broker, upstream);
    let entries = may_call(&[("GET", "/v1/status")]);
    let app = TestLauncher::stored(broker, "launch-app", &entries).await;
    let launch = app.register(&Id::random()).await;
    (app, launch)
}

/// As [`given`], for a call of `launch`.
async fn given_to<'a>(
    broker: &'a TestBroker,
    app: TestLauncher<'a>,
    launch: TestLaunch,
) -> Given<'a> {
    let (asked, _) = reading(&launch);
    let mut open = passes_of(broker).await;
    let call = left(broker, &launch, &asked).await;
    approve(broker, &call.link).await;
    open.push((call.request.to_string(), None, false));
    assert_eq!(sorted(passes_of(broker).await), sorted(open));
    Given {
        app,
        launch,
        asked,
        call,
    }
}

fn sorted<T: Ord>(mut rows: Vec<T>) -> Vec<T> {
    rows.sort();
    rows
}

/// How the entries of the audit log say that a pass ended.
async fn ended_by(broker: &TestBroker) -> Vec<Value> {
    let mut entries = broker.audit_events("launch_pass").await;
    entries.retain(|entry| entry["outcome"] == "revoked");
    entries.iter().map(|entry| entry["by"].clone()).collect()
}

#[tokio::test]
async fn a_pass_does_not_outlive_its_authority() {
    let _few = warden_broker::testkit::few_sessions();
    let upstream = HttpsUpstream::start().await;
    let broker = TestBroker::new().await;
    let (mut passes, mut ends) = (Vec::new(), Vec::new());
    for (cause, by) in [
        (Cause::LaunchClosed, "launch closed"),
        (Cause::AppRemoved, "launch closed"),
        (Cause::AppRemovedByCommand, "launch closed"),
        (Cause::RoleRemoved, "launch closed"),
        (Cause::RoleOver, "launch closed"),
    ] {
        // Each time another app of the same name, which the owner trusted anew.
        let pass = given(&broker, &upstream).await;
        let named = (&pass.launch, &pass.call.operation);
        happen(cause, &pass.app, &broker, named, None).await;
        broker.state().requests.flush_waiting_entries().await;
        passes.push((pass.call.request.to_string(), None, true));
        let stored = sorted(passes_of(&broker).await);
        assert_eq!(stored, sorted(passes.clone()), "{cause:?}");
        ends.push(json!(by));
        assert_eq!(ended_by(&broker).await, ends, "{cause:?}");
        let retry = json!(again(&pass.launch, &pass.asked));
        let answer = pass.launch.post(&broker, "/v1/launch/create", &retry).await;
        assert!(
            answer.status.is_client_error(),
            "{cause:?}: {}",
            answer.body
        );
        if !matches!(cause, Cause::AppRemoved | Cause::AppRemovedByCommand) {
            let (name, now) = ("launch-app".parse().unwrap(), broker.clock.now());
            let removed = remove_app(&broker.state().pool, &name, None, now).await;
            assert!(removed.is_ok(), "{cause:?}");
        }
    }
}

/// The project may ask for the call again, by another row: the owner answered for the earlier one.
#[tokio::test]
async fn a_pass_ends_with_the_enrolment_of_the_project() {
    let upstream = HttpsUpstream::start().await;
    let broker = TestBroker::new().await;
    let pass = given(&broker, &upstream).await;
    pass.app.enrol(&json!([])).await;
    let retry = json!(again(&pass.launch, &pass.asked));
    let answer = pass.launch.post(&broker, "/v1/launch/create", &retry).await;
    refused(&answer, StatusCode::FORBIDDEN, "not_enrolled");
    let entries = may_call(&[("GET", "/v1/status")]);
    pass.app.enrol(&entries).await;
    let retry = again(&pass.launch, &pass.asked);
    assert_eq!(by_pass(&broker, &pass.launch, &retry).await, None);
}

/// The service goes elsewhere now, and the owner was shown where it went then.
#[tokio::test]
async fn a_pass_is_for_the_destination_that_was_shown() {
    let (upstream, elsewhere) = (HttpsUpstream::start().await, HttpsUpstream::start().await);
    let broker = TestBroker::new().await;
    let pass = given(&broker, &upstream).await;
    serves(&broker, &elsewhere);
    let retry = again(&pass.launch, &pass.asked);
    assert_eq!(by_pass(&broker, &pass.launch, &retry).await, None);
}

#[tokio::test]
async fn the_owner_ends_a_pass() {
    let upstream = HttpsUpstream::start().await;
    let broker = TestBroker::new().await;
    let pass = given(&broker, &upstream).await;
    let path = format!("/requests/{}/revoke", pass.call.request);
    let answer = broker.post_json(&path, &json!({})).await;
    assert_eq!(answer.status, StatusCode::OK, "{}", answer.body);
    assert_eq!(ended_by(&broker).await, [json!("owner")]);
    let answer = broker.post_json(&path, &json!({})).await;
    assert_eq!(answer.status, StatusCode::CONFLICT, "{}", answer.body);
    let retry = again(&pass.launch, &pass.asked);
    assert_eq!(by_pass(&broker, &pass.launch, &retry).await, None);
}

/// A retry that found the pass and then waits for the database, while the pass ends.
#[tokio::test]
async fn a_pass_that_ends_while_a_retry_waits_is_not_used() {
    let upstream = HttpsUpstream::start().await;
    let broker = TestBroker::new().await;
    let pass = given(&broker, &upstream).await;
    let retry = again(&pass.launch, &pass.asked);
    let ending = async |lock: &mut sqlx::PgConnection| {
        sqlx::query("UPDATE launch_passes SET revoked_at = 1")
            .execute(lock)
            .await
            .unwrap();
    };
    let retried = overtaken(&broker, by_pass(&broker, &pass.launch, &retry), ending).await;
    assert_eq!(retried, None);
}

#[tokio::test]
async fn a_pass_ends_with_the_passkey_that_answered() {
    let upstream = HttpsUpstream::start().await;
    let broker = TestBroker::new().await;
    let pass = given(&broker, &upstream).await;
    let passkey: String = sqlx::query_scalar("SELECT passkey_id FROM launch_passes")
        .fetch_one(&broker.state().pool)
        .await
        .unwrap();
    Approver::Passkey(passkey).remove(&broker).await;
    assert_eq!(ended_by(&broker).await, [json!("approver removed")]);
    let retry = again(&pass.launch, &pass.asked);
    assert_eq!(by_pass(&broker, &pass.launch, &retry).await, None);
}

/// Also by an unusable clock, as nothing else would refuse the pass once that is right again.
#[tokio::test]
async fn a_restart_ends_a_pass() {
    let _few = warden_broker::testkit::few_sessions();
    let upstream = HttpsUpstream::start().await;
    let mut broker = TestBroker::new().await;
    let app = asker(&broker, &upstream).await.0.kept();
    let mut passes = Vec::new();
    for is_clock_usable in [true, false] {
        let launch = app.on(&broker).register(&Id::random()).await;
        let Given {
            launch,
            asked,
            call,
            ..
        } = given_to(&broker, app.on(&broker), launch).await;
        let now = broker.clock.now();
        if !is_clock_usable {
            broker.clock.set(FAR_FUTURE);
        }
        broker = broker.restart().await;
        broker.clock.set(now);
        passes.push((call.request.to_string(), None, true));
        let stored = sorted(passes_of(&broker).await);
        assert_eq!(stored, sorted(passes.clone()), "{is_clock_usable}");
        broker.state().requests.flush_waiting_entries().await;
        let ends = vec![json!("broker restarted"); passes.len()];
        assert_eq!(ended_by(&broker).await, ends, "{is_clock_usable}");
        let retry = by_pass(&broker, &launch, &again(&launch, &asked)).await;
        assert_eq!(retry, None, "{is_clock_usable}");
    }
}
