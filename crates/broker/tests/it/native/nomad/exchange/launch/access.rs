//! The owner sees each approved call under Access until it is over, can end it there, and
//! finds in History what became of it.

use warden_broker::requests::{Clock as _, FAR_FUTURE};
use warden_broker::testkit::upstream::Gate;
use warden_broker::testkit::wait::until;

use super::deploy::{EVAL, child, execute, get, planned, propose, step};
use super::requests::{PATH, answer};
use super::{Fixture, Id, Scripted, StatusCode, TestResponse, Value, json, request, token};

/// The calls that the refresh of Access lists: the request of each and whether it runs.
async fn listed(f: &Fixture) -> Vec<(String, bool)> {
    let live = f.broker.get("/grants/live").await;
    assert_eq!(live.status, StatusCode::OK, "{}", live.body);
    let live = live.json();
    assert!(live["grants"].is_array(), "{live}");
    let calls = live["operations"].as_array().into_iter().flatten();
    calls
        .map(|call| {
            let request = call["request"].as_str().unwrap().to_owned();
            (request, call["running"].as_bool().unwrap())
        })
        .collect()
}

async fn assert_none_listed(f: &Fixture) {
    assert_eq!(listed(f).await, Vec::new());
}

/// The one call that Access lists, on the page with its button as well as in its refresh.
async fn only_call(f: &Fixture) -> (String, bool) {
    let mut calls = listed(f).await;
    assert_eq!(calls.len(), 1, "{calls:?}");
    let (request, running) = calls.remove(0);
    let page = f.broker.get("/grants").await.body;
    let button = format!(r#"class="revoke" type="button" data-request="{request}""#);
    assert!(page.contains(&button), "{page}");
    (request, running)
}

async fn revoke(f: &Fixture, request: &str) -> TestResponse {
    let path = format!("/requests/{request}/revoke");
    f.broker.post_json(&path, &json!({})).await
}

/// Revoke the one call that Access lists, which must then be gone.
async fn revoke_only(f: &Fixture) {
    let (request, _) = only_call(f).await;
    let done = revoke(f, &request).await;
    assert_eq!(done.status, StatusCode::OK, "{}", done.body);
    assert!(done.body.contains("may still take effect"), "{}", done.body);
    assert_none_listed(f).await;
    // Pressed twice, as on two devices.
    let again = revoke(f, &request).await;
    assert_eq!(again.status, StatusCode::CONFLICT, "{}", again.body);
}

async fn history(f: &Fixture) -> String {
    f.broker.get("/history").await.body
}

/// An approved call that was not sent, and what sends it.
async fn approved(f: &Fixture) -> Value {
    let (reference, url, _) = f.propose().await;
    f.approve(&url).await;
    json!({"operation_b64":reference["operation_b64"],"request":request()})
}

#[tokio::test]
async fn a_revoked_call_is_not_sent() {
    let f = Fixture::new().await;
    let call = approved(&f).await;
    answer(&f);
    assert!(!only_call(&f).await.1);
    assert!(history(&f).await.contains("Not sent yet"));
    revoke_only(&f).await;
    let refused = f.post("use", &call).await;
    assert_eq!(refused.status, StatusCode::FORBIDDEN, "{}", refused.body);
    assert!(f.upstream.received().is_empty());
    let history = history(&f).await;
    assert!(history.contains("Never sent"), "{history}");
    assert!(history.contains(" · owner"), "{history}");
    // The end of the launch does not take the place of the owner.
    close(&f).await;
    assert_revoked(&f, "owner").await;
}

async fn close(f: &Fixture) {
    let closed = f.post("close", &json!({"generation":f.generation})).await;
    assert!(closed.status.is_success(), "{}", closed.body);
}

/// The outcomes of the filter of History that find the one request there is.
async fn found_by(f: &Fixture) -> Vec<&'static str> {
    let mut found = Vec::new();
    for outcome in ["approved", "revoked", "expired", "cancelled"] {
        let page = f.broker.get(&format!("/history?outcome={outcome}")).await;
        assert_eq!(page.status, StatusCode::OK, "{}", page.body);
        if page.body.contains("<table") {
            found.push(outcome);
        }
    }
    found
}

/// History says that `by` revoked the one call there is, which was never sent.
async fn assert_revoked(f: &Fixture, by: &str) {
    let page = history(f).await;
    assert!(page.contains("Never sent"), "{page}");
    assert!(page.contains(&format!(" · {by}")), "{by}: {page}");
    assert_eq!(found_by(f).await, ["approved", "revoked"], "{by}");
}

#[tokio::test]
async fn history_says_what_revoked_a_call_that_was_not_sent() {
    let f = Fixture::new().await;
    approved(&f).await;
    close(&f).await;
    assert_revoked(&f, "launch closed").await;

    let f = Fixture::new().await;
    let call = approved(&f).await;
    let cancel = json!({"operation_b64":call["operation_b64"]});
    let cancelled = f.post("cancel", &cancel).await;
    assert_eq!(cancelled.status, StatusCode::OK, "{}", cancelled.body);
    assert_revoked(&f, "agent").await;

    let mut f = Fixture::new().await;
    approved(&f).await;
    f.broker = f.broker.restart().await;
    assert_revoked(&f, "broker restarted").await;
}

/// The end of its launch says nothing about a call that was sent and whose answer was lost.
#[tokio::test]
async fn a_call_whose_answer_was_lost_never_reads_as_revoked() {
    let f = Fixture::new().await;
    let call = approved(&f).await;
    f.upstream.script_route(
        "/v1/acl/login",
        Scripted::with_body(200, token().to_string()),
    );
    let gate = Gate::new();
    f.upstream
        .script_route(PATH, Scripted::with_body(200, "[]").held_by(&gate));
    let launcher = async {
        until("the call reaches Nomad", || {
            let received = f.upstream.received();
            received.iter().any(|call| call.path_and_query == PATH)
        })
        .await;
        close(&f).await;
    };
    let (sent, ()) = tokio::join!(f.post("use", &call), launcher);
    assert!(!sent.status.is_success(), "{}", sent.body);
    let page = history(&f).await;
    assert!(page.contains("Call sent, outcome unknown"), "{page}");
    assert!(!page.contains("launch closed"), "{page}");
    assert_eq!(found_by(&f).await, ["approved"]);
}

#[tokio::test]
async fn an_approved_call_that_is_never_sent_expires_in_history() {
    let f = Fixture::new().await;
    approved(&f).await;
    assert_eq!(found_by(&f).await, ["approved"]);
    f.broker.clock.advance(300);
    let page = history(&f).await;
    assert!(
        page.contains(r#"<span class="chip">Expired</span>"#),
        "{page}"
    );
    assert!(page.contains("Never sent"), "{page}");
    assert_eq!(found_by(&f).await, ["approved", "expired"]);
}

#[tokio::test]
async fn the_calls_of_a_revoked_agent_leave_access() {
    let f = Fixture::new().await;
    approved(&f).await;
    only_call(&f).await;
    let launcher = "launcher".parse().unwrap();
    let requests = &f.broker.state().requests;
    requests.revoke_agent(&launcher).await.unwrap();
    assert_none_listed(&f).await;
}

#[tokio::test]
async fn revoking_a_running_call_stops_it() {
    let f = Fixture::new().await;
    let call = approved(&f).await;
    f.upstream.script_route(
        "/v1/acl/login",
        Scripted::with_body(200, token().to_string()),
    );
    // Never opened: only the revocation can end the call.
    let gate = Gate::new();
    f.upstream
        .script_route(PATH, Scripted::with_body(200, "[]").held_by(&gate));
    let owner = async {
        until("the call reaches Nomad", || {
            let received = f.upstream.received();
            received.iter().any(|call| call.path_and_query == PATH)
        })
        .await;
        assert!(only_call(&f).await.1);
        assert!(history(&f).await.contains("Call sent, no answer yet"));
        revoke_only(&f).await;
    };
    let (sent, ()) = tokio::join!(f.post("use", &call), owner);
    assert!(!sent.status.is_success(), "{}", sent.body);
    let history = history(&f).await;
    assert!(history.contains("Call sent, outcome unknown"), "{history}");
}

#[tokio::test]
async fn a_completed_call_leaves_access() {
    let f = Fixture::new().await;
    let call = approved(&f).await;
    answer(&f);
    let sent = f.post("use", &call).await;
    assert_eq!(sent.status, StatusCode::OK, "{}", sent.body);
    assert_none_listed(&f).await;
    assert!(history(&f).await.contains("Completed"));
}

#[tokio::test]
async fn revoking_a_deployment_stops_the_steps_it_has_left() {
    // Before its registration is asked for.
    let f = Fixture::new().await;
    let run = planned(&f).await;
    assert!(only_call(&f).await.1);
    assert!(history(&f).await.contains("Planned, not registered yet"));
    revoke_only(&f).await;
    assert_eq!(propose(&f, &run).await.status, StatusCode::FORBIDDEN);
    assert!(history(&f).await.contains("Job never registered"));

    // Between that and the moment it is sent.
    let f = Fixture::new().await;
    let run = planned(&f).await;
    let registration = child(&f, &run).await;
    revoke_only(&f).await;
    let refused = execute(&f, &registration, &run, json!({})).await;
    assert_eq!(refused, StatusCode::FORBIDDEN);
    let sent = f.upstream.received();
    assert!(sent.iter().all(|call| call.path_and_query != "/v1/jobs"));
    assert!(history(&f).await.contains("Job never registered"));

    // After it, when only reads are left.
    let f = Fixture::new().await;
    let run = planned(&f).await;
    let answer = json!({"JobModifyIndex":9,"EvalID":EVAL});
    assert_eq!(step(&f, &run, answer).await, StatusCode::OK);
    let read = get(&format!("/v1/evaluation/{EVAL}"));
    let next = child(&f, &read).await;
    revoke_only(&f).await;
    let refused = execute(&f, &next, &read, json!({})).await;
    assert_eq!(refused, StatusCode::FORBIDDEN);
    assert_eq!(propose(&f, &read).await.status, StatusCode::FORBIDDEN);
    let history = history(&f).await;
    assert!(
        history.contains("Registration completed, then 0 reads"),
        "{history}"
    );
}

#[tokio::test]
async fn only_an_approved_call_can_be_revoked() {
    let f = Fixture::new().await;
    f.propose().await;
    assert_none_listed(&f).await;
    let waiting = f.pending().await.remove(0);
    for request in [waiting, Id::random().to_string()] {
        let refused = revoke(&f, &request).await;
        assert_eq!(refused.status, StatusCode::NOT_FOUND, "{}", refused.body);
    }
}

#[tokio::test]
async fn a_call_leaves_access_when_its_time_or_its_launch_ends() {
    let f = Fixture::new().await;
    approved(&f).await;
    f.broker.clock.advance(299);
    only_call(&f).await;
    f.broker.clock.advance(1);
    assert_none_listed(&f).await;

    let f = Fixture::new().await;
    planned(&f).await;
    only_call(&f).await;
    close(&f).await;
    assert_none_listed(&f).await;
    assert!(history(&f).await.contains("Job never registered"));
}

#[tokio::test]
async fn a_call_can_be_revoked_while_the_clock_is_wrong() {
    let f = Fixture::new().await;
    let call = approved(&f).await;
    answer(&f);
    let now = f.broker.clock.now();
    f.broker.clock.set(FAR_FUTURE);
    revoke_only(&f).await;
    f.broker.clock.set(now);
    let refused = f.post("use", &call).await;
    assert_eq!(refused.status, StatusCode::FORBIDDEN, "{}", refused.body);
}

/// A request that cannot be read hides neither its call nor the others.
#[tokio::test]
async fn a_damaged_call_is_listed_and_can_be_revoked() {
    let f = Fixture::new().await;
    let call = approved(&f).await;
    answer(&f);
    let (damaged, _) = only_call(&f).await;
    approved(&f).await;
    sqlx::query("UPDATE requests SET body = 'planted <b>' WHERE id = $1")
        .bind(&damaged)
        .execute(&f.broker.state().pool)
        .await
        .unwrap();
    let page = f.broker.get("/grants").await.body;
    assert_eq!(page.matches("Unreadable").count(), 1, "{page}");
    assert!(!page.contains("planted"), "{page}");
    assert_eq!(listed(&f).await.len(), 2);
    let done = revoke(&f, &damaged).await;
    assert_eq!(done.status, StatusCode::OK, "{}", done.body);
    assert_ne!(only_call(&f).await.0, damaged);
    let refused = f.post("use", &call).await;
    assert_eq!(refused.status, StatusCode::FORBIDDEN, "{}", refused.body);
}
