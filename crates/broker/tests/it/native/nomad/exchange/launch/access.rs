//! The owner sees each approved call under Access until it is over, can end it there, and
//! finds in History what became of it.

use warden_broker::requests::{Clock as _, FAR_FUTURE};
use warden_broker::testkit::look_at_calls_every;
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

pub(super) async fn assert_none_listed(f: &Fixture) {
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

pub(super) async fn revoke(f: &Fixture, request: &str) -> TestResponse {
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

/// What History says of this launcher.
pub(super) async fn history(f: &Fixture) -> String {
    let path = format!("/history?agent={}", f.launcher());
    f.broker.get(&path).await.body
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
    let page = self::history(&f).await;
    assert!(page.contains(" · owner"), "{page}");
    assert!(!page.contains(" · launch closed"), "{page}");
}

pub(super) async fn close(f: &Fixture) {
    let closed = f.post("close", &json!({"generation":f.generation})).await;
    assert!(closed.status.is_success(), "{}", closed.body);
}

/// The outcomes of the filter of History that find the one request there is.
pub(super) async fn found_by(f: &Fixture) -> Vec<&'static str> {
    let mut found = Vec::new();
    for outcome in [
        "approved",
        "revoked",
        "expired",
        "cancelled",
        "caller_timeout",
    ] {
        let page = f.broker.get(&format!("/history?outcome={outcome}")).await;
        assert_eq!(page.status, StatusCode::OK, "{}", page.body);
        if page.body.contains("<table") {
            found.push(outcome);
        }
    }
    found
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
    let _often = look_at_calls_every(50);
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
        assert!(history(&f).await.contains("Call started, no answer yet"));
        revoke_only(&f).await;
    };
    let (sent, ()) = tokio::join!(f.post("use", &call), owner);
    assert!(!sent.status.is_success(), "{}", sent.body);
    let history = history(&f).await;
    assert!(history.contains("Call outcome unknown"), "{history}");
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
    // One after the other, as Access lists the calls of all.
    let launches = Fixture::several_with_a_passkey(3).await;
    // Before its registration is asked for.
    let f = &launches[0];
    let run = planned(f).await;
    assert!(only_call(f).await.1);
    assert!(history(f).await.contains("Planned, not registered yet"));
    revoke_only(f).await;
    assert_eq!(propose(f, &run).await.status, StatusCode::FORBIDDEN);
    assert!(history(f).await.contains("Planned, job never registered"));

    // Between that and the moment it is sent.
    let f = &launches[1];
    let run = planned(f).await;
    let registration = child(f, &run).await;
    revoke_only(f).await;
    let refused = execute(f, &registration, &run, json!({})).await;
    assert_eq!(refused, StatusCode::FORBIDDEN);
    let sent = f.upstream.received();
    assert!(sent.iter().all(|call| call.path_and_query != "/v1/jobs"));
    assert!(history(f).await.contains("Planned, job never registered"));

    // After it, when only reads are left.
    f.upstream.clear_routes();
    let f = &launches[2];
    let run = planned(f).await;
    let answer = json!({"JobModifyIndex":9,"EvalID":EVAL});
    assert_eq!(step(f, &run, answer).await, StatusCode::OK);
    let read = get(&format!("/v1/evaluation/{EVAL}"));
    let next = child(f, &read).await;
    revoke_only(f).await;
    let refused = execute(f, &next, &read, json!({})).await;
    assert_eq!(refused, StatusCode::FORBIDDEN);
    assert_eq!(propose(f, &read).await.status, StatusCode::FORBIDDEN);
    let history = history(f).await;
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

    let f = f.another("closing").await;
    planned(&f).await;
    only_call(&f).await;
    close(&f).await;
    assert_none_listed(&f).await;
    assert!(history(&f).await.contains("Planned, job never registered"));
}

/// A wrong clock lists at most 100 calls, and finished ones do not take their places.
#[tokio::test]
async fn finished_calls_hide_no_live_one_while_the_clock_is_wrong() {
    let f = Fixture::new().await;
    let call = approved(&f).await;
    approved(&f).await;
    answer(&f);
    assert_eq!(f.post("use", &call).await.status, StatusCode::OK);
    // Copies of the finished one, which end later than the live one.
    sqlx::raw_sql(
        "INSERT INTO requests (id,agent,fingerprint,dedupe_key,body,approval_token_hash,
                               status,created_at,expires_at,decided_at)
         SELECT md5(n::text),agent,fingerprint,md5(n::text),body,md5(n::text),
                status,created_at,expires_at,decided_at
         FROM requests, generate_series(1,100) n
         WHERE id = (SELECT request_id FROM proxy_operations WHERE phase = 'completed');
         INSERT INTO proxy_operations (operation,nonce,principal,generation,revision,envelope,
                                       digest,phase,changed,passkey_id,request_id,live_until,
                                       deployment,http_status)
         SELECT md5(n::text),md5(n::text),principal,generation,revision,envelope,
                digest,phase,changed,passkey_id,md5(n::text),live_until+1,deployment,http_status
         FROM proxy_operations, generate_series(1,100) n WHERE phase = 'completed';",
    )
    .execute(&f.broker.state().pool)
    .await
    .unwrap();
    f.broker.clock.set(FAR_FUTURE);
    assert!(!only_call(&f).await.1);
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
