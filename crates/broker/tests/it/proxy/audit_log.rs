//! Every call in the audit log, never with the secret, and calls refused when
//! the log cannot record them.

use std::time::Duration;

use axum::http::StatusCode;
use serde_json::json;
use warden_broker::audit::{self, AuditEvent};
use warden_broker::testkit::wait;

use super::{
    ROTATED, SECRET, assert_clean, audit_events, call_as, get, proxied, proxy_calls, setup,
};

/// Refusals one agent may have written one by one per minute.
const ALLOWANCE: usize = 30;

#[tokio::test]
async fn every_call_audited_without_secret() {
    let s = setup().await;
    let (ok, _) = proxied(&get(&s, "/v1/hello?token=agent-query-value").await);
    assert_eq!(ok.status, 200);
    let (echo, _) = proxied(&get(&s, "/echo").await);
    let (moved, _) = proxied(&get(&s, "/redirect").await);
    let url = s.upstream.url("/v1/hello");
    let refused = call_as(&s.broker, &s.key, &s.grant, "DELETE", &url, None).await;
    assert_eq!(refused.status, StatusCode::BAD_REQUEST, "{}", refused.body);
    assert_eq!(
        refused.body,
        r#"{"error":"method is not allowed for this secret"}"#
    );
    s.broker
        .backend
        .set_api_secret(s.upstream.policy("svc"), ROTATED);
    let (rotated, _) = proxied(&get(&s, "/echo").await);
    let mut moved_policy = s.upstream.policy("svc");
    moved_policy.path_prefix = "/v1".to_owned();
    s.broker.backend.set_api_secret(moved_policy, ROTATED);
    let changed = get(&s, "/v1/hello").await;
    assert_eq!(changed.status, StatusCode::CONFLICT);

    let calls = proxy_calls(&s.broker).await;
    let origin = s.upstream.origin();
    let grant = s.grant.as_str();
    let expected = [
        json!({"type": "proxy_call", "grant_id": grant, "method": "GET",
               "url": format!("{origin}/v1/hello"), "status": 200,
               "response_bytes": 19, "redactions": 0, "outcome": "ok"}),
        json!({"type": "proxy_call", "grant_id": grant, "method": "GET",
               "url": format!("{origin}/echo"), "status": 200,
               "response_bytes": calls[1]["response_bytes"], "redactions": echo.redactions,
               "outcome": "ok"}),
        json!({"type": "proxy_call", "grant_id": grant, "method": "GET",
               "url": format!("{origin}/redirect"), "status": 302,
               "response_bytes": 5, "redactions": moved.redactions, "outcome": "ok"}),
        json!({"type": "proxy_call", "grant_id": grant, "method": "DELETE",
               "url": format!("{origin}/v1/hello"), "status": null,
               "response_bytes": 0, "redactions": 0,
               "outcome": "method is not allowed for this secret"}),
        json!({"type": "proxy_call", "grant_id": grant, "method": "GET",
               "url": format!("{origin}/echo"), "status": 200,
               "response_bytes": calls[4]["response_bytes"], "redactions": rotated.redactions,
               "outcome": "ok"}),
        json!({"type": "proxy_call", "grant_id": grant, "method": "GET",
               "url": format!("{origin}/v1/hello"), "status": null,
               "response_bytes": 0, "redactions": 0,
               "outcome": "policy changed; request access again"}),
    ];
    assert_eq!(calls, expected);
    assert!(echo.redactions > 0);

    // Each call that went out was recorded as started before it was sent;
    // refused calls never started.
    let events = audit_events(&s.broker, &["proxy_call_started", "proxy_call"]).await;
    let types: Vec<&str> = events.iter().map(|e| e["type"].as_str().unwrap()).collect();
    assert_eq!(
        types,
        [
            "proxy_call_started",
            "proxy_call",
            "proxy_call_started",
            "proxy_call",
            "proxy_call_started",
            "proxy_call",
            "proxy_call",
            "proxy_call_started",
            "proxy_call",
            "proxy_call",
        ]
    );
    assert_eq!(
        events[0],
        json!({"type": "proxy_call_started", "grant_id": grant, "method": "GET",
               "url": format!("{origin}/v1/hello")})
    );

    let log = warden_broker::testkit::audit_text(&s.broker.state().pool).await;
    assert!(!log.contains("agent-query-value"));
    assert_clean(&log, SECRET, "audit log");
    assert_clean(&log, ROTATED, "audit log");
    audit::verify(&s.broker.state().pool).await.unwrap();
}

#[tokio::test]
async fn proxy_refused_when_audit_unwritable() {
    let s = setup().await;
    // Another writer holds the write lock for longer than an append waits: the
    // pre-flight entry cannot be written, so nothing may be sent.
    let holder = warden_broker::testkit::hold_write_lock(&s.broker.state().pool).await;
    let soon = warden_broker::testkit::give_up_on_the_lock_soon();
    let resp = get(&s, "/v1/hello").await;
    holder.rollback().await.unwrap();
    drop(soon);
    assert_eq!(
        resp.status,
        StatusCode::INTERNAL_SERVER_ERROR,
        "{}",
        resp.body
    );
    assert_eq!(resp.body, r#"{"error":"internal error"}"#);
    assert!(s.upstream.received().is_empty());
    assert_eq!(
        audit_events(&s.broker, &["proxy_call_started", "proxy_call"]).await,
        [] as [serde_json::Value; 0]
    );

    // Once the log is writable again, calls go through.
    let (proxied, _) = proxied(&get(&s, "/v1/hello").await);
    assert_eq!(proxied.status, 200);
}

/// The log stops working while a call is out: its answer is withheld, and the agent
/// is told that the call may have taken effect all the same.
#[tokio::test]
async fn an_answer_withheld_for_the_log_says_the_call_may_have_taken_effect() {
    let s = setup().await;
    let (resp, (holder, _soon)) = tokio::join!(get(&s, "/held"), async {
        wait::until("the upstream receiving the call", || {
            !s.upstream.received().is_empty()
        })
        .await;
        let holder = warden_broker::testkit::hold_write_lock(&s.broker.state().pool).await;
        let soon = warden_broker::testkit::give_up_on_the_lock_soon();
        s.upstream.release_held();
        (holder, soon)
    });
    holder.rollback().await.unwrap();
    assert_eq!(
        resp.status,
        StatusCode::INTERNAL_SERVER_ERROR,
        "{}",
        resp.body
    );
    assert_eq!(
        resp.body,
        r#"{"error":"internal error; the call may have taken effect: find out before repeating it"}"#
    );
}

/// A revocation that has reported access stopped holds for a call still waiting
/// to record its start: it must not go out once the log answers.
#[tokio::test]
async fn revoked_while_a_call_waits_to_record_its_start_sends_nothing() {
    let s = setup().await;
    // Sooner than the call gives up on the log.
    let requests = &s.broker.state().requests;
    requests
        .set_audit_write_wait(Duration::from_millis(50))
        .await;
    let holder = s.broker.state().audit.stall_appends(|_| true);
    let call = get(&s, "/v1/hello");
    let revoke = async {
        while s
            .broker
            .state()
            .requests
            .proxy_calls()
            .snapshot()
            .is_empty()
        {
            tokio::task::yield_now().await;
        }
        let outcome = s
            .broker
            .state()
            .requests
            .revoke_grant(&s.grant, "owner")
            .await
            .unwrap();
        drop(holder);
        outcome
    };
    let (resp, outcome) = tokio::join!(call, revoke);
    assert_eq!(outcome, warden_broker::requests::AuditOutcome::Missing);
    // Refused as revoked or, had the wait for the log run out first, as unrecorded.
    assert_ne!(resp.status, StatusCode::OK, "{}", resp.body);
    assert!(s.upstream.received().is_empty());
}

/// A call whose URL is too long to record is listed on the owner's grants
/// page under the audit's marker while it runs, never with its path.
#[tokio::test]
async fn overlong_path_is_listed_as_invalid() {
    let s = setup().await;
    let long = format!("/held/{}", "a".repeat(4096));
    let call = get(&s, &long);
    let live = async {
        wait::until("the upstream receiving the call", || {
            !s.upstream.received().is_empty()
        })
        .await;
        let live = s.broker.get("/grants/live").await;
        s.upstream.release_held();
        live
    };
    let (resp, live) = tokio::join!(call, live);
    let (proxied, _) = proxied(&resp);
    assert_eq!(proxied.status, 200);
    assert_eq!(live.status, StatusCode::OK, "{}", live.body);
    let listed = &live.json()["grants"][0]["proxy_calls"];
    assert_eq!(listed[0]["path"], "invalid", "{}", live.body);
    assert_eq!(listed.as_array().map(Vec::len), Some(1), "{}", live.body);
    // More than the 32 random hex digits of the grant's id could be.
    assert!(!live.body.contains(&"a".repeat(33)), "{}", live.body);
    assert!(live.body.len() < 512, "{}", live.body.len());
    assert_eq!(proxy_calls(&s.broker).await[0]["url"], "invalid");
}

#[tokio::test]
async fn refused_calls_beyond_the_allowance_are_counted() {
    let s = setup().await;
    let url = s.upstream.url("/v1/hello");
    for _ in 0..ALLOWANCE + 5 {
        let refused = call_as(&s.broker, &s.key, &s.grant, "DELETE", &url, None).await;
        assert_eq!(refused.status, StatusCode::BAD_REQUEST, "{}", refused.body);
    }
    assert_eq!(proxy_calls(&s.broker).await.len(), ALLOWANCE);
    assert_eq!(
        audit_events(&s.broker, &["proxy_calls_refused_held"]).await,
        [] as [serde_json::Value; 0]
    );
    s.broker.state().requests.flush_refusals(true).await;
    let held = audit_events(&s.broker, &["proxy_calls_refused_held"]).await;
    assert_eq!(held.len(), 1);
    assert_eq!(held[0]["agent"], "bot");
    assert_eq!(held[0]["count"], 5);
}

/// The longest `proxy_call` line the audit log may hold, newline excluded:
/// the fixed part, 32 bytes of method, 512 of URL and 524 of outcome.
const MAX_CALL_LINE: usize = 1_500;

/// A refusal quotes the agent's header name, which may be 64 KiB. The entry
/// holds a bounded part of it, so the log's growth does not depend on what
/// the agent sends.
#[tokio::test]
async fn an_overlong_header_name_does_not_make_an_overlong_entry() {
    let s = setup().await;
    let name = format!("x-forwarded-{}", "a".repeat(60_000));
    let resp = s
        .broker
        .api_post_json(
            &s.key,
            &format!("/v1/grants/{}/http", s.grant),
            &json!({
                "method": "GET",
                "url": s.upstream.url("/v1/hello"),
                "headers": [[name, "1"]],
                "body_b64": null,
            }),
        )
        .await;
    assert_eq!(resp.status, StatusCode::BAD_REQUEST, "{}", resp.body);
    let calls = proxy_calls(&s.broker).await;
    assert_eq!(calls.len(), 1);
    let outcome = calls[0]["outcome"].as_str().unwrap();
    assert!(outcome.ends_with(" (truncated)"), "{outcome}");
    assert!(
        outcome.starts_with("header refused: \"x-forwarded-aaa"),
        "{outcome}"
    );
    let line = warden_broker::testkit::audit_text(&s.broker.state().pool)
        .await
        .lines()
        .find(|line| line.contains("\"proxy_call\""))
        .unwrap()
        .len();
    assert!(line <= MAX_CALL_LINE, "{line} bytes");
}

/// A call refused after its start was recorded still gets its result entry,
/// whatever the allowance says: the start must not be left without an end.
#[tokio::test]
async fn a_call_refused_after_its_start_still_has_its_result() {
    let s = setup().await;
    let url = s.upstream.url("/v1/hello");
    for _ in 0..ALLOWANCE {
        let refused = call_as(&s.broker, &s.key, &s.grant, "DELETE", &url, None).await;
        assert_eq!(refused.status, StatusCode::BAD_REQUEST, "{}", refused.body);
    }
    let stall = s
        .broker
        .state()
        .audit
        .stall_appends(|event| matches!(event, AuditEvent::ProxyCallStarted { .. }));
    let call = get(&s, "/v1/hello");
    let revoke = async {
        stall.until_holding(1).await;
        s.broker
            .state()
            .requests
            .revoke_grant(&s.grant, "owner")
            .await
            .unwrap();
        drop(stall);
    };
    let (resp, ()) = tokio::join!(call, revoke);
    assert_eq!(resp.status, StatusCode::CONFLICT, "{}", resp.body);
    assert!(s.upstream.received().is_empty());
    assert_eq!(
        audit_events(&s.broker, &["proxy_call_started"]).await.len(),
        1
    );
    assert_eq!(
        proxy_calls(&s.broker).await.len(),
        ALLOWANCE + 1,
        "the result is written past the allowance"
    );
}
