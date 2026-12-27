//! A launcher says that the command stopped waiting for its call: the call ends as a caller
//! timeout, unless it was sent.

use axum::http::StatusCode;
use serde_json::{Value, json};

use super::recorded::signed;
use super::requests::answer;
use super::{Algorithm, Fixture, request};

const SAID: &str = "The command stopped waiting, or lost contact with warden, before you answered.";

async fn abandon(f: &Fixture, reference: &Value) -> Value {
    let answer = f.post("abandon", reference).await;
    assert_eq!(answer.status, StatusCode::OK, "{}", answer.body);
    answer.json()
}

#[tokio::test]
async fn a_waiting_call_ends_as_a_caller_timeout() {
    let f = Fixture::new().await;
    let (reference, url, _) = f.propose().await;
    let ended = abandon(&f, &reference).await;
    assert_eq!(ended["status"], "cancelled");
    let cause = json!({
        "by": "caller timeout",
        "reason": "the command stopped waiting, or lost contact with warden, before the owner decided",
    });
    assert_eq!(ended["ended"], cause);
    assert!(!f.broker.holds_calls());

    let page = f.broker.get(&url).await;
    assert_eq!(page.status, StatusCode::NOT_FOUND);
    assert!(page.body.contains("Caller timeout"), "{}", page.body);
    assert!(page.body.contains(SAID), "{}", page.body);
    let late = f.broker.post_json(&format!("{url}/deny"), &json!({})).await;
    assert_eq!(late.status, StatusCode::CONFLICT);
    assert!(late.body.contains(SAID), "{}", late.body);
    for (outcome, listed) in [("caller_timeout", true), ("cancelled", false)] {
        let path = format!("/history?outcome={outcome}");
        let history = f.broker.get(&path).await;
        assert_eq!(history.status, StatusCode::OK);
        assert_eq!(history.body.contains(SAID), listed, "{}", history.body);
    }

    // Saying it again changes nothing.
    assert_eq!(abandon(&f, &reference).await, ended);
    let events = f.broker.audit_events("request_ended").await;
    assert_eq!(events.len(), 1);
    assert_eq!(events[0]["by"], "caller timeout");
}

/// The owner was at the passkey already.
#[tokio::test]
async fn a_late_approval_gives_nothing_and_says_why() {
    let f = Fixture::new().await;
    let (reference, url, digest) = f.propose().await;
    let finish = signed(&f, &url, &digest).await;
    abandon(&f, &reference).await;
    let late = f.broker.post_json(&format!("{url}/finish"), &finish).await;
    assert_eq!(late.status, StatusCode::CONFLICT);
    let said = format!("Caller timeout. {SAID}");
    assert_eq!(late.json()["error"], json!(said));
    assert_eq!(f.status(&reference).await, "cancelled");
}

#[tokio::test]
async fn another_agent_cannot_end_a_call() {
    let f = Fixture::new().await;
    let (reference, _, _) = f.propose().await;
    let key = f
        .broker
        .add_signing_agent("other", Algorithm::Ed25519)
        .await;
    let body = serde_json::to_vec(&reference).unwrap();
    let path = "/v1/launch/abandon";
    let answer = f
        .broker
        .api_signed(&key, "other", "POST", path, &body)
        .await;
    assert!(answer.status.is_client_error(), "{}", answer.body);
    assert_eq!(f.status(&reference).await, "pending");
}

/// Its launcher refuses an answer with a field that it does not know.
#[tokio::test]
async fn protocol_1_is_not_told_the_cause() {
    let f = Fixture::speaking(None).await;
    let create = json!({"generation":f.generation,"request":request()});
    for end in ["abandon", "cancel"] {
        let created = f.post("create", &create).await;
        let reference = json!({"operation_b64":created.json()["operation_b64"]});
        for action in [end, "status"] {
            let told = f.post(action, &reference).await.json();
            assert_eq!(told["status"], "cancelled", "{end}, {action}");
            assert_eq!(told.get("ended"), None, "{end}, {action}: {told}");
        }
    }
}

#[tokio::test]
async fn an_approved_call_that_was_not_sent_ends() {
    let f = Fixture::new().await;
    let (reference, url, _) = f.propose().await;
    f.approve(&url).await;
    let ended = abandon(&f, &reference).await;
    assert_eq!(ended["status"], "revoked");
    let cause = json!({
        "by": "caller timeout",
        "reason": "the command stopped waiting, or lost contact with warden, after it was approved",
    });
    assert_eq!(ended["ended"], cause);
    let send = json!({"operation_b64":reference["operation_b64"],"request":request()});
    assert_eq!(f.post("use", &send).await.status, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn a_sent_call_stays_sent() {
    let f = Fixture::new().await;
    let (reference, url, _) = f.propose().await;
    f.approve(&url).await;
    let send = json!({"operation_b64":reference["operation_b64"],"request":request()});
    answer(&f);
    drop(f.post("use", &send).await);
    let before = f.status(&reference).await;
    let after = abandon(&f, &reference).await;
    assert_eq!(after["status"], before.as_str());
    assert!(
        ["completed", "uncertain"].contains(&before.as_str()),
        "{before}"
    );
    assert_eq!(after.get("ended"), None);
}
