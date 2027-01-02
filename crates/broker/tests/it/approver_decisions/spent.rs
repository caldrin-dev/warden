//! What a decision has to be to count: under a challenge that was not used, signed now, and over
//! exactly what the broker kept.

use super::{
    AGENT, Begun, Clock as _, DECISIONS, Id, Phone, RequestStatus, SETUP, StatusCode, TestBroker,
    TestResponse, TrustedAppKey, Window, assert_refused, begin, decide, entries, given, json, line,
    ready, receipt, send, some_hex, status, waiting,
};
use crate::common::quiet;

#[track_caller]
fn assert_no_challenge(answer: &TestResponse) {
    assert_refused(answer, StatusCode::NOT_FOUND, "not_found");
}

/// `request` still waits, and nothing was given or put on record since `before`.
async fn assert_untouched(broker: &TestBroker, request: &Id, before: &(i64, Vec<String>)) {
    assert_eq!(status(broker, request).await, RequestStatus::Pending);
    assert_eq!((given(broker).await, entries(broker).await), *before);
}

#[tokio::test]
async fn a_decision_is_worth_one_request_once() {
    let (broker, app, phone) = ready().await;
    let (id, _) = waiting(&broker, "Check disks", Window::M15).await;
    let begun = begin(&broker, &app, &phone, (&id, "15m")).await;
    let now = broker.clock.now();
    let body = json!({
        "challenge": begun.id, "signed_at": now, "signature": phone.key.sign(&begun.message(now)),
    });
    let answer = app.call(&broker, "POST", DECISIONS, Some(&body)).await;
    let (receipt, _) = receipt(&phone, &begun, &answer);
    assert_eq!(line(&receipt, "outcome"), "approved", "{receipt}");
    let after = (given(&broker).await, entries(&broker).await);
    let again = app.call(&broker, "POST", DECISIONS, Some(&body)).await;
    assert_no_challenge(&again);
    assert_eq!((given(&broker).await, entries(&broker).await), after);

    let (id, _) = waiting(&broker, "Check disks again", Window::M15).await;
    let before = (given(&broker).await, entries(&broker).await);
    // A wrong signature uses the challenge up.
    let begun = begin(&broker, &app, &phone, (&id, "15m")).await;
    let now = broker.clock.now();
    let wrong = send(&broker, &app, &begun, now, (&phone, "something else")).await;
    assert_refused(&wrong, StatusCode::FORBIDDEN, "bad_signature");
    assert_no_challenge(&decide(&broker, &app, &phone, &begun).await);
    assert_untouched(&broker, &id, &before).await;

    for late in [120, 121] {
        let begun = begin(&broker, &app, &phone, (&id, "15m")).await;
        broker.clock.advance(late);
        assert_no_challenge(&decide(&broker, &app, &phone, &begun).await);
        assert_untouched(&broker, &id, &before).await;
    }

    // Another approval screen cannot use it, or use it up.
    let other = TrustedAppKey::new(&broker, "other-app");
    let other = other.into_screen(&broker, SETUP, Window::D30).await;
    let before = (before.0 + 1, entries(&broker).await);
    let begun = begin(&broker, &app, &phone, (&id, "15m")).await;
    assert_no_challenge(&decide(&broker, &other, &phone, &begun).await);
    let mut unknown = begun.clone();
    for id in [some_hex(16), "x".to_owned()] {
        unknown.id = id;
        assert_no_challenge(&decide(&broker, &app, &phone, &unknown).await);
    }
    assert_untouched(&broker, &id, &before).await;
    let answer = decide(&broker, &app, &phone, &begun).await;
    let (receipt, _) = super::receipt(&phone, &begun, &answer);
    assert_eq!(line(&receipt, "outcome"), "approved", "{receipt}");
}

/// The broker builds the message from what it kept. Each signature here is by the right key but
/// for the last, over a message in which one thing differs.
#[tokio::test]
async fn a_changed_line_is_refused() {
    let (broker, app, phone) = ready().await;
    let other = Phone::enrol(&broker, &app).await;
    let (id, _) = waiting(&broker, "Check disks", Window::H1).await;
    let before = (given(&broker).await, entries(&broker).await);
    let now = broker.clock.now();
    let refused = async |begun: &Begun, signer: &Phone, message: &str| {
        let answer = send(&broker, &app, begun, now, (signer, message)).await;
        assert_refused(&answer, StatusCode::FORBIDDEN, "bad_signature");
        let answer = answer.json();
        assert_eq!(answer.get("receipt"), None, "{answer}");
        assert_untouched(&broker, &id, &before).await;
    };
    let other_id = other.id.to_string();
    let (short, long) = (some_hex(16), some_hex(32));
    for (name, value) in [
        ("audience", short.as_str()),
        ("device", &other_id),
        ("request", &short),
        ("fingerprint", "0123-4567-89ab"),
        ("destination", &long),
        ("window", "1h"),
        ("scope", "project"),
        ("display", &long),
        ("challenge", &long),
        ("decision", "deny"),
    ] {
        let begun = begin(&broker, &app, &phone, (&id, "15m")).await;
        let changed = begun.with(name, value);
        refused(&begun, &phone, &changed.message(now)).await;
    }

    let begun = begin(&broker, &app, &phone, (&id, "15m")).await;
    let message = begun.message(now);
    refused(&begun, &phone, message.strip_suffix('\n').unwrap()).await;
    // What was signed says another time than the decision that was sent.
    let begun = begin(&broker, &app, &phone, (&id, "15m")).await;
    refused(&begun, &phone, &begun.message(now - 1)).await;
    // Under a challenge of the same approver device for something else.
    let begun = begin(&broker, &app, &phone, (&id, "15m")).await;
    let longer = begin(&broker, &app, &phone, (&id, "1h")).await;
    refused(&begun, &phone, &longer.message(now)).await;
    let begun = begin(&broker, &app, &phone, (&id, "15m")).await;
    refused(&begun, &other, &begun.message(now)).await;
}

/// The app, which is not trusted with a decision, sends something in place of a signature.
#[tokio::test]
async fn what_is_no_signature_is_refused_and_uses_the_challenge_up() {
    let (broker, app, phone) = ready().await;
    let (id, _) = waiting(&broker, "Check disks", Window::H1).await;
    let before = (given(&broker).await, entries(&broker).await);
    let now = broker.clock.now();
    for form in ["", "x", "cut", "spaced"] {
        let begun = begin(&broker, &app, &phone, (&id, "15m")).await;
        let good = phone.key.sign(&begun.message(now));
        let signature = match form {
            "cut" => good[4..].to_owned(),
            "spaced" => format!("{good}\n"),
            other => other.to_owned(),
        };
        let sent = |signature: &str| {
            let body = json!({
                "challenge": begun.id, "signed_at": now, "signature": signature,
            });
            let (app, broker) = (&app, &broker);
            async move { app.call(broker, "POST", DECISIONS, Some(&body)).await }
        };
        let answer = sent(&signature).await;
        assert_refused(&answer, StatusCode::FORBIDDEN, "bad_signature");
        assert_no_challenge(&sent(&good).await);
        assert_untouched(&broker, &id, &before).await;
    }

    // Any other field, such as what the app would like to be decided, makes the body malformed.
    let begun = begin(&broker, &app, &phone, (&id, "15m")).await;
    let signature = phone.key.sign(&begun.message(now));
    let body = json!({
        "challenge": begun.id, "signed_at": now, "signature": signature, "window": "1h",
    });
    let answer = app.call(&broker, "POST", DECISIONS, Some(&body)).await;
    assert_eq!(answer.status, StatusCode::BAD_REQUEST, "{}", answer.body);
    assert_untouched(&broker, &id, &before).await;
}

#[tokio::test]
async fn a_stale_or_early_signature_is_refused() {
    let (broker, app, phone) = quiet(ready()).await;
    let at = async |offset: i64| {
        let goal = format!("Check disks at {offset}");
        let (id, _) = waiting(&broker, &goal, Window::M15).await;
        let before = (given(&broker).await, entries(&broker).await);
        let begun = begin(&broker, &app, &phone, (&id, "15m")).await;
        let signed_at = broker.clock.now().saturating_add(offset);
        let message = begun.message(signed_at);
        let answer = send(&broker, &app, &begun, signed_at, (&phone, &message)).await;
        (id, before, begun, answer)
    };
    for offset in [-30, 30] {
        let (_, _, begun, answer) = at(offset).await;
        let (receipt, _) = receipt(&phone, &begun, &answer);
        assert_eq!(line(&receipt, "outcome"), "approved", "{receipt}");
    }
    for offset in [-31, 31, i64::MIN, i64::MAX] {
        let (id, before, begun, answer) = at(offset).await;
        assert_refused(&answer, StatusCode::FORBIDDEN, "stale");
        assert_eq!(answer.json().get("receipt"), None, "{}", answer.body);
        assert_untouched(&broker, &id, &before).await;
        assert_no_challenge(&decide(&broker, &app, &phone, &begun).await);
        // Each agent can have only so many that wait.
        let requests = &broker.state().requests;
        requests.cancel(&AGENT.parse().unwrap(), &id).await.unwrap();
    }
}
