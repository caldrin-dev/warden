//! What bounds the enrolments: their places, their time, the codes typed, and what is taken.

use axum::http::StatusCode;
use serde_json::json;
use warden_broker::testkit::{SoftDevice, TestBroker, TrustedAppKey};
use warden_broker_proto::{Id, Window};

use super::{
    AGENT, ENROLMENTS, assert_none_enrolled, assert_refused, begin, id_of, standing, with_screen,
};

#[tokio::test]
async fn a_fifth_enrolment_waits_and_an_old_one_ends() {
    let (broker, app) = with_screen().await;
    let other = TrustedAppKey::new(&broker, "other-app");
    let other = other.into_screen(&broker, AGENT, Window::D30).await;
    let device = SoftDevice::new();
    let oldest = device.start(&broker, &app).await.json();
    broker.clock.advance(1);
    for _ in 0..3 {
        let started = SoftDevice::new().start(&broker, &app).await;
        assert_eq!(started.status, StatusCode::CREATED, "{}", started.body);
    }
    // The places are for all apps together.
    for app in [&app, &other] {
        let refused = SoftDevice::new().start(&broker, app).await;
        assert_refused(&refused, StatusCode::TOO_MANY_REQUESTS, "busy");
    }
    broker.clock.advance(598);
    let seen = standing(&broker, &app, id_of(&oldest)).await;
    assert_eq!(seen.status, StatusCode::OK, "{}", seen.body);
    broker.clock.advance(1);
    let seen = standing(&broker, &app, id_of(&oldest)).await;
    assert_refused(&seen, StatusCode::NOT_FOUND, "not_found");
    let late = device.reveal(&broker, &app, id_of(&oldest)).await;
    assert_refused(&late, StatusCode::NOT_FOUND, "not_found");
    let started = SoftDevice::new().start(&broker, &app).await;
    assert_eq!(started.status, StatusCode::CREATED, "{}", started.body);
    let refused = SoftDevice::new().start(&broker, &app).await;
    assert_refused(&refused, StatusCode::TOO_MANY_REQUESTS, "busy");
}

/// Else an app could try codes as fast as it can make enrolments fail.
#[tokio::test]
async fn an_enrolment_that_failed_keeps_its_place_and_a_stored_one_does_not() {
    let (broker, app) = with_screen().await;
    for _ in 0..4 {
        SoftDevice::enrol(&broker, &app).await;
    }
    for _ in 0..4 {
        let started = SoftDevice::new().start(&broker, &app).await.json();
        let refused = SoftDevice::new()
            .reveal(&broker, &app, id_of(&started))
            .await;
        assert_refused(&refused, StatusCode::BAD_REQUEST, "mismatch");
    }
    let refused = SoftDevice::new().start(&broker, &app).await;
    assert_refused(&refused, StatusCode::TOO_MANY_REQUESTS, "busy");
    broker.clock.advance(600);
    SoftDevice::enrol(&broker, &app).await;
}

/// The time of the enrolment is over between the code and the passkey.
#[tokio::test]
async fn a_passkey_that_comes_too_late_enrols_nothing() {
    let (broker, app) = with_screen().await;
    let device = SoftDevice::new();
    let started = device.wait_for_owner(&broker, &app).await;
    broker.clock.advance(599);
    let signed = broker.signed_device(&device.code(&started)).await;
    broker.clock.advance(1);
    let refused = broker.post_json("/devices/enrol/finish", &signed).await;
    assert_eq!(refused.status, StatusCode::CONFLICT, "{}", refused.body);
    assert_none_enrolled(&broker).await;
}

#[tokio::test]
async fn after_five_wrong_codes_the_right_one_waits_too() {
    let (broker, app) = with_screen().await;
    let device = SoftDevice::new();
    let started = device.wait_for_owner(&broker, &app).await;
    // What is no code at all is a slip, and does not count.
    for _ in 0..6 {
        let slip = begin(&broker, "ABCD-EFG").await;
        assert_eq!(slip.status, StatusCode::BAD_REQUEST, "{}", slip.body);
    }
    for _ in 0..5 {
        let wrong = begin(&broker, &SoftDevice::new().code(&started)).await;
        assert_eq!(wrong.status, StatusCode::NOT_FOUND, "{}", wrong.body);
    }
    let code = device.code(&started);
    let refused = begin(&broker, &code).await;
    assert_eq!(
        refused.status,
        StatusCode::TOO_MANY_REQUESTS,
        "{}",
        refused.body
    );
    broker.clock.advance(600);
    SoftDevice::enrol(&broker, &app).await;
}

#[tokio::test]
async fn a_ceremony_and_a_code_serve_once() {
    let (broker, app) = with_screen().await;
    let device = SoftDevice::new();
    let started = device.wait_for_owner(&broker, &app).await;
    let code = device.code(&started);
    let earlier = broker.signed_device(&code).await;
    let signed = broker.signed_device(&code).await;
    let done = broker.post_json("/devices/enrol/finish", &signed).await;
    assert_eq!(done.status, StatusCode::OK, "{}", done.body);
    let again = broker.post_json("/devices/enrol/finish", &signed).await;
    assert_eq!(again.status, StatusCode::GONE, "{}", again.body);
    let other = broker.post_json("/devices/enrol/finish", &earlier).await;
    assert_eq!(other.status, StatusCode::CONFLICT, "{}", other.body);
    let typed = begin(&broker, &code).await;
    assert_eq!(typed.status, StatusCode::NOT_FOUND, "{}", typed.body);
    let entries = broker.audit_events("approver_device_enrolled").await;
    assert_eq!(entries.len(), 1);
}

#[tokio::test]
async fn what_is_malformed_starts_nothing_and_ends_nothing() {
    let (broker, app) = with_screen().await;
    let device = SoftDevice::new();
    let with = |field: &str, value: serde_json::Value| {
        let mut first = device.first("Test phone");
        first[field] = value;
        first
    };
    for first in [
        with("kind", json!("watch")),
        with("label", json!(" ")),
        with("label", json!("p".repeat(65))),
        with("label", json!("a\u{202e}b")),
        with("label", json!("two\nlines")),
        with("commitment", json!("00")),
        with("commitment", json!("AB".repeat(32))),
        with("commitment", json!("zz".repeat(32))),
        with("extra", json!(1)),
    ] {
        let refused = app.call(&broker, "POST", ENROLMENTS, Some(&first)).await;
        assert!(refused.status.is_client_error(), "{first}");
        assert!(refused.json()["error"].is_string(), "{first}");
    }
    let started = device.start(&broker, &app).await.json();
    let path = format!("{ENROLMENTS}/{}/reveal", id_of(&started));
    for (field, value) in [
        ("public_key", "AAAA"),
        ("public_key", "not base64"),
        ("device_nonce", "AAAA"),
    ] {
        let mut second = device.second();
        second[field] = json!(value);
        let refused = app.call(&broker, "POST", &path, Some(&second)).await;
        assert_eq!(refused.status, StatusCode::BAD_REQUEST, "{field}");
    }
    let mut large = device.second();
    large["public_key"] = json!("A".repeat(16 * 1024));
    let refused = app.call(&broker, "POST", &path, Some(&large)).await;
    assert_eq!(refused.status, StatusCode::PAYLOAD_TOO_LARGE);
    let revealed = device.reveal(&broker, &app, id_of(&started)).await;
    assert_eq!(revealed.status, StatusCode::OK, "{}", revealed.body);
}

/// Characters are counted, not bytes, and without the spaces around them.
#[tokio::test]
async fn a_label_has_at_most_64_characters() {
    let (broker, app) = with_screen().await;
    let device = SoftDevice::new();
    for (length, status) in [(64, StatusCode::CREATED), (65, StatusCode::BAD_REQUEST)] {
        let first = device.first(&format!(" {} ", "é".repeat(length)));
        let answer = app.call(&broker, "POST", ENROLMENTS, Some(&first)).await;
        assert_eq!(answer.status, status, "{}", answer.body);
    }
}

#[tokio::test]
async fn without_a_receipt_key_nothing_can_be_enrolled() {
    let broker = TestBroker::without_approver_devices().await;
    broker.add_agent(AGENT).await;
    let app = TrustedAppKey::new(&broker, "desk-app");
    let app = app.into_screen(&broker, AGENT, Window::D30).await;
    let device = SoftDevice::new();
    let id = Id::random();
    for refused in [
        device.start(&broker, &app).await,
        device.reveal(&broker, &app, id.as_str()).await,
        standing(&broker, &app, id.as_str()).await,
    ] {
        assert_refused(&refused, StatusCode::SERVICE_UNAVAILABLE, "unavailable");
    }
    let page = broker.get("/devices").await;
    assert_eq!(page.status, StatusCode::OK, "{}", page.body);
    assert!(page.body.contains("WARDEN_RECEIPT_KEY_FILE"));
    assert!(!page.body.contains("Code on the phone"), "{}", page.body);
}
