//! An enrolment that is over between the owner's code and the moment it would be stored, or that
//! cannot go on because of the clock or of what was sent.

use axum::http::StatusCode;
use serde_json::json;
use warden_broker::requests::{Clock as _, FAR_FUTURE};
use warden_broker::testkit::{SoftDevice, TestBroker, TestResponse};

use super::{
    assert_none_enrolled, assert_refused, begin, finish_while, id_of, standing, with_screen,
};

const FINISH: &str = "/devices/enrol/finish";

/// The answer to a passkey whose enrolment is over, and nothing is left of it.
async fn assert_over(broker: &TestBroker, answer: &TestResponse) {
    assert_eq!(answer.status, StatusCode::CONFLICT, "{}", answer.body);
    let said = "this enrollment is over";
    assert!(answer.body.contains(said), "{}", answer.body);
    assert_none_enrolled(broker).await;
}

#[tokio::test]
async fn an_enrolment_that_expires_while_the_passkey_is_checked_is_not_stored() {
    let (broker, app) = with_screen().await;
    let device = SoftDevice::new();
    let started = device.wait_for_owner(&broker, &app).await;
    broker.clock.advance(599);
    let signed = broker.signed_device(&device.code(&started)).await;
    let over = finish_while(&broker, &signed, async |_| broker.clock.advance(1)).await;
    assert_over(&broker, &over).await;
    let seen = standing(&broker, &app, id_of(&started)).await;
    assert_refused(&seen, StatusCode::NOT_FOUND, "not_found");
}

/// A second enrolment with the same code ends both, also one whose passkey is under way.
#[tokio::test]
async fn an_enrolment_that_turns_out_ambiguous_is_not_stored() {
    for during in [false, true] {
        let (broker, app) = with_screen().await;
        broker.repeat_broker_nonce(SoftDevice::new().nonce);
        let device = SoftDevice::new();
        let first = device.wait_for_owner(&broker, &app).await;
        let code = device.code(&first);
        let signed = broker.signed_device(&code).await;
        let second = device.wait_for_owner(&broker, &app).await;
        assert_eq!(code, device.code(&second));
        let ambiguous = async || {
            let typed = begin(&broker, &code).await;
            assert_eq!(typed.status, StatusCode::CONFLICT, "{}", typed.body);
        };
        let over = if during {
            finish_while(&broker, &signed, async |_| ambiguous().await).await
        } else {
            ambiguous().await;
            broker.post_json(FINISH, &signed).await
        };
        assert_over(&broker, &over).await;
        for started in [&first, &second] {
            let seen = standing(&broker, &app, id_of(started)).await;
            assert_refused(&seen, StatusCode::NOT_FOUND, "not_found");
        }
    }
}

#[tokio::test]
async fn a_wrong_clock_lets_nobody_enrol() {
    let (broker, app) = with_screen().await;
    let device = SoftDevice::new();
    let started = device.wait_for_owner(&broker, &app).await;
    let code = device.code(&started);
    let signed = broker.signed_device(&code).await;
    let right = broker.clock.now();
    broker.clock.set(FAR_FUTURE);
    for refused in [
        begin(&broker, &code).await,
        broker.post_json(FINISH, &signed).await,
    ] {
        let status = StatusCode::SERVICE_UNAVAILABLE;
        assert_eq!(refused.status, status, "{}", refused.body);
        assert!(refused.body.contains("clock"), "{}", refused.body);
    }
    broker.clock.set(right);
    assert_none_enrolled(&broker).await;
}

#[tokio::test]
async fn a_passkey_with_an_unknown_field_enrols_nothing_and_uses_nothing_up() {
    let (broker, app) = with_screen().await;
    let device = SoftDevice::new();
    let started = device.wait_for_owner(&broker, &app).await;
    let signed = broker.signed_device(&device.code(&started)).await;
    let mut more = signed.clone();
    more["label"] = json!("Test phone");
    let refused = broker.post_json(FINISH, &more).await;
    assert!(refused.status.is_client_error(), "{}", refused.body);
    assert_none_enrolled(&broker).await;
    let done = broker.post_json(FINISH, &signed).await;
    assert_eq!(done.status, StatusCode::OK, "{}", done.body);
}
