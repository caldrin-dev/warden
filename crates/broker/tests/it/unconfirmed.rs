//! What a caller is told of a change that gives access whose commit the database did not
//! confirm: that it may have been made, and never that it was not.

use std::time::Duration;

use axum::http::StatusCode;
use serde_json::json;
use warden_broker::testkit::{TEST_ORIGIN, TestBroker, TestResponse, wait_for_audit_kind};
use warden_broker_proto::Window;
use webauthn_authenticator_rs::{WebauthnAuthenticator as _, softpasskey::SoftPasskey};

use crate::common::logs::Logs;

/// Make each commit of an entry take longer than the broker waits for it, which is 3 s here.
/// Its statements before that have 1 s each, enough on a machine that is busy.
pub(crate) async fn confirm_no_commit(broker: &TestBroker) {
    sqlx::raw_sql(
        "CREATE FUNCTION hang() RETURNS trigger LANGUAGE plpgsql AS $$
             BEGIN PERFORM pg_sleep(6); RETURN NULL; END $$;
         CREATE CONSTRAINT TRIGGER hang AFTER INSERT ON audit_entries
             DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION hang()",
    )
    .execute(&broker.state().pool)
    .await
    .unwrap();
    broker
        .state()
        .audit
        .set_statement_wait(Duration::from_secs(1));
}

pub(crate) fn assert_unknown(said: &str) {
    assert!(said.contains("may have been made"), "{said}");
    for untrue in ["nothing changed", "no access was given", "not made"] {
        assert!(!said.contains(untrue), "{said}");
    }
}

pub(crate) fn error(answer: &TestResponse) -> String {
    assert_eq!(
        answer.status,
        StatusCode::SERVICE_UNAVAILABLE,
        "{}",
        answer.body
    );
    answer.json()["error"].as_str().unwrap().to_owned()
}

#[tokio::test]
async fn the_owner_is_told_that_a_passkey_may_have_been_enrolled() {
    let broker = TestBroker::new().await;
    let code = broker.enrollment_code().await;
    let begin = broker
        .post_json("/enroll/begin", &json!({"code": code, "label": "soft"}))
        .await;
    assert_eq!(begin.status, StatusCode::OK, "{}", begin.body);
    let begin = begin.json();
    let options = serde_json::from_value(begin["options"].clone()).unwrap();
    let credential = SoftPasskey::new(true)
        .do_registration(TEST_ORIGIN.parse().unwrap(), options)
        .unwrap();
    confirm_no_commit(&broker).await;
    let finish = json!({"ceremony": begin["ceremony"], "credential": credential});
    let said = error(&broker.post_json("/enroll/finish", &finish).await);
    assert_unknown(&said);
    assert!(said.contains("`warden-server passkey list`"), "{said}");
}

/// The answer says where the owner can see what became of the request.
#[tokio::test]
async fn the_owner_is_told_that_a_request_may_have_been_denied_and_where_to_look() {
    let broker = TestBroker::new().await;
    broker.add_agent("bot").await;
    let request = TestBroker::pi_request("restart the job", Window::M15);
    let (_created, token) = broker.create_request("bot", request).await;
    wait_for_audit_kind(&broker.state().pool, "notified", 1).await;
    confirm_no_commit(&broker).await;
    let denied = broker
        .post_json(&format!("/approve/{token}/deny"), &json!({}))
        .await;
    let said = error(&denied);
    assert_unknown(&said);
    assert!(said.contains("Pending, Access and History"), "{said}");
}

#[tokio::test]
async fn the_owner_is_told_that_an_approval_may_have_been_made() {
    let logs = Logs::capture();
    let broker = TestBroker::new().await;
    broker.add_agent("bot").await;
    let mut auth = broker.enroll_soft_passkey().await;
    let request = TestBroker::pi_request("restart the job", Window::M15);
    let (_created, token) = broker.create_request("bot", request).await;
    let begin = broker.begin_approval(&token, Window::M15).await;
    let (ceremony, credential) = TestBroker::sign(&mut auth, &begin);
    // The last entry that the broker writes by itself.
    wait_for_audit_kind(&broker.state().pool, "notified", 1).await;
    confirm_no_commit(&broker).await;

    let answer = broker
        .post_json(
            &format!("/approve/{token}/finish"),
            &json!({"ceremony": ceremony, "credential": credential}),
        )
        .await;
    assert_unknown(&error(&answer));
    assert_eq!(logs.line_with("rolled back"), None);
}

#[tokio::test]
async fn an_agent_is_told_that_its_request_may_have_been_made() {
    let broker = TestBroker::new().await;
    let key = broker.add_agent("bot").await;
    confirm_no_commit(&broker).await;
    let request = TestBroker::pi_request("restart the job", Window::M15);
    let request = serde_json::to_value(request).unwrap();
    let answer = broker.api_post_json(&key, "/v1/requests", &request).await;
    assert_unknown(&error(&answer));
}

#[tokio::test]
async fn whoever_makes_an_enrollment_code_is_told_that_it_may_have_been_made() {
    let broker = TestBroker::new().await;
    confirm_no_commit(&broker).await;
    let made = broker.state().passkeys.create_enrollment_code().await;
    assert_unknown(&made.unwrap_err().to_string());
}
