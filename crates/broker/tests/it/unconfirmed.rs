//! What a caller is told of a change that gives access whose commit the database did not
//! confirm: that it may have been made, and never that it was not.

use std::time::Duration;

use axum::http::StatusCode;
use serde_json::json;
use warden_broker::testkit::{TestBroker, TestResponse, wait_for_audit_kind};
use warden_broker_proto::Window;

use crate::common::logs::Logs;

/// Make each commit of an entry take longer than the broker waits for it.
async fn confirm_no_commit(broker: &TestBroker) {
    sqlx::raw_sql(
        "CREATE FUNCTION hang() RETURNS trigger LANGUAGE plpgsql AS $$
             BEGIN PERFORM pg_sleep(4); RETURN NULL; END $$;
         CREATE CONSTRAINT TRIGGER hang AFTER INSERT ON audit_entries
             DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION hang()",
    )
    .execute(&broker.state().pool)
    .await
    .unwrap();
    broker
        .state()
        .audit
        .set_statement_wait(Duration::from_millis(100));
}

fn assert_unknown(said: &str) {
    assert!(said.contains("may have been made"), "{said}");
    for untrue in ["nothing changed", "no access was given", "not made"] {
        assert!(!said.contains(untrue), "{said}");
    }
}

fn error(answer: &TestResponse) -> String {
    assert_eq!(
        answer.status,
        StatusCode::SERVICE_UNAVAILABLE,
        "{}",
        answer.body
    );
    answer.json()["error"].as_str().unwrap().to_owned()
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
