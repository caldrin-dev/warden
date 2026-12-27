//! A call whose login Nomad refused or never answered was not sent, and everyone is told so.

use super::access::{assert_none_listed, history};
use super::deploy::{child, planned, propose};
use super::requests::PATH;
use super::{Fixture, Scripted, StatusCode, Value, json, request};

/// Approve a call, have Nomad answer warden's login with `login` and send it. Returns the
/// reference of the call, after checking that nothing but the login reached Nomad.
async fn refused_login(f: &Fixture, login: Scripted) -> Value {
    let (reference, url, _) = f.propose().await;
    f.approve(&url).await;
    f.upstream.script_route("/v1/acl/login", login);
    let call = json!({"operation_b64":reference["operation_b64"],"request":request()});
    let sent = f.post("use", &call).await;
    assert_eq!(
        sent.status,
        StatusCode::SERVICE_UNAVAILABLE,
        "{}",
        sent.body
    );
    let received = f.upstream.received();
    assert!(received.iter().all(|call| call.path_and_query != PATH));
    reference
}

/// What the launcher, History and the agent read of the call.
async fn assert_told(f: &Fixture, reference: &Value, status: Value, words: &str) {
    let entry = f.post("status", reference).await;
    assert_eq!(entry.status, StatusCode::OK, "{}", entry.body);
    assert_eq!(
        entry.json()["status"],
        json!({"never_sent":{"status":status}})
    );
    let history = history(f).await;
    assert!(history.contains(words), "{history}");
    let id: String = sqlx::query_scalar("SELECT request_id FROM proxy_operations")
        .fetch_one(&f.broker.state().pool)
        .await
        .unwrap();
    let told = f.api("GET", &format!("/v1/requests/{id}")).await;
    assert!(told.body.contains(words), "{}", told.body);
}

#[tokio::test]
async fn a_refused_nomad_login_reads_as_not_sent() {
    let f = Fixture::new().await;
    let reference = refused_login(&f, Scripted::with_body(403, "denied")).await;
    let words = "Not sent: Nomad refused warden's own login (403). Nothing was changed, and \
                 you can ask again.";
    assert_told(&f, &reference, json!(403), words).await;
}

#[tokio::test]
async fn a_login_that_breaks_off_reads_as_not_sent_without_a_status() {
    let f = Fixture::new().await;
    let reference = refused_login(&f, Scripted::with_body(200, "{").cut()).await;
    let words = "Not sent: warden could not log in to Nomad. Nothing was changed, and you can \
                 ask again.";
    assert_told(&f, &reference, Value::Null, words).await;
}

/// The spent approval sends nothing more, and the same call asks the owner again.
#[tokio::test]
async fn a_call_that_was_never_sent_is_asked_for_again() {
    let f = Fixture::new().await;
    let reference = refused_login(&f, Scripted::with_body(403, "denied")).await;
    let call = json!({"operation_b64":reference["operation_b64"],"request":request()});
    let second = f.post("use", &call).await;
    assert!(!second.status.is_success(), "{}", second.body);
    let received = f.upstream.received();
    assert!(received.iter().all(|call| call.path_and_query != PATH));
    // It asserts that the new request is pending.
    let (again, _, _) = f.propose().await;
    assert_ne!(again["operation_b64"], reference["operation_b64"]);
}

/// A registration that was never sent says so of itself, and leaves the deployment no step.
#[tokio::test]
async fn a_registration_that_was_never_sent_ends_its_deployment() {
    let f = Fixture::new().await;
    let registration = planned(&f).await;
    let encoded = child(&f, &registration).await;
    f.upstream
        .script_route("/v1/acl/login", Scripted::with_body(403, "denied"));
    let call = json!({"operation_b64":encoded,"request":registration});
    let sent = f.post("use", &call).await;
    assert_eq!(
        sent.status,
        StatusCode::SERVICE_UNAVAILABLE,
        "{}",
        sent.body
    );
    let words = "Registration: Not sent: Nomad refused warden's own login (403). Nothing was \
                 changed, and you can ask again.";
    let history = history(&f).await;
    assert!(history.contains(words), "{history}");
    let next = propose(&f, &registration).await;
    assert_eq!(next.status, StatusCode::FORBIDDEN, "{}", next.body);
    // With no step left there is nothing that the owner could revoke.
    assert_none_listed(&f).await;
}
