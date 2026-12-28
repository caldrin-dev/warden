//! Launch authentication and lifetime via the signed agent listener.
use http::StatusCode;
use serde_json::{Value, json};
use ssh_key::{Algorithm, PrivateKey};
use warden_broker::testkit::{TEST_START, TestBroker, TestResponse};
use warden_broker_proto::{Id, launch::Registered};

const REGISTER: &str = "/v1/launch/register";
const CLOSE: &str = "/v1/launch/close";

async fn fixture() -> (TestBroker, PrivateKey, Value) {
    let broker = TestBroker::new().await;
    let key = broker
        .add_signing_agent("launcher", Algorithm::Ed25519)
        .await;
    let project = Id::random();
    sqlx::query(
        "INSERT INTO proxy_launcher_policy(agent,fingerprint,project,repository,target,origin)
         SELECT name,key_fingerprint,$1,'example/app','cluster','https://cluster.example:4646'
         FROM agents WHERE name='launcher'",
    )
    .bind(project.as_str())
    .execute(&broker.state().pool)
    .await
    .unwrap();
    let registration = json!({
        "session":Id::random(), "generation":Id::random(), "project":project,
        "repository":"example/app", "target":"cluster", "goal":"deploy application"
    });
    (broker, key, registration)
}

async fn post(broker: &TestBroker, key: &PrivateKey, path: &str, body: &Value) -> TestResponse {
    broker
        .api_signed(
            key,
            "launcher",
            "POST",
            path,
            &serde_json::to_vec(body).unwrap(),
        )
        .await
}

#[tokio::test]
async fn signed_registration_binds_the_checkout_target_and_key() {
    let (broker, key, body) = fixture().await;
    let other = broker.add_signing_agent("other", Algorithm::Ed25519).await;
    let bearer = broker.add_agent("plain").await;
    assert_eq!(
        broker.api_post_json(&bearer, REGISTER, &body).await.status,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        broker
            .api_signed(
                &other,
                "other",
                "POST",
                REGISTER,
                &serde_json::to_vec(&body).unwrap()
            )
            .await
            .status,
        StatusCode::FORBIDDEN
    );
    for (name, value) in [
        ("repository", json!("example/other")),
        ("project", json!(Id::random())),
        ("target", json!("other")),
        ("generation", body["session"].clone()),
        ("session", body["project"].clone()),
        ("generation", body["project"].clone()),
        ("goal", json!("deploy\u{200b}job")),
        ("goal", json!("deploy\u{2028}job")),
    ] {
        let mut altered = body.clone();
        altered[name] = value;
        assert!(
            post(&broker, &key, REGISTER, &altered)
                .await
                .status
                .is_client_error()
        );
    }
    for bad in [
        "http://cluster.example",
        "https://user@cluster.example",
        "https://cluster.example/path",
        "https://cluster.example:0",
    ] {
        sqlx::query("UPDATE proxy_launcher_policy SET origin=$1")
            .bind(bad)
            .execute(&broker.state().pool)
            .await
            .unwrap();
        assert_eq!(
            post(&broker, &key, REGISTER, &body).await.status,
            StatusCode::FORBIDDEN
        );
    }
    sqlx::query(
        "UPDATE proxy_launcher_policy SET origin='https://cluster.example',fingerprint='replaced'",
    )
    .execute(&broker.state().pool)
    .await
    .unwrap();
    assert_eq!(
        post(&broker, &key, REGISTER, &body).await.status,
        StatusCode::FORBIDDEN
    );
}

#[tokio::test]
async fn renewal_cannot_change_identity_extend_expired_leases_or_reopen_closed_generations() {
    let (broker, key, mut body) = fixture().await;
    let first = post(&broker, &key, REGISTER, &body).await;
    assert_eq!(first.status, StatusCode::OK, "{}", first.body);
    let registration: Registered = serde_json::from_str(&first.body).unwrap();
    assert_eq!(registration.origin, "https://cluster.example:4646");
    assert_eq!(registration.end_before, TEST_START + 900);
    // An earlier launcher refuses an answer with a field that it does not know.
    let fields: Vec<String> = first.json().as_object().unwrap().keys().cloned().collect();
    assert_eq!(fields, ["end_before", "origin"]);
    let mut altered = body.clone();
    altered["session"] = json!(Id::random());
    assert_eq!(
        post(&broker, &key, REGISTER, &altered).await.status,
        StatusCode::FORBIDDEN
    );
    broker.clock.advance(899);
    let renewed = post(&broker, &key, REGISTER, &body).await;
    assert_eq!(renewed.json()["end_before"], TEST_START + 1799);
    broker.clock.advance(900);
    assert_eq!(
        post(&broker, &key, REGISTER, &body).await.status,
        StatusCode::FORBIDDEN
    );
    body["generation"] = json!(Id::random());
    assert_eq!(
        post(&broker, &key, REGISTER, &body).await.status,
        StatusCode::OK
    );
    let close = json!({"generation":body["generation"]});
    let other = broker.add_signing_agent("other", Algorithm::Ed25519).await;
    assert_eq!(
        broker
            .api_signed(
                &other,
                "other",
                "POST",
                CLOSE,
                &serde_json::to_vec(&close).unwrap()
            )
            .await
            .status,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        post(&broker, &key, CLOSE, &close).await.status,
        StatusCode::NO_CONTENT
    );
    assert_eq!(
        post(&broker, &key, REGISTER, &body).await.status,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        broker.audit_events("proxy_launch_registered").await.len(),
        3
    );
}

#[tokio::test]
async fn a_renewal_cannot_change_protocol() {
    // Without the field it is protocol 1.
    for (first, second) in [(None, Some(2)), (Some(2), None), (Some(2), Some(1))] {
        let (broker, key, mut body) = fixture().await;
        for (protocol, status) in [
            (Some(0), StatusCode::FORBIDDEN),
            (Some(3), StatusCode::FORBIDDEN),
            (first, StatusCode::OK),
            (first, StatusCode::OK),
            (second, StatusCode::FORBIDDEN),
        ] {
            body["protocol"] = json!(protocol);
            let answer = post(&broker, &key, REGISTER, &body).await;
            assert_eq!(answer.status, status, "{first:?} {protocol:?}");
        }
    }
}

#[tokio::test]
async fn replacing_offline_policy_requires_a_new_generation_but_allows_closure() {
    let (broker, key, body) = fixture().await;
    assert_eq!(
        post(&broker, &key, REGISTER, &body).await.status,
        StatusCode::OK
    );
    sqlx::raw_sql(
        "WITH prior AS (DELETE FROM proxy_launcher_policy RETURNING *)
         INSERT INTO proxy_launcher_policy(agent,fingerprint,project,repository,target,origin)
         SELECT agent,fingerprint,project,repository,target,origin FROM prior",
    )
    .execute(&broker.state().pool)
    .await
    .unwrap();
    assert_eq!(
        post(&broker, &key, REGISTER, &body).await.status,
        StatusCode::FORBIDDEN
    );
    sqlx::query("DELETE FROM proxy_launcher_policy")
        .execute(&broker.state().pool)
        .await
        .unwrap();
    let close = json!({"generation":body["generation"]});
    assert_eq!(
        post(&broker, &key, CLOSE, &close).await.status,
        StatusCode::NO_CONTENT
    );
}

#[tokio::test]
async fn a_refused_audit_record_cannot_activate_or_extend_a_generation() {
    let (broker, key, body) = fixture().await;
    let mut renewal = body.clone();
    renewal["generation"] = json!(Id::random());
    assert_eq!(
        post(&broker, &key, REGISTER, &renewal).await.status,
        StatusCode::OK
    );
    broker.clock.advance(60);
    warden_broker::testkit::break_audit_log(&broker.state().pool).await;
    let held = Some((TEST_START + 900, TEST_START + 900));
    for (registration, expected) in [(&body, None), (&renewal, held)] {
        assert_eq!(
            post(&broker, &key, REGISTER, registration).await.status,
            StatusCode::SERVICE_UNAVAILABLE
        );
        let deadlines: Option<(i64, i64)> = sqlx::query_as(
            "SELECT confirmed_before,end_before FROM proxy_launches WHERE generation=$1",
        )
        .bind(registration["generation"].as_str().unwrap())
        .fetch_optional(&broker.state().pool)
        .await
        .unwrap();
        assert_eq!(deadlines, expected);
    }
    assert_eq!(
        broker.audit_events("proxy_launch_registered").await.len(),
        1
    );
}

#[tokio::test]
async fn a_launcher_is_told_that_its_registration_or_closure_may_have_been_made() {
    let (broker, key, body) = fixture().await;
    let registered = post(&broker, &key, REGISTER, &body).await;
    assert_eq!(registered.status, StatusCode::OK, "{}", registered.body);
    crate::unconfirmed::confirm_no_commit(&broker).await;
    let generation = json!({"generation": body["generation"]});
    for (path, body, next) in [
        (REGISTER, &body, "Register it again"),
        (CLOSE, &generation, "Close it again"),
    ] {
        let said = crate::unconfirmed::error(&post(&broker, &key, path, body).await);
        crate::unconfirmed::assert_unknown(&said);
        assert!(said.contains(next), "{said}");
    }
}
