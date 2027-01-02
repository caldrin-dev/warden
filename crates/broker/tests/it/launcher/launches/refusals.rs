//! What a launch or a registration is refused for, and what a refusal leaves behind.

use axum::body::Body;
use axum::http::{HeaderValue, header};
use serde_json::json;
use ssh_key::Algorithm;
use warden_broker::requests::{Clock as _, remove_app};
use warden_broker::testkit::wait::within_hang;
use warden_broker::testkit::{TestBroker, TestLaunch, TestLauncher, TrustedAppKey};
use warden_broker_proto::{AppRole, Id};

use super::limits::copy;
use super::{
    CLOSE, OTHER_PROJECT, PROJECT, REGISTER, RENEW, close, closed, commits_in,
    nothing_is_registered, plainly_refused, refused, renew, stored, until_waiting,
};
use crate::common::logs::Logs;
use crate::launcher::{StatusCode, lock_when_idle, trusted};

/// It was enrolled when the call came, and is not when the call has the write lock.
#[tokio::test]
async fn an_enrolment_withdrawn_while_a_renewal_waits_counts() {
    let broker = TestBroker::new().await;
    let launcher = TestLauncher::stored(&broker, "desk-app", &commits_in(&[PROJECT])).await;
    let launch = launcher.register(&Id::random()).await;
    broker.clock.advance(300);
    let mut lock = lock_when_idle(&broker).await;
    let withdrawal_waits = tokio::sync::Notify::new();
    // The lock goes to those who wait in the order in which they came.
    let (answer, (), ()) = tokio::join!(
        async {
            withdrawal_waits.notified().await;
            renew(&broker, &launch).await
        },
        async { launcher.enrol(&commits_in(&[OTHER_PROJECT])).await },
        async {
            until_waiting(&mut lock, 1).await;
            withdrawal_waits.notify_one();
            until_waiting(&mut lock, 2).await;
            lock.commit().await.unwrap();
        }
    );
    refused(&answer, StatusCode::FORBIDDEN, "not_enrolled");
    assert_eq!(broker.audit_events("launch_renewed").await.len(), 0);
}

#[tokio::test]
async fn a_launch_is_over_with_its_app() {
    let broker = TestBroker::new().await;
    let launcher = TestLauncher::stored(&broker, "desk-app", &commits_in(&[PROJECT])).await;
    let launch = launcher.register(&Id::random()).await;
    let (pool, now) = (&broker.state().pool, broker.clock.now());
    remove_app(pool, &"desk-app".parse().unwrap(), None, now)
        .await
        .unwrap();
    let renewal = renew(&broker, &launch).await;
    refused(&renewal, StatusCode::GONE, "launch_over");
    let body = json!({"generation": launch.generation});
    plainly_refused(&launcher.post(CLOSE, &body).await, StatusCode::UNAUTHORIZED);
    // Whoever has the credential can only end it for good.
    assert_eq!(close(&broker, &launch).await.status, StatusCode::NO_CONTENT);
    assert_eq!(closed(&broker).await, [launch.generation.to_string()]);
    let renewal = renew(&broker, &launch).await;
    refused(&renewal, StatusCode::GONE, "launch_over");
}

/// The first call was made after all, so the second finds the generation used.
#[tokio::test]
async fn a_registration_that_was_not_confirmed_is_not_made_twice() {
    let broker = TestBroker::new().await;
    let launcher = TestLauncher::stored(&broker, "desk-app", &commits_in(&[PROJECT])).await;
    let body = launcher.registration(&Id::random());
    crate::unconfirmed::confirm_no_commit(&broker).await;
    let answer = launcher.post(REGISTER, &body).await;
    refused(&answer, StatusCode::SERVICE_UNAVAILABLE, "unconfirmed");
    let again = within_hang("an answer to the same registration", async {
        loop {
            let answer = launcher.post(REGISTER, &body).await;
            if answer.status != StatusCode::SERVICE_UNAVAILABLE {
                return answer;
            }
        }
    })
    .await;
    refused(&again, StatusCode::CONFLICT, "conflict");
    assert_eq!(stored(&broker).await.len(), 1);
    assert_eq!(broker.audit_events("launch_registered").await.len(), 1);
}

#[tokio::test]
async fn a_damaged_enrolment_stops_one_app_in_one_project() {
    let broker = TestBroker::new().await;
    let entries = commits_in(&[PROJECT, OTHER_PROJECT]);
    let launcher = TestLauncher::stored(&broker, "desk-app", &entries).await;
    let other = TestLauncher::stored(&broker, "other-app", &commits_in(&[PROJECT])).await;
    let damaged = sqlx::query(
        r#"UPDATE proxy_launcher_policy SET permission = '{"kind":"commit","more":1}'
           WHERE project = $1
               AND launcher_app = (SELECT id FROM trusted_apps WHERE name = 'desk-app')"#,
    )
    .bind(PROJECT)
    .execute(&broker.state().pool)
    .await
    .unwrap();
    assert_eq!(damaged.rows_affected(), 1);
    let mut body = launcher.registration(&Id::random());
    let answer = launcher.post(REGISTER, &body).await;
    refused(&answer, StatusCode::SERVICE_UNAVAILABLE, "unavailable");
    body["project"] = json!(OTHER_PROJECT);
    launcher.register_as(&body).await;
    other.register(&Id::random()).await;
}

#[tokio::test]
async fn a_body_that_is_not_json_is_refused_with_a_code() {
    let broker = TestBroker::new().await;
    let launcher = TestLauncher::stored(&broker, "desk-app", &commits_in(&[PROJECT])).await;
    let launch = launcher.register(&Id::random()).await;
    for path in [REGISTER, CLOSE] {
        let answer = broker
            .api_signed(&launcher.app.key, "desk-app", "POST", path, b"{")
            .await;
        refused(&answer, StatusCode::BAD_REQUEST, "invalid");
    }
    for path in [RENEW, CLOSE] {
        let mut request = launch.call("POST", path, &json!({}));
        *request.body_mut() = Body::from("{");
        let answer = broker.api_send(request).await;
        refused(&answer, StatusCode::BAD_REQUEST, "invalid");
    }

    // Another scheme that starts with the same letters is not that of a launch.
    let body = json!({"generation": launch.generation});
    let mut request = launch.call("POST", CLOSE, &body);
    let scheme = HeaderValue::from_static("WardenLaunchX 1");
    request.headers_mut().insert(header::AUTHORIZATION, scheme);
    plainly_refused(&broker.api_send(request).await, StatusCode::FORBIDDEN);
}

/// Who signed a call says whose it is, not what is in it.
#[tokio::test]
async fn a_call_without_a_body_is_of_whoever_signed_it() {
    let broker = TestBroker::new().await;
    let launcher = TestLauncher::stored(&broker, "desk-app", &commits_in(&[PROJECT])).await;
    let screen = TrustedAppKey::new(&broker, "screen-app");
    trusted(&broker, &screen, AppRole::ApprovalScreen).await;
    let agent = broker
        .add_signing_agent("signing-agent", Algorithm::Ed25519)
        .await;
    let (register_with_query, close_with_query) =
        (format!("{REGISTER}?x=1"), format!("{CLOSE}?x=1"));
    let paths = [REGISTER, &register_with_query, CLOSE, &close_with_query];
    for path in paths {
        let answer = broker
            .api_signed(&launcher.app.key, "desk-app", "POST", path, b"")
            .await;
        refused(&answer, StatusCode::BAD_REQUEST, "invalid");
        // The role is looked at before the body.
        let answer = broker
            .api_signed(&screen.key, "screen-app", "POST", path, b"")
            .await;
        plainly_refused(&answer, StatusCode::FORBIDDEN);
        assert_eq!(answer.body, r#"{"error":"forbidden"}"#, "{path}");
        let answer = broker
            .api_signed(&agent, "signing-agent", "POST", path, b"")
            .await;
        plainly_refused(&answer, StatusCode::FORBIDDEN);
        assert_eq!(answer.body, r#"{"error":"launch refused"}"#, "{path}");
    }
    // Only the credential of a launch renews it.
    let answer = broker
        .api_signed(&launcher.app.key, "desk-app", "POST", RENEW, b"")
        .await;
    refused(&answer, StatusCode::UNAUTHORIZED, "unauthorized");

    let (pool, now) = (&broker.state().pool, broker.clock.now());
    remove_app(pool, &"desk-app".parse().unwrap(), None, now)
        .await
        .unwrap();
    for path in paths {
        let answer = broker
            .api_signed(&launcher.app.key, "desk-app", "POST", path, b"")
            .await;
        plainly_refused(&answer, StatusCode::UNAUTHORIZED);
    }
    nothing_is_registered(&broker).await;
}

#[tokio::test]
async fn a_call_by_an_agent_and_an_app_at_once_is_refused() {
    let broker = TestBroker::new().await;
    let launcher = TestLauncher::stored(&broker, "desk-app", &commits_in(&[PROJECT])).await;
    let bearer = broker.add_agent("other-agent").await;
    let registration = launcher.registration(&Id::random());
    let generation = json!({"generation": registration["generation"]});
    for (path, body) in [
        (REGISTER, registration.to_string()),
        (RENEW, json!({}).to_string()),
        (CLOSE, generation.to_string()),
    ] {
        for body in [body.into_bytes(), Vec::new()] {
            for value in [
                format!("Bearer {bearer}"),
                "WardenDevice other-agent".to_owned(),
            ] {
                let key = &launcher.app.key;
                let mut request =
                    broker.signed_request(key, "desk-app", "POST", path, body.clone());
                let value = HeaderValue::from_str(&value).unwrap();
                request.headers_mut().insert(header::AUTHORIZATION, value);
                let answer = broker.api_send(request).await;
                plainly_refused(&answer, StatusCode::UNAUTHORIZED);
            }
        }
    }
    nothing_is_registered(&broker).await;
}

#[tokio::test]
async fn a_refusal_logs_no_credential() {
    let logs = Logs::capture_all();
    let broker = TestBroker::new().await;
    let launcher = TestLauncher::stored(&broker, "desk-app", &commits_in(&[PROJECT])).await;
    let body = launcher.registration(&Id::random());
    let launch = launcher.register_as(&body).await;
    let answer = launcher.post(REGISTER, &body).await;
    refused(&answer, StatusCode::CONFLICT, "conflict");
    let unknown = TestLaunch {
        credential: format!("wdl_{}", "A".repeat(43)),
        session: launch.session.clone(),
        generation: launch.generation.clone(),
        end_before: launch.end_before,
    };
    for answer in [
        renew(&broker, &unknown).await,
        close(&broker, &unknown).await,
    ] {
        refused(&answer, StatusCode::UNAUTHORIZED, "unauthorized");
    }
    // As many as are live at once, without the one that is closed now.
    copy(&broker, 256, true).await;
    assert_eq!(close(&broker, &launch).await.status, StatusCode::NO_CONTENT);
    let answer = renew(&broker, &launch).await;
    refused(&answer, StatusCode::GONE, "launch_over");
    let next = launcher.registration(&Id::random());
    let answer = launcher.post(REGISTER, &next).await;
    refused(&answer, StatusCode::TOO_MANY_REQUESTS, "busy");
    assert_eq!(logs.count("wdl_"), 0, "one is in the server's log");
    assert!(logs.count("shows no credential of a launch") > 0);
}
