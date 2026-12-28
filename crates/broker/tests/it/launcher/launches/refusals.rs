//! What a launch or a registration is refused for, and what a refusal leaves behind.

use axum::body::Body;
use axum::http::{HeaderValue, header};
use serde_json::json;
use sqlx::{Postgres, Transaction};
use warden_broker::requests::{Clock as _, remove_app};
use warden_broker::testkit::wait::within_hang;
use warden_broker::testkit::{TestBroker, TestLaunch, TestLauncher, hold_write_lock};
use warden_broker_proto::Id;

use super::{
    CLOSE, OTHER_PROJECT, PROJECT, REGISTER, RENEW, close, closed, commits_in, plainly_refused,
    refused, renew, stored,
};
use crate::common::logs::Logs;
use crate::launcher::StatusCode;

/// Wait until `count` calls wait for the write lock that `lock` holds.
async fn until_waiting(lock: &mut Transaction<'static, Postgres>, count: i64) {
    within_hang("calls waiting for the write lock", async {
        let waiting = "SELECT count(*) FROM pg_locks held JOIN pg_locks waits
                           USING (locktype, database, classid, objid, objsubid)
                       WHERE held.pid = pg_backend_pid() AND held.granted AND NOT waits.granted";
        while sqlx::query_scalar::<_, i64>(waiting)
            .fetch_one(&mut **lock)
            .await
            .unwrap()
            < count
        {
            tokio::task::yield_now().await;
        }
    })
    .await;
}

/// It was enrolled when the call came, and is not when the call has the write lock.
#[tokio::test]
async fn an_enrolment_withdrawn_while_a_renewal_waits_counts() {
    let broker = TestBroker::new().await;
    let launcher = TestLauncher::new(&broker, "desk-app", &commits_in(&[PROJECT])).await;
    let launch = launcher.register(&Id::random()).await;
    broker.clock.advance(300);
    let mut lock = hold_write_lock(&broker.state().pool).await;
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
    let launcher = TestLauncher::new(&broker, "desk-app", &commits_in(&[PROJECT])).await;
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
    let launcher = TestLauncher::new(&broker, "desk-app", &commits_in(&[PROJECT])).await;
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
    let launcher = TestLauncher::new(&broker, "desk-app", &entries).await;
    let other = TestLauncher::new(&broker, "other-app", &commits_in(&[PROJECT])).await;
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
    let launcher = TestLauncher::new(&broker, "desk-app", &commits_in(&[PROJECT])).await;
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

#[tokio::test]
async fn a_refusal_logs_no_credential() {
    let logs = Logs::capture_all();
    let broker = TestBroker::new().await;
    let launcher = TestLauncher::new(&broker, "desk-app", &commits_in(&[PROJECT])).await;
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
    assert_eq!(close(&broker, &launch).await.status, StatusCode::NO_CONTENT);
    let answer = renew(&broker, &launch).await;
    refused(&answer, StatusCode::GONE, "launch_over");
    for _ in 0..256 {
        launcher.register(&Id::random()).await;
    }
    let next = launcher.registration(&Id::random());
    let answer = launcher.post(REGISTER, &next).await;
    refused(&answer, StatusCode::TOO_MANY_REQUESTS, "busy");
    assert_eq!(logs.count("wdl_"), 0, "one is in the server's log");
    assert!(logs.count("shows no credential of a launch") > 0);
}
