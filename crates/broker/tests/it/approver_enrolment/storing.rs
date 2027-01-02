//! What the app and the owner are told while an enrolment is being stored, and once that failed.

use axum::http::StatusCode;
use serde_json::json;
use warden_broker::testkit::{HungCommits, SoftDevice};

use super::{
    assert_none_enrolled, assert_refused, begin, count, finish_while, id_of, standing, with_screen,
};

const FINISH: &str = "/devices/enrol/finish";

/// An app that saw `404` here would have its phone drop a key that the broker goes on to trust.
#[tokio::test]
async fn an_enrolment_waits_until_it_is_stored_also_past_its_time() {
    let (broker, app) = with_screen().await;
    let device = SoftDevice::new();
    let started = device.wait_for_owner(&broker, &app).await;
    let id = id_of(&started);
    let code = device.code(&started);
    let signed = broker.signed_device(&code).await;
    let hung = HungCommits::new(&broker.state().pool, "approver_devices").await;
    let meanwhile = async {
        hung.until_hung(1).await;
        let during = standing(&broker, &app, id).await;
        let typed = begin(&broker, &code).await;
        broker.clock.advance(600);
        let late = standing(&broker, &app, id).await;
        hung.end().await;
        (during, typed, late)
    };
    let finish = broker.post_json(FINISH, &signed);
    let (done, (during, typed, late)) = tokio::join!(finish, meanwhile);
    for seen in [during, late] {
        assert_eq!(seen.status, StatusCode::OK, "{}", seen.body);
        assert_eq!(seen.json(), json!({"state": "waiting"}));
    }
    assert_eq!(typed.status, StatusCode::NOT_FOUND, "{}", typed.body);
    assert_eq!(done.status, StatusCode::OK, "{}", done.body);
    let seen = standing(&broker, &app, id).await;
    assert_eq!(seen.json()["state"], "enrolled", "{}", seen.body);
    let rows = "SELECT count(*) FROM approver_devices";
    assert_eq!(count(&broker, rows).await, 1);
}

/// The row, its entry or the commit is refused, so it is known that nothing was stored.
#[tokio::test]
async fn an_enrolment_that_could_not_be_stored_waits_for_its_code_again() {
    let (broker, app) = with_screen().await;
    broker.enroll_default().await;
    let mut scenes = broker.into_scenes().await;
    for (table, refuse) in [
        (
            "approver_devices",
            "CREATE TRIGGER refuse BEFORE INSERT ON approver_devices FOR EACH ROW \
             EXECUTE FUNCTION test_refuse()",
        ),
        (
            "audit_entries",
            "CREATE TRIGGER refuse BEFORE INSERT ON audit_entries FOR EACH ROW \
             WHEN (strpos(NEW.line, 'approver_device_enrolled') > 0) \
             EXECUTE FUNCTION test_refuse()",
        ),
        (
            "approver_devices",
            "CREATE CONSTRAINT TRIGGER refuse AFTER INSERT ON approver_devices \
             DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION test_refuse()",
        ),
    ] {
        let broker = scenes.next().await;
        let device = SoftDevice::new();
        let started = device.wait_for_owner(&broker, &app).await;
        let code = device.code(&started);
        let signed = broker.signed_device(&code).await;
        let pool = &broker.state().pool;
        sqlx::raw_sql(refuse).execute(pool).await.unwrap();
        let failed = broker.post_json(FINISH, &signed).await;
        assert!(failed.status.is_server_error(), "{refuse}: {}", failed.body);
        assert_none_enrolled(&broker).await;
        let seen = standing(&broker, &app, id_of(&started)).await;
        assert_eq!(seen.json(), json!({"state": "waiting"}), "{refuse}");

        let allow = format!("DROP TRIGGER refuse ON {table}");
        sqlx::raw_sql(sqlx::AssertSqlSafe(allow))
            .execute(pool)
            .await
            .unwrap();
        let done = broker.confirm_device(&code).await;
        assert_eq!(done.status, StatusCode::OK, "{refuse}: {}", done.body);
        let seen = standing(&broker, &app, id_of(&started)).await;
        assert_eq!(seen.json()["state"], "enrolled", "{}", seen.body);
    }
}

/// It keeps the end that it had.
#[tokio::test]
async fn an_enrolment_that_could_not_be_stored_still_ends_on_time() {
    let (broker, app) = with_screen().await;
    let device = SoftDevice::new();
    let started = device.wait_for_owner(&broker, &app).await;
    broker.clock.advance(599);
    let signed = broker.signed_device(&device.code(&started)).await;
    sqlx::raw_sql(
        "CREATE TRIGGER refuse BEFORE INSERT ON approver_devices FOR EACH ROW \
         EXECUTE FUNCTION test_refuse()",
    )
    .execute(&broker.state().pool)
    .await
    .unwrap();
    let failed = broker.post_json(FINISH, &signed).await;
    assert!(failed.status.is_server_error(), "{}", failed.body);
    let seen = standing(&broker, &app, id_of(&started)).await;
    assert_eq!(seen.json(), json!({"state": "waiting"}), "{}", seen.body);
    broker.clock.advance(1);
    let seen = standing(&broker, &app, id_of(&started)).await;
    assert_refused(&seen, StatusCode::NOT_FOUND, "not_found");
}

/// It may be stored, so its code must not lead to a second try.
#[tokio::test]
async fn an_enrolment_whose_commit_is_unconfirmed_is_over() {
    let (broker, app) = with_screen().await;
    let device = SoftDevice::new();
    let started = device.wait_for_owner(&broker, &app).await;
    let code = device.code(&started);
    let signed = broker.signed_device(&code).await;
    crate::unconfirmed::confirm_no_commit(&broker).await;
    let answer = broker.post_json(FINISH, &signed).await;
    crate::unconfirmed::assert_unknown(&crate::unconfirmed::error(&answer));
    let typed = begin(&broker, &code).await;
    assert_eq!(typed.status, StatusCode::NOT_FOUND, "{}", typed.body);
}

/// Trying again cannot help: the key was enrolled before, or the app lost its role.
#[tokio::test]
async fn an_enrolment_that_is_refused_when_it_is_stored_is_over() {
    let (broker, app) = with_screen().await;
    let (device, _) = SoftDevice::enrol(&broker, &app).await;
    let known = device.wait_for_owner(&broker, &app).await;
    let refused = broker.confirm_device(&device.code(&known)).await;
    assert_eq!(refused.status, StatusCode::CONFLICT, "{}", refused.body);
    let seen = standing(&broker, &app, id_of(&known)).await;
    assert_refused(&seen, StatusCode::NOT_FOUND, "not_found");

    let device = SoftDevice::new();
    let started = device.wait_for_owner(&broker, &app).await;
    let code = device.code(&started);
    let signed = broker.signed_device(&code).await;
    let refused = finish_while(&broker, &signed, async |lock| {
        sqlx::query("UPDATE trusted_app_roles SET removed_at = 1")
            .execute(lock)
            .await
            .unwrap();
    })
    .await;
    assert_eq!(refused.status, StatusCode::CONFLICT, "{}", refused.body);
    let typed = begin(&broker, &code).await;
    assert_eq!(typed.status, StatusCode::NOT_FOUND, "{}", typed.body);
}
