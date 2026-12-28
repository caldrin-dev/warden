//! The owner's list of trusted apps, and removing an app or one of its roles.

use axum::body::Body;
use axum::http::{Request, StatusCode};
use serde_json::{Value, json};
use warden_broker::requests::{Clock as _, FAR_FUTURE};
use warden_broker::testkit::{TEST_ORIGIN, TEST_OWNER, TestBroker, TestResponse, TrustedAppKey};
use warden_broker_proto::{AppRole, Id, RequestStatus, Window};

use super::{
    AGENT, SELF, assert_expired, call, count, listed, refused, status, trust, unauthorized, utc,
};

/// The ID of the app that is not removed.
async fn app_id(broker: &TestBroker) -> String {
    let pool = &broker.state().pool;
    sqlx::query_scalar("SELECT id FROM trusted_apps WHERE removed_at IS NULL")
        .fetch_one(pool)
        .await
        .unwrap()
}

async fn remove(broker: &TestBroker, app: &str, role: Option<AppRole>) -> TestResponse {
    let path = match role {
        None => format!("/apps/{app}/remove"),
        Some(role) => format!("/apps/{app}/roles/{}/remove", role.as_str()),
    };
    broker.post_json(&path, &json!({})).await
}

#[track_caller]
fn assert_removed(answer: &TestResponse) {
    assert_eq!(answer.status, StatusCode::OK, "{}", answer.body);
    assert_eq!(answer.json(), json!({"message": "Removed."}));
}

#[track_caller]
fn assert_gone(answer: &TestResponse) {
    assert_eq!(answer.status, StatusCode::NOT_FOUND, "{}", answer.body);
}

/// A broker that trusts `desk-app` in both roles for a day, with the requests for the launcher and
/// for the approval screen.
async fn with_both_roles() -> (TestBroker, TrustedAppKey, Id, Id) {
    let broker = TestBroker::new().await;
    broker.add_agent(AGENT).await;
    let app = TrustedAppKey::new(&broker, "desk-app");
    let launcher = trust(&broker, &app, AppRole::Launcher, Window::D1).await;
    let screen = trust(&broker, &app, AppRole::ApprovalScreen, Window::D1).await;
    (broker, app, launcher, screen)
}

#[tokio::test]
async fn removing_an_app_stops_its_next_call_and_is_audited() {
    let (broker, app, launcher, screen) = with_both_roles().await;
    let seen = call(&broker, &app, "GET", SELF).await;
    assert_eq!(seen.status, StatusCode::OK, "{}", seen.body);
    let id = app_id(&broker).await;
    broker.clock.advance(60);

    assert_removed(&remove(&broker, &id, None).await);
    unauthorized(&call(&broker, &app, "GET", SELF).await, "removed");
    let entries = broker.audit_events("trusted_app_removed").await;
    let [entry] = <[Value; 1]>::try_from(entries).unwrap();
    assert_eq!(entry["app_id"], id);
    assert_eq!(entry["app"], "desk-app");
    assert_eq!(entry.get("role"), Some(&Value::Null), "{entry}");
    let revoked = format!("Revoked {}", utc(broker.clock.now()));
    for request in [&launcher, &screen] {
        assert_eq!(status(&broker, request).await, RequestStatus::Revoked);
        let shown = listed(&broker, request, "revoked").await.unwrap();
        assert!(shown.contains(&revoked), "{shown}");
    }

    assert_gone(&remove(&broker, &id, None).await);
    assert_gone(&remove(&broker, &id, Some(AppRole::Launcher)).await);
    assert_gone(&remove(&broker, Id::random().as_str(), None).await);
    assert_eq!(broker.audit_events("trusted_app_removed").await.len(), 1);
    // Neither passes its own end after that.
    broker.clock.advance(86_400);
    for request in [&launcher, &screen] {
        assert_eq!(status(&broker, request).await, RequestStatus::Revoked);
    }
}

#[tokio::test]
async fn removing_one_role_leaves_the_other() {
    let (broker, app, launcher, screen) = with_both_roles().await;
    let id = app_id(&broker).await;
    broker.clock.advance(60);
    assert_removed(&remove(&broker, &id, Some(AppRole::Launcher)).await);

    let ends = broker.clock.now() - 60 + 86_400;
    let seen = call(&broker, &app, "GET", SELF).await;
    assert_eq!(
        seen.json()["roles"],
        json!([{"role": "approval_screen", "ends_at": ends}])
    );
    assert_eq!(status(&broker, &launcher).await, RequestStatus::Revoked);
    let until = Some(ends);
    assert_eq!(
        status(&broker, &screen).await,
        RequestStatus::Allowed { until }
    );
    let entries = broker.audit_events("trusted_app_removed").await;
    let [entry] = <[Value; 1]>::try_from(entries).unwrap();
    assert_eq!(entry["role"], "launcher");
    assert_gone(&remove(&broker, &id, Some(AppRole::Launcher)).await);
    let unknown = format!("/apps/{id}/roles/approver/remove");
    let unknown = broker.post_json(&unknown, &json!({})).await;
    assert_eq!(unknown.status, StatusCode::BAD_REQUEST, "{}", unknown.body);

    // The app keeps its key and name, so the passkey can give the role again.
    let again = trust(&broker, &app, AppRole::Launcher, Window::D1).await;
    let until = Some(broker.clock.now() + 86_400);
    assert_eq!(
        status(&broker, &again).await,
        RequestStatus::Allowed { until }
    );
    assert_eq!(status(&broker, &launcher).await, RequestStatus::Revoked);
}

#[tokio::test]
async fn an_app_cannot_be_removed_from_another_origin_or_without_the_owner() {
    let (broker, app, launcher, _) = with_both_roles().await;
    let id = app_id(&broker).await;
    for path in [
        format!("/apps/{id}/remove"),
        format!("/apps/{id}/roles/launcher/remove"),
    ] {
        for (login, origin) in [
            (TEST_OWNER, "https://evil.test"),
            ("mallory@example.com", TEST_ORIGIN),
        ] {
            let post = Request::post(&path)
                .header("Tailscale-User-Login", login)
                .header("Origin", origin)
                .header("Content-Type", "application/json")
                .body(Body::from("{}"))
                .unwrap();
            let answer = broker.send(post).await;
            assert_eq!(answer.status, StatusCode::FORBIDDEN, "{login} {origin}");
        }
    }
    let ended = "SELECT (SELECT count(*) FROM trusted_apps WHERE removed_at IS NOT NULL) \
                 + (SELECT count(*) FROM trusted_app_roles WHERE removed_at IS NOT NULL)";
    assert_eq!(count(&broker, ended).await, 0);
    assert_eq!(
        broker.audit_events("trusted_app_removed").await,
        [] as [Value; 0]
    );
    let seen = call(&broker, &app, "GET", SELF).await;
    assert_eq!(seen.json()["roles"].as_array().unwrap().len(), 2);
    assert!(matches!(
        status(&broker, &launcher).await,
        RequestStatus::Allowed { .. }
    ));
}

/// The entry waits, as such a clock can date none, and nothing says after the repair that the role
/// still holds.
#[tokio::test]
async fn an_app_is_removed_while_the_clock_is_wrong() {
    for role in [None, Some(AppRole::Launcher)] {
        let (broker, app, launcher, screen) = with_both_roles().await;
        let id = app_id(&broker).await;
        let now = broker.clock.now();
        broker.clock.set(FAR_FUTURE);
        let page = broker.get("/apps").await;
        assert_eq!(page.status, StatusCode::OK, "{}", page.body);
        assert!(
            page.body.contains("The server's clock is wrong"),
            "{}",
            page.body
        );
        assert!(page.body.contains("/remove"), "{}", page.body);
        let removed = remove(&broker, &id, role).await;
        assert_eq!(removed.status, StatusCode::OK, "{}", removed.body);
        let said = &removed.json()["message"];
        assert_eq!(said, "Removed. Audit entries are waiting to be written.");
        // The owner is told that the entry has to wait.
        let bell = broker.capture.next().await;
        assert!(bell.title.contains("the audit log failed"), "{bell:?}");

        broker.clock.set(now);
        assert_eq!(status(&broker, &launcher).await, RequestStatus::Revoked);
        let shown = listed(&broker, &launcher, "revoked").await.unwrap();
        let unknown = "Revoked while the server's clock was wrong";
        assert!(shown.contains(unknown), "{shown}");
        let page = broker.get("/apps").await.body;
        let unknown = "Removed while the server's clock was wrong";
        assert!(page.contains(unknown), "{page}");
        assert!(!page.contains("9999-12-31"), "{page}");
        let seen = call(&broker, &app, "GET", SELF).await;
        if role.is_none() {
            unauthorized(&seen, "removed");
            assert_eq!(status(&broker, &screen).await, RequestStatus::Revoked);
        } else {
            assert_eq!(seen.json()["roles"].as_array().unwrap().len(), 1);
            let until = Some(now + 86_400);
            assert_eq!(
                status(&broker, &screen).await,
                RequestStatus::Allowed { until }
            );
        }
    }
}

#[tokio::test]
async fn a_role_that_expired_stays_expired_when_it_or_its_app_is_removed() {
    // At the end itself, and later.
    for late in [0, 60] {
        for role in [None, Some(AppRole::Launcher)] {
            let (broker, _, launcher, _) = with_both_roles().await;
            let id = app_id(&broker).await;
            let end = broker.clock.now() + 86_400;
            broker.clock.advance(86_400 + late);
            assert_removed(&remove(&broker, &id, role).await);
            assert_expired(&broker, &launcher, end).await;
            let page = broker.get("/apps").await.body;
            assert!(page.contains(&format!("Ended {}", utc(end))), "{page}");
        }
    }
}

/// An app whose entry could not be stored would be gone without a trace.
#[tokio::test]
async fn an_app_stays_when_its_entry_cannot_be_stored() {
    let (broker, app, launcher, _) = with_both_roles().await;
    let id = app_id(&broker).await;
    sqlx::raw_sql(
        "CREATE TRIGGER refuse BEFORE INSERT ON audit_entries FOR EACH ROW \
             WHEN (strpos(NEW.line, 'trusted_app_removed') > 0) EXECUTE FUNCTION test_refuse(); \
         CREATE TRIGGER refuse BEFORE INSERT ON unwritten_audit FOR EACH ROW \
             EXECUTE FUNCTION test_refuse()",
    )
    .execute(&broker.state().pool)
    .await
    .unwrap();
    for role in [None, Some(AppRole::Launcher)] {
        let failed = remove(&broker, &id, role).await;
        assert!(failed.status.is_server_error(), "{}", failed.body);
    }
    let seen = call(&broker, &app, "GET", SELF).await;
    assert_eq!(seen.json()["roles"].as_array().unwrap().len(), 2);
    assert!(matches!(
        status(&broker, &launcher).await,
        RequestStatus::Allowed { .. }
    ));
}

#[tokio::test]
async fn the_page_lists_each_app_with_its_whole_key_and_the_state_of_its_roles() {
    let broker = TestBroker::new().await;
    let key = broker.add_agent(AGENT).await;
    let access = broker.get("/grants").await.body;
    assert!(access.contains(r#"href="/apps""#), "{access}");
    let none = broker.get("/apps").await;
    assert_eq!(none.status, StatusCode::OK, "{}", none.body);
    assert!(none.body.contains("No trusted apps."), "{}", none.body);

    let app = TrustedAppKey::new(&broker, "desk-app");
    let start = broker.clock.now();
    trust(&broker, &app, AppRole::Launcher, Window::H1).await;
    // Only the last approval of a role counts.
    trust(&broker, &app, AppRole::Launcher, Window::D1).await;
    trust(&broker, &app, AppRole::ApprovalScreen, Window::H1).await;
    let id = app_id(&broker).await;
    broker.clock.advance(7200);
    let page = broker.get("/apps").await.body;
    for part in [
        "desk-app",
        &app.fingerprint(),
        &format!("Ends {}", utc(start + 86_400)),
        &format!("Ended {}", utc(start + 3600)),
        &format!("/apps/{id}/remove"),
        &format!("/apps/{id}/roles/launcher/remove"),
    ] {
        assert!(page.contains(part), "{part}: {page}");
    }
    assert!(!page.contains("roles/approval_screen/remove"), "{page}");

    let removed_at = utc(broker.clock.now());
    assert_removed(&remove(&broker, &id, Some(AppRole::Launcher)).await);
    let page = broker.get("/apps").await.body;
    assert!(page.contains(&format!("Removed {removed_at}")), "{page}");
    assert!(!page.contains("/roles/"), "{page}");

    assert_removed(&remove(&broker, &id, None).await);
    let page = broker.get("/apps").await.body;
    assert!(page.contains(&app.fingerprint()), "{page}");
    assert!(!page.contains("/remove"), "{page}");
    let again = app.ask(AppRole::Launcher, Window::D1);
    refused(&broker, &key, &again, "never trusted again").await;
    // The name is free for a new key, and both are listed.
    let next = TrustedAppKey::new(&broker, "desk-app");
    trust(&broker, &next, AppRole::Launcher, Window::D1).await;
    let page = broker.get("/apps").await.body;
    let [new, old] = [&next, &app].map(|app| page.find(&app.fingerprint()).unwrap());
    assert!(new < old, "{page}");
}

/// A list that leaves an app out would say that it is not trusted.
#[tokio::test]
async fn a_list_that_cannot_be_read_is_an_error() {
    let (broker, _, _, _) = with_both_roles().await;
    sqlx::query("UPDATE trusted_apps SET name = 'Not A Name'")
        .execute(&broker.state().pool)
        .await
        .unwrap();
    let page = broker.get("/apps").await;
    assert_eq!(page.status, StatusCode::INTERNAL_SERVER_ERROR);
    assert!(!page.body.contains("No trusted apps"), "{}", page.body);
}
