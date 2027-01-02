//! What the removal of a device leaves of the rules that it saved: all of it, as for the rules of
//! agents. The one call that it approved itself ends with it.

use super::*;

/// Remove `phone`, by the owner on the page or by its app.
async fn remove(broker: &TestBroker, app: &TrustedAppKey, phone: &Phone, by: &str) {
    let removed = if by == "owner" {
        let path = format!("/devices/{}/remove", phone.id);
        broker.post_json(&path, &json!({})).await
    } else {
        let path = format!("/v1/approver/devices/{}/remove", phone.id);
        app.call(broker, "POST", &path, Some(&json!({}))).await
    };
    assert_eq!(removed.status, StatusCode::OK, "{by}: {}", removed.body);
}

#[tokio::test]
async fn a_rule_outlives_the_device_that_saved_it() {
    let _few = warden_broker::testkit::few_sessions();
    let broker = TestBroker::new().await;
    let app = TestLauncher::stored(&broker, APP, &signs_in(&[(PROJECT, REPOSITORY)])).await;
    let phone = Phone::enrol(&broker, &app.app).await;
    let launch = app.register(&Id::random()).await;
    let app = app.kept();
    let mut scenes = broker.into_scenes().await;
    for by in ["owner", "app"] {
        let broker = scenes.next().await;
        let app = app.on(&broker);
        let (request, own) = waiting(&broker, &launch, &a_commit(&launch).0).await;
        choose(&broker, (&app.app, &phone), (&request, "project")).await;
        let rule = the_rule(&broker).await;
        let (unused, _) = passed(&broker, &launch, &a_commit(&launch).0).await;

        remove(&broker, &app.app, &phone, by).await;
        let status = told(&broker, &launch, &own).await;
        assert_eq!(status["status"], "revoked", "{by}: {status}");
        let status = told(&broker, &launch, &unused).await;
        assert_eq!(status["status"], "approved", "{by}: {status}");
        assert_eq!(state_of(&broker, &rule).await, "enabled", "{by}");
        let (_, again) = passed(&broker, &launch, &a_commit(&launch).0).await;
        assert_eq!(again, rule, "{by}");

        // So the owner is shown it until it is stopped.
        let words = "desk-app can have any commit signed in any session of this project";
        let listed = async || broker.get("/devices").await.body.matches(words).count();
        assert_eq!(listed().await, 1, "{by}");
        stop(&broker, &rule, "delete").await;
        assert_eq!(listed().await, 0, "{by}");
        assert!(!passes(&broker, &launch, &a_commit(&launch).0).await);
    }
}

#[tokio::test]
async fn a_removed_device_saves_nothing() {
    let broker = TestBroker::new().await;
    let app = TestLauncher::stored(&broker, APP, &signs_in(&[(PROJECT, REPOSITORY)])).await;
    let phone = Phone::enrol(&broker, &app.app).await;
    let launch = app.register(&Id::random()).await;
    let (request, _) = waiting(&broker, &launch, &a_commit(&launch).0).await;
    let begun = begin_for(&broker, &app.app, &phone, (&request, "none", "project")).await;
    remove(&broker, &app.app, &phone, "owner").await;
    let answer = decide(&broker, &app.app, &phone, &begun).await;
    refused(&answer, StatusCode::FORBIDDEN, "unknown_device");
    assert_eq!(saved(&broker).await, (0, 0, 0));
}
