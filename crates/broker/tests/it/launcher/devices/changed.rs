//! What the owner read on the device is what is saved, or nothing is.

use super::super::overtaken;
use super::*;

/// That nothing was approved or saved, and that the call of `request` still waits.
async fn still_waits(broker: &TestBroker, request: &Id, what: &str) {
    assert_eq!(saved(broker).await, (0, 0, 0), "{what}");
    let status: String = sqlx::query_scalar("SELECT status FROM requests WHERE id = $1")
        .bind(request.as_str())
        .fetch_one(&broker.state().pool)
        .await
        .unwrap();
    assert_eq!(status, "pending", "{what}");
    assert_eq!(notices(broker).await, 0, "{what}");
    assert_eq!(
        broker.audit_events("automatic_rule_enabled").await,
        Vec::<Value>::new()
    );
}

/// The prefixes of the only rule.
async fn prefixes(broker: &TestBroker) -> Value {
    let scope: String = sqlx::query_scalar("SELECT scope FROM automatic_rule_versions")
        .fetch_one(&broker.state().pool)
        .await
        .unwrap();
    let scope: Value = serde_json::from_str(&scope).unwrap();
    scope["target"]["call"]["permission"]["prefixes"].clone()
}

#[tokio::test]
async fn the_rule_is_the_one_that_was_displayed() {
    let two = ["topic/", "fix/"];
    for (what, before, after) in [
        ("a prefix more", &two[..1], &two[..]),
        ("a prefix less", &two[..], &two[..1]),
    ] {
        for scope in ["once", "session", "repository"] {
            let (broker, _github) = at_github(10).await;
            let app = TestLauncher::new(&broker, APP, &may_push(before)).await;
            let phone = Phone::enrol(&broker, &app.app).await;
            let launch = app.register(&Id::random()).await;
            let (request, _) = waiting(&broker, &launch, &pushing(&launch, &pack())).await;
            let display = hex::encode(hash_of(&broker, &app.app, &request).await);
            let begun = begin_for(&broker, &app.app, &phone, (&request, "none", scope)).await;
            app.enrol(&may_push(after)).await;

            let answer = decide(&broker, &app.app, &phone, &begun).await;
            assert_refused_with(&phone, &begun, &answer, "reads differently now");
            still_waits(&broker, &request, what).await;
            let asked = json!({"device": phone.id, "request": request, "window": "none",
                               "scope": scope, "display": display});
            let answer = challenge(&broker, &app.app, &asked).await;
            refused(&answer, StatusCode::CONFLICT, "display_changed");
            // Shown again, it can be approved.
            choose(&broker, (&app.app, &phone), (&request, scope)).await;
            if scope != "once" {
                let mut now = after.to_vec();
                now.sort_unstable();
                assert_eq!(prefixes(&broker).await, json!(now), "{what}");
            }
        }
    }
}

#[tokio::test]
async fn nothing_is_saved_for_a_call_that_goes_elsewhere_or_is_not_enrolled_any_more() {
    let (upstream, other) = (HttpsUpstream::start().await, HttpsUpstream::start().await);
    let entries = may_call(&[("GET", "/v1/status")]);
    for (what, why) in [
        ("destination", "the service that this call goes to"),
        ("withdrawn", "what this project may ask for changed"),
        ("given again", "what this project may ask for changed"),
    ] {
        let broker = TestBroker::new().await;
        serves(&broker, &upstream);
        let app = TestLauncher::new(&broker, APP, &entries).await;
        let phone = Phone::enrol(&broker, &app.app).await;
        let launch = app.register(&Id::random()).await;
        let (request, _) = waiting(&broker, &launch, &reading(&launch).0).await;
        let begun = begin_for(&broker, &app.app, &phone, (&request, "none", "project")).await;
        if what == "destination" {
            serves(&broker, &other);
        } else {
            app.enrol(&may_call(&[("GET", "/v1/other")])).await;
            if what == "given again" {
                app.enrol(&entries).await;
            }
        }
        let answer = decide(&broker, &app.app, &phone, &begun).await;
        assert_refused_with(&phone, &begun, &answer, why);
        still_waits(&broker, &request, what).await;
        let answer = show(&broker, &app.app, &request).await;
        refused(&answer, StatusCode::CONFLICT, "not_approvable");
    }
}

/// After all checks, while the approval waits to be stored.
#[tokio::test]
async fn what_changes_right_before_the_rule_is_stored_is_found_or_not_in_it() {
    for (what, change, why) in [
        (
            "withdrawn",
            "DELETE FROM proxy_launcher_policy",
            Some("what this project may ask for changed"),
        ),
        (
            "no launcher",
            "UPDATE trusted_app_roles SET removed_at = 1 WHERE role = 'launcher'",
            Some("nothing was approved"),
        ),
        (
            "no approval screen",
            "UPDATE trusted_app_roles SET removed_at = 1 WHERE role = 'approval_screen'",
            Some("approval screen"),
        ),
        (
            "device removed",
            "UPDATE approver_devices SET removed_at = 1",
            Some("approver device was removed"),
        ),
    ] {
        let (broker, _github) = at_github(10).await;
        let (app, launch) = pusher(&broker, APP).await;
        let phone = Phone::enrol(&broker, &app.app).await;
        let (request, _) = waiting(&broker, &launch, &pushing(&launch, &pack())).await;
        let begun = begin_for(&broker, &app.app, &phone, (&request, "none", "session")).await;
        let deciding = decide(&broker, &app.app, &phone, &begun);
        let answer = overtaken(&broker, deciding, async |conn| {
            sqlx::query(change).execute(conn).await.unwrap();
        })
        .await;
        let why = why.unwrap();
        assert_refused_with(&phone, &begun, &answer, why);
        still_waits(&broker, &request, what).await;
    }
}
