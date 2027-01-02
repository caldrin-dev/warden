//! What the owner read on the device is what is saved, or nothing is.

use tokio::sync::Notify;
use warden_broker::testkit::wait::within_hang;

use super::super::overtaken;
use super::super::rules::but;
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

/// The prefixes of `rule`, which has one version.
async fn prefixes(broker: &TestBroker, rule: &str) -> Value {
    let of = "SELECT scope FROM automatic_rule_versions WHERE rule_id = $1";
    let scope: String = sqlx::query_scalar(of)
        .bind(rule)
        .fetch_one(&broker.state().pool)
        .await
        .unwrap();
    let scope: Value = serde_json::from_str(&scope).unwrap();
    scope["target"]["call"]["permission"]["prefixes"].clone()
}

/// Each scope is chosen for a call of a session of its own, so no rule is for the call of another.
#[tokio::test]
async fn the_rule_is_the_one_that_was_displayed() {
    let _few = warden_broker::testkit::few_sessions();
    let two = ["topic/", "fix/"];
    let (broker, _github) = at_github(10).await;
    let app = TestLauncher::stored(&broker, APP, &may_push(&two)).await;
    let phone = Phone::enrol(&broker, &app.app).await;
    let mut launches = Vec::new();
    for scope in ["once", "session", "repository"] {
        launches.push((scope, app.register(&Id::random()).await));
    }
    let app = app.kept();
    let mut scenes = broker.into_scenes().await;
    for (what, before, after) in [
        ("a prefix more", &two[..1], &two[..]),
        ("a prefix less", &two[..], &two[..1]),
    ] {
        let broker = scenes.next().await;
        let app = app.on(&broker);
        app.enrol(&may_push(before)).await;
        let mut shown = Vec::new();
        for (scope, launch) in &launches {
            let (request, _) = waiting(&broker, launch, &pushing(launch, &pack())).await;
            let begun = begin_for(&broker, &app.app, &phone, (&request, "none", scope)).await;
            shown.push((*scope, request, begun));
        }
        app.enrol(&may_push(after)).await;

        for (scope, request, begun) in &shown {
            let answer = decide(&broker, &app.app, &phone, begun).await;
            assert_refused_with(&phone, begun, &answer, "reads differently now");
            still_waits(&broker, request, what).await;
            let asked = json!({"device": phone.id, "request": request, "window": "none",
                               "scope": scope, "display": begun.value("display")});
            let answer = challenge(&broker, &app.app, &asked).await;
            refused(&answer, StatusCode::CONFLICT, "display_changed");
        }
        // Shown again, each can be approved.
        for (scope, request, _) in &shown {
            let outcome = choose(&broker, (&app.app, &phone), (request, scope)).await;
            if *scope != "once" {
                let mut now = after.to_vec();
                now.sort_unstable();
                let rule = line(&outcome, "rule");
                assert_eq!(prefixes(&broker, rule).await, json!(now), "{what}");
            }
        }
    }
}

#[tokio::test]
async fn nothing_is_saved_for_a_call_that_goes_elsewhere_or_is_not_enrolled_any_more() {
    let _few = warden_broker::testkit::few_sessions();
    let (upstream, other) = (HttpsUpstream::start().await, HttpsUpstream::start().await);
    let entries = may_call(&[("GET", "/v1/status")]);
    let broker = TestBroker::new().await;
    serves(&broker, &upstream);
    let app = TestLauncher::stored(&broker, APP, &entries).await;
    let phone = Phone::enrol(&broker, &app.app).await;
    let launch = app.register(&Id::random()).await;
    let app = app.kept();
    let mut scenes = broker.into_scenes().await;
    for (what, why) in [
        ("destination", "the service that this call goes to"),
        ("withdrawn", "what this project may ask for changed"),
        ("given again", "what this project may ask for changed"),
    ] {
        let broker = scenes.next().await;
        let app = app.on(&broker);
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
async fn what_changes_right_before_the_rule_is_stored_is_found() {
    let _few = warden_broker::testkit::few_sessions();
    let (broker, _github) = at_github(10).await;
    let (app, launch) = pusher(&broker, APP).await;
    let phone = Phone::enrol(&broker, &app.app).await;
    let app = app.kept();
    let mut scenes = broker.into_scenes().await;
    for (what, change, why) in [
        (
            "withdrawn",
            "DELETE FROM proxy_launcher_policy",
            "what this project may ask for changed",
        ),
        (
            "no launcher",
            "UPDATE trusted_app_roles SET removed_at = 1 WHERE role = 'launcher'",
            "nothing was approved",
        ),
        (
            "no approval screen",
            "UPDATE trusted_app_roles SET removed_at = 1 WHERE role = 'approval_screen'",
            "approval screen",
        ),
        (
            "device removed",
            "UPDATE approver_devices SET removed_at = 1",
            "approver device was removed",
        ),
    ] {
        let broker = scenes.next().await;
        let app = app.on(&broker);
        let (request, _) = waiting(&broker, &launch, &pushing(&launch, &pack())).await;
        let begun = begin_for(&broker, &app.app, &phone, (&request, "none", "session")).await;
        let deciding = decide(&broker, &app.app, &phone, &begun);
        let answer = overtaken(&broker, deciding, async |conn| {
            sqlx::query(change).execute(conn).await.unwrap();
        })
        .await;
        assert_refused_with(&phone, &begun, &answer, why);
        still_waits(&broker, &request, what).await;
    }
}

/// The operator allows one more prefix while the approval waits to be stored. The owner did not see
/// it, so the rule is not for it.
#[tokio::test]
async fn what_is_allowed_right_before_the_rule_is_stored_is_not_in_it() {
    let (broker, _github) = at_github(10).await;
    let (app, launch) = pusher(&broker, APP).await;
    let phone = Phone::enrol(&broker, &app.app).await;
    let (request, _) = waiting(&broker, &launch, &pushing(&launch, &pack())).await;
    let begun = begin_for(&broker, &app.app, &phone, (&request, "none", "session")).await;
    let deciding = decide(&broker, &app.app, &phone, &begun);
    let answer = overtaken(&broker, deciding, async |conn| {
        let more = "INSERT INTO proxy_launcher_policy
                        (launcher_app, project, repository, repository_id, permission)
                    SELECT launcher_app, project, repository, repository_id,
                           replace(permission, 'topic/', 'fix/')
                    FROM proxy_launcher_policy WHERE permission LIKE '%topic/%'";
        let more = sqlx::query(more).execute(conn).await.unwrap();
        assert_eq!(more.rows_affected(), 1);
    })
    .await;
    let (outcome, _) = receipt(&phone, &begun, &answer);
    assert_eq!(line(&outcome, "outcome"), "approved", "{outcome}");
    assert_eq!(
        prefixes(&broker, the_rule(&broker).await.as_str()).await,
        json!(["topic/"])
    );
    let fix = but(&pushing(&launch, &pack()), &json!({"branch": "fix/a"}));
    assert!(!passes(&broker, &launch, &fix).await);
}

/// The device was given a challenge for each of two scopes of one call, and both are signed.
#[tokio::test]
async fn two_decisions_about_one_call_save_one_rule() {
    let broker = TestBroker::new().await;
    let app = TestLauncher::stored(&broker, APP, &signs_in(&[(PROJECT, REPOSITORY)])).await;
    let phone = Phone::enrol(&broker, &app.app).await;
    let launch = app.register(&Id::random()).await;
    let (request, _) = waiting(&broker, &launch, &a_commit(&launch).0).await;
    let session = begin_for(&broker, &app.app, &phone, (&request, "none", "session")).await;
    let project = begin_for(&broker, &app.app, &phone, (&request, "none", "project")).await;

    // The second one is through all its checks, of which the look at the signing key is the last,
    // before the first one is stored.
    let (first_waits, looks) = (Notify::new(), || broker.backend.commit_signing_reads());
    let before = looks();
    let first = decide(&broker, &app.app, &phone, &session);
    let first = overtaken(&broker, first, async |_| {
        let each = looks() - before;
        assert!(each > 0);
        first_waits.notify_one();
        within_hang("the checks of the second decision", async {
            while looks() < before + 2 * each {
                tokio::task::yield_now().await;
            }
        })
        .await;
    });
    let second = async {
        first_waits.notified().await;
        decide(&broker, &app.app, &phone, &project).await
    };
    let (first, second) = tokio::join!(first, second);

    assert_refused_with(&phone, &project, &second, "already decided");
    assert_eq!(saved(&broker).await, (1, 1, 1));
    let rule = the_rule(&broker).await;
    let (outcome, _) = receipt(&phone, &session, &first);
    assert_eq!(line(&outcome, "outcome"), "approved", "{outcome}");
    assert_eq!(line(&outcome, "rule"), rule.as_str(), "{outcome}");
    let reach: String = sqlx::query_scalar(
        "SELECT scope::jsonb #>> '{target,call,reach,scope}' FROM automatic_rule_versions",
    )
    .fetch_one(&broker.state().pool)
    .await
    .unwrap();
    assert_eq!(reach, "session");
    assert_eq!(notices(&broker).await, 1);
}
