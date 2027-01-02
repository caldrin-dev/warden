//! An approval is worth nothing to anybody else, nor once what it rests on is over. A refusal sends
//! nothing, and leaves an approval that can still be used as it is.

use warden_broker::policy::GithubPermissionPolicy;
use warden_broker::requests::remove_app;
use warden_broker::testkit::github_app::{app_with_permissions, other_app_with_permissions};
use warden_broker_proto::AppRole;
use warden_broker_proto::github_permissions::PermissionSet;

use super::super::launches::LEASE;
use super::*;

/// Use the approval of `operation`, which creates an issue, to the end.
async fn sends(
    what: &str,
    broker: &TestBroker,
    upstream: &HttpsUpstream,
    launch: &TestLaunch,
    operation: &Id,
) {
    mints(broker, upstream, &[("issues", "write")]);
    upstream.script_route(ISSUES, Scripted::with_body(201, "{}"));
    let answer = use_call(broker, launch, operation, &issue("a new one")).await;
    assert_eq!(answer.status, StatusCode::OK, "{what}: {}", answer.body);
    assert_eq!(calls(upstream).len(), 1, "{what}");
}

#[tokio::test]
async fn a_changed_enrolment_sends_nothing() {
    let _few = warden_broker::testkit::few_sessions();
    let (broker, upstream) = at_github(10).await;
    let (launcher, launch) = launcher(&broker, "desk-app", &["issues:write"]).await;
    let launcher = launcher.kept();
    let mut scenes = broker.into_scenes().await;
    for what in ["another repository", "given again", "another permission"] {
        let broker = scenes.next().await;
        upstream.forget();
        let launcher = launcher.on(&broker);
        let operation = approved(&broker, &launch, &issue("a new one")).await;
        let mut other = may(&["issues:write"]);
        other[0]["repository"] = json!("example/other");
        match what {
            "another repository" => launcher.enrol(&other).await,
            "given again" => {
                launcher.enrol(&other).await;
                launcher.enrol(&may(&["issues:write"])).await;
            }
            _ => launcher.enrol(&may(&["issues:read"])).await,
        }
        let answer = use_call(&broker, &launch, &operation, &issue("a new one")).await;
        refused(&answer, StatusCode::FORBIDDEN, "not_enrolled");
        kept(what, &broker, &upstream, &launch, &operation).await;
    }
}

/// The approval names the GitHub App that makes the call. While the backend does not say which that
/// is, or too much is read for the app, nothing is known, and the app can try again.
#[tokio::test]
async fn a_changed_github_app_sends_nothing() {
    let _few = warden_broker::testkit::few_sessions();
    let (broker, upstream) = at_github(10).await;
    let (launcher, launch) = launcher(&broker, "desk-app", &["issues:write"]).await;
    for what in [
        "another",
        "none",
        "one that permits less",
        "an outage",
        "busy",
    ] {
        // What is read for the app in a minute is counted, and the last one takes all of it.
        broker.clock.advance(60);
        upstream.forget();
        let operation = approved(&broker, &launch, &issue("a new one")).await;
        let backend = &broker.backend;
        let mut places = Vec::new();
        let (status, code) = match what {
            "another" => {
                let legacy = GithubPermissionPolicy::legacy();
                backend.set_github_app(Some(other_app_with_permissions(legacy)));
                (StatusCode::CONFLICT, "changed")
            }
            "none" => {
                backend.set_github_app(None);
                (StatusCode::CONFLICT, "changed")
            }
            "one that permits less" => {
                backend.set_github_app(Some(app_with_permissions(GithubPermissionPolicy {
                    default: PermissionSet::metadata_only(),
                    allowed_extras: Some(PermissionSet::metadata_only()),
                })));
                (StatusCode::CONFLICT, "changed")
            }
            "an outage" => {
                backend.set_github_app_outage(Some("the vault is sealed"));
                (StatusCode::SERVICE_UNAVAILABLE, "unavailable")
            }
            _ => {
                let (app, now) = (launcher.id().await, broker.clock.now());
                let lookups = &broker.api_load().lookups;
                while let Ok(place) = lookups.begin(&app, now) {
                    places.push(place);
                }
                (StatusCode::TOO_MANY_REQUESTS, "busy")
            }
        };
        let answer = use_call(&broker, &launch, &operation, &issue("a new one")).await;
        refused(&answer, status, code);
        assert!(!answer.body.contains("sealed"), "{}", answer.body);
        kept(what, &broker, &upstream, &launch, &operation).await;

        places.clear();
        backend.set_github_app_outage(None);
        backend.set_github_app(Some(github_app_key().0));
        sends(what, &broker, &upstream, &launch, &operation).await;
    }
}

#[tokio::test]
async fn a_launch_that_is_over_sends_nothing() {
    let _few = warden_broker::testkit::few_sessions();
    let (broker, upstream) = at_github(10).await;
    let (_, launch) = launcher(&broker, "desk-app", &["issues:write"]).await;
    let mut scenes = broker.into_scenes().await;
    for what in ["closed", "lapsed", "without the role", "removed"] {
        let broker = scenes.next().await;
        upstream.forget();
        // So that the approval outlives the lease.
        broker.clock.advance(LEASE - 1);
        let operation = approved(&broker, &launch, &issue("a new one")).await;
        let (name, pool) = ("desk-app".parse().unwrap(), &broker.state().pool);
        let now = broker.clock.now();
        match what {
            "closed" => {
                let end = json!({"generation": launch.generation});
                let closed = launch.post(&broker, "/v1/launch/close", &end).await;
                assert_eq!(closed.status, StatusCode::NO_CONTENT, "{}", closed.body);
            }
            "lapsed" => broker.clock.advance(1),
            "without the role" => {
                let role = Some(AppRole::Launcher);
                remove_app(pool, &name, role, now).await.unwrap();
            }
            _ => {
                remove_app(pool, &name, None, now).await.unwrap();
            }
        }
        let answer = use_call(&broker, &launch, &operation, &issue("a new one")).await;
        refused(&answer, StatusCode::GONE, "launch_over");
        assert_eq!(upstream.received().len(), 0, "{what}");
        let used: i64 =
            sqlx::query_scalar("SELECT count(*) FROM proxy_operations WHERE used_at IS NOT NULL")
                .fetch_one(pool)
                .await
                .unwrap();
        assert_eq!(used, 0, "{what}");
    }
}

#[tokio::test]
async fn an_approval_that_was_taken_back_sends_nothing() {
    let (broker, upstream) = at_github(10).await;
    let (_, launch) = launcher(&broker, "desk-app", &["issues:write"]).await;
    let mut scenes = broker.into_scenes().await;
    for by in ["the app", "the owner"] {
        let broker = scenes.next().await;
        upstream.forget();
        let operation = approved(&broker, &launch, &issue("a new one")).await;
        if by == "the app" {
            let named = json!({"generation": launch.generation, "operation": operation});
            let answer = launch.post(&broker, "/v1/launch/cancel", &named).await;
            assert_eq!(answer.json()["status"], "cancelled");
        } else {
            let status = told(&broker, &launch, &operation).await;
            let request = status["request"].as_str().unwrap();
            let path = format!("/requests/{request}/revoke");
            let answer = broker.post_json(&path, &json!({})).await;
            assert!(answer.status.is_success(), "{}", answer.body);
        }
        let answer = use_call(&broker, &launch, &operation, &issue("a new one")).await;
        refused(&answer, StatusCode::CONFLICT, "ended");
        assert_eq!(upstream.received().len(), 0, "{by}");
    }
}

/// Nobody learns from the answer whether the call is there.
#[tokio::test]
async fn only_the_launch_that_asked_uses_its_approval() {
    let (broker, upstream) = at_github(10).await;
    let (mine, launch) = launcher(&broker, "desk-app", &["issues:write"]).await;
    let (_, strange) = launcher(&broker, "other-app", &["issues:write"]).await;
    let sibling = mine.register(&Id::random()).await;
    let payload = issue("a new one");
    let operation = approved(&broker, &launch, &payload).await;
    let unknown = use_call(&broker, &launch, &Id::random(), &payload).await;
    refused(&unknown, StatusCode::NOT_FOUND, "not_found");
    for (who, other) in [("a sibling", &sibling), ("a stranger", &strange)] {
        for payload in [&payload, &json!("no call")] {
            let answer = use_call(&broker, other, &operation, payload).await;
            refused(&answer, StatusCode::NOT_FOUND, "not_found");
            assert_eq!(answer.body, unknown.body, "{who}");
        }
    }
    let bytes = payload.to_string().into_bytes();
    let answer = hand_over(&broker, &launch, "no-id", bytes.clone()).await;
    refused(&answer, StatusCode::NOT_FOUND, "not_found");
    // The app signs no use of its own, and an agent has none here.
    let path = format!("/v1/launch/use/{operation}");
    for name in ["desk-app", "build-agent"] {
        let signed = broker.api_signed(&mine.app.key, name, "POST", &path, &bytes);
        let signed = signed.await;
        assert_eq!(signed.status, StatusCode::UNAUTHORIZED, "{}", signed.body);
    }
    kept("others", &broker, &upstream, &launch, &operation).await;
    sends("its own", &broker, &upstream, &launch, &operation).await;
}

/// The most bytes that are handed over, as of those that are described.
#[tokio::test]
async fn a_payload_has_a_limit() {
    let (broker, upstream) = at_github(10).await;
    let (_, launch) = launcher(&broker, "desk-app", &["issues:write"]).await;
    let mut bytes = issue("a new one").to_string().into_bytes();
    let asked = launch.asking(&broker, &issue("a new one")).await;
    for (length, is_sent) in [(2 * 1024 * 1024 + 1, false), (2 * 1024 * 1024, true)] {
        // Blanks change nothing of the call.
        bytes.resize(length, b' ');
        let mut asked = asked.clone();
        asked.nonce = Id::random();
        asked.digest = Digest::of(&bytes);
        let operation = approved_as(&broker, &launch, &asked).await;
        mints(&broker, &upstream, &[("issues", "write")]);
        upstream.script_route(ISSUES, Scripted::with_body(201, "{}"));
        let answer = hand_over(&broker, &launch, operation.as_str(), bytes.clone()).await;
        if is_sent {
            assert_eq!(answer.status, StatusCode::OK, "{}", answer.body);
        } else {
            refused(&answer, StatusCode::BAD_REQUEST, "invalid");
            kept("too long", &broker, &upstream, &launch, &operation).await;
        }
    }
    assert_eq!(calls(&upstream).len(), 1);
}
