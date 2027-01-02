//! What happens while a call is being sent: a second use of the same approval, and changes to what
//! the approval rests on.

use warden_broker::policy::GithubPermissionPolicy;
use warden_broker::requests::remove_app;
use warden_broker::testkit::github_app::other_app_with_permissions;
use warden_broker::testkit::upstream::Gate;
use warden_broker_proto::AppRole;

use super::super::{in_line, overtaken};
use super::hidden::{comments, node};
use super::*;
use crate::common::still::StillClock;

fn another_github_app(broker: &TestBroker) {
    let other = other_app_with_permissions(GithubPermissionPolicy::legacy());
    broker.backend.set_github_app(Some(other));
}

/// Both read all that they need before the first one spends the approval.
#[tokio::test]
async fn one_of_two_uses_at_once_is_sent() {
    let (broker, upstream) = at_github(10).await;
    let (_, launch) = launcher(&broker, "desk-app", &["issues:write"]).await;
    let payload = issue("a new one");
    let operation = approved(&broker, &launch, &payload).await;
    for _ in 0..2 {
        mints(&broker, &upstream, &[("issues", "write")]);
        upstream.script_route(ISSUES, Scripted::with_body(201, "{}"));
    }
    let (first, second) = in_line(
        &broker,
        use_call(&broker, &launch, &operation, &payload),
        use_call(&broker, &launch, &operation, &payload),
    )
    .await;
    assert_eq!(first.status, StatusCode::OK, "{}", first.body);
    refused(&second, StatusCode::CONFLICT, "conflict");
    // One mint and one call.
    assert_eq!(upstream.received().len(), 2);
    assert_eq!(calls(&upstream).len(), 1);
}

/// Between the last look at the backend and the spending, and between that and the mint.
#[tokio::test]
async fn what_changes_right_before_the_approval_is_spent_counts() {
    let _few = warden_broker::testkit::few_sessions();
    let (broker, upstream) = at_github(10).await;
    let (_, launch) = launcher(&broker, "desk-app", &["issues:write"]).await;
    let mut scenes = broker.into_scenes().await;
    for what in ["the enrolment", "the GitHub App", "an outage"] {
        let broker = scenes.next().await;
        upstream.forget();
        let payload = issue("a new one");
        let operation = approved(&broker, &launch, &payload).await;
        let using = use_call(&broker, &launch, &operation, &payload);
        let answer = overtaken(&broker, using, async |conn| match what {
            "the enrolment" => {
                let withdraw = sqlx::query("DELETE FROM proxy_launcher_policy");
                withdraw.execute(conn).await.unwrap();
            }
            "the GitHub App" => another_github_app(&broker),
            _ => broker.backend.set_github_app_outage(Some("sealed")),
        })
        .await;
        if what == "the enrolment" {
            refused(&answer, StatusCode::FORBIDDEN, "not_enrolled");
        } else {
            refused(&answer, StatusCode::BAD_GATEWAY, "not_sent");
            assert!(!answer.body.contains("sealed"), "{}", answer.body);
            let status = told(&broker, &launch, &operation).await;
            assert_eq!(status["status"], json!({"never_sent": {"status": null}}));
        }
        // Not even a credential was asked for.
        assert_eq!(upstream.received().len(), 0, "{what}");
    }
}

/// While GitHub mints the credential. A call whose launch or approval ends then reads as one that
/// may have been sent, as one of an agent does.
#[tokio::test]
async fn what_ends_during_the_mint_stops_the_call() {
    let _few = warden_broker::testkit::few_sessions();
    let (broker, upstream) = at_github(10).await;
    let (launcher, _) = launcher(&broker, "desk-app", &["issues:write"]).await;
    for (what, code) in [
        ("closed", "uncertain"),
        ("withdrawn", "uncertain"),
        ("another GitHub App", "not_sent"),
        ("an outage", "not_sent"),
        ("without the role", "uncertain"),
    ] {
        // What ended the last call is not what ends this one.
        launcher.enrol(&may(&["issues:write"])).await;
        broker.backend.set_github_app_outage(None);
        broker.backend.set_github_app(Some(github_app_key().0));
        let launch = launcher.register(&Id::random()).await;
        upstream.forget();
        let payload = issue("a new one");
        let operation = approved(&broker, &launch, &payload).await;
        let gate = Gate::new();
        upstream.script_github_token(minted(&broker, &[("issues", "write")]).held_by(&gate));
        let change = async {
            let minting = upstream.wait_for_github_token_calls(1);
            within_hang("the mint", minting).await;
            match what {
                "closed" => {
                    let end = json!({"generation": launch.generation});
                    let closed = launch.post(&broker, "/v1/launch/close", &end).await;
                    assert_eq!(closed.status, StatusCode::NO_CONTENT, "{}", closed.body);
                }
                "without the role" => {
                    let (name, now) = ("desk-app".parse().unwrap(), broker.clock.now());
                    let role = Some(AppRole::Launcher);
                    let pool = &broker.state().pool;
                    remove_app(pool, &name, role, now).await.unwrap();
                }
                "withdrawn" => launcher.enrol(&may(&["issues:read"])).await,
                "another GitHub App" => another_github_app(&broker),
                _ => broker.backend.set_github_app_outage(Some("sealed")),
            }
            gate.open();
        };
        let using = use_call(&broker, &launch, &operation, &payload);
        let (answer, ()) = tokio::join!(using, change);
        assert_eq!(
            answer.status,
            StatusCode::BAD_GATEWAY,
            "{what}: {}",
            answer.body
        );
        assert_eq!(answer.json()["code"], code, "{what}");
        assert_eq!(calls(&upstream).len(), 0, "{what}");
        let phase_of = "SELECT phase FROM proxy_operations WHERE operation = $1";
        let phase: String = sqlx::query_scalar(phase_of)
            .bind(operation.as_str())
            .fetch_one(&broker.state().pool)
            .await
            .unwrap();
        let expected = if code == "not_sent" {
            "revoked"
        } else {
            "consumed"
        };
        assert_eq!(phase, expected, "{what}");
    }
}

/// While GitHub says which repository a node is in. Only what is looked at right before the call
/// itself can still stop it.
#[tokio::test]
async fn what_ends_right_before_the_call_stops_it() {
    let (broker, upstream) = at_github(10).await;
    let rights = ["issues:write", "pull_requests:read"];
    let (launcher, launch) = launcher(&broker, "desk-app", &rights).await;
    let launcher = launcher.kept();
    let mut scenes = broker.into_scenes().await;
    for (what, code) in [
        ("withdrawn", "uncertain"),
        ("another GitHub App", "not_sent"),
    ] {
        let broker = scenes.next().await;
        upstream.forget();
        let launcher = launcher.on(&broker);
        let payload = comments();
        let operation = approved(&broker, &launch, &payload).await;
        let needed = [("issues", "write"), ("pull_requests", "read")];
        mints(&broker, &upstream, &needed);
        let gate = Gate::new();
        upstream.script_route("/graphql", node("I_one", REPOSITORY).held_by(&gate));
        upstream.script_route("/graphql", Scripted::with_body(200, r#"{"data":{}}"#));
        let change = async {
            within_hang("the question", upstream.wait_for_request(is_call)).await;
            // So that only the last look before the call can stop it, not the one that is made
            // five times a second.
            let still = StillClock::new();
            if what == "withdrawn" {
                launcher.enrol(&may(&["issues:read"])).await;
            } else {
                another_github_app(&broker);
            }
            gate.open();
            still
        };
        let using = use_call(&broker, &launch, &operation, &payload);
        let (answer, still) = tokio::join!(using, change);
        drop(still);
        refused(&answer, StatusCode::BAD_GATEWAY, code);
        // The question alone.
        assert_eq!(calls(&upstream).len(), 1, "{what}");
    }
}

/// No answer of GitHub, however bad, is one to try again after.
#[tokio::test]
async fn an_answer_of_github_is_passed_on_and_a_redirect_is_not_followed() {
    let (broker, upstream) = at_github(10).await;
    let (_, launch) = launcher(&broker, "desk-app", &["issues:write"]).await;
    for (status, is_answered) in [(422, true), (500, true), (302, false)] {
        upstream.forget();
        let payload = issue("a new one");
        let operation = approved(&broker, &launch, &payload).await;
        mints(&broker, &upstream, &[("issues", "write")]);
        let moved = Scripted::with_body(status, "{}").header("location", "/elsewhere");
        upstream.script_route(ISSUES, moved);
        let answer = use_call(&broker, &launch, &operation, &payload).await;
        let expected = if is_answered {
            assert_eq!(answer.status, StatusCode::OK, "{}", answer.body);
            assert_eq!(answer.json()["status"], status);
            "completed"
        } else {
            refused(&answer, StatusCode::BAD_GATEWAY, "uncertain");
            "uncertain"
        };
        assert_eq!(told(&broker, &launch, &operation).await["status"], expected);
        assert_eq!(calls(&upstream).len(), 1);
    }
}
