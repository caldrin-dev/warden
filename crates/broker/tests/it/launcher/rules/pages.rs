//! What the owner reads before a rule is saved with the approval of a call.

use warden_broker_proto::operation::Digest;

use super::*;

const NOT_SHOWN: &str = "Always approve is not possible: part of this is not shown to you.";

/// `asked` with only the size and the hash of what it has in `field`.
fn hiding(asked: &CreateCall, field: &str) -> CreateCall {
    let hidden = json!({"bytes": 9, "sha256": Digest::of(b"nine byte")});
    but(asked, &json!({ field: hidden }))
}

/// Have `asked` wait. Returns the token of the link to its page.
async fn waiting(broker: &TestBroker, launch: &TestLaunch, asked: &CreateCall) -> String {
    let decided = ask(broker, launch, asked).await;
    assert!(matches!(decided, Decided::Waiting { .. }), "{decided:?}");
    CapturingNotifier::token(broker.capture.rung().last().unwrap())
}

async fn rules(broker: &TestBroker) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM automatic_rules")
        .fetch_one(&broker.state().pool)
        .await
        .unwrap()
}

/// The answer to an owner who wants to sign a rule that reaches as far as `reach`, without its
/// review.
async fn forced(broker: &TestBroker, link: &str, reach: &str) -> (StatusCode, String) {
    let input = saving(APP, link, reach, None);
    let begin = json!({"input": input, "digest": "0".repeat(64)});
    let answer = broker.post_json("/automatic/begin", &begin).await;
    let why = answer.json()["error"].as_str().unwrap().to_owned();
    (answer.status, why)
}

/// That neither the review of the call behind `link` nor its form saves a rule, and why.
async fn saves_no_rule(broker: &TestBroker, link: &str) {
    for reach in ["session", "repository", "project", "all_sessions"] {
        let review = broker
            .get(&format!("/approve/{link}/automatic?reach={reach}"))
            .await;
        let page = &review.body;
        assert_eq!(review.status, StatusCode::BAD_REQUEST, "{page}");
        assert_eq!(page.matches(NOT_SHOWN).count(), 1, "{page}");
        assert!(page.contains("<!DOCTYPE html>"), "{page}");
        for offer in ["enable-rule", "data-digest", "reach="] {
            assert!(!page.contains(offer), "{offer}: {page}");
        }
        let back = format!("href=\"/approve/{link}\"");
        assert!(page.contains(&back), "{page}");
        let refused = (StatusCode::BAD_REQUEST, NOT_SHOWN.to_owned());
        assert_eq!(forced(broker, link, reach).await, refused, "{reach}");
    }
    assert_eq!(rules(broker).await, 0);
}

#[tokio::test]
async fn a_github_call_with_a_hidden_body_saves_no_rule() {
    let (broker, _upstream) = at_github(10).await;
    let (_app, launch) = launcher(&broker, APP, &["issues:write"]).await;
    let asked = launch.asking(&broker, &issue("First")).await;
    let link = waiting(&broker, &launch, &hiding(&asked, "body")).await;
    saves_no_rule(&broker, &link).await;
}

#[tokio::test]
async fn a_service_call_with_a_hidden_body_saves_no_rule() {
    let upstream = HttpsUpstream::start().await;
    let broker = TestBroker::new().await;
    serves(&broker, &upstream);
    let app = TestLauncher::new(&broker, APP, &may_call(&[("POST", "/v1/status")])).await;
    let launch = app.register(&Id::random()).await;
    let asked = but(&reading(&launch).0, &json!({"method": "POST"}));
    let link = waiting(&broker, &launch, &hiding(&asked, "body")).await;
    saves_no_rule(&broker, &link).await;
}

#[tokio::test]
async fn a_command_with_a_hidden_input_saves_no_rule() {
    let broker = TestBroker::new().await;
    let (_app, launch) = command_asker(&broker).await;
    let asked = hiding(&a_command(&launch).0, "stdin");
    let link = waiting(&broker, &launch, &asked).await;
    saves_no_rule(&broker, &link).await;
}

#[tokio::test]
async fn a_commit_that_is_not_shown_saves_no_rule() {
    let broker = TestBroker::new().await;
    let app = TestLauncher::new(&broker, APP, &signs_in(&[(PROJECT, REPOSITORY)])).await;
    let launch = app.register(&Id::random()).await;
    let asked = hiding(&a_commit(&launch).0, "object");
    let link = waiting(&broker, &launch, &asked).await;
    saves_no_rule(&broker, &link).await;
}
