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

/// The addresses of the reviews that `page` leads to, without the address of its own.
fn leads_to(page: &str) -> Vec<&str> {
    let links = page.split("href=\"?").skip(1);
    links.map(|link| link.split_once('"').unwrap().0).collect()
}

fn digest_in(page: &str) -> &str {
    let (_, digest) = page.split_once("data-digest=\"").unwrap();
    digest.split_once('"').unwrap().0
}

/// What the button on `page` sends.
fn input_in(page: &str) -> Value {
    let (_, input) = page.split_once("data-input=\"").unwrap();
    let (input, _) = input.split_once('"').unwrap();
    serde_json::from_str(&input.replace("&quot;", "\"")).unwrap()
}

/// The narrowest reach leads to the others. What the owner signs on the page of one saves that one,
/// approves the call, and approves the next by the rule.
#[tokio::test]
async fn each_reach_on_offer_is_signed_on_its_own() {
    let mut saved = Vec::new();
    for reach in ["session", "repository", "project", "all_sessions"] {
        let broker = TestBroker::new().await;
        let app = TestLauncher::new(&broker, APP, &signs_in(&[(PROJECT, REPOSITORY)])).await;
        let launch = app.register(&Id::random()).await;
        let link = waiting(&broker, &launch, &a_commit(&launch).0).await;
        let first = format!("/approve/{link}/automatic?reach=session");
        let narrow = broker.get(&first).await.body;
        let others = ["repository", "project", "all_sessions"].map(|wide| format!("reach={wide}"));
        assert_eq!(leads_to(&narrow), others);

        let path = format!("/approve/{link}/automatic?reach={reach}");
        let review = broker.get(&path).await.body;
        // The digest of one reach is good for no other.
        for other in ["session", "all_sessions"] {
            let begin = json!({"input": saving(APP, &link, other, None),
                               "digest": digest_in(&review)});
            let answer = broker.post_json("/automatic/begin", &begin).await;
            if other != reach {
                assert_eq!(answer.status, StatusCode::CONFLICT, "{}", answer.body);
            }
        }
        let input = input_in(&review);
        assert_eq!(input["rule"]["reach"], reach);
        let reviewed = save(&broker, &path, &input).await;
        assert_eq!(digest_in(&reviewed.body), digest_in(&review));
        assert!(passes(&broker, &launch, &a_commit(&launch).0).await);
        let scope: String = sqlx::query_scalar("SELECT scope FROM automatic_rule_versions")
            .fetch_one(&broker.state().pool)
            .await
            .unwrap();
        let scope: Value = serde_json::from_str(&scope).unwrap();
        saved.push(scope["target"].to_string());
        assert!(saved.last().unwrap().contains(&format!("\"{reach}\"")));
    }
    saved.dedup();
    assert_eq!(saved.len(), 4);
}

/// A push stays in its repository, whatever the owner's browser is made to send.
#[tokio::test]
async fn a_reach_that_is_not_on_offer_is_refused() {
    let (broker, _upstream) = at_github(10).await;
    let (_app, launch) = pusher(&broker, APP).await;
    for asked in [pushing(&launch, &pack()), listing(&launch)] {
        let link = waiting(&broker, &launch, &asked).await;
        let review = format!("/approve/{link}/automatic?reach=session");
        let review = broker.get(&review).await.body;
        assert_eq!(leads_to(&review), ["reach=repository"]);
        for reach in ["project", "all_sessions"] {
            let path = format!("/approve/{link}/automatic?reach={reach}");
            let page = broker.get(&path).await;
            assert_eq!(page.status, StatusCode::BAD_REQUEST, "{}", page.body);
            let why = "a rule for this call cannot reach that far";
            let (status, said) = forced(&broker, &link, reach).await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "{said}");
            assert!(said.contains(why), "{said}");
        }
    }
    assert_eq!(rules(&broker).await, 0);
}

/// The review by its route: the command, the red warning, and no word of a time.
#[tokio::test]
async fn the_review_of_a_command_has_it_and_says_that_any_other_runs_too() {
    let broker = TestBroker::new().await;
    let (_app, launch) = command_asker(&broker).await;
    let asked = but(
        &a_command(&launch).0,
        &json!({"command": "systemctl restart app"}),
    );
    let link = waiting(&broker, &launch, &asked).await;
    let path = format!("/approve/{link}/automatic?reach=all_sessions");
    let page = broker.get(&path).await.body;
    for said in [
        "systemctl restart app",
        "<p class=\"danger-note\">",
        "Any command, not only this one.",
        "in any session, in any project where this is allowed, also later ones.",
        "Session (from the launcher)",
    ] {
        assert!(page.contains(said), "{said}: {page}");
    }
    for never in ["15 min", "Match with the agent", "Reason from"] {
        assert!(!page.contains(never), "{never}: {page}");
    }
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
