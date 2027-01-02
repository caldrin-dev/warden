//! The forms that edit and enable the rules of agents. A rule for the calls of an app is saved with
//! the approval of such a call and in no other way, so they refuse it.

use super::*;

/// How the rule is stored: its state, its version and its generation, and how many versions it has.
async fn stored(broker: &TestBroker) -> (String, i64, i64, i64) {
    sqlx::query_as(
        "SELECT state, revision, generation, (SELECT count(*) FROM automatic_rule_versions)
         FROM automatic_rules",
    )
    .fetch_one(&broker.state().pool)
    .await
    .unwrap()
}

/// The review of a rule that takes the place of one that the owner paused.
#[tokio::test]
async fn a_review_says_what_becomes_of_the_rule_that_it_replaces() {
    let (broker, _upstream) = at_github(10).await;
    let (_app, launch) = fetcher(&broker, APP).await;
    always(
        &broker,
        &launch,
        &fetching(&launch, ADVERTISE),
        "repository",
    )
    .await;
    let rule = the_rule(&broker).await;
    stop(&broker, &rule, "pause").await;
    assert!(!passes(&broker, &launch, &fetching(&launch, ADVERTISE)).await);
    let link = CapturingNotifier::token(broker.capture.rung().last().unwrap());
    let path = format!("/approve/{link}/automatic?reach=repository");
    let review = broker.get(&path).await.body;
    let said = "This replaces the rule that you saved for the same calls before";
    assert!(review.contains(said), "{review}");
    assert!(!review.contains("needs review"), "{review}");
}

#[tokio::test]
async fn the_forms_for_agents_neither_change_nor_enable_a_rule_of_an_app() {
    const WHY: &str = "this rule is for the calls of a launcher";
    let _few = warden_broker::testkit::few_sessions();
    let (broker, _upstream) = at_github(10).await;
    let (app, launch) = fetcher(&broker, APP).await;
    let asked = || fetching(&launch, ADVERTISE);
    always(&broker, &launch, &asked(), "session").await;
    let rule = the_rule(&broker).await;
    let app = app.kept();
    let mut scenes = broker.into_scenes().await;
    for state in ["enabled", "paused", "needs_review"] {
        let broker = scenes.next().await;
        let app = app.on(&broker);
        match state {
            "paused" => stop(&broker, &rule, "pause").await,
            "needs_review" => {
                app.enrol(&json!([])).await;
                app.enrol(&super::super::git::may_fetch()).await;
                assert!(!passes(&broker, &launch, &asked()).await);
            }
            _ => {}
        }
        let before = stored(&broker).await;
        assert_eq!(before.0, state);

        // Its limits, and another access in its place.
        for repository in ["", REPOSITORY] {
            let query = format!("agent={APP}&repositories={repository}&extras=&cap=1h");
            let page = format!("/automatic/review?{query}&replace={rule}");
            let review = broker.get(&page).await;
            let what = format!("{state} {repository}: {}", review.body);
            assert_eq!(review.status, StatusCode::BAD_REQUEST, "{what}");
            assert!(review.body.contains(WHY), "{what}");
            let repositories: Vec<_> = Some(repository)
                .filter(|name| !name.is_empty())
                .into_iter()
                .collect();
            let input = json!({
                "rule": {"agent": APP, "repositories": repositories, "extras": null, "cap": "1h",
                         "expires_at": null, "replace": rule},
                "approval": null,
            });
            let begin = json!({"input": input, "digest": "0".repeat(64)});
            let signing = broker.post_json("/automatic/begin", &begin).await;
            assert_eq!(signing.status, StatusCode::BAD_REQUEST, "{}", signing.body);
            assert!(signing.body.contains(WHY), "{}", signing.body);
        }
        let edit = broker.get(&format!("/automatic?edit={rule}")).await;
        assert_eq!(edit.status, StatusCode::BAD_REQUEST, "{}", edit.body);
        assert!(edit.body.contains(WHY), "{}", edit.body);
        assert_eq!(stored(&broker).await, before, "{state}");

        stop(&broker, &rule, "delete").await;
        assert_eq!(stored(&broker).await.0, "deleted", "{state}");
    }
}
