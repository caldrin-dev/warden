//! By which name the card of a rule says its project: that of a launch of the app whose rule it is,
//! and none of another app's.

use super::*;

/// What the card of a rule for one repository says while no launch names its project.
const UNNAMED: &str = "Any session of one project on example/service";

/// What the card of the only rule says, on the page that lists it.
async fn listed(broker: &TestBroker) -> String {
    broker.get("/automatic").await.body
}

#[tokio::test]
async fn the_card_of_a_rule_takes_no_name_from_another_app() {
    let broker = TestBroker::new().await;
    let entries = signs_in(&[(PROJECT, REPOSITORY)]);
    let app = TestLauncher::stored(&broker, APP, &entries).await;
    let other = TestLauncher::stored(&broker, "other-app", &entries).await;
    let launch = app.register(&Id::random()).await;
    always(&broker, &launch, &a_commit(&launch).0, "repository").await;
    let named = listed(&broker).await;
    assert!(named.contains("Any session of the project"), "{named}");
    assert!(!named.contains(UNNAMED), "{named}");

    // Another app calls its project of the same ID something else, and goes on.
    let mut theirs = other.registration(&Id::random());
    theirs["labels"]["project"] = json!("named by the other app");
    other.register_as(&theirs).await;
    sqlx::query("UPDATE proxy_launches SET is_open = FALSE WHERE generation = $1")
        .bind(launch.generation.as_str())
        .execute(&broker.state().pool)
        .await
        .unwrap();

    let page = listed(&broker).await;
    assert!(page.contains(UNNAMED), "{page}");
    assert!(!page.contains("named by the other app"), "{page}");
}
