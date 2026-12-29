//! Which of the rules of an app a call takes, and what one of them that is damaged does.

use super::*;

/// How many of its uses each rule gave, by its ID.
async fn uses(broker: &TestBroker) -> Vec<(String, i64)> {
    sqlx::query_as("SELECT id, use_count FROM automatic_rules ORDER BY id")
        .fetch_all(&broker.state().pool)
        .await
        .unwrap()
}

/// Both reach as far, and neither covers all of the other.
#[tokio::test]
async fn of_two_rules_that_cover_a_push_the_same_one_is_always_taken() {
    let (broker, _upstream) = at_github(10).await;
    let (app, launch) = pusher(&broker, APP).await;
    let asked = pushing(&launch, &pack());
    always(&broker, &launch, &asked, "repository").await;
    app.enrol(&may_push(&["topic/", "fix/"])).await;
    let in_fix = but(&asked, &json!({"branch": "fix/a"}));
    always(&broker, &launch, &in_fix, "repository").await;

    let rules = uses(&broker).await;
    assert_eq!(rules.len(), 2, "{rules:?}");
    // Each use writes the row again, and so moves it.
    for _ in 0..4 {
        let again = but(&asked, &json!({}));
        let (_, by) = passed(&broker, &launch, &again).await;
        assert_eq!(by.as_str(), rules[0].0, "{rules:?}");
    }
    let given: Vec<_> = uses(&broker).await.iter().map(|(_, uses)| *uses).collect();
    assert_eq!(given, [4, 0]);
}

#[tokio::test]
async fn a_rule_that_cannot_be_read_approves_nothing_and_leaves_the_others() {
    let ways = [
        "UPDATE automatic_rule_versions SET scope = '{}' WHERE rule_id = $1",
        "UPDATE automatic_rules SET repository = 'launch:another' WHERE id = $1",
    ];
    for way in ways {
        let (broker, _upstream) = at_github(10).await;
        let (_app, launch) = fetcher(&broker, APP).await;
        let fetches = || fetching(&launch, ADVERTISE);
        always(&broker, &launch, &fetches(), "session").await;
        let damaged = the_rule(&broker).await;
        let writes = launch.asking(&broker, &issue("First")).await;
        always(&broker, &launch, &writes, "session").await;
        let done = sqlx::query(way)
            .bind(damaged.as_str())
            .execute(broker.operator())
            .await
            .unwrap();
        assert_eq!(done.rows_affected(), 1);

        assert!(!passes(&broker, &launch, &fetches()).await, "{way}");
        let writes = but(&writes, &json!({}));
        let (_, by) = passed(&broker, &launch, &writes).await;
        assert_ne!(by, damaged, "{way}");
        assert_eq!(state_of(&broker, &damaged).await, "enabled");
        // The owner can still remove it.
        stop(&broker, &damaged, "delete").await;
        assert_eq!(state_of(&broker, &damaged).await, "deleted");
    }
}
