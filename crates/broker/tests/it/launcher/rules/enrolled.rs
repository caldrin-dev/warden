//! What the operator changes of the enrolment after a rule was saved. A rule is for what was enrolled
//! then: a permission that is withdrawn and given again is another one.

use super::super::overtaken;
use super::reach::{fetching_from, in_each};
use super::*;

const REACHES: [&str; 4] = ["session", "repository", "project", "all_sessions"];

/// Whether a rule that reaches so far is for one repository alone.
fn is_narrow(reach: &str) -> bool {
    matches!(reach, "session" | "repository")
}

/// `entries` and `more` in one list.
fn and(entries: &Value, more: &Value) -> Value {
    let all = [entries, more].map(|list| list.as_array().unwrap().clone());
    all.concat().into()
}

#[tokio::test]
async fn a_permission_that_is_given_again_wakes_no_rule() {
    let places = [(PROJECT, REPOSITORY)];
    for reach in REACHES {
        let broker = TestBroker::new().await;
        let app = TestLauncher::new(&broker, APP, &signs_in(&places)).await;
        let launch = app.register(&Id::random()).await;
        always(&broker, &launch, &a_commit(&launch).0, reach).await;
        let (asked, bytes) = a_commit(&launch);
        let (unsent, rule) = passed(&broker, &launch, &asked).await;

        // Nothing is asked for in between, so only the enrolment tells.
        app.enrol(&json!([])).await;
        app.enrol(&signs_in(&places)).await;
        assert!(!passes(&broker, &launch, &a_commit(&launch).0).await);
        let state = if is_narrow(reach) {
            "needs_review"
        } else {
            "enabled"
        };
        assert_eq!(state_of(&broker, &rule).await, state, "{reach}");
        let used = hand_over(&broker, &launch, unsent.as_str(), bytes).await;
        assert!(used.status.is_client_error(), "{reach}: {}", used.body);
        assert!(!passes(&broker, &launch, &a_commit(&launch).0).await);

        // Saved again, it is for what is enrolled now.
        always(&broker, &launch, &a_commit(&launch).0, reach).await;
        let (_, again) = passed(&broker, &launch, &a_commit(&launch).0).await;
        assert_eq!(again, rule, "{reach}");
    }
}

#[tokio::test]
async fn a_change_of_another_permission_leaves_a_rule_alone() {
    for reach in REACHES {
        let (broker, _upstream) = at_github(10).await;
        let fetches = in_each(&[(REPOSITORY, 1001)]);
        let app = TestLauncher::new(&broker, APP, &fetches).await;
        let launch = app.register(&Id::random()).await;
        let asked = || fetching_from(&launch, REPOSITORY);
        always(&broker, &launch, &asked(), reach).await;
        let rule = the_rule(&broker).await;

        let push = may_push(&["topic/"]).as_array().unwrap().last().cloned();
        let with_push = and(&fetches, &json!([push]));
        app.enrol(&with_push).await;
        assert!(passes(&broker, &launch, &asked()).await, "{reach}");
        // It covers the list of branches before a push, and it is no rule of that permission.
        assert_eq!(passed(&broker, &launch, &listing(&launch)).await.1, rule);
        app.enrol(&fetches).await;
        assert!(passes(&broker, &launch, &asked()).await, "{reach}");
        app.enrol(&with_push).await;
        assert_eq!(passed(&broker, &launch, &listing(&launch)).await.1, rule);

        let elsewhere = signs_in(&[(OTHER_PROJECT, REPOSITORY)]);
        app.enrol(&and(&fetches, &elsewhere)).await;
        assert!(passes(&broker, &launch, &asked()).await, "{reach}");
        let of_issues = fetches.as_array().unwrap().last().cloned();
        let fetch = fetches.as_array().unwrap().first().cloned();
        app.enrol(&json!([fetch])).await;
        app.enrol(&json!([fetch, of_issues])).await;
        assert!(passes(&broker, &launch, &asked()).await, "{reach}");
        assert_eq!(state_of(&broker, &rule).await, "enabled", "{reach}");
    }
}

/// One that is new cannot be told from one that was given again.
#[tokio::test]
async fn a_wide_rule_is_not_for_a_repository_that_is_enrolled_later() {
    for reach in ["project", "all_sessions"] {
        let (broker, _upstream) = at_github(10).await;
        let later = "example/later";
        let app = TestLauncher::new(&broker, APP, &in_each(&[(REPOSITORY, 1001)])).await;
        let launch = app.register(&Id::random()).await;
        always(&broker, &launch, &fetching_from(&launch, REPOSITORY), reach).await;
        let rule = the_rule(&broker).await;

        app.enrol(&in_each(&[(REPOSITORY, 1001), (later, 1002)]))
            .await;
        let in_later = || fetching_from(&launch, later);
        assert!(!passes(&broker, &launch, &in_later()).await, "{reach}");
        let as_before = fetching_from(&launch, REPOSITORY);
        assert_eq!(passed(&broker, &launch, &as_before).await.1, rule);
        always(&broker, &launch, &in_later(), reach).await;
        assert_eq!(the_rule(&broker).await, rule, "it is a version of the same");
        for repository in [REPOSITORY, later] {
            let asked = fetching_from(&launch, repository);
            assert!(passes(&broker, &launch, &asked).await, "{repository}");
        }
    }
}

#[tokio::test]
async fn a_prefix_that_is_given_again_stops_the_rule_that_lists_it() {
    let (broker, _upstream) = at_github(10).await;
    let app = TestLauncher::new(&broker, APP, &may_push(&["topic/", "fix/"])).await;
    let launch = app.register(&Id::random()).await;
    let asked = pushing(&launch, &pack());
    always(&broker, &launch, &asked, "repository").await;
    let rule = the_rule(&broker).await;
    app.enrol(&may_push(&["topic/"])).await;
    app.enrol(&may_push(&["topic/", "fix/"])).await;
    assert!(passes(&broker, &launch, &but(&asked, &json!({}))).await);
    let in_fix = but(&asked, &json!({"branch": "fix/a"}));
    assert!(!passes(&broker, &launch, &in_fix).await);
    assert_eq!(state_of(&broker, &rule).await, "needs_review");
}

#[tokio::test]
async fn a_permission_that_is_given_again_right_before_the_approval_approves_nothing() {
    let (broker, _upstream) = at_github(10).await;
    let app = TestLauncher::new(&broker, APP, &may_push(&["topic/"])).await;
    let launch = app.register(&Id::random()).await;
    always(&broker, &launch, &fetching(&launch, ADVERTISE), "session").await;
    // The rule is for fetching. What lets the project ask for the list is the push.
    let asked = listing(&launch);
    let asking = ask(&broker, &launch, &asked);
    let given_again = async |conn: &mut sqlx::PgConnection| {
        for sql in [
            "CREATE TEMPORARY TABLE withdrawn AS SELECT * FROM proxy_launcher_policy
             WHERE permission = '{\"kind\":\"fetch\"}'",
            "DELETE FROM proxy_launcher_policy WHERE permission = '{\"kind\":\"fetch\"}'",
            "INSERT INTO proxy_launcher_policy
                 (launcher_app, project, repository, repository_id, permission)
             SELECT launcher_app, project, repository, repository_id, permission FROM withdrawn",
        ] {
            let done = sqlx::query(sql).execute(&mut *conn).await.unwrap();
            assert_eq!(done.rows_affected(), 1, "{sql}");
        }
    };
    let decided = overtaken(&broker, asking, given_again).await;
    assert!(matches!(decided, Decided::Waiting { .. }), "{decided:?}");
}
