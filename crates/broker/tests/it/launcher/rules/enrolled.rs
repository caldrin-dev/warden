//! What the operator changes of the enrolment after a rule was saved. A rule within one repository is
//! for what was enrolled then: a permission that is withdrawn and given again is another one. A wider
//! rule is for wherever its permission is enrolled at the time of the call.

use super::super::overtaken;
use super::reach::{fetching_from, in_each, two_accounts, writing_to};
use super::*;

/// The reaches within one repository.
const NARROW: [&str; 2] = ["session", "repository"];
/// Those that can have several.
const WIDE: [&str; 2] = ["project", "all_sessions"];

/// `entries` and `more` in one list.
fn and(entries: &Value, more: &Value) -> Value {
    let all = [entries, more].map(|list| list.as_array().unwrap().clone());
    all.concat().into()
}

#[tokio::test]
async fn a_permission_that_is_given_again_wakes_no_rule_for_one_repository() {
    let _few = warden_broker::testkit::few_sessions();
    let places = [(PROJECT, REPOSITORY)];
    let broker = TestBroker::new().await;
    let app = TestLauncher::stored(&broker, APP, &signs_in(&places)).await;
    let launch = app.register(&Id::random()).await;
    let app = app.kept();
    let mut scenes = broker.into_scenes().await;
    for reach in NARROW {
        let broker = scenes.next().await;
        let app = app.on(&broker);
        always(&broker, &launch, &a_commit(&launch).0, reach).await;
        let (asked, bytes) = a_commit(&launch);
        let (unsent, rule) = passed(&broker, &launch, &asked).await;

        // Nothing is asked for in between, so only the enrolment tells.
        app.enrol(&json!([])).await;
        app.enrol(&signs_in(&places)).await;
        assert!(!passes(&broker, &launch, &a_commit(&launch).0).await);
        assert_eq!(state_of(&broker, &rule).await, "needs_review", "{reach}");
        let used = hand_over(&broker, &launch, unsent.as_str(), bytes).await;
        assert!(used.status.is_client_error(), "{reach}: {}", used.body);
        assert!(!passes(&broker, &launch, &a_commit(&launch).0).await);

        // Saved again, it is for what is enrolled now.
        always(&broker, &launch, &a_commit(&launch).0, reach).await;
        let (_, again) = passed(&broker, &launch, &a_commit(&launch).0).await;
        assert_eq!(again, rule, "{reach}");
    }
}

/// Without it nothing says what was enrolled when it was saved. A wider rule never has it.
#[tokio::test]
async fn a_rule_for_one_repository_that_lost_its_enrolment_approves_nothing() {
    let _few = warden_broker::testkit::few_sessions();
    let places = [(PROJECT, REPOSITORY)];
    let broker = TestBroker::new().await;
    let app = TestLauncher::stored(&broker, APP, &signs_in(&places)).await;
    let launch = app.register(&Id::random()).await;
    let mut scenes = broker.into_scenes().await;
    for (reach, has_it) in [("session", 1), ("repository", 1), ("all_sessions", 0)] {
        let broker = scenes.next().await;
        always(&broker, &launch, &a_commit(&launch).0, reach).await;
        let rule = the_rule(&broker).await;
        let lost = sqlx::query(
            "UPDATE automatic_rule_versions
             SET scope = regexp_replace(scope, ',\"enrolled_to\":[0-9]+', '')
             WHERE rule_id = $1 AND scope LIKE '%,\"enrolled_to\":%'",
        )
        .bind(rule.as_str())
        .execute(broker.operator())
        .await
        .unwrap();
        assert_eq!(lost.rows_affected(), has_it, "{reach}");
        let passing = passes(&broker, &launch, &a_commit(&launch).0).await;
        assert_eq!(passing, has_it == 0, "{reach}");
        let state = state_of(&broker, &rule).await;
        assert_eq!(state == "needs_review", has_it == 1, "{reach}: {state}");
    }
}

/// The owner agreed to every call wherever the permission is enrolled, and after this it is enrolled
/// there. While it is withdrawn, the rule gives nothing.
#[tokio::test]
async fn a_wide_rule_is_for_a_permission_that_is_given_again() {
    let places = [(PROJECT, REPOSITORY)];
    let elsewhere = [(PROJECT, "example/other")];
    let broker = TestBroker::new().await;
    let app = TestLauncher::stored(&broker, APP, &signs_in(&places)).await;
    let launch = app.register(&Id::random()).await;
    let app = app.kept();
    let mut scenes = broker.into_scenes().await;
    for reach in WIDE {
        let broker = scenes.next().await;
        let app = app.on(&broker);
        always(&broker, &launch, &a_commit(&launch).0, reach).await;
        let (asked, bytes) = a_commit(&launch);
        let (unsent, rule) = passed(&broker, &launch, &asked).await;

        app.enrol(&signs_in(&elsewhere)).await;
        is_not_enrolled(&broker, &launch, &a_commit(&launch).0).await;
        app.enrol(&signs_in(&places)).await;
        let (_, again) = passed(&broker, &launch, &a_commit(&launch).0).await;
        assert_eq!(again, rule, "{reach}");
        // What it approved before is not for the new enrolment.
        let used = hand_over(&broker, &launch, unsent.as_str(), bytes).await;
        assert!(used.status.is_client_error(), "{reach}: {}", used.body);
    }
}

#[tokio::test]
async fn a_change_of_another_permission_leaves_a_rule_alone() {
    let _few = warden_broker::testkit::few_sessions();
    let (broker, _upstream) = at_github(10).await;
    let fetches = in_each(&[(REPOSITORY, 1001)]);
    let app = TestLauncher::stored(&broker, APP, &fetches).await;
    let launch = app.register(&Id::random()).await;
    for reach in [NARROW, WIDE].concat() {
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
        app.enrol(&fetches).await;
        // Removed, it is for no call of the next one.
        stop(&broker, &rule, "delete").await;
    }
}

#[tokio::test]
async fn a_wide_rule_is_for_a_repository_that_is_enrolled_later() {
    let _few = warden_broker::testkit::few_sessions();
    let (broker, _upstream) = at_github(10).await;
    let later = "example/later";
    let app = TestLauncher::stored(&broker, APP, &in_each(&[(REPOSITORY, 1001)])).await;
    let launch = app.register(&Id::random()).await;
    let app = app.kept();
    let mut scenes = broker.into_scenes().await;
    for reach in WIDE {
        let broker = scenes.next().await;
        let app = app.on(&broker);
        always(&broker, &launch, &fetching_from(&launch, REPOSITORY), reach).await;
        let rule = the_rule(&broker).await;

        let in_later = || fetching_from(&launch, later);
        is_not_enrolled(&broker, &launch, &in_later()).await;
        app.enrol(&in_each(&[(REPOSITORY, 1001), (later, 1002)]))
            .await;
        for repository in [later, REPOSITORY] {
            let asked = fetching_from(&launch, repository);
            assert_eq!(passed(&broker, &launch, &asked).await.1, rule, "{reach}");
        }
    }
}

/// For calls of GitHub it stays in the account that it was saved for.
#[tokio::test]
async fn a_rule_for_all_sessions_is_for_a_project_that_is_enrolled_later() {
    let _few = warden_broker::testkit::few_sessions();
    let (later, of_other) = ("example/later", "example-org/service");
    let (broker, _upstream) = at_github(10).await;
    two_accounts(&broker);
    let before = and(
        &in_each(&[(REPOSITORY, 1001)]),
        &signs_in(&[(PROJECT, REPOSITORY)]),
    );
    let app = TestLauncher::stored(&broker, APP, &before).await;
    let launch = app.register(&Id::random()).await;
    for (reach, covers) in [("project", false), ("all_sessions", true)] {
        app.enrol(&before).await;
        for asked in [
            writing_to(&broker, &launch, REPOSITORY).await,
            fetching_from(&launch, REPOSITORY),
            a_commit(&launch).0,
        ] {
            always(&broker, &launch, &asked, reach).await;
        }

        let mut entries = in_each(&[(later, 1002), (of_other, 2001)]);
        for entry in entries.as_array_mut().unwrap() {
            entry["project"] = json!(OTHER_PROJECT);
        }
        let signs = signs_in(&[(OTHER_PROJECT, REPOSITORY)]);
        app.enrol(&and(&before, &and(&entries, &signs))).await;
        let mut elsewhere = app.registration(&Id::random());
        elsewhere["project"] = json!(OTHER_PROJECT);
        let elsewhere = app.register_as(&elsewhere).await;
        for (repository, passing) in [(later, covers), (of_other, false)] {
            for asked in [
                writing_to(&broker, &elsewhere, repository).await,
                fetching_from(&elsewhere, repository),
            ] {
                let passed = passes(&broker, &elsewhere, &asked).await;
                assert_eq!(passed, passing, "{reach} {repository}");
            }
        }
        let signed = passes(&broker, &elsewhere, &a_commit(&elsewhere).0).await;
        assert_eq!(signed, covers, "{reach}");
        remove_all(&broker).await;
    }
}

#[tokio::test]
async fn a_prefix_that_is_given_again_stops_the_rule_that_lists_it() {
    let (broker, _upstream) = at_github(10).await;
    let app = TestLauncher::stored(&broker, APP, &may_push(&["topic/", "fix/"])).await;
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
    let app = TestLauncher::stored(&broker, APP, &may_push(&["topic/"])).await;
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

/// A wide rule goes by the enrolment that the transaction of the approval reads.
#[tokio::test]
async fn a_permission_that_is_withdrawn_right_before_the_approval_approves_nothing() {
    let (broker, _upstream) = at_github(10).await;
    let app = TestLauncher::stored(&broker, APP, &may_push(&["topic/"])).await;
    let launch = app.register(&Id::random()).await;
    let mut scenes = broker.into_scenes().await;
    for reach in WIDE {
        let broker = scenes.next().await;
        always(&broker, &launch, &fetching(&launch, ADVERTISE), reach).await;
        let rule = the_rule(&broker).await;
        // The push still lets the project ask for the list, which the rule covers as a fetch.
        let asked = listing(&launch);
        let asking = ask(&broker, &launch, &asked);
        let withdrawn = async |conn: &mut sqlx::PgConnection| {
            let sql = "DELETE FROM proxy_launcher_policy WHERE permission = '{\"kind\":\"fetch\"}'";
            let done = sqlx::query(sql).execute(conn).await.unwrap();
            assert_eq!(done.rows_affected(), 1);
        };
        let decided = overtaken(&broker, asking, withdrawn).await;
        assert!(matches!(decided, Decided::Waiting { .. }), "{decided:?}");
        assert!(!passes(&broker, &launch, &listing(&launch)).await);
        assert_eq!(state_of(&broker, &rule).await, "enabled", "{reach}");
    }
}
