//! Checking ahead which calls a rule approves.

use futures_util::future::join_all;
use warden_broker::requests::Clock as _;
use warden_broker_proto::permissions::Answer;

use super::rule_limits::leave;
use super::rules::{
    always, asked, deployment, enable, project, proposal, relaunch, replace_policy, stop,
};
use super::{Fixture, Id, StatusCode, Value, json, request};
use crate::common::ahead::{PATH, answer, need, put_rules_in, stored};

const DAY: i64 = 86_400;

/// The permission that the call of [`request`] needs.
pub(super) async fn listing(f: &Fixture) -> Value {
    json!({"kind":"permission","target":"scheduler","project":project(f).await,
        "repository":"example/service","action":{"nomad":"list_jobs"},
        "provider":{"nomad":{"namespace":"build","region":"west"}}})
}

pub(super) async fn check(f: &Fixture, access: &Value, secs: i64) -> Answer {
    let body = need(access, secs).to_string();
    let response = f
        .broker
        .api_signed(&f.key, f.agent.as_str(), "POST", PATH, body.as_bytes())
        .await;
    answer(&response)
}

pub(super) fn changed(access: &Value, field: &str, value: Value) -> Value {
    let mut access = access.clone();
    access[field] = value;
    access
}

#[tokio::test]
async fn check_agrees_with_the_real_call() {
    let f = Fixture::new().await;
    let body = proposal(&f, &request());
    let access = listing(&f).await;
    assert_eq!(check(&f, &access, DAY).await, Answer::NeedsApproval);
    let (rule, _, _) = Box::pin(always(&f, "create", &body)).await;
    let allowed = Answer::Allowed { until: None };
    assert_eq!(check(&f, &access, DAY).await, allowed);
    assert_eq!(asked(&f, "create", &body).await, "approved");

    // What the rule does not name.
    let elsewhere = json!({"nomad":{"namespace":"other","region":"west"}});
    for (field, value) in [
        ("action", json!({"nomad":"search_jobs"})),
        ("provider", elsewhere),
    ] {
        let other = changed(&access, field, value);
        let answer = check(&f, &other, DAY).await;
        assert_eq!(answer, Answer::NeedsApproval, "{other}");
    }
    // Where the agent cannot launch, and what is no action.
    for (field, value) in [
        ("project", json!("2".repeat(32))),
        ("repository", json!("example/other")),
        ("target", json!("other")),
        ("action", json!({"nomad":"no_such_action"})),
        // Listing jobs is about no single job.
        ("resource", json!("web")),
    ] {
        let other = changed(&access, field, value);
        let answer = check(&f, &other, DAY).await;
        assert!(
            matches!(answer, Answer::Impossible { .. }),
            "{other}: {answer:?}"
        );
    }

    stop(&f, &rule, "pause").await;
    assert_eq!(check(&f, &access, 60).await, Answer::NeedsApproval);
    assert_eq!(asked(&f, "create", &body).await, "pending");
    put_rules_in(&f.broker, "needs_review").await;
    assert_eq!(check(&f, &access, 60).await, Answer::NeedsApproval);
    assert_eq!(asked(&f, "create", &body).await, "pending");

    let end = f.broker.clock.now() + 3600;
    enable(&f, &rule, Some(end)).await;
    let until_end = Answer::Allowed { until: Some(end) };
    assert_eq!(check(&f, &access, 3600).await, until_end);
    assert_eq!(check(&f, &access, 3960).await, Answer::NeedsApproval);
}

#[tokio::test]
async fn a_changed_origin_needs_approval_again() {
    let f = Fixture::new().await;
    let access = listing(&f).await;
    always(&f, "create", &proposal(&f, &request())).await;
    sqlx::query("UPDATE proxy_launcher_policy SET origin = 'https://other.example'")
        .execute(&f.broker.state().pool)
        .await
        .unwrap();
    assert_eq!(check(&f, &access, DAY).await, Answer::NeedsApproval);
}

#[tokio::test]
async fn a_rule_used_up_for_today_refuses_the_check_as_it_does_the_call() {
    let f = Fixture::new().await;
    let body = proposal(&f, &request());
    let access = listing(&f).await;
    always(&f, "create", &body).await;
    leave(&f, 1).await;
    for _ in 0..3 {
        let answer = check(&f, &access, DAY).await;
        assert_eq!(answer, Answer::Allowed { until: None });
    }
    assert_eq!(asked(&f, "create", &body).await, "approved");
    let Answer::Impossible { reason, .. } = check(&f, &access, DAY).await else {
        panic!("the rule has no call left")
    };
    let refused = f.post("create", &body).await;
    assert_eq!(refused.status, StatusCode::TOO_MANY_REQUESTS);
    assert!(refused.body.contains(&reason), "{reason}: {}", refused.body);
}

#[tokio::test]
async fn a_rule_without_the_log_does_not_cover_a_deployment_with_it() {
    let rows = [
        (true, false, true),
        (true, true, true),
        (false, true, false),
        (false, false, true),
    ];
    let mut launches = Fixture::several(rows.len()).await;
    join_all(launches.iter_mut().zip(rows).map(async |(f, row)| {
        let (saved, wanted, covered) = row;
        Box::pin(always(f, "deploy", &deployment(f, "one", saved))).await;
        let mut access = listing(f).await;
        access["action"] = json!({"nomad":"deploy_job"});
        access["provider"] = json!({"nomad":{"namespace":"default","region":"global"}});
        access["resource"] = json!("demo");
        access["logs"] = json!(wanted);
        let is_allowed = matches!(check(f, &access, DAY).await, Answer::Allowed { .. });
        assert_eq!(is_allowed, covered, "saved {saved}, wanted {wanted}");
        // A launch makes one deployment.
        let project = project(f).await;
        relaunch(f, &project, "example/service").await;
        let real = asked(f, "deploy", &deployment(f, "two", wanted)).await;
        assert_eq!(
            real == "approved",
            covered,
            "saved {saved}, wanted {wanted}"
        );
    }))
    .await;
}

/// Say how often rule `rule` was used today.
async fn use_rule(f: &Fixture, rule: &Id, used: i64) {
    sqlx::query("UPDATE automatic_rules SET use_day = $1, use_count = $2 WHERE id = $3")
        .bind(f.broker.clock.now().div_euclid(DAY))
        .bind(used)
        .bind(rule.as_str())
        .execute(&f.broker.state().pool)
        .await
        .unwrap();
}

/// What the check says of a deployment for a day, and then what a real one comes to. A launch
/// makes one deployment, so each has a launch of its own.
async fn check_then_deploy(f: &mut Fixture, access: &Value, name: &str) -> (Answer, String) {
    let project = project(f).await;
    relaunch(f, &project, "example/service").await;
    let answer = check(f, access, DAY).await;
    (
        answer,
        asked(f, "deploy", &deployment(f, name, false)).await,
    )
}

#[tokio::test]
async fn of_two_rules_the_check_takes_the_one_that_the_call_takes() {
    let mut f = Box::pin(Fixture::new()).await;
    let project = project(&f).await;
    let mut access = listing(&f).await;
    access["action"] = json!({"nomad":"deploy_job"});
    access["provider"] = json!({"nomad":{"namespace":"default","region":"global"}});
    access["resource"] = json!("demo");
    let (without, _, _) = Box::pin(always(&f, "deploy", &deployment(&f, "one", false))).await;
    relaunch(&mut f, &project, "example/service").await;
    Box::pin(always(&f, "deploy", &deployment(&f, "two", true))).await;
    let with: String = sqlx::query_scalar("SELECT id FROM automatic_rules WHERE id != $1")
        .bind(without.as_str())
        .fetch_one(&f.broker.state().pool)
        .await
        .unwrap();
    let with: Id = with.parse().unwrap();
    let allowed = Answer::Allowed { until: None };

    // The second takes over when the first ends.
    let end = f.broker.clock.now() + 600;
    enable(&f, &without, Some(end)).await;
    assert_eq!(check(&f, &access, DAY).await, allowed);
    enable(&f, &without, None).await;

    // The owner reviews only the second after a change of the launcher policy.
    replace_policy(&f.broker.state().pool).await;
    put_rules_in(&f.broker, "needs_review").await;
    enable(&f, &with, None).await;
    put_rules_in(&f.broker, "enabled").await;

    // While the first has no use left, the second is taken.
    use_rule(&f, &without, 100_000).await;
    let (answer, real) = check_then_deploy(&mut f, &access, "three").await;
    assert_eq!((answer, real.as_str()), (allowed.clone(), "approved"));
    // Then the first is found, does not cover the call, and stops for review.
    use_rule(&f, &without, 0).await;
    let (answer, real) = check_then_deploy(&mut f, &access, "four").await;
    assert_eq!((answer, real.as_str()), (Answer::NeedsApproval, "pending"));
    let (answer, real) = check_then_deploy(&mut f, &access, "five").await;
    assert_eq!((answer, real.as_str()), (allowed, "approved"));
}

/// What the check could change: what is stored, how often the owner was notified and how often
/// the secret backend was read.
async fn traces(f: &Fixture) -> (Vec<(String, String)>, usize, usize) {
    (
        stored(&f.broker).await,
        f.broker.capture.rung().len(),
        f.catalog.received_requests().await.unwrap().len(),
    )
}

#[tokio::test]
async fn checking_a_call_changes_nothing() {
    let f = Fixture::new().await;
    always(&f, "create", &proposal(&f, &request())).await;
    let access = listing(&f).await;
    for left in [1, 0] {
        leave(&f, left).await;
        let before = traces(&f).await;
        for secs in [60, DAY] {
            let answer = check(&f, &access, secs).await;
            let is_allowed = matches!(answer, Answer::Allowed { .. });
            assert_eq!(is_allowed, left == 1, "{answer:?}");
        }
        assert_eq!(traces(&f).await, before, "{left} calls left");
    }
}

/// Only a call finds out that a rule cannot be read, and stops it.
#[tokio::test]
async fn a_check_changes_nothing_about_a_rule_that_cannot_be_read() {
    let f = Fixture::new().await;
    let access = listing(&f).await;
    let body = proposal(&f, &request());
    always(&f, "create", &body).await;
    sqlx::query("UPDATE automatic_rule_versions SET scope = 'planted'")
        .execute(&f.broker.state().pool)
        .await
        .unwrap();
    let before = stored(&f.broker).await;
    assert_eq!(check(&f, &access, DAY).await, Answer::NeedsApproval);
    assert_eq!(stored(&f.broker).await, before);
    assert_eq!(asked(&f, "create", &body).await, "pending");
    let stopped = f.broker.audit_events("automatic_rule_stopped").await;
    assert_eq!(stopped.len(), 1, "{stopped:?}");
}
