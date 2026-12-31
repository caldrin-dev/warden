//! Rules for calls to AWS: which calls one covers, and what ends that.

use std::collections::BTreeSet;

use http::StatusCode;
use serde_json::{Value, json};
use warden_broker::testkit::audit_events;
use warden_broker_proto::Window;

use super::calls::{Calls, ec2, instances, users};
use crate::common::saved_rule::save;

/// Always approve what `raw` does. The call itself is approved with the rule.
async fn always(calls: &Calls, raw: &Value) -> Value {
    // The page offers a rule only once there is a passkey to sign it with.
    calls.broker.enroll_soft_passkey().await;
    let (operation, token) = calls.propose(raw).await;
    let input = json!({"approval":{"token":token,"window":"15m"},"rule":{"agent":"launcher",
        "repositories":[],"cap":"15m","extras":null,"expires_at":null,"replace":null}});
    let path = format!("/approve/{token}/automatic");
    let review = save(&calls.broker, &path, &input).await;
    assert!(review.body.contains("warden-build"), "{}", review.body);
    operation
}

async fn state(calls: &Calls) -> String {
    sqlx::query_scalar("SELECT state FROM automatic_rules")
        .fetch_one(&calls.broker.state().pool)
        .await
        .unwrap()
}

#[tokio::test]
async fn a_rule_gives_each_call_its_own_login() {
    let calls = Box::pin(Calls::new(&[])).await;
    let raw = instances();
    let first = always(&calls, &raw).await;
    let second = calls.asked(&raw).await;
    assert_eq!(second["status"], "approved");
    for operation in [&first, &second["operation_b64"]] {
        let sent = calls.send(operation, &raw).await;
        assert_eq!(sent.status, StatusCode::OK, "{}", sent.body);
    }
    let (logins, services) = calls.seen();
    assert_eq!(services.len(), 2);
    let names = logins.iter().filter_map(|l| l.form("RoleSessionName"));
    let requests = calls.request_ids().await.into_iter();
    let wanted: BTreeSet<String> = requests.map(|id| format!("warden-{id}")).collect();
    assert_eq!((logins.len(), wanted.len()), (2, 2));
    assert_eq!(names.collect::<BTreeSet<_>>(), wanted);

    // Another operation of the same service is another type.
    let other = calls
        .asked(&ec2("Action=StopInstances&Version=2016-11-15"))
        .await;
    assert_eq!(other["status"], "pending");
}

/// Changed, and changed back while no rule was used: what the owner saw is not what stood
/// meanwhile, so the rule asks again.
#[tokio::test]
async fn a_target_that_changed_and_changed_back_leaves_the_rule_in_review() {
    let whole = [("whole_role", "ec2:DescribeInstances")];
    let regions = [("regions", "eu-west-1 eu-central-1")];
    // With the whole role the same call has another type, which finds no rule.
    for change in [&whole, &regions] {
        let calls = Box::pin(Calls::new(&[])).await;
        always(&calls, &instances()).await;
        calls.change(change);
        assert_eq!(calls.asked(&users()).await["status"], "pending");
        calls.change(&[]);
        assert_eq!(calls.asked(&users()).await["status"], "pending");
        assert_eq!(state(&calls).await, "needs_review", "{change:?}");
        assert_eq!(calls.asked(&instances()).await["status"], "pending");
    }
}

/// Signed again, a rule in review holds for the target as it is now, if that still allows its calls.
#[tokio::test]
async fn a_rule_in_review_is_enabled_only_for_what_the_target_allows() {
    let calls = Box::pin(Calls::new(&[])).await;
    always(&calls, &instances()).await;
    calls.change(&[("regions", "eu-central-1")]);
    assert_eq!(calls.asked(&users()).await["status"], "pending");
    let rule: String = sqlx::query_scalar("SELECT id FROM automatic_rules")
        .fetch_one(&calls.broker.state().pool)
        .await
        .unwrap();
    let path =
        format!("/automatic/review?agent=launcher&repositories=&extras=&cap=15m&replace={rule}");
    let refused = calls.broker.get(&path).await;
    assert!(refused.status.is_client_error(), "{}", refused.body);

    calls.change(&[("regions", "eu-central-1 eu-west-1")]);
    let input = json!({"approval":null,"rule":{"agent":"launcher","repositories":[],
        "cap":"15m","extras":null,"expires_at":null,"replace":rule}});
    let review = save(&calls.broker, &path, &input).await.body;
    let said = "The target's login or TLS settings changed.";
    assert!(review.contains(said), "{review}");
    assert_eq!(calls.asked(&instances()).await["status"], "approved");
}

/// What a later version saved, or damage left.
#[tokio::test]
async fn a_rule_that_cannot_be_read_asks_the_owner() {
    let calls = Box::pin(Calls::new(&[])).await;
    always(&calls, &instances()).await;
    sqlx::query("UPDATE automatic_rule_versions SET scope = 'planted'")
        .execute(calls.broker.operator())
        .await
        .unwrap();
    let raw = instances();
    let (operation, token) = calls.propose(&raw).await;
    assert_eq!(state(&calls).await, "needs_review");
    let stopped = audit_events(&calls.broker.state().pool, "automatic_rule_stopped").await;
    assert_eq!(stopped.len(), 1);
    assert_eq!(stopped[0]["needs_review"], true);
    // The owner can still approve the call, and sees that the rule is there.
    let done = calls.broker.approve(&token, Window::M15).await;
    assert_eq!(done.status, StatusCode::OK, "{}", done.body);
    let sent = calls.send(&operation, &raw).await;
    assert_eq!(sent.status, StatusCode::OK, "{}", sent.body);
    let rules = calls.broker.get("/automatic").await;
    assert_eq!(rules.status, StatusCode::OK, "{}", rules.body);
}
