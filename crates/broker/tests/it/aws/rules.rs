//! Rules for calls to AWS: which calls one covers, and what ends that.

use std::collections::BTreeSet;

use http::StatusCode;
use serde_json::{Value, json};
use warden_broker::testkit::{TestResponse, audit_events};
use warden_broker_proto::Window;

use super::calls::{Calls, Shared, ec2, instances, users};
use crate::common::saved_rule::save_with;

/// Have the owner sign the rule that the review at `path` shows, saved with `input`.
async fn save(calls: &Calls, path: &str, input: &Value) -> TestResponse {
    let mut passkey = calls.passkey().await;
    save_with(&calls.broker, &mut passkey, path, input).await
}

/// Always approve what `raw` does. The call itself is approved with the rule.
async fn always(calls: &Calls, raw: &Value) -> Value {
    // The page offers a rule only once there is a passkey to sign it with.
    drop(calls.passkey().await);
    let (operation, token) = calls.propose(raw).await;
    let input = json!({"approval":{"token":token,"window":"15m"},"rule":{"agent":calls.agent,
        "repositories":[],"cap":"15m","extras":null,"expires_at":null,"replace":null}});
    let path = format!("/approve/{token}/automatic");
    let review = save(calls, &path, &input).await;
    assert!(review.body.contains("warden-build"), "{}", review.body);
    operation
}

/// The state of the one rule of the agent.
async fn state(calls: &Calls) -> String {
    sqlx::query_scalar("SELECT state FROM automatic_rules WHERE agent = $1")
        .bind(&calls.agent)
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
    let shared = Shared::new().await;
    for (agent, change) in [("for-role", &whole), ("for-regions", &regions)] {
        let calls = Box::pin(Calls::at(shared.clone(), agent, &[])).await;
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
    let (path, input) = review_of_the_rule(&calls).await;
    let refused = calls.broker.get(&path).await;
    assert!(refused.status.is_client_error(), "{}", refused.body);

    calls.change(&[("regions", "eu-central-1 eu-west-1")]);
    let review = save(&calls, &path, &input).await.body;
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
    calls.approve(&token, Window::M15).await;
    let sent = calls.send(&operation, &raw).await;
    assert_eq!(sent.status, StatusCode::OK, "{}", sent.body);
    let rules = calls.broker.get("/automatic").await;
    assert_eq!(rules.status, StatusCode::OK, "{}", rules.body);
}

/// The rule of the agent, and how many entries of the log say that it was stopped.
async fn stopped(calls: &Calls) -> (String, usize) {
    let (rule, state): (String, String) =
        sqlx::query_as("SELECT id, state FROM automatic_rules WHERE agent = $1")
            .bind(&calls.agent)
            .fetch_one(&calls.broker.state().pool)
            .await
            .unwrap();
    let entries = calls.broker.audit_events("automatic_rule_stopped").await;
    let of_rule = entries.iter().filter(|entry| entry["rule_id"] == *rule);
    (state, of_rule.count())
}

/// What a version before a warning of the catalog got another name left. After an upgrade that must
/// not keep the broker from starting, with or without a permission file.
#[tokio::test]
async fn a_rule_that_cannot_be_read_stops_no_start() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("github.toml");
    std::fs::write(&file, "github = []\n").unwrap();
    let mut shared = Shared::new().await;
    for (earlier, (agent, file)) in [("without-file", None), ("with-file", Some(file))]
        .into_iter()
        .enumerate()
    {
        let calls = Box::pin(Calls::at(shared, agent, &[])).await;
        always(&calls, &instances()).await;
        let renamed = sqlx::query(
            r#"UPDATE automatic_rule_versions SET scope = replace(scope, '"read"', '"reads"')
               WHERE scope LIKE '%"read"%'"#,
        );
        let renamed = renamed.execute(calls.broker.operator()).await.unwrap();
        assert_eq!(renamed.rows_affected(), 1);

        let requests = &calls.broker.state().requests;
        requests.configure_github_file(file.clone()).await.unwrap();
        assert_eq!(stopped(&calls).await, ("needs_review".to_owned(), 1));
        // The owner can open the page of a call that it covered, and approve that once.
        let (operation, _) = calls.approved(&instances()).await;
        let sent = calls.send(&operation, &instances()).await;
        assert_eq!(sent.status, StatusCode::OK, "{}", sent.body);
        // The page reads the file again.
        let rules = calls.broker.get("/automatic").await;
        assert_eq!(rules.status, StatusCode::OK, "{}", rules.body);
        // Those of the agents before are there as well.
        let unreadable = rules.body.matches("Unreadable").count();
        assert_eq!(unreadable, earlier + 1, "{}", rules.body);
        assert_eq!(stopped(&calls).await, ("needs_review".to_owned(), 1));
        let calls = calls.restarted().await;
        let requests = &calls.broker.state().requests;
        requests.configure_github_file(file).await.unwrap();
        assert_eq!(stopped(&calls).await, ("needs_review".to_owned(), 1));
        shared = calls.into_shared();
    }
}

/// It cannot be named, so the log says only that there was one.
#[tokio::test]
async fn a_rule_with_a_damaged_id_is_stopped_too() {
    let calls = Box::pin(Calls::new(&[])).await;
    always(&calls, &instances()).await;
    let mut conn = calls.broker.operator().acquire().await.unwrap();
    for sql in [
        "SET session_replication_role = replica",
        "UPDATE automatic_rules SET id = 'planted'",
        "SET session_replication_role = origin",
    ] {
        sqlx::query(sql).execute(&mut *conn).await.unwrap();
    }
    drop(conn);
    for _ in 0..2 {
        assert_eq!(calls.asked(&instances()).await["status"], "pending");
        assert_eq!(state(&calls).await, "needs_review");
        let noted = calls.broker.audit_events("error").await;
        assert_eq!(noted.len(), 1, "{noted:?}");
        let noted = noted[0]["message"].as_str().unwrap();
        assert!(noted.contains("its id is damaged"), "{noted}");
        assert!(!noted.contains("planted"), "{noted}");
    }
}

/// The review of the only rule of the agent, with what saves it.
async fn review_of_the_rule(calls: &Calls) -> (String, Value) {
    let agent = &calls.agent;
    let rule: String = sqlx::query_scalar("SELECT id FROM automatic_rules WHERE agent = $1")
        .bind(agent)
        .fetch_one(&calls.broker.state().pool)
        .await
        .unwrap();
    let path =
        format!("/automatic/review?agent={agent}&repositories=&extras=&cap=15m&replace={rule}");
    let input = json!({"approval":null,"rule":{"agent":agent,"repositories":[],
        "cap":"15m","extras":null,"expires_at":null,"replace":rule}});
    (path, input)
}

/// The change is found when the owner resumes the rule, or before that by a call, also if the target
/// is changed back.
#[tokio::test]
async fn a_paused_rule_whose_target_changed_needs_review() {
    const SAID: &str = "The target's login or TLS settings changed.";
    let regions = [("regions", "eu-west-1 eu-central-1")];
    let shared = Shared::new().await;
    for (agent, is_seen, is_changed_back) in [
        ("unseen", false, false),
        ("seen", true, false),
        ("changed-back", true, true),
    ] {
        let calls = Box::pin(Calls::at(shared.clone(), agent, &[])).await;
        always(&calls, &instances()).await;
        let (path, input) = review_of_the_rule(&calls).await;
        let rule = input["rule"]["replace"].as_str().unwrap();
        let paused = format!("/automatic/{rule}/pause");
        let paused = calls.broker.post_json(&paused, &json!({})).await;
        assert!(paused.status.is_success(), "{}", paused.body);
        calls.change(&regions);
        if is_seen {
            assert_eq!(calls.asked(&users()).await["status"], "pending");
            assert_eq!(state(&calls).await, "needs_review");
        }
        if is_changed_back {
            calls.change(&[]);
            assert_eq!(calls.asked(&users()).await["status"], "pending");
        }
        let review = calls.broker.get(&path).await;
        assert_eq!(review.status, StatusCode::OK, "{}", review.body);
        assert_eq!(review.body.contains(SAID), !is_changed_back);
        assert_eq!(state(&calls).await, "needs_review");
        assert_eq!(calls.asked(&instances()).await["status"], "pending");
        // Signed again, it is for the target as the owner now saw it.
        let signed = save(&calls, &path, &input).await;
        assert_eq!(signed.body.contains(SAID), !is_changed_back);
        assert_eq!(calls.asked(&instances()).await["status"], "approved");
    }
}

#[tokio::test]
async fn a_paused_rule_is_not_resumed_for_a_target_that_is_gone() {
    let calls = Box::pin(Calls::new(&[])).await;
    always(&calls, &instances()).await;
    let (path, _) = review_of_the_rule(&calls).await;
    sqlx::query("UPDATE automatic_rules SET state = 'paused'")
        .execute(calls.broker.operator())
        .await
        .unwrap();
    calls.broker.backend.set_aws("build", None);
    let refused = calls.broker.get(&path).await;
    assert!(refused.status.is_client_error(), "{}", refused.body);
    // Back as it was, it is for the owner to resume the rule.
    calls.change(&[]);
    assert_eq!(state(&calls).await, "paused");
    assert_eq!(calls.asked(&instances()).await["status"], "pending");
}
