//! What a controller may do, and each step of its operations, exist together with their
//! audit entries or not at all.

use super::{COMMIT, CREATE, TestBroker, commit, configure, decision, json, request, use_once};
use crate::common::together::{ANY, Flow, check, told};

#[tokio::test]
async fn a_controllers_policy_and_operations_exist_with_their_entries_or_not_at_all() {
    let b = TestBroker::new().await;
    let key = b.add_delegate("controller").await;
    configure(&b, &[json!({"kind":"commit"})]).await.unwrap();
    request(&b, &key, &commit(&b, 1)).await;

    // Another policy also ends what was asked under the one before.
    let policy = Flow {
        name: "policy",
        commit: (ANY, "delegate_limits"),
        stored: &["delegate_limits", "native_requests"],
        entries: &[r#""type":"delegate_policy""#],
    };
    let scopes = [json!({"kind":"commit"})];
    let mut wrong = check(&b, policy, async || {
        Box::pin(async {
            let made = configure(&b, &scopes).await;
            made.map_err(|e| e.to_string())
        })
    })
    .await;

    let asked = commit(&b, 2);
    let creation = Flow {
        name: "request",
        commit: (ANY, "native_requests"),
        stored: &["native_requests"],
        entries: &[r#""outcome":"request""#],
    };
    let created = check(&b, creation, async || {
        Box::pin(async { told(&b.api_post_json(&key, CREATE, &asked).await) })
    });
    wrong.extend(created.await);

    let entry = b.api_post_json(&key, CREATE, &asked).await.json();
    let approval = Flow {
        name: "approval",
        entries: &[r#""outcome":"approve_attempt""#, r#""outcome":"approved""#],
        ..creation
    };
    let approved = check(&b, approval, async || {
        Box::pin(async { told(&decision(&b, &key, &entry, "approve").await) })
    });
    wrong.extend(approved.await);

    let consumption = Flow {
        name: "use",
        entries: &[r#""outcome":"consumed""#, r#""outcome":"use_attempt""#],
        ..creation
    };
    let used = check(&b, consumption, async || {
        Box::pin(async {
            let answer = use_once(&b, &key, &entry, COMMIT).await;
            let is_signed = answer.body.contains("SSH SIGNATURE");
            assert_eq!(is_signed, answer.status == 200, "{}", answer.body);
            told(&answer)
        })
    });
    wrong.extend(used.await);
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}
