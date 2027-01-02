//! What changes under the owner's decision on a set, up to the transaction that applies it.

use crate::common::quiet;
use axum::http::StatusCode;
use serde_json::{Value, json};
use warden_broker::audit::AuditEvent;
use warden_broker::testkit::TestBroker;
use warden_broker_proto::Window;

use super::{Decided, PENDING, Set, always, approve, ask, leave_out, needs};
use crate::common::removal::{assert_made_without_another, assert_refused_once_removed};
use crate::github_token::{approve_repositories, configured_on_fake, resolved};

/// The body that finishes the approval of the first of `set`, signed. The others are left out.
async fn signed(set: &mut Set) -> Value {
    let entries = set
        .entries(&[approve("15m"), leave_out(), leave_out()])
        .await;
    let begin = set.begin(&entries).await;
    set.signed(&begin)
}

/// The decision was checked, and its entries are being written. Only the checks of its
/// transaction are left to see that a request it approves or denies ended, or that the link
/// was replaced.
#[tokio::test]
async fn the_transaction_refuses_what_changed_after_the_check() {
    let mut set = Set::waiting().await;
    for (next, change, at, statuses) in [
        (
            "bot-2",
            "UPDATE requests SET status = 'cancelled', ended_by = 'agent' WHERE id = $1",
            0,
            ["cancelled", "pending", "pending"],
        ),
        (
            "bot-3",
            "UPDATE requests SET status = 'cancelled', ended_by = 'agent' WHERE id = $1",
            2,
            ["pending", "pending", "cancelled"],
        ),
        (
            "bot-4",
            "UPDATE requests SET set_token_hash = repeat('0', 64) WHERE id = $1",
            0,
            PENDING,
        ),
        (
            "bot-5",
            "UPDATE requests SET set_token_hash = repeat('0', 64) WHERE id = $1",
            2,
            PENDING,
        ),
    ] {
        let finish = signed(&mut set).await;
        let stall = set
            .broker
            .state()
            .audit
            .stall_appends(|event| matches!(event, AuditEvent::Approved { .. }));
        let changing = async {
            stall.until_holding(1).await;
            sqlx::query(change)
                .bind(&set.ids[at])
                .execute(&set.broker.state().pool)
                .await
                .unwrap();
            drop(stall);
        };
        let (refused, ()) = tokio::join!(set.post("finish", &finish), changing);
        assert_eq!(refused.status, StatusCode::CONFLICT, "{}", refused.body);
        set.assert_nothing_approved(&statuses).await;
        assert_eq!(set.broker.audit_events("denied").await, [] as [Value; 0]);
        set = set.by_another(next).await;
    }
}

#[tokio::test]
async fn a_decision_needs_its_passkey_when_it_is_recorded() {
    let mut set = Set::waiting().await;
    set.broker.wait_for_audit_kind("notified", 3).await;
    let finish = signed(&mut set).await;
    assert_refused_once_removed(&set.broker, set.post("finish", &finish)).await;
    set.assert_nothing_approved(&PENDING).await;
}

#[tokio::test]
async fn a_decision_stands_when_another_passkey_is_removed() {
    let mut set = Set::waiting().await;
    set.broker.wait_for_audit_kind("notified", 3).await;
    let finish = signed(&mut set).await;
    assert_made_without_another(&set.broker, set.post("finish", &finish)).await;
}

/// The set expires while its page is open: before the owner's passkey prompt, and under it.
#[tokio::test]
async fn an_expired_set_cannot_be_decided() {
    let mut set = Set::waiting().await;
    let entries = set
        .entries(&[approve("15m"), leave_out(), leave_out()])
        .await;
    let begin = set.begin(&entries).await;
    let signed = set.signed(&begin);
    set.broker.clock.advance(1800);

    let page = set.page().await;
    assert_eq!(page.status, StatusCode::NOT_FOUND, "{}", page.body);
    assert!(page.body.contains("You did not answer"), "{}", page.body);
    for refused in [
        set.begin(&entries).await,
        set.post("finish", &signed).await,
        set.post("deny", &json!({})).await,
    ] {
        assert!(refused.status.is_client_error(), "{}", refused.body);
        assert!(
            refused.body.contains("did not answer") || refused.body.contains("expired"),
            "{}",
            refused.body
        );
    }
    assert_eq!(set.count("SELECT count(*) FROM grants").await, 0);
    assert_eq!(set.broker.audit_events("approved").await, [] as [Value; 0]);
}

/// The secret of two of the set is gone. They say so and can only be left out, and do not keep
/// the owner from approving the other.
#[tokio::test]
async fn what_cannot_be_approved_does_not_hold_up_the_rest() {
    let mut set = Set::waiting().await;
    set.broker.backend.remove_api_secret("github");
    let page = set.page().await;
    assert_eq!(page.status, StatusCode::OK, "{}", page.body);
    assert_eq!(page.body.matches("This cannot be approved").count(), 2);
    let entry = |at: usize, target: Value, choice: Value| json!({"id": set.ids[at], "target": target, "choice": choice});
    let (_, rest) = page.body.split_once("data-target=\"").unwrap();
    let target = json!(rest.split_once('"').unwrap().0);
    let others = [
        entry(1, Value::Null, leave_out()),
        entry(2, Value::Null, leave_out()),
    ];

    let tampered = [
        entry(0, target.clone(), leave_out()),
        entry(1, Value::Null, approve("15m")),
        others[1].clone(),
    ];
    let refused = set.begin(&tampered).await;
    assert!(refused.status.is_client_error(), "{}", refused.body);
    set.assert_nothing_approved(&PENDING).await;

    let [second, third] = others;
    let good = [entry(0, target, approve("15m")), second, third];
    let begin = set.begin(&good).await;
    let signed = set.signed(&begin);
    let done = set.post("finish", &signed).await;
    assert_eq!(done.status, StatusCode::OK, "{}", done.body);
    assert_eq!(set.statuses().await, ["approved", "denied", "denied"]);
}

/// One grant covers two repositories, and the set asks for each on its own: approving both
/// ends that grant once, with one entry, and leaves both new ones.
#[tokio::test]
async fn two_of_a_set_can_end_the_same_grant() {
    const A: (u64, &str) = (1001, "example-owner/example-repo");
    const B: (u64, &str) = (1002, "example-owner/homebrew-tap");
    let (broker, key, upstream) = quiet(configured_on_fake()).await;
    let old = approve_repositories(&broker, &upstream, "bot", Window::H1, &[A, B]).await;
    let need = |name: &str| {
        let request = TestBroker::github_token_request("x", Window::D1, &[name]);
        json!({"access": request.access, "secs": 86_400})
    };
    let (ids, token) = ask(&broker, &key, vec![need(A.1), need(B.1)]).await;
    upstream.script_github_token(resolved(&broker, &[A]));
    upstream.script_github_token(resolved(&broker, &[B]));
    let auth = broker.enroll_soft_passkey().await;
    let before = Decided::on(&broker).await;
    let mut set = Set {
        broker,
        auth,
        agent: "bot".to_owned(),
        key,
        token,
        ids,
        before,
    };
    let entries = set.entries(&[approve("1d"), approve("1d")]).await;
    let begin = set.begin(&entries).await;
    let signed = set.signed(&begin);
    let done = set.post("finish", &signed).await;
    assert_eq!(done.status, StatusCode::OK, "{}", done.body);

    assert_eq!(set.statuses().await, ["approved", "approved"]);
    let ended = set.broker.audit_events("grant_revoked").await;
    assert_eq!(ended.len(), 1, "{ended:?}");
    assert_eq!(ended[0]["grant_id"], json!(old));
    let live = "SELECT count(*) FROM grants WHERE revoked_at IS NULL";
    assert_eq!(set.count(live).await, 2);
}

/// The rule that "always" would replace, or the agent it is for, changes after the check.
/// The transaction sees it, and the page is told in words of its own.
#[tokio::test]
async fn a_rule_or_agent_changed_after_the_check_is_said_as_of_a_set() {
    let mut set = Set::waiting().await;
    for (n, (change, said)) in [
        (
            "UPDATE automatic_rules SET state = 'deleted' WHERE agent = $1",
            "What this page showed has changed, so nothing was approved. This is how it is now.",
        ),
        (
            "UPDATE agents SET key_hash = repeat('0', 64) WHERE name = $1",
            "The agent was revoked or its key changed, so nothing was approved.",
        ),
    ]
    .into_iter()
    .enumerate()
    {
        if n > 0 {
            set = set.by_another("bot-2").await;
        }
        let entries = set
            .entries(&[leave_out(), always("15m"), leave_out()])
            .await;
        let begin = set.begin(&entries).await;
        let signed = set.signed(&begin);
        let done = set.post("finish", &signed).await;
        assert_eq!(done.status, StatusCode::OK, "{}", done.body);
        // The same three again, once the grant is over and the rule is in review: "always" now
        // replaces that rule.
        let review = "UPDATE automatic_rules SET state = 'needs_review' WHERE agent = $1";
        let reviewed = sqlx::query(review).bind(&set.agent);
        let reviewed = reviewed.execute(&set.broker.state().pool).await.unwrap();
        assert_eq!(reviewed.rows_affected(), 1);
        set.broker.clock.advance(3600);
        (set.ids, set.token) = ask(&set.broker, &set.key, needs(1)).await;
        let entries = set
            .entries(&[leave_out(), always("15m"), leave_out()])
            .await;
        let begin = set.begin(&entries).await;
        let finish = set.signed(&begin);

        let stall = set
            .broker
            .state()
            .audit
            .stall_appends(|event| matches!(event, AuditEvent::Approved { .. }));
        let changing = async {
            stall.until_holding(1).await;
            let changed = sqlx::query(change).bind(&set.agent);
            let changed = changed.execute(&set.broker.state().pool).await.unwrap();
            assert_eq!(changed.rows_affected(), 1, "{change}");
            drop(stall);
        };
        let (refused, ()) = tokio::join!(set.post("finish", &finish), changing);
        assert_eq!(
            refused.status,
            StatusCode::CONFLICT,
            "{change}: {}",
            refused.body
        );
        assert_eq!(refused.json()["error"], said, "{change}");
        set.assert_stored(["pending"; 3], change).await;
    }
}
