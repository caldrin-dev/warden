//! Exact rule matching, agent revocation and owner removal.

use crate::common::automatic as ceremony;
use crate::common::quiet;

use axum::http::{Method, StatusCode};
use serde_json::json;
use ssh_key::{Algorithm, PrivateKey};
use warden_broker::agents::{AgentPublicKey, set_key_audited};
use warden_broker::audit::AuditEvent;
use warden_broker::policy::{AllowedMethods, RelayCredential};
use warden_broker::requests::{Clock as _, FAR_FUTURE};
use warden_broker::testkit::{CapturingNotifier, FakeBackend, TEST_START, TestBroker};
use warden_broker_proto::{
    Access, AutomaticApproval, GrantAccess, GrantView, Id, RequestStatus, Window,
};
use zeroize::Zeroizing;

use super::{grant_count, status};
use ceremony::{AGENT, change_agent_key, create, enable, revoke, sign_approval_with_rule, submit};

async fn start() -> (TestBroker, PrivateKey) {
    let broker = TestBroker::new().await;
    let key = broker.add_signing_agent(AGENT, Algorithm::Ed25519).await;
    (broker, key)
}

async fn grant(broker: &TestBroker, id: &Id) -> GrantView {
    let RequestStatus::Approved(view) = status(broker, id).await else {
        panic!("expected approval")
    };
    view
}

async fn remove(broker: &TestBroker, id: &Id) {
    let response = broker
        .post_json(&format!("/automatic/{id}/delete"), &json!({}))
        .await;
    assert_eq!(response.status, StatusCode::OK, "{}", response.body);
}

#[tokio::test]
async fn certificate_rule_survives_agent_revoke_but_never_shares_a_live_key_or_another_user() {
    let (broker, key) = start().await;
    let request = TestBroker::pi_request("Check backups", Window::M15);
    let (id, rule) = enable(&broker, &key, &request).await;
    assert_eq!(
        submit(&broker, &key, &request).await.status,
        StatusCode::CONFLICT
    );
    revoke(&broker, &key, &grant(&broker, &id).await.grant_id).await;
    let later = TestBroker::pi_request("Check disk space", Window::D1);
    let next = create(&broker, &key, &later).await;
    assert_eq!(next.automatic, Some(AutomaticApproval::Granted));
    let view = grant(&broker, &next.id).await;
    assert_eq!(view.not_after - view.not_before, 900);
    assert!(matches!(view.access, GrantAccess::Ssh(_)));
    assert_eq!(broker.audit_events("cert_issued").await.len(), 2);
    let mut other = TestBroker::pi_request("Check disk space", Window::M15);
    if let Access::Ssh { user, .. } = &mut other.access {
        *user = "admin".parse().unwrap();
    }
    assert_eq!(create(&broker, &key, &other).await.automatic, None);
    remove(&broker, &rule).await;
    assert_eq!(status(&broker, &next.id).await, RequestStatus::Revoked);
}

#[tokio::test]
async fn relay_rule_matches_fresh_keys_but_stops_on_host_key_change() {
    let (broker, key) = start().await;
    broker.backend.set_relay_target(
        FakeBackend::relay_target(),
        RelayCredential::Password(Zeroizing::new("fixture-password".to_owned())),
    );
    let (id, _) = enable(
        &broker,
        &key,
        &TestBroker::relay_request("Back up", Window::M15),
    )
    .await;
    let next = create(
        &broker,
        &key,
        &TestBroker::relay_request("Retry", Window::M15),
    )
    .await;
    assert_eq!(next.automatic, Some(AutomaticApproval::Granted));
    assert!(matches!(
        grant(&broker, &next.id).await.access,
        GrantAccess::Relay(_)
    ));
    broker.backend.set_relay_target(
        FakeBackend::relay_target(),
        RelayCredential::Password(Zeroizing::new("fixture-password".to_owned())),
    );
    let changed = create(
        &broker,
        &key,
        &TestBroker::relay_request("Retry", Window::M15),
    )
    .await;
    assert_eq!(changed.automatic, None);
    for ended in [id, next.id] {
        assert_eq!(status(&broker, &ended).await, RequestStatus::Revoked);
    }
}

#[tokio::test]
async fn api_rule_limits_method_and_path_and_removal_ends_original_and_new_grants() {
    let (broker, key) = start().await;
    let mut policy = FakeBackend::example_api_secret();
    policy.methods = AllowedMethods::Listed(vec![Method::POST, Method::GET]);
    "/v1/".clone_into(&mut policy.path_prefix);
    broker
        .backend
        .set_api_secret(policy, "fixture-key-0123456789abcdef");
    let mut request = TestBroker::api_request("github", "List issues", Window::M15);
    if let Access::Api {
        methods,
        path_prefix,
        ..
    } = &mut request.access
    {
        *methods = Some(vec!["GET".to_owned()]);
        *path_prefix = Some("/v1/issues".to_owned());
    }
    let (id, rule) = enable(&broker, &key, &request).await;
    let next = create(&broker, &key, &request).await;
    assert_eq!(next.automatic, Some(AutomaticApproval::Granted));
    assert!(matches!(
        grant(&broker, &next.id).await.access,
        GrantAccess::Api(_)
    ));
    let mut wider = request.clone();
    if let Access::Api { path_prefix, .. } = &mut wider.access {
        *path_prefix = None;
    }
    assert_eq!(create(&broker, &key, &wider).await.automatic, None);
    let mut write = request.clone();
    if let Access::Api { methods, .. } = &mut write.access {
        *methods = Some(vec!["POST".to_owned()]);
    }
    assert_eq!(create(&broker, &key, &write).await.automatic, None);
    remove(&broker, &rule).await;
    for ended in [id, next.id] {
        assert_eq!(status(&broker, &ended).await, RequestStatus::Revoked);
    }
    assert_eq!(create(&broker, &key, &request).await.automatic, None);
}

/// A broker with no passkey cannot sign a rule: the page says so, and so does the
/// route behind the button.
#[tokio::test]
async fn without_a_passkey_no_rule_is_offered_or_reviewed() {
    let (broker, key) = start().await;
    let request = TestBroker::commit_signing_request("Sign commits", Window::M15);
    create(&broker, &key, &request).await;
    let token = CapturingNotifier::token(&broker.capture.next().await);
    let page = broker.get(&format!("/approve/{token}")).await;
    assert!(page.body.contains(r#"id="no-rule""#), "{}", page.body);
    assert!(!page.body.contains("set-up-rule"), "{}", page.body);
    let review = broker.get(&format!("/approve/{token}/automatic")).await;
    assert!(review.body.contains("No passkey"), "{}", review.body);
}

#[tokio::test]
async fn signing_rule_reuses_one_live_grant_and_issues_again_after_revoke() {
    let (broker, key) = start().await;
    let request = TestBroker::commit_signing_request("Sign commits", Window::M15);
    let (id, _) = enable(&broker, &key, &request).await;
    let first = grant(&broker, &id).await;
    let next = create(&broker, &key, &request).await;
    assert_eq!(next.automatic, Some(AutomaticApproval::Reused));
    assert_eq!(grant(&broker, &next.id).await, first);
    revoke(&broker, &key, &first.grant_id).await;
    let later = create(&broker, &key, &request).await;
    assert_eq!(later.automatic, Some(AutomaticApproval::Granted));
    assert_ne!(grant(&broker, &later.id).await.grant_id, first.grant_id);
}

#[tokio::test]
async fn stopping_a_rule_on_an_unusable_clock_ends_its_grants() {
    let (broker, key) = start().await;
    let request = TestBroker::commit_signing_request("Sign commits", Window::M15);
    let (id, rule) = enable(&broker, &key, &request).await;
    revoke(&broker, &key, &grant(&broker, &id).await.grant_id).await;
    let next = create(&broker, &key, &request).await;
    assert_eq!(next.automatic, Some(AutomaticApproval::Granted));
    let now = broker.clock.now();
    broker.clock.set(FAR_FUTURE);
    remove(&broker, &rule).await;
    broker.clock.set(now);
    assert_eq!(status(&broker, &next.id).await, RequestStatus::Revoked);
}

#[tokio::test]
async fn unreadable_rule_refuses_and_audits_instead_of_issuing() {
    let (broker, key) = start().await;
    let request = TestBroker::pi_request("Check backups", Window::M15);
    let (_, rule) = enable(&broker, &key, &request).await;
    sqlx::query("UPDATE automatic_rule_versions SET scope = '{}' WHERE rule_id = $1")
        .bind(rule.as_str())
        .execute(&broker.state().pool)
        .await
        .unwrap();
    let next = TestBroker::pi_request("Retry", Window::M15);
    assert_eq!(
        submit(&broker, &key, &next).await.status,
        StatusCode::INTERNAL_SERVER_ERROR
    );
    assert_eq!(broker.audit_events("cert_issued").await.len(), 1);
    assert_eq!(
        broker.audit_events("error").await.last().unwrap()["context"],
        "automatic approval"
    );
}

#[tokio::test]
async fn access_keeps_the_rule_visible_without_a_grant_and_removes_it_on_confirmation() {
    let (broker, key) = start().await;
    let request = TestBroker::pi_request("Check backups", Window::M15);
    let (id, rule) = enable(&broker, &key, &request).await;
    let first = broker.get("/grants").await;
    assert!(first.body.contains("Rule linked"));
    assert!(!first.body.contains("Auto-approved"));
    let version = format!("href=\"/automatic/{rule}/versions/1\"");
    assert!(first.body.contains(&version), "{}", first.body);
    revoke(&broker, &key, &grant(&broker, &id).await.grant_id).await;
    let idle = broker.get("/grants").await;
    assert!(idle.body.contains("No active grants."));
    assert!(idle.body.contains(">Saved rules</h2>"));
    assert!(idle.body.contains(&format!("data-remove-rule=\"{rule}\"")));
    assert!(idle.body.contains("Remove rule and revoke access"));
    let edit = broker.get(&format!("/automatic?edit={rule}")).await;
    assert_eq!(edit.status, StatusCode::OK);
    assert!(edit.body.contains("Edit limits"));
    assert!(!edit.body.contains("Extra GitHub permissions"));
    let later = create(
        &broker,
        &key,
        &TestBroker::pi_request("Another check", Window::M15),
    )
    .await;
    let active = broker.get("/grants").await;
    assert!(active.body.contains("Auto-approved"));
    remove(&broker, &rule).await;
    assert_eq!(status(&broker, &later.id).await, RequestStatus::Revoked);
    let empty = broker.get("/grants").await;
    assert!(empty.body.contains("No saved rules."));
    assert!(!empty.body.contains(rule.as_str()));
}

/// The answer names what ends for this kind of rule. A rule that cannot be read is removed all
/// the same, and the answer then leaves out nothing that may go on.
#[tokio::test]
async fn stopping_a_rule_says_what_ends_for_its_kind() {
    let (broker, key) = start().await;
    let request = TestBroker::commit_signing_request("Sign commits", Window::M15);
    let (_, rule) = enable(&broker, &key, &request).await;
    let stop = async |step: &str| {
        let path = format!("/automatic/{rule}/{step}");
        let done = broker.post_json(&path, &json!({})).await;
        assert_eq!(done.status, StatusCode::OK, "{}", done.body);
        done.json()["message"].as_str().unwrap().to_owned()
    };
    assert_eq!(
        stop("pause").await,
        "Rule paused. This revokes its commit signing grants. Commits already signed stay signed."
    );
    sqlx::query("UPDATE automatic_rule_versions SET scope = '{}'")
        .execute(&broker.state().pool)
        .await
        .unwrap();
    let removed = stop("delete").await;
    for said in [
        "Rule removed. This revokes what it approved.",
        "Certificates and tokens already issued",
        "already sent",
    ] {
        assert!(removed.contains(said), "{removed}");
    }
}

/// What stops an approval between its audit entry and its transaction.
#[derive(Debug, Clone, Copy)]
enum Interruption {
    Expiry,
    AgentRevoked,
    AgentKeyChanged,
}

impl Interruption {
    async fn happen(self, broker: &TestBroker) {
        let state = broker.state();
        let agent = AGENT.parse().unwrap();
        match self {
            Self::Expiry => broker.clock.advance(1800),
            Self::AgentRevoked => {
                state.requests.revoke_agent(&agent).await.unwrap();
            }
            Self::AgentKeyChanged => {
                let key = PrivateKey::random(
                    &mut getrandom::rand_core::UnwrapErr(getrandom::SysRng),
                    Algorithm::Ed25519,
                )
                .unwrap();
                let key = AgentPublicKey::parse(&key.public_key().to_openssh().unwrap()).unwrap();
                set_key_audited(&state.pool, &state.audit, &agent, &key, TEST_START)
                    .await
                    .unwrap();
            }
        }
    }
}

/// The rule is paused or removed between the owner's review and their tap on Enable, or
/// was already gone when they opened the review.
#[tokio::test]
async fn a_review_of_a_rule_that_changed_or_is_gone_is_about_the_rule() {
    for change in ["pause", "delete"] {
        let (broker, key) = quiet(start()).await;
        let request = TestBroker::pi_request("Check backups", Window::M15);
        let (_, rule) = enable(&broker, &key, &request).await;
        broker.enroll_soft_passkey().await;
        let path =
            format!("/automatic/review?agent={AGENT}&repositories=&extras=&cap=10m&replace={rule}");
        let review = broker.get(&path).await;
        let digest = review.body.split_once("data-digest=\"").unwrap().1;
        let digest = digest.split_once('"').unwrap().0;
        let changed = broker
            .post_json(&format!("/automatic/{rule}/{change}"), &json!({}))
            .await;
        assert_eq!(changed.status, StatusCode::OK, "{}", changed.body);
        let input = json!({"rule": {"agent": AGENT, "repositories": [], "cap": "10m",
            "extras": null, "expires_at": null, "replace": rule}, "approval": null});
        let begin = json!({"input": input, "digest": digest});
        let refused = broker.post_json("/automatic/begin", &begin).await;
        assert_eq!(refused.status, StatusCode::CONFLICT, "{}", refused.body);
        assert_eq!(
            refused.json()["error"],
            "the rule or its access changed after you reviewed it, so nothing was saved; reload \
             and review it again",
            "{change}"
        );
        if change == "delete" {
            for path in [path, format!("/automatic?edit={rule}")] {
                let gone = broker.get(&path).await;
                assert_eq!(gone.status, StatusCode::NOT_FOUND, "{path}: {}", gone.body);
                assert_eq!(gone.json()["error"], "this rule no longer exists", "{path}");
            }
            let again = broker
                .post_json(&format!("/automatic/{rule}/pause"), &json!({}))
                .await;
            assert_eq!(again.status, StatusCode::NOT_FOUND, "{}", again.body);
            assert_eq!(again.json()["error"], "this rule no longer exists");
        }
    }
}

/// The rule is paused between the owner's review and their passkey, or while the edit
/// is being recorded.
#[tokio::test]
async fn an_edit_of_a_rule_that_changed_meanwhile_is_about_the_rule() {
    for while_recording in [false, true] {
        let (broker, key) = start().await;
        let request = TestBroker::pi_request("Check backups", Window::M15);
        let (_, rule) = enable(&broker, &key, &request).await;
        let mut authenticator = broker.enroll_soft_passkey().await;
        let review = broker
            .get(&format!(
                "/automatic/review?agent={AGENT}&repositories=&extras=&cap=10m&replace={rule}"
            ))
            .await;
        assert_eq!(review.status, StatusCode::OK, "{}", review.body);
        let digest = review.body.split_once("data-digest=\"").unwrap().1;
        let digest = digest.split_once('"').unwrap().0;
        let input = json!({"rule": {"agent": AGENT, "repositories": [], "cap": "10m",
            "extras": null, "expires_at": null, "replace": rule}, "approval": null});
        let begun = broker
            .post_json(
                "/automatic/begin",
                &json!({"input": input, "digest": digest}),
            )
            .await;
        let (ceremony, credential) = TestBroker::sign(&mut authenticator, &begun);
        let finish = json!({"input": input, "ceremony": ceremony, "credential": credential});
        let pause = async || {
            let paused = broker
                .post_json(&format!("/automatic/{rule}/pause"), &json!({}))
                .await;
            assert_eq!(paused.status, StatusCode::OK, "{}", paused.body);
        };
        let refused = if while_recording {
            let stall = broker
                .state()
                .audit
                .stall_appends(|event| matches!(event, AuditEvent::AutomaticRuleEnabled(_)));
            let finishing = broker.post_json("/automatic/finish", &finish);
            let (refused, ()) = tokio::join!(finishing, async {
                stall.until_holding(1).await;
                pause().await;
                drop(stall);
            });
            refused
        } else {
            pause().await;
            broker.post_json("/automatic/finish", &finish).await
        };
        assert_eq!(refused.status, StatusCode::CONFLICT, "{}", refused.body);
        assert_eq!(
            refused.json()["error"],
            "the rule or its access changed after you reviewed it, so nothing was saved; reload \
             and review it again"
        );
        let rules = broker.get("/automatic").await;
        assert!(rules.body.contains("Paused"), "{}", rules.body);
    }
}

#[tokio::test]
async fn an_approval_with_a_rule_says_why_it_could_not_apply() {
    let (broker, _) = start().await;
    for (interruption, expected, message) in [
        (
            Interruption::Expiry,
            StatusCode::GONE,
            "this request expired before it was approved",
        ),
        (
            Interruption::AgentKeyChanged,
            StatusCode::CONFLICT,
            "the agent was revoked or its key changed, so nothing was approved; reload and review",
        ),
        (
            Interruption::AgentRevoked,
            StatusCode::CONFLICT,
            "the agent that made this request was revoked, so nothing was approved",
        ),
    ] {
        // The request of the round before is over.
        broker.clock.advance(1800);
        let key = change_agent_key(&broker, AGENT).await;
        let request = TestBroker::pi_request("Check backups", Window::M15);
        let (_, finish) = sign_approval_with_rule(&broker, &key, &request).await;
        let stall = broker
            .state()
            .audit
            .stall_appends(|event| matches!(event, AuditEvent::Approved { .. }));
        let (refused, ()) = tokio::join!(broker.post_json("/automatic/finish", &finish), async {
            stall.until_holding(1).await;
            interruption.happen(&broker).await;
            drop(stall);
        });
        assert_eq!(
            refused.status, expected,
            "{interruption:?}: {}",
            refused.body
        );
        assert_eq!(refused.json()["error"], message, "{interruption:?}");
        assert_eq!(grant_count(&broker).await, 0, "{interruption:?}");
        let rules: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM automatic_rules")
            .fetch_one(&broker.state().pool)
            .await
            .unwrap();
        assert_eq!(rules, 0, "{interruption:?}");
    }
}
