mod catalogue;
mod file;
mod mint_limit;

use axum::http::StatusCode;
use serde_json::{Value, json};
use ssh_key::{Algorithm, PrivateKey};
use std::time::Duration;
use warden_broker::audit::AuditEvent;
use warden_broker::requests::Clock as _;
use warden_broker::testkit::upstream::HttpsUpstream;
use warden_broker::testkit::{TestBroker, TestResponse};
use warden_broker_proto::{
    AutomaticApproval, CreateRequest, CreatedResponse, GrantView, Id, RequestStatus, Window,
};

const AGENT: &str = "build-agent";
const REPO: &str = "example-owner/example-repo";

async fn start() -> (TestBroker, HttpsUpstream, PrivateKey) {
    let (broker, _, upstream) = super::configured_on_fake().await;
    let key = broker.add_signing_agent(AGENT, Algorithm::Ed25519).await;
    (broker, upstream, key)
}

fn resolved(broker: &TestBroker, upstream: &HttpsUpstream, id: u64) {
    upstream.script_github_token(super::resolved(broker, &[(id, REPO)]));
}

async fn create(broker: &TestBroker, key: &PrivateKey, request: &CreateRequest) -> TestResponse {
    broker
        .api_signed(
            key,
            AGENT,
            "POST",
            "/v1/requests",
            &serde_json::to_vec(request).unwrap(),
        )
        .await
}

fn parsed(response: &TestResponse) -> CreatedResponse {
    assert_eq!(response.status, StatusCode::CREATED, "{}", response.body);
    serde_json::from_value(response.json()).unwrap()
}

async fn status(broker: &TestBroker, id: &Id) -> RequestStatus {
    broker
        .state()
        .requests
        .status(&AGENT.parse().unwrap(), id, Duration::ZERO)
        .await
        .unwrap()
}

async fn granted(broker: &TestBroker, id: &Id) -> GrantView {
    let RequestStatus::Approved(grant) = status(broker, id).await else {
        panic!("grant {id} was not approved");
    };
    grant
}

fn input() -> Value {
    json!({"rule":{
        "agent": AGENT, "repositories": [REPO], "cap": "15m",
        "extras": null, "expires_at": null, "replace": null
    },"approval": null})
}

fn digest(page: &TestResponse) -> &str {
    assert_eq!(page.status, StatusCode::OK, "{}", page.body);
    page.body
        .split_once("data-digest=\"")
        .unwrap()
        .1
        .split_once('"')
        .unwrap()
        .0
}

async fn review(broker: &TestBroker, upstream: &HttpsUpstream) -> TestResponse {
    resolved(broker, upstream, 1001);
    broker.get("/automatic/review?agent=build-agent&repositories=example-owner%2Fexample-repo&extras=&cap=15m").await
}

async fn enable(broker: &TestBroker, upstream: &HttpsUpstream) -> Id {
    enable_profile(broker, upstream, None).await
}

async fn enable_profile(
    broker: &TestBroker,
    upstream: &HttpsUpstream,
    profile: Option<&str>,
) -> Id {
    let mut form = input();
    let review = if let Some(mode) = profile {
        form["rule"]["scheduled"] = json!(mode);
        resolved(broker, upstream, 1001);
        broker.get(&format!("/automatic/review?agent=build-agent&repositories=example-owner%2Fexample-repo&extras=&cap=15m&scheduled={mode}")).await
    } else {
        review(broker, upstream).await
    };
    enable_review(broker, Some(upstream), form, &review).await
}

async fn enable_review(
    broker: &TestBroker,
    upstream: Option<&HttpsUpstream>,
    form: Value,
    review: &TestResponse,
) -> Id {
    let mut authenticator = broker.enroll_soft_passkey().await;
    if let Some(upstream) = upstream {
        resolved(broker, upstream, 1001);
    }
    let started = broker
        .post_json(
            "/automatic/begin",
            &json!({"input":form,"digest":digest(review)}),
        )
        .await;
    let (ceremony, credential) = TestBroker::sign(&mut authenticator, &started);
    if let Some(upstream) = upstream {
        resolved(broker, upstream, 1001);
    }
    let finish = broker
        .post_json(
            "/automatic/finish",
            &json!({"input":form,"ceremony":ceremony,"credential":credential}),
        )
        .await;
    assert_eq!(finish.status, StatusCode::OK, "{}", finish.body);
    serde_json::from_value(broker.audit_events("automatic_rule_enabled")[0]["rule_id"].clone())
        .unwrap()
}

#[tokio::test]
async fn installation_approval_requires_the_whole_request_and_stops_when_paused() {
    for (mode, extras, approved) in [
        ("all", "", true),
        ("selected", "pull_requests:write,issues:read", false),
        (
            "selected",
            "contents:write,issues:write,pull_requests:write",
            true,
        ),
    ] {
        let (broker, upstream, key) = start().await;
        let mut form = input();
        form["rule"]["repositories"] = json!([]);
        form["rule"]["installation"] = json!("example-owner");
        if !extras.is_empty() {
            form["rule"]["extras"] = json!(extras);
        }
        let review = broker.get(&format!("/automatic/review?agent=build-agent&repositories=&installation=example-owner&extras={extras}&cap=15m&scheduled={mode}")).await;
        let rule = enable_review(&broker, None, form, &review).await;
        if !approved {
            let mint = async |permissions: &str| {
                broker
                    .api_signed(
                        &key,
                        AGENT,
                        "POST",
                        "/v1/github-token",
                        &serde_json::to_vec(&json!({"repository":REPO,"permissions":permissions}))
                            .unwrap(),
                    )
                    .await
            };
            assert_eq!(mint("contents:write").await.status, StatusCode::FORBIDDEN);
            resolved(&broker, &upstream, 1001);
            upstream.script_github_token(super::token_answer(
                "ghs_test_0123456789",
                broker.clock.now() + 3600,
                &[(1001, REPO)],
                &[("metadata", "read"), ("pull_requests", "write")],
                "selected",
            ));
            let token = mint("pull_requests:write").await;
            assert_eq!(token.status, StatusCode::OK);
            assert_eq!(
                token.json()["permissions"],
                "metadata:read,pull_requests:write"
            );
            assert_eq!(mint("contents:write").await.status, StatusCode::FORBIDDEN);
            resolved(&broker, &upstream, 1001);
            upstream.script_github_token(super::token_answer(
                "ghs_test_9876543210",
                broker.clock.now() + 3600,
                &[(1001, REPO)],
                &[("metadata", "read"), ("issues", "read")],
                "selected",
            ));
            assert_eq!(mint("issues:read").await.status, StatusCode::OK);
            let default = broker
                .api_signed(
                    &key,
                    AGENT,
                    "POST",
                    "/v1/github-token",
                    &serde_json::to_vec(&json!({"repository":REPO})).unwrap(),
                )
                .await;
            assert_eq!(default.status, StatusCode::FORBIDDEN);
        }
        let request = TestBroker::github_token_request("Update code", Window::D30, &[REPO]);
        if approved {
            resolved(&broker, &upstream, 1001);
        }
        let result = parsed(&create(&broker, &key, &request).await);
        assert_eq!(
            result.automatic,
            approved.then_some(AutomaticApproval::Granted)
        );
        if approved {
            let grant = granted(&broker, &result.id).await;
            assert_eq!(grant.not_after - grant.not_before, 900);
            assert_eq!(
                broker
                    .post_json(&format!("/automatic/{rule}/pause"), &json!({}))
                    .await
                    .status,
                StatusCode::OK
            );
            assert!(
                parsed(&create(&broker, &key, &request).await)
                    .automatic
                    .is_none()
            );
        }
    }
}

#[tokio::test]
async fn installation_narrow_mint_and_ordinary_grant_with_same_extra_coexist() {
    let (broker, upstream, key) = start().await;
    let mut form = input();
    form["rule"]["repositories"] = json!([]);
    form["rule"]["installation"] = json!("example-owner");
    let review = broker.get("/automatic/review?agent=build-agent&repositories=&installation=example-owner&extras=&cap=15m&scheduled=all").await;
    enable_review(&broker, None, form, &review).await;
    // Allow all follows new permissions without re-signing the original rule.
    super::extras::allow(&broker, super::extras::LEGACY, "checks:read");
    let mint = async || {
        broker
            .api_signed(
                &key,
                AGENT,
                "POST",
                "/v1/github-token",
                &serde_json::to_vec(&json!({"repository":REPO,"permissions":"checks:read"}))
                    .unwrap(),
            )
            .await
    };
    let answer = || {
        upstream.script_github_token(super::token_answer(
            "ghs_test_0123456789",
            broker.clock.now() + 3600,
            &[(1001, REPO)],
            &[("metadata", "read"), ("checks", "read")],
            "selected",
        ));
    };
    resolved(&broker, &upstream, 1001);
    answer();
    assert_eq!(mint().await.status, StatusCode::OK);
    resolved(&broker, &upstream, 1001);
    let result = parsed(
        &create(
            &broker,
            &key,
            &super::extras::with_extras(Window::M15, "checks:read"),
        )
        .await,
    );
    assert_eq!(result.automatic, Some(AutomaticApproval::Granted));
    answer();
    assert_eq!(mint().await.status, StatusCode::OK);
}

#[tokio::test]
async fn scheduled_reads_require_the_exact_rule_on_every_scan() {
    let (broker, upstream, key) = start().await;
    super::extras::allow(&broker, super::extras::LEGACY, "checks:read");
    let read = async |id: u64, profile: &str| {
        let body = json!({"repository":REPO,"repository_id":id,"profile":profile});
        broker
            .api_signed(
                &key,
                AGENT,
                "POST",
                "/v1/github-read-token",
                &serde_json::to_vec(&body).unwrap(),
            )
            .await
    };
    assert_eq!(read(1001, "reviews").await.status, StatusCode::FORBIDDEN);
    let rule = enable_profile(&broker, &upstream, Some("reviews")).await;
    for (id, mode) in [(1001, "issues"), (1002, "reviews")] {
        assert_eq!(read(id, mode).await.status, StatusCode::FORBIDDEN);
    }
    let scan = async || {
        resolved(&broker, &upstream, 1001);
        upstream.script_github_token(super::token_answer(
            "ghs_test_0123456789",
            broker.clock.now() + 3600,
            &[(1001, REPO)],
            &[
                ("metadata", "read"),
                ("pull_requests", "read"),
                ("checks", "read"),
            ],
            "selected",
        ));
        let result = read(1001, "reviews").await;
        assert_eq!(result.status, StatusCode::OK, "{}", result.body);
        assert_eq!(
            result.json()["permissions"],
            "checks:read,metadata:read,pull_requests:read"
        );
        result.json()["grant_id"].clone()
    };
    let first = scan().await;
    let grant_id: Id = serde_json::from_value(first.clone()).unwrap();
    assert!(matches!(
        broker.state().requests.renew_grant(&grant_id).await,
        Err(warden_broker::requests::RequestError::NotFound)
    ));
    assert!(super::active_for(&broker, AGENT, REPO).await.is_none());
    assert_eq!(read(1001, "reviews").await.json()["grant_id"], first);
    broker.clock.advance(900);
    let second = scan().await;
    assert_ne!(first, second);
    let paused = broker
        .post_json(&format!("/automatic/{rule}/pause"), &json!({}))
        .await;
    assert_eq!(paused.status, StatusCode::OK);
    assert_eq!(read(1001, "reviews").await.status, StatusCode::FORBIDDEN);
    assert_eq!(broker.capture.rung().len(), 0);
}

#[tokio::test]
async fn scheduled_issue_reads_coexist_with_a_development_grant() {
    let (broker, upstream, key) = start().await;
    super::extras::allow(&broker, super::extras::LEGACY, "checks:read");
    let development =
        super::approve_repositories(&broker, &upstream, AGENT, Window::H1, &[(1001, REPO)]).await;
    let read = async || {
        let body = json!({"repository":REPO,"repository_id":1001,"profile":"issues"});
        broker
            .api_signed(
                &key,
                AGENT,
                "POST",
                "/v1/github-read-token",
                &serde_json::to_vec(&body).unwrap(),
            )
            .await
    };
    assert_eq!(read().await.status, StatusCode::FORBIDDEN);
    enable_profile(&broker, &upstream, Some("issues")).await;
    resolved(&broker, &upstream, 1001);
    upstream.script_github_token(super::token_answer(
        "ghs_test_0123456789",
        broker.clock.now() + 3600,
        &[(1001, REPO)],
        &[
            ("metadata", "read"),
            ("pull_requests", "read"),
            ("checks", "read"),
            ("issues", "read"),
        ],
        "selected",
    ));
    let result = read().await;
    assert_eq!(result.status, StatusCode::OK, "{}", result.body);
    assert_eq!(
        result.json()["permissions"],
        "checks:read,issues:read,metadata:read,pull_requests:read"
    );
    assert_ne!(result.json()["grant_id"], development);
    assert_eq!(
        super::active_for(&broker, AGENT, REPO)
            .await
            .unwrap()
            .grant_id
            .as_str(),
        development
    );
    super::extras::allow(&broker, super::extras::LEGACY, "actions:read");
    assert_eq!(read().await.status, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn automatic_rule_reuses_live_grants_and_survives_revoke_expiry_and_restart() {
    let (broker, upstream, key) = start().await;
    let rule = enable(&broker, &upstream).await;
    let broker = broker.restart().await;
    let request = TestBroker::github_token_request("Push the fix", Window::D30, &[REPO]);
    resolved(&broker, &upstream, 1001);
    resolved(&broker, &upstream, 1001);
    let (first, second) = tokio::join!(
        create(&broker, &key, &request),
        create(&broker, &key, &request)
    );
    let decisions = [parsed(&first), parsed(&second)];
    assert!(
        decisions
            .iter()
            .any(|row| row.automatic == Some(AutomaticApproval::Granted))
    );
    assert!(
        decisions
            .iter()
            .any(|row| row.automatic == Some(AutomaticApproval::Reused))
    );
    let grant = granted(&broker, &decisions[0].id).await;
    assert_eq!(grant, granted(&broker, &decisions[1].id).await);
    assert_eq!(grant.not_after, broker.clock.now() + 900);
    assert_eq!(broker.audit_events("notified"), [] as [Value; 0]);
    broker.clock.advance(700);
    broker.state().requests.notify_ending_grants().await;
    assert_eq!(broker.capture.rung().len(), 0);
    let revoke = broker
        .api_signed(
            &key,
            AGENT,
            "POST",
            &format!("/v1/grants/{}/revoke", grant.grant_id),
            &[],
        )
        .await;
    assert_eq!(revoke.status, StatusCode::NO_CONTENT, "{}", revoke.body);
    for decision in &decisions {
        assert_eq!(status(&broker, &decision.id).await, RequestStatus::Revoked);
    }
    let page = broker
        .get(&format!(
            "/history?repository=example-owner%2Fexample-repo&outcome=automatic&rule={rule}"
        ))
        .await;
    assert_eq!(page.status, StatusCode::OK, "{}", page.body);
    assert!(page.body.contains("Push the fix"));
    assert!(page.body.contains("Granted 15"));
    assert!(page.body.contains("Revoked"));
    assert!(page.body.contains(&format!("/automatic/{rule}/versions/1")));
    resolved(&broker, &upstream, 1001);
    let next = parsed(&create(&broker, &key, &request).await);
    let next = granted(&broker, &next.id).await;
    assert_ne!(next.grant_id, grant.grant_id);
    broker.clock.advance(900);
    resolved(&broker, &upstream, 1001);
    let again = parsed(&create(&broker, &key, &request).await);
    let again = granted(&broker, &again.id).await;
    assert_ne!(again.grant_id, next.grant_id);
    let paused = broker
        .post_json(&format!("/automatic/{rule}/pause"), &json!({}))
        .await;
    assert_eq!(paused.status, StatusCode::OK, "{}", paused.body);
    assert!(super::active_for(&broker, AGENT, REPO).await.is_none());
    let normal = parsed(&create(&broker, &key, &request).await);
    assert_eq!(normal.automatic, None);
    assert_eq!(status(&broker, &normal.id).await, RequestStatus::Pending);
}

#[tokio::test]
async fn automatic_rule_refuses_to_follow_a_recreated_repository() {
    let (broker, upstream, key) = start().await;
    let rule = enable(&broker, &upstream).await;
    let request = TestBroker::github_token_request("Push the fix", Window::M15, &[REPO]);
    resolved(&broker, &upstream, 8002);
    let response = parsed(&create(&broker, &key, &request).await);
    assert_eq!(status(&broker, &response.id).await, RequestStatus::Pending);
    assert!(super::active_for(&broker, AGENT, REPO).await.is_none());
    let events = broker.audit_events("automatic_rule_stopped");
    assert_eq!(events[0]["rule_id"], rule.as_str());
    assert_eq!(events[0]["needs_review"], true);
    let refused = TestBroker::github_token_request_with_extras(
        "Change workflows",
        Window::M15,
        &[REPO],
        "workflows:write",
    );
    let response = create(&broker, &key, &refused).await;
    assert_eq!(
        response.status,
        StatusCode::BAD_REQUEST,
        "{}",
        response.body
    );
    let history = broker
        .get("/history?agent=build-agent&outcome=refused")
        .await;
    assert_eq!(history.status, StatusCode::OK);
    assert!(history.body.contains("Change workflows"));
    assert!(history.body.contains("Refused by policy"));
    assert!(!history.body.contains("Push the fix"));
}

#[tokio::test]
async fn automatic_rule_assertion_cannot_enable_changed_settings() {
    let (broker, upstream, _) = start().await;
    let mut authenticator = broker.enroll_soft_passkey().await;
    let review = review(&broker, &upstream).await;
    resolved(&broker, &upstream, 1001);
    let started = broker
        .post_json(
            "/automatic/begin",
            &json!({"input":input(),"digest":digest(&review)}),
        )
        .await;
    let (ceremony, credential) = TestBroker::sign(&mut authenticator, &started);
    let mut changed = input();
    changed["rule"]["cap"] = json!("1h");
    for input in [changed, input()] {
        resolved(&broker, &upstream, 1001);
        let response = broker
            .post_json(
                "/automatic/finish",
                &json!({"input":input,"ceremony":ceremony,"credential":credential}),
            )
            .await;
        assert!(!response.status.is_success(), "{}", response.body);
    }
    assert_eq!(
        broker.audit_events("automatic_rule_enabled"),
        [] as [Value; 0]
    );
}

#[tokio::test]
async fn rotating_an_agent_key_stops_its_rule_and_existing_automatic_grant() {
    let (broker, upstream, old_key) = start().await;
    let rule = enable(&broker, &upstream).await;
    let request = TestBroker::github_token_request("Push the fix", Window::M15, &[REPO]);
    resolved(&broker, &upstream, 1001);
    let created = parsed(&create(&broker, &old_key, &request).await);
    let replacement = PrivateKey::random(
        &mut getrandom::rand_core::UnwrapErr(getrandom::SysRng),
        Algorithm::Ed25519,
    )
    .unwrap();
    let agent = AGENT.parse().unwrap();
    for key in [&replacement, &old_key] {
        let public =
            warden_broker::agents::AgentPublicKey::parse(&key.public_key().to_openssh().unwrap())
                .unwrap();
        warden_broker::agents::set_key_audited(
            &broker.state().pool,
            &broker.state().audit,
            &agent,
            &public,
        )
        .await
        .unwrap();
    }
    assert_eq!(status(&broker, &created.id).await, RequestStatus::Revoked);
    assert!(super::active_for(&broker, AGENT, REPO).await.is_none());
    let next = parsed(&create(&broker, &old_key, &request).await);
    assert_eq!(status(&broker, &next.id).await, RequestStatus::Pending);
    let rules = broker.get("/automatic").await;
    assert!(rules.body.contains("Needs review"));
    assert!(rules.body.contains(rule.as_str()));
}

#[tokio::test]
async fn request_and_rule_share_one_bound_approval() {
    let (broker, upstream, key) = start().await;
    let mut authenticator = broker.enroll_soft_passkey().await;
    let request = TestBroker::github_token_request("Push the fix", Window::M15, &[REPO]);
    let created = parsed(&create(&broker, &key, &request).await);
    let token = warden_broker::testkit::CapturingNotifier::token(&broker.capture.next().await);
    resolved(&broker, &upstream, 1001);
    resolved(&broker, &upstream, 1001);
    let review = broker.get(&format!("/approve/{token}/automatic")).await;
    let mut combined = input();
    combined["approval"] = json!({"token": token, "window": "15m"});
    resolved(&broker, &upstream, 1001);
    let begun = broker
        .post_json(
            "/automatic/begin",
            &json!({"input":combined,"digest":digest(&review)}),
        )
        .await;
    let (ceremony, credential) = TestBroker::sign(&mut authenticator, &begun);
    resolved(&broker, &upstream, 1001);
    let finish = broker
        .post_json(
            "/automatic/finish",
            &json!({"input":combined,"ceremony":ceremony,"credential":credential}),
        )
        .await;
    assert_eq!(finish.status, StatusCode::OK, "{}", finish.body);
    let grant = granted(&broker, &created.id).await;
    assert_eq!(grant.not_after - grant.not_before, 900);
    assert_eq!(broker.audit_events("automatic_rule_enabled").len(), 1);
}

/// The grant to end is revoked once the approval is recorded, so what the
/// transaction finds is not what the owner reviewed.
#[tokio::test]
async fn a_replaced_grant_ending_refuses_an_approval_with_a_rule() {
    let (broker, upstream, key) = start().await;
    let first =
        super::approve_repositories(&broker, &upstream, AGENT, Window::M15, &[(1001, REPO)]).await;
    let mut authenticator = broker.enroll_soft_passkey().await;
    let request = TestBroker::github_token_request("Push the fix", Window::M15, &[REPO]);
    let created = parsed(&create(&broker, &key, &request).await);
    let token = warden_broker::testkit::CapturingNotifier::token(&broker.capture.next().await);
    resolved(&broker, &upstream, 1001);
    resolved(&broker, &upstream, 1001);
    let review = broker.get(&format!("/approve/{token}/automatic")).await;
    let mut combined = input();
    combined["approval"] = json!({"token": token, "window": "15m"});
    resolved(&broker, &upstream, 1001);
    let begun = broker
        .post_json(
            "/automatic/begin",
            &json!({"input":combined,"digest":digest(&review)}),
        )
        .await;
    let (ceremony, credential) = TestBroker::sign(&mut authenticator, &begun);
    resolved(&broker, &upstream, 1001);
    let stall = broker
        .state()
        .audit
        .stall_appends(|event| matches!(event, AuditEvent::Approved { .. }));
    let finish = json!({"input":combined,"ceremony":ceremony,"credential":credential});
    let (refused, ()) = tokio::join!(broker.post_json("/automatic/finish", &finish), async {
        stall.until_holding(1).await;
        let ended = broker
            .post_json(&format!("/grants/{first}/revoke"), &json!({}))
            .await;
        assert_eq!(ended.status, StatusCode::OK, "{}", ended.body);
        drop(stall);
    });
    assert_eq!(refused.status, StatusCode::CONFLICT, "{}", refused.body);
    assert_eq!(refused.json()["error"], "policy changed; reload and review");
    assert_eq!(status(&broker, &created.id).await, RequestStatus::Pending);
}

#[tokio::test]
async fn enabling_a_rule_for_an_agent_revoked_meanwhile_says_so() {
    let (broker, upstream, _) = start().await;
    let mut authenticator = broker.enroll_soft_passkey().await;
    let review = review(&broker, &upstream).await;
    resolved(&broker, &upstream, 1001);
    let begun = broker
        .post_json(
            "/automatic/begin",
            &json!({"input":input(),"digest":digest(&review)}),
        )
        .await;
    let (ceremony, credential) = TestBroker::sign(&mut authenticator, &begun);
    resolved(&broker, &upstream, 1001);
    let stall = broker
        .state()
        .audit
        .stall_appends(|event| matches!(event, AuditEvent::AutomaticRuleEnabled { .. }));
    let finish = json!({"input":input(),"ceremony":ceremony,"credential":credential});
    let (refused, ()) = tokio::join!(broker.post_json("/automatic/finish", &finish), async {
        stall.until_holding(1).await;
        let agent = AGENT.parse().unwrap();
        broker.state().requests.revoke_agent(&agent).await.unwrap();
        drop(stall);
    });
    assert_eq!(refused.status, StatusCode::CONFLICT, "{}", refused.body);
    assert_eq!(
        refused.json()["error"],
        "the agent was revoked or its key changed, so nothing was approved; reload and review"
    );
}

#[tokio::test]
async fn automatic_approval_cannot_issue_a_grant_without_its_audit_entry() {
    let (broker, upstream, key) = start().await;
    enable(&broker, &upstream).await;
    let audited = std::fs::read(broker.audit_path()).unwrap();
    let corrupt = [audited.as_slice(), b"not an audit entry\n"].concat();
    std::fs::write(broker.audit_path(), corrupt).unwrap();
    resolved(&broker, &upstream, 1001);
    let request = TestBroker::github_token_request("Push the fix", Window::M15, &[REPO]);
    let response = create(&broker, &key, &request).await;
    assert_eq!(
        response.status,
        StatusCode::INTERNAL_SERVER_ERROR,
        "{}",
        response.body
    );
    assert!(super::active_for(&broker, AGENT, REPO).await.is_none());
    std::fs::write(broker.audit_path(), audited).unwrap();
    resolved(&broker, &upstream, 1001);
    let retry = parsed(&create(&broker, &key, &request).await);
    assert_eq!(retry.automatic, Some(AutomaticApproval::Granted));
}

#[tokio::test]
async fn request_history_cursor_keeps_same_second_rows_disjoint() {
    let (broker, upstream, key) = start().await;
    enable(&broker, &upstream).await;
    for goal in [
        "Make first change",
        "Make second change",
        "Make third change",
    ] {
        let request = TestBroker::github_token_request(goal, Window::M15, &[REPO]);
        resolved(&broker, &upstream, 1001);
        parsed(&create(&broker, &key, &request).await);
    }
    let history = broker.state().requests.history(3).await.unwrap();
    assert_eq!(history.len(), 3);
    let before = &history[0];
    assert_eq!(before.created_at, history[1].created_at);
    let path = format!(
        "/history?repository=EXAMPLE-OWNER%2FEXAMPLE-REPO&before={}",
        before.id
    );
    let page = broker.get(&path).await;
    assert_eq!(page.status, StatusCode::OK);
    assert!(!page.body.contains(before.request.goal.as_str()));
    for entry in &history[1..] {
        assert!(page.body.contains(entry.request.goal.as_str()));
    }
}

#[tokio::test]
async fn enrolled_device_reuses_reviewed_rule_without_a_local_key() {
    use axum::{body::Body, http::Request};
    let (broker, _, upstream) = super::configured_on_fake().await;
    let state = broker.state();
    let agent = AGENT.parse().unwrap();
    warden_broker::agents::add_device(&state.pool, &state.audit, &agent)
        .await
        .unwrap();
    enable(&broker, &upstream).await;
    let request = TestBroker::github_token_request("Push a fix", Window::D30, &[REPO]);
    let send = || {
        broker.api_send(
            Request::post("/v1/requests")
                .header("Authorization", "WardenDevice build-agent")
                .header(
                    "Tailscale-App-Capabilities",
                    r#"{"github.com/pecheriere/warden/device":[{"agent":"build-agent"}]}"#,
                )
                .header("Content-Type", "application/json")
                .body(Body::from(serde_json::to_vec(&request).unwrap()))
                .unwrap(),
        )
    };
    for outcome in [AutomaticApproval::Granted, AutomaticApproval::Reused] {
        resolved(&broker, &upstream, 1001);
        let result = parsed(&send().await);
        assert_eq!(result.automatic, Some(outcome));
        assert_eq!(
            granted(&broker, &result.id).await.not_after,
            broker.clock.now() + 900
        );
    }
    assert_eq!(broker.capture.rung().len(), 0);
    upstream.script_github_token(warden_broker::testkit::github_app::minted_answer(
        "ghs_test_device",
        broker.clock.now() + 3600,
        &[(1001, REPO)],
    ));
    let minted = broker
        .api_send(
            Request::post("/v1/github-token")
                .header("Authorization", "WardenDevice build-agent")
                .header(
                    "Tailscale-App-Capabilities",
                    r#"{"github.com/pecheriere/warden/device":[{"agent":"build-agent"}]}"#,
                )
                .header("Content-Type", "application/json")
                .body(Body::from(json!({"repository":REPO}).to_string()))
                .unwrap(),
        )
        .await;
    assert_eq!(minted.status, StatusCode::OK);
    assert_eq!(minted.json()["repository"], REPO);
    state.requests.revoke_agent(&agent).await.unwrap();
    assert_eq!(send().await.status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn automatic_rule_for_a_set_requires_the_whole_set() {
    const OTHER: &str = "example-owner/another-repo";
    let (broker, upstream, key) = start().await;
    let mut authenticator = broker.enroll_soft_passkey().await;
    let app = warden_broker::testkit::github_app::app_with_permissions(
        warden_broker::policy::GithubPermissionPolicy {
            default: super::permissions::set(super::extras::LEGACY),
            allowed_extras: super::permissions::set("checks:write"),
        },
    );
    broker.backend.set_github_app(Some(app));
    let request = TestBroker::github_token_request_with_extras(
        "Update both projects",
        Window::M15,
        &[REPO, OTHER],
        "checks:write",
    );
    let first = parsed(&create(&broker, &key, &request).await);
    let token = warden_broker::testkit::CapturingNotifier::token(&broker.capture.next().await);
    let resolve =
        || upstream.script_github_token(super::resolved(&broker, &[(1001, REPO), (1002, OTHER)]));
    resolve();
    resolve();
    let review = broker.get(&format!("/approve/{token}/automatic")).await;
    let mut combined = input();
    combined["rule"]["repositories"] = json!([REPO, OTHER]);
    combined["rule"]["extras"] = json!("checks:write");
    combined["approval"] = json!({"token": token, "window": "15m"});
    resolve();
    let begun = broker
        .post_json(
            "/automatic/begin",
            &json!({"input":combined,"digest":digest(&review)}),
        )
        .await;
    let (ceremony, credential) = TestBroker::sign(&mut authenticator, &begun);
    resolve();
    let finish = broker
        .post_json(
            "/automatic/finish",
            &json!({"input":combined,"ceremony":ceremony,"credential":credential}),
        )
        .await;
    assert_eq!(finish.status, StatusCode::OK, "{}", finish.body);
    let grant = granted(&broker, &first.id).await;
    assert_eq!(broker.audit_events("automatic_rule_enabled").len(), 1);
    broker.clock.advance(grant.not_after - broker.clock.now());
    resolve();
    let again = TestBroker::github_token_request_with_extras(
        "Check both projects",
        Window::M15,
        &[OTHER, REPO],
        "checks:write",
    );
    let approved = parsed(&create(&broker, &key, &again).await);
    assert_eq!(approved.automatic, Some(AutomaticApproval::Granted));
    let just_one = TestBroker::github_token_request_with_extras(
        "Update one project",
        Window::M15,
        &[REPO],
        "checks:write",
    );
    let pending = parsed(&create(&broker, &key, &just_one).await);
    assert_eq!(status(&broker, &pending.id).await, RequestStatus::Pending);
}

#[tokio::test]
async fn remembered_permission_does_not_follow_the_name_to_another_account() {
    let (broker, upstream, key) = start().await;
    enable(&broker, &upstream).await;
    let other = "example-org/example-repo";
    broker.backend.set_github_accounts(vec![
        ("example-owner", super::github_app_key().0),
        (
            "example-org",
            warden_broker::policy::GithubAppKey::new(
                "987654".into(),
                super::INSTALLATION_ID + 1,
                warden_broker::testkit::github_app::RSA2048_PKCS8,
            )
            .unwrap(),
        ),
    ]);
    let before = upstream.received().len();
    let request = TestBroker::github_token_request("Push the fix", Window::M15, &[other]);
    let response = parsed(&create(&broker, &key, &request).await);
    assert_eq!(status(&broker, &response.id).await, RequestStatus::Pending);
    assert_eq!(before, upstream.received().len());
}
