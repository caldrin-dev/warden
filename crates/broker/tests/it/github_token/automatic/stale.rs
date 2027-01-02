//! A rule stops when what was reviewed changes: the repository, the settings or
//! the agent's key.

use crate::common::quiet;
use axum::http::StatusCode;
use serde_json::{Value, json};
use ssh_key::{Algorithm, PrivateKey};
use warden_broker::policy::GithubAppKey;
use warden_broker::testkit::github_app::{APP_ID, INSTALLATION_ID, RSA2048_PKCS8};
use warden_broker::testkit::upstream::Scripted;
use warden_broker::testkit::{CapturingNotifier, TEST_START, TestBroker};
use warden_broker_proto::{AutomaticApproval, RequestStatus, Window};

use super::{
    AGENT, REPO, create, digest, enable, enable_review, granted, input, parsed, resolved, review,
    start, status,
};
use crate::common::automatic::change_agent_key;
use crate::github_token::extras;

#[tokio::test]
async fn automatic_rule_refuses_to_follow_a_recreated_repository() {
    let (broker, upstream, key) = start().await;
    let rule = enable(&broker, &upstream).await;
    let request = TestBroker::github_token_request("Push the fix", Window::M15, &[REPO]);
    resolved(&broker, &upstream, 8002);
    let response = parsed(&create(&broker, &key, &request).await);
    assert_eq!(status(&broker, &response.id).await, RequestStatus::Pending);
    assert!(super::active_for(&broker, AGENT, REPO).await.is_none());
    let events = broker.audit_events("automatic_rule_stopped").await;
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

/// The owner accepts the recreated repository: the rule then covers it.
#[tokio::test]
async fn review_and_enable_covers_a_recreated_repository() {
    let (broker, upstream, key) = start().await;
    let rule = enable(&broker, &upstream).await;
    let request = TestBroker::github_token_request("Push the fix", Window::M15, &[REPO]);
    resolved(&broker, &upstream, 8002);
    assert_eq!(
        parsed(&create(&broker, &key, &request).await).automatic,
        None
    );
    let token = CapturingNotifier::token(&broker.capture.next().await);
    assert_eq!(broker.deny(&token).await.status, StatusCode::OK);

    let mut authenticator = broker.enroll_soft_passkey().await;
    let input = json!({"rule":{
        "agent": AGENT, "repositories": [], "cap": "15m",
        "extras": null, "expires_at": null, "replace": rule
    },"approval": null});
    resolved(&broker, &upstream, 8002);
    let review = broker
        .get(&format!(
            "/automatic/review?agent={AGENT}&repositories=&extras=&cap=15m&replace={rule}"
        ))
        .await;
    for id in ["1001", "8002"] {
        assert!(review.body.contains(id), "{id}: {}", review.body);
    }
    resolved(&broker, &upstream, 8002);
    let begun = broker
        .post_json(
            "/automatic/begin",
            &json!({"input":input,"digest":digest(&review)}),
        )
        .await;
    let (ceremony, credential) = TestBroker::sign(&mut authenticator, &begun);
    resolved(&broker, &upstream, 8002);
    let saved = broker
        .post_json(
            "/automatic/finish",
            &json!({"input":input,"ceremony":ceremony,"credential":credential}),
        )
        .await;
    assert_eq!(saved.status, StatusCode::OK, "{}", saved.body);

    resolved(&broker, &upstream, 8002);
    let next = parsed(&create(&broker, &key, &request).await);
    assert_eq!(next.automatic, Some(AutomaticApproval::Granted));
}

/// The rule keeps the App and installation only as a digest, so the review shows what they
/// are now.
#[tokio::test]
async fn a_review_after_the_installation_changed_shows_the_app_and_installation() {
    let (broker, upstream, key) = start().await;
    let rule = enable(&broker, &upstream).await;
    let installation = INSTALLATION_ID + 1;
    let other = GithubAppKey::new(APP_ID.to_owned(), installation, RSA2048_PKCS8).unwrap();
    broker.backend.set_github_app(Some(other));
    let held = json!({
        "id": installation, "app_id": 123_456, "account": {"login": "example-owner"},
        "suspended_at": null,
        "permissions": {
            "contents": "write", "issues": "write", "metadata": "read", "pull_requests": "write"
        }
    });
    upstream.answer_github_installation(Some(Scripted::with_body(
        200,
        serde_json::to_vec(&held).unwrap(),
    )));
    let request = TestBroker::github_token_request("Push the fix", Window::M15, &[REPO]);
    // The changed App stops the rule before GitHub is asked for anything.
    assert_eq!(
        parsed(&create(&broker, &key, &request).await).automatic,
        None
    );

    resolved(&broker, &upstream, 1001);
    let review = broker
        .get(&format!(
            "/automatic/review?agent={AGENT}&repositories=&extras=&cap=15m&replace={rule}"
        ))
        .await;
    assert_eq!(review.status, StatusCode::OK, "{}", review.body);
    for text in [
        "GitHub App or its installation changed",
        APP_ID,
        &installation.to_string(),
    ] {
        assert!(review.body.contains(text), "{text}: {}", review.body);
    }
}

/// The rule does not name the account that finds its App, so the review cannot say that
/// nothing changed there.
#[tokio::test]
async fn a_review_of_an_installation_rule_says_that_the_app_was_not_read() {
    let (broker, _upstream, _key) = start().await;
    let mut form = input();
    form["rule"]["repositories"] = json!([]);
    form["rule"]["installation"] = json!("example-owner");
    let review = broker
        .get(&format!(
            "/automatic/review?agent={AGENT}&repositories=&installation=example-owner&extras=\
             &cap=15m&scheduled=all"
        ))
        .await;
    let rule = enable_review(&broker, None, form, &review).await;
    change_agent_key(&broker, AGENT).await;

    let review = broker
        .get(&format!(
            "/automatic/review?agent={AGENT}&repositories=&extras=&cap=15m&replace={rule}"
        ))
        .await;
    assert_eq!(review.status, StatusCode::OK, "{}", review.body);
    assert!(review.body.contains("not read again"), "{}", review.body);
}

/// A scheduled read asks for one hour, so a longer limit gives no longer grant.
#[tokio::test]
async fn a_scheduled_rule_never_claims_more_than_an_hour() {
    let (broker, upstream, _key) = start().await;
    extras::allow(&broker, extras::LEGACY, "checks:read");
    for (scheduled, longer) in [("reviews", false), ("", true)] {
        resolved(&broker, &upstream, 1001);
        let review = broker
            .get(&format!(
                "/automatic/review?agent={AGENT}&repositories=example-owner%2Fexample-repo\
                 &extras=&cap=1d&scheduled={scheduled}"
            ))
            .await;
        assert_eq!(review.status, StatusCode::OK, "{}", review.body);
        for (text, shown) in [
            ("lasts longer than an hour", longer),
            ("at most an hour", !longer),
        ] {
            assert_eq!(review.body.contains(text), shown, "{text}: {}", review.body);
        }
    }
}

/// The rule cannot tell what a damaged live grant gives, so it adds none beside it until
/// the owner has revoked that one.
#[tokio::test]
async fn a_rule_gives_nothing_beside_a_damaged_live_grant() {
    for sql in [
        "UPDATE grants SET view = 'planted' WHERE id = $1",
        "UPDATE grants SET view = json_set(view, '$.access.kind', 'planted') WHERE id = $1",
    ] {
        let (broker, upstream, key) = quiet(start()).await;
        enable(&broker, &upstream).await;
        let request = TestBroker::github_token_request("Push the fix", Window::M15, &[REPO]);
        resolved(&broker, &upstream, 1001);
        let first = parsed(&create(&broker, &key, &request).await);
        let damaged = granted(&broker, &first.id).await.grant_id;
        sqlx::query(sql)
            .bind(damaged.as_str())
            .execute(&broker.state().pool)
            .await
            .unwrap();

        resolved(&broker, &upstream, 1001);
        let refused = create(&broker, &key, &request).await;
        assert_eq!(
            refused.status,
            StatusCode::INTERNAL_SERVER_ERROR,
            "{sql}: {}",
            refused.body
        );
        let approved = broker.audit_events("automatically_approved").await;
        assert_eq!(approved.len(), 1, "{sql}: {approved:?}");

        let revoked = broker
            .post_json(&format!("/grants/{damaged}/revoke"), &json!({}))
            .await;
        assert_eq!(revoked.status, StatusCode::OK, "{sql}: {}", revoked.body);
        resolved(&broker, &upstream, 1001);
        let next = parsed(&create(&broker, &key, &request).await);
        assert_eq!(next.automatic, Some(AutomaticApproval::Granted), "{sql}");
    }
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
        broker.audit_events("automatic_rule_enabled").await,
        [] as [Value; 0]
    );
}

#[tokio::test]
async fn rotating_an_agent_key_stops_its_rule_and_existing_automatic_grant() {
    let (broker, upstream, old_key) = quiet(start()).await;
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
            TEST_START,
        )
        .await
        .unwrap();
        // On record at once: no sweep runs here.
        let waiting = broker.state().requests.unwritten_entry_count().await;
        assert_eq!(waiting.unwrap(), 0);
        let stopped = broker.audit_events("automatic_rule_stopped").await;
        assert_eq!(stopped.len(), 1, "{stopped:?}");
        assert_eq!(stopped[0]["rule_id"], rule.as_str());
        let revoked = broker.audit_events("grant_revoked").await;
        assert_eq!(revoked.len(), 1, "{revoked:?}");
        assert_eq!(revoked[0]["by"], "agent key changed");
    }
    assert_eq!(status(&broker, &created.id).await, RequestStatus::Revoked);
    assert!(super::active_for(&broker, AGENT, REPO).await.is_none());
    let next = parsed(&create(&broker, &old_key, &request).await);
    assert_eq!(status(&broker, &next.id).await, RequestStatus::Pending);
    let rules = broker.get("/automatic").await;
    assert!(rules.body.contains("Needs review"));
    assert!(rules.body.contains(rule.as_str()));
}
