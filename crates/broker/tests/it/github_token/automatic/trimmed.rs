//! Rules beside a grant that the owner approved in part. A rule can give that grant to a
//! later request, which lost nothing itself, but gives nothing beside it that the owner
//! left out.

use crate::common::quiet;
use warden_broker::requests::{Choice, LinkHash};

use super::*;
use crate::common::ahead::put_rules_in;
use crate::github_token::permissions::set;

const OTHER: &str = "example-owner/other-repo";

/// Send `request` from a client that accepts fewer repositories, approve the first one of
/// `resolves` with `permissions`, and return the grant as that request is told it.
async fn approve_part(
    broker: &TestBroker,
    upstream: &HttpsUpstream,
    key: &PrivateKey,
    resolves: &[(u64, &str)],
    permissions: &str,
) -> (Id, GrantView) {
    let names: Vec<&str> = resolves.iter().map(|(_, name)| *name).collect();
    let request = TestBroker::github_token_request("Push the fix", Window::H1, &names);
    let asked = broker
        .api_signed(
            key,
            AGENT,
            "POST",
            "/v1/requests?partial=1",
            &serde_json::to_vec(&request).unwrap(),
        )
        .await;
    let asked = parsed(&asked);
    assert_eq!(asked.automatic, None);
    let token = warden_broker::testkit::CapturingNotifier::token(&broker.capture.next().await);
    upstream.script_github_token(super::super::resolved(broker, resolves));
    let choice = Choice {
        methods: Vec::new(),
        repositories: vec![resolves[0].0],
        permissions: set(permissions).iter().map(|p| p.to_string()).collect(),
    };
    let target = broker
        .state()
        .requests
        .pending_with_choice(&LinkHash::of_token(&token), Some(&choice))
        .await
        .unwrap()
        .destination_digest();
    broker.enroll_default().await;
    let begun = broker
        .post_json(
            &format!("/approve/{token}/begin"),
            &json!({"window": Window::H1, "target": target, "keep": {
                "repositories": choice.repositories, "permissions": choice.permissions,
            }}),
        )
        .await;
    let (ceremony, credential) = broker.sign_with_default(&begun).await;
    let done = broker.finish_approval(&token, &ceremony, &credential).await;
    assert_eq!(done.status, StatusCode::OK, "{}", done.body);
    let grant = granted(broker, &asked.id).await;
    (asked.id, grant)
}

#[tokio::test]
async fn a_reused_grant_is_not_told_with_what_another_request_lost() {
    let (broker, upstream, key) = start().await;
    enable(&broker, &upstream).await;
    // The rule does not match both repositories, so the owner is asked.
    let both = &[(1001, REPO), (1002, OTHER)];
    let legacy = crate::github_token::extras::LEGACY;
    let (asked, trimmed) = approve_part(&broker, &upstream, &key, both, legacy).await;
    let withheld = trimmed.withheld.clone().unwrap();
    assert_eq!(
        withheld.repositories,
        [OTHER.to_owned().try_into().unwrap()]
    );

    resolved(&broker, &upstream, 1001);
    let one = TestBroker::github_token_request("Push the fix", Window::H1, &[REPO]);
    let later = parsed(&create(&broker, &key, &one).await);
    assert_eq!(later.automatic, Some(AutomaticApproval::Reused));
    let reused = granted(&broker, &later.id).await;
    assert_eq!(reused.grant_id, trimmed.grant_id);
    assert_eq!(reused.withheld, None);
    // The request that lost something is still told.
    assert_eq!(granted(&broker, &asked).await.withheld, Some(withheld));
}

/// The grant is what the rule would reuse, but what was left out before it cannot be read:
/// the rule gives neither it nor another.
#[tokio::test]
async fn a_rule_reuses_no_grant_whose_left_out_cannot_be_read() {
    let (broker, upstream, key) = start().await;
    enable(&broker, &upstream).await;
    let both = &[(1001, REPO), (1002, OTHER)];
    let legacy = crate::github_token::extras::LEGACY;
    approve_part(&broker, &upstream, &key, both, legacy).await;
    let planted = sqlx::query("UPDATE github_permissions SET left_out = 'planted'")
        .execute(&broker.state().pool)
        .await
        .unwrap();
    assert_eq!(planted.rows_affected(), 1);

    resolved(&broker, &upstream, 1001);
    let one = TestBroker::github_token_request("Push the fix", Window::H1, &[REPO]);
    let refused = create(&broker, &key, &one).await;
    // The agent is not told why.
    assert_eq!(
        refused.status,
        StatusCode::INTERNAL_SERVER_ERROR,
        "{}",
        refused.body
    );
    assert_eq!(refused.json(), json!({"error": "internal error"}));
    assert_eq!(
        broker.audit_events("automatically_approved").await,
        [] as [Value; 0]
    );
}

/// The rule would give back what the owner left out, so the owner decides. The same once
/// the grant was renewed, which leaves nothing out of its own request.
#[tokio::test]
async fn a_rule_beside_a_grant_approved_in_part_asks_the_owner() {
    let (broker, upstream, key) = quiet(start()).await;
    let one = &[(1001, REPO)];
    for renew in [false, true] {
        // Nothing of the round before: its rule, its grants and GitHub's answers.
        put_rules_in(&broker, "deleted").await;
        broker.clock.advance(3600);
        upstream.clear_github_tokens();
        assert!(active_for(&broker, AGENT, REPO).await.is_none());
        let (_, trimmed) = approve_part(&broker, &upstream, &key, one, "contents:write").await;
        if renew {
            resolved(&broker, &upstream, 1001);
            let link = broker
                .post_json(&format!("/grants/{}/renew", trimmed.grant_id), &json!({}))
                .await;
            assert_eq!(link.status, StatusCode::OK, "{}", link.body);
            let link = link.json()["link"].as_str().unwrap().to_owned();
            let token = link.rsplit('/').next().unwrap();
            let done = broker.approve(token, Window::H1).await;
            assert_eq!(done.status, StatusCode::OK, "{}", done.body);
        }
        enable(&broker, &upstream).await;

        resolved(&broker, &upstream, 1001);
        let request = TestBroker::github_token_request("Push the fix", Window::H1, &[REPO]);
        let later = parsed(&create(&broker, &key, &request).await);
        assert_eq!(later.automatic, None, "renewed: {renew}");
        assert!(
            matches!(status(&broker, &later.id).await, RequestStatus::Pending),
            "renewed: {renew}"
        );
        assert_eq!(
            broker.audit_events("automatically_approved").await,
            [] as [Value; 0]
        );
        let live = active_for(&broker, AGENT, REPO).await.unwrap();
        assert_eq!(live.permissions, set("contents:write"), "renewed: {renew}");
        let token = warden_broker::testkit::CapturingNotifier::token(&broker.capture.next().await);
        assert_eq!(broker.deny(&token).await.status, StatusCode::OK);
    }
}
