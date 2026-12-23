//! A rule can give a grant that the owner approved in part to a later request, which
//! lost nothing itself.

use warden_broker::requests::Choice;

use super::*;
use crate::github_token::permissions::set;

const OTHER: &str = "example-owner/other-repo";

#[tokio::test]
async fn a_reused_grant_is_not_told_with_what_another_request_lost() {
    let (broker, upstream, key) = start().await;
    enable(&broker, &upstream).await;
    // The rule does not match both repositories, so the owner is asked.
    let both = TestBroker::github_token_request("Push the fix", Window::H1, &[REPO, OTHER]);
    let asked = broker
        .api_signed(
            &key,
            AGENT,
            "POST",
            "/v1/requests?partial=1",
            &serde_json::to_vec(&both).unwrap(),
        )
        .await;
    let asked = parsed(&asked);
    assert_eq!(asked.automatic, None);
    let token = warden_broker::testkit::CapturingNotifier::token(&broker.capture.next().await);
    upstream.script_github_token(super::super::resolved(
        &broker,
        &[(1001, REPO), (1002, OTHER)],
    ));
    let choice = Choice {
        repositories: vec![1001],
        permissions: set(crate::github_token::extras::LEGACY)
            .iter()
            .map(|p| p.to_string())
            .collect(),
    };
    let target = broker
        .state()
        .requests
        .pending_with_choice(&token, Some(&choice))
        .await
        .unwrap()
        .destination_digest();
    let mut passkey = broker.enroll_soft_passkey().await;
    let begun = broker
        .post_json(
            &format!("/approve/{token}/begin"),
            &json!({"window": Window::H1, "target": target, "keep": {
                "repositories": choice.repositories, "permissions": choice.permissions,
            }}),
        )
        .await;
    let (ceremony, credential) = TestBroker::sign(&mut passkey, &begun);
    let done = broker.finish_approval(&token, &ceremony, &credential).await;
    assert_eq!(done.status, StatusCode::OK, "{}", done.body);
    let trimmed = granted(&broker, &asked.id).await;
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
    assert_eq!(granted(&broker, &asked.id).await.withheld, Some(withheld));
}
