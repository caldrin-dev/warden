//! A rule means what the owner saw when they saved it: a default that is wider since does
//! not widen it.

use crate::common::quiet;
use serde_json::json;
use warden_broker::policy::GithubPermissionPolicy;
use warden_broker::testkit::TestBroker;
use warden_broker_proto::{AutomaticApproval, RequestStatus, Window};

use super::super::permissions::set;
use super::{
    AGENT, REPO, active_for, create, enable, enable_review, input, parsed, resolved, start, status,
};

/// The default that the rules are saved with.
const SAVED: &str = "contents:write,issues:write,pull_requests:write";

/// Each wider than [`SAVED`].
const WIDER: [&str; 2] = [
    "checks:read,contents:write,issues:write,pull_requests:write",
    "contents:write,issues:write,pull_requests:write,workflows:write",
];

/// Make `default` the owner's default, with no limit on extras.
fn set_default(broker: &TestBroker, default: &str) {
    broker
        .backend
        .set_github_permissions(Some(GithubPermissionPolicy {
            default: set(default),
            allowed_extras: None,
        }));
}

#[tokio::test]
async fn a_wider_default_stops_a_rule_for_a_repository_until_it_is_reviewed() {
    for wider in WIDER {
        let (broker, upstream, key) = quiet(start()).await;
        let rule = enable(&broker, &upstream).await;
        set_default(&broker, wider);
        let request = TestBroker::github_token_request("Push the fix", Window::M15, &[REPO]);
        let asked = parsed(&create(&broker, &key, &request).await);
        assert_eq!(asked.automatic, None, "{wider}");
        assert_eq!(status(&broker, &asked.id).await, RequestStatus::Pending);
        assert!(active_for(&broker, AGENT, REPO).await.is_none(), "{wider}");
        let stopped = broker.audit_events("automatic_rule_stopped").await;
        assert_eq!(stopped[0]["rule_id"], rule.as_str(), "{wider}");
        assert_eq!(stopped[0]["needs_review"], true, "{wider}");
    }
}

#[tokio::test]
async fn a_wider_default_does_not_widen_a_rule_for_selected_permissions() {
    for wider in WIDER {
        let (broker, upstream, key) = quiet(start()).await;
        let mut form = input();
        form["rule"]["repositories"] = json!([]);
        form["rule"]["installation"] = json!("example-owner");
        form["rule"]["extras"] = json!(SAVED);
        let review = broker.get(&format!("/automatic/review?agent=build-agent&repositories=&installation=example-owner&extras={SAVED}&cap=15m&scheduled=selected")).await;
        enable_review(&broker, None, form, &review).await;
        set_default(&broker, wider);
        let request = TestBroker::github_token_request("Push the fix", Window::M15, &[REPO]);
        let asked = parsed(&create(&broker, &key, &request).await);
        assert_eq!(asked.automatic, None, "{wider}");
        assert_eq!(status(&broker, &asked.id).await, RequestStatus::Pending);
        assert!(active_for(&broker, AGENT, REPO).await.is_none(), "{wider}");

        // It still approves what it was saved for.
        let cancelled = broker
            .state()
            .requests
            .cancel(&AGENT.parse().unwrap(), &asked.id)
            .await;
        assert!(cancelled.is_ok(), "{cancelled:?}");
        set_default(&broker, SAVED);
        resolved(&broker, &upstream, 1001);
        let approved = parsed(&create(&broker, &key, &request).await);
        assert_eq!(approved.automatic, Some(AutomaticApproval::Granted));
    }
}
