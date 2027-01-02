//! Reviewing a saved rule again: a destination that changed, a rule that a new request
//! replaces, and how long each automatic approval may last (warden-49bn.7).

use crate::common::quiet;
use axum::http::StatusCode;
use serde_json::{Value, json};
use ssh_key::{Algorithm, PrivateKey};
use url::Url;
use warden_broker::policy::ValueFormat;
use warden_broker::testkit::{CapturingNotifier, FakeBackend, TestBroker, TestResponse};
use warden_broker_proto::{AutomaticApproval, CreateRequest, RequestStatus, Window};

use super::status;
use crate::common::automatic::{AGENT, begin, create, enable, review_edit, sign_reviewed_rule};

const CHANGED: &str = "the rule or its access changed after you reviewed it, so nothing was \
                       saved; reload and review it again";

/// The value of the API secret, which no page may show.
const API_SECRET: &str = "fixture-key-0123456789abcdef";

/// A CA made for this test, and its fingerprint from `openssl x509 -fingerprint -sha256`.
const CA_PEM: &str = "-----BEGIN CERTIFICATE-----
MIIBWjCCAQCgAwIBAgIUDqrpFSU7g9fQokRXYi9SZfBV43UwCgYIKoZIzj0EAwIw
EjEQMA4GA1UEAwwHVGVzdCBDQTAgFw0yNjEyMjYxNzQ4NDdaGA8yMTI2MTIwMjE3
NDg0N1owEjEQMA4GA1UEAwwHVGVzdCBDQTBZMBMGByqGSM49AgEGCCqGSM49AwEH
A0IABDyxez2mbt/qIct2SEJ7myqfSCU1ooGkcx/+LxOnz3jjSm41G6v5X2R1/85c
zXm+GjbvDcOQhtii0yWxhJd/Ke2jMjAwMB0GA1UdDgQWBBQbnG2WCX/Dn+YBJMgy
uLvzWZOIqzAPBgNVHRMBAf8EBTADAQH/MAoGCCqGSM49BAMCA0gAMEUCIQDf0gNI
s9IRA43drww31mA6R6zVHM9TMucdk8J2CsGOIAIgVQLEHeE0Bhw/0fEQMRYLSBWo
+0krahn2F1SSKPB3YI0=
-----END CERTIFICATE-----
";
const CA_FINGERPRINT: &str = "48:CC:FD:B4:A8:2D:FB:86:2E:0C:42:B1:4D:11:AA:81:\
                              38:60:EA:C4:0C:39:55:08:FB:A6:71:7D:F3:60:9F:0F";

/// Access whose destination can change, and how the owner sees that.
#[derive(Debug, Clone, Copy)]
enum Kind {
    SshHost,
    SshHostKey,
    Api,
    ApiHeaderAndCa,
    CommitSigning,
}

impl Kind {
    fn request(self, goal: &str) -> CreateRequest {
        match self {
            Self::SshHost | Self::SshHostKey => TestBroker::pi_request(goal, Window::M15),
            Self::Api | Self::ApiHeaderAndCa => {
                TestBroker::api_request("github", goal, Window::M15)
            }
            Self::CommitSigning => TestBroker::commit_signing_request(goal, Window::M15),
        }
    }

    /// Change the destination. Returns what the review must show of it.
    fn change(self, broker: &TestBroker) -> Vec<String> {
        match self {
            Self::SshHost => {
                let mut target = broker.backend.target("pi");
                target.host = "192.0.2.77".to_owned();
                broker.backend.set_target(target);
                vec!["192.0.2.10:22".to_owned(), "192.0.2.77:22".to_owned()]
            }
            Self::SshHostKey => {
                let target = FakeBackend::pi_target();
                let now = target.host_keys[0].fingerprint(ssh_key::HashAlg::Sha256);
                broker.backend.set_target(target);
                vec!["host keys changed".to_owned(), now.to_string()]
            }
            Self::ApiHeaderAndCa => {
                let mut policy = FakeBackend::example_api_secret();
                policy.format = ValueFormat::parse("Token {{secret}}").unwrap();
                policy.ca_pem = Some(CA_PEM.to_owned());
                broker.backend.set_api_secret(policy, API_SECRET);
                vec![
                    "pinned CA changed".to_owned(),
                    "authorization: Token {{secret}}".to_owned(),
                    CA_FINGERPRINT.to_owned(),
                ]
            }
            Self::Api => {
                let mut policy = FakeBackend::example_api_secret();
                policy.origin = Url::parse("https://new.example.com").unwrap().origin();
                broker.backend.set_api_secret(policy, API_SECRET);
                vec![
                    "https://api.example.com".to_owned(),
                    "https://new.example.com".to_owned(),
                    "none pinned".to_owned(),
                ]
            }
            Self::CommitSigning => {
                let shown = |broker: &TestBroker| {
                    let key = broker.backend.commit_signing_public_key();
                    key.fingerprint(ssh_key::HashAlg::Sha256).to_string()
                };
                let old = shown(broker);
                let key = PrivateKey::random(
                    &mut getrandom::rand_core::UnwrapErr(getrandom::SysRng),
                    Algorithm::Ed25519,
                )
                .unwrap();
                broker.backend.set_commit_signing_key(Some(key));
                vec![old, shown(broker)]
            }
        }
    }
}

async fn start() -> (TestBroker, PrivateKey) {
    let broker = TestBroker::new().await;
    broker
        .backend
        .set_api_secret(FakeBackend::example_api_secret(), API_SECRET);
    let key = broker.add_signing_agent(AGENT, Algorithm::Ed25519).await;
    (broker, key)
}

/// Make the request that finds the rule out of date, and deny it.
async fn stop_rule(broker: &TestBroker, key: &PrivateKey, request: &CreateRequest) {
    assert_eq!(create(broker, key, request).await.automatic, None);
    let token = CapturingNotifier::token(&broker.capture.next().await);
    assert_eq!(broker.deny(&token).await.status, StatusCode::OK);
}

async fn save(broker: &TestBroker, review: &TestResponse, input: &Value) {
    broker.enroll_default().await;
    let begun = begin(broker, input, review).await;
    let (ceremony, credential) = broker.sign_with_default(&begun).await;
    let finish = json!({"input": input, "ceremony": ceremony, "credential": credential});
    let saved = broker.post_json("/automatic/finish", &finish).await;
    assert_eq!(saved.status, StatusCode::OK, "{}", saved.body);
}

#[tokio::test]
async fn review_and_enable_clears_a_changed_destination() {
    let (broker, key) = quiet(start()).await;
    let (broker, key) = (&broker, &key);
    let host = broker.backend.target("pi");
    for kind in [
        Kind::SshHost,
        Kind::SshHostKey,
        Kind::Api,
        Kind::ApiHeaderAndCa,
        Kind::CommitSigning,
    ] {
        // Two kinds change the same destination, each from what it was at first.
        broker.backend.set_target(host.clone());
        broker
            .backend
            .set_api_secret(FakeBackend::example_api_secret(), API_SECRET);

        let (_, rule) = enable(broker, key, &kind.request("First")).await;
        let shown = kind.change(broker);
        stop_rule(broker, key, &kind.request("Stopped")).await;

        let (review, input) = review_edit(broker, &rule, "15m").await;
        for text in shown {
            assert!(
                review.body.contains(&text),
                "{kind:?}: {text}: {}",
                review.body
            );
        }
        assert!(!review.body.contains(API_SECRET), "{kind:?}");
        save(broker, &review, &input).await;

        let next = create(broker, key, &kind.request("Next")).await;
        assert_eq!(next.automatic, Some(AutomaticApproval::Granted), "{kind:?}");

        let enabled = broker.audit_events("automatic_rule_enabled").await;
        let rule = enabled.last().unwrap()["rule_id"].as_str().unwrap();
        let path = format!("/automatic/{rule}/delete");
        let deleted = broker.post_json(&path, &json!({})).await;
        assert_eq!(deleted.status, StatusCode::OK, "{kind:?}: {}", deleted.body);
    }
}

/// The owner approves the destination that the page showed, not a later one.
#[tokio::test]
async fn a_destination_that_changes_again_during_the_review_is_not_saved() {
    let (broker, key) = start().await;
    let kind = Kind::SshHostKey;
    let (_, rule) = enable(&broker, &key, &kind.request("First")).await;
    kind.change(&broker);
    stop_rule(&broker, &key, &kind.request("Stopped")).await;
    let mut authenticator = broker.enroll_soft_passkey().await;

    let (review, input) = review_edit(&broker, &rule, "15m").await;
    kind.change(&broker);
    let refused = begin(&broker, &input, &review).await;
    assert_eq!(refused.status, StatusCode::CONFLICT, "{}", refused.body);
    assert_eq!(refused.json()["error"], CHANGED);

    let (review, input) = review_edit(&broker, &rule, "15m").await;
    let begun = begin(&broker, &input, &review).await;
    let (ceremony, credential) = TestBroker::sign(&mut authenticator, &begun);
    kind.change(&broker);
    let finish = json!({"input": input, "ceremony": ceremony, "credential": credential});
    let refused = broker.post_json("/automatic/finish", &finish).await;
    assert_eq!(refused.status, StatusCode::CONFLICT, "{}", refused.body);
    assert_eq!(refused.json()["error"], CHANGED);
    assert_eq!(broker.audit_events("automatic_rule_enabled").await.len(), 1);
}

/// A rule that is not in review keeps its destination, so an edit of its limits cannot
/// quietly approve another one.
#[tokio::test]
async fn an_edit_of_an_enabled_rule_keeps_its_destination() {
    let (broker, key) = start().await;
    let kind = Kind::SshHost;
    let (_, rule) = enable(&broker, &key, &kind.request("First")).await;
    kind.change(&broker);
    let (review, input) = review_edit(&broker, &rule, "10m").await;
    assert!(!review.body.contains("192.0.2.77"), "{}", review.body);
    save(&broker, &review, &input).await;
    let next = create(&broker, &key, &kind.request("Next")).await;
    assert_eq!(next.automatic, None);
}

#[tokio::test]
async fn replaces_a_rule_in_review_from_a_new_request() {
    let (broker, key) = quiet(start()).await;
    let kind = Kind::SshHost;
    let (_, rule) = enable(&broker, &key, &kind.request("First")).await;
    kind.change(&broker);
    // This request marks the rule for review, and then replaces it.
    let host_key = broker.backend.target("pi").host_keys[0].fingerprint(ssh_key::HashAlg::Sha256);
    let (id, finish, review) = sign_reviewed_rule(&broker, &key, &kind.request("Again")).await;
    assert!(
        review.body.contains(&host_key.to_string()),
        "{}",
        review.body
    );
    let saved = broker.post_json("/automatic/finish", &finish).await;
    assert_eq!(saved.status, StatusCode::OK, "{}", saved.body);
    assert!(matches!(
        status(&broker, &id).await,
        RequestStatus::Approved(_)
    ));
    let enabled = broker.audit_events("automatic_rule_enabled").await;
    assert_eq!(enabled[1]["rule_id"], rule.as_str());
    assert_eq!(enabled[1]["revision"], 2);
    let next = create(&broker, &key, &kind.request("Next")).await;
    assert_eq!(next.automatic, Some(AutomaticApproval::Granted));

    // The owner paused this one, so a request does not replace it.
    let paused = broker
        .post_json(&format!("/automatic/{rule}/pause"), &json!({}))
        .await;
    assert_eq!(paused.status, StatusCode::OK, "{}", paused.body);
    let request = kind.request("While paused");
    assert_eq!(create(&broker, &key, &request).await.automatic, None);
    let token = CapturingNotifier::token(&broker.capture.next().await);
    let review = broker.get(&format!("/approve/{token}/automatic")).await;
    assert_eq!(review.status, StatusCode::BAD_REQUEST, "{}", review.body);
}

/// The refusal above a provider's limit is in `native::nomad`, with a real provider.
#[tokio::test]
async fn a_rule_can_give_more_than_an_hour_and_the_review_warns() {
    const WARNING: &str = "lasts longer than an hour";
    let (broker, key) = start().await;
    let (_, rule) = enable(&broker, &key, &TestBroker::pi_request("First", Window::M15)).await;
    let (review, _) = review_edit(&broker, &rule, "1h").await;
    assert_eq!(review.status, StatusCode::OK, "{}", review.body);
    assert!(!review.body.contains(WARNING), "{}", review.body);

    let (review, input) = review_edit(&broker, &rule, "4h").await;
    assert!(review.body.contains(WARNING), "{}", review.body);
    save(&broker, &review, &input).await;
    let next = create(&broker, &key, &TestBroker::pi_request("Next", Window::D1)).await;
    assert_eq!(next.automatic, Some(AutomaticApproval::Granted));
    let RequestStatus::Approved(grant) = status(&broker, &next.id).await else {
        panic!("expected approval")
    };
    assert_eq!(grant.not_after - grant.not_before, 4 * 3600);
}
