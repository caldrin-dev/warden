//! Exercise the owner's combined approval and rule ceremony through the real UI.

use axum::http::StatusCode;
use serde_json::{Value, json};
use ssh_key::{Algorithm, PrivateKey};
use warden_broker::agents::{AgentPublicKey, set_key_audited};
use warden_broker::testkit::{CapturingNotifier, TEST_START, TestBroker, TestResponse};
use warden_broker_proto::{Access, CreateRequest, CreatedResponse, Id};

pub(crate) const AGENT: &str = "bot";

/// What `AGENT` proves who it is with: a signing key, or a bearer key as text.
pub(crate) trait Credential {
    async fn post(&self, broker: &TestBroker, path: &str, body: &Value) -> TestResponse;
}

impl Credential for PrivateKey {
    async fn post(&self, broker: &TestBroker, path: &str, body: &Value) -> TestResponse {
        let body = body.to_string();
        broker
            .api_signed(self, AGENT, "POST", path, body.as_bytes())
            .await
    }
}

impl Credential for String {
    async fn post(&self, broker: &TestBroker, path: &str, body: &Value) -> TestResponse {
        broker.api_post_json(self, path, body).await
    }
}

pub(crate) async fn submit(
    broker: &TestBroker,
    key: &impl Credential,
    request: &CreateRequest,
) -> TestResponse {
    let body = serde_json::to_value(request).unwrap();
    key.post(broker, "/v1/requests", &body).await
}

pub(crate) async fn create(
    broker: &TestBroker,
    key: &impl Credential,
    request: &CreateRequest,
) -> CreatedResponse {
    let response = submit(broker, key, request).await;
    assert_eq!(response.status, StatusCode::CREATED, "{}", response.body);
    serde_json::from_value(response.json()).unwrap()
}

/// Ask for the passkey prompt of `review`, the page that `input` led to.
pub(crate) async fn begin(
    broker: &TestBroker,
    input: &Value,
    review: &TestResponse,
) -> TestResponse {
    assert_eq!(review.status, StatusCode::OK, "{}", review.body);
    let digest = review.body.split_once("data-digest=\"").unwrap().1;
    let digest = digest.split_once('"').unwrap().0;
    broker
        .post_json("/automatic/begin", &json!({"input":input,"digest":digest}))
        .await
}

/// Open the review of saved `rule` with the limit `cap`. Returns the page and the input
/// that saves what it shows.
pub(crate) async fn review_edit(
    broker: &TestBroker,
    rule: &Id,
    cap: &str,
) -> (TestResponse, Value) {
    let review = broker
        .get(&format!(
            "/automatic/review?agent={AGENT}&repositories=&extras=&cap={cap}&replace={rule}"
        ))
        .await;
    let input = json!({"approval":null,
        "rule":{"agent":AGENT,"repositories":[],"cap":cap,"extras":null,"expires_at":null,"replace":rule}});
    (review, input)
}

/// Give `agent` a new signing key, which is returned.
pub(crate) async fn change_agent_key(broker: &TestBroker, agent: &str) -> PrivateKey {
    let key = PrivateKey::random(
        &mut getrandom::rand_core::UnwrapErr(getrandom::SysRng),
        Algorithm::Ed25519,
    )
    .unwrap();
    let public = AgentPublicKey::parse(&key.public_key().to_openssh().unwrap()).unwrap();
    let state = broker.state();
    set_key_audited(
        &state.pool,
        &state.audit,
        &agent.parse().unwrap(),
        &public,
        TEST_START,
    )
    .await
    .unwrap();
    key
}

/// Submit `request` and sign the owner's approval of it with a rule. Returns the
/// request and the body that finishes the approval.
pub(crate) async fn sign_approval_with_rule(
    broker: &TestBroker,
    key: &impl Credential,
    request: &CreateRequest,
) -> (Id, Value) {
    let (id, finish, _) = sign_reviewed_rule(broker, key, request).await;
    (id, finish)
}

/// [`sign_approval_with_rule`], also with the page that the owner reviewed.
pub(crate) async fn sign_reviewed_rule(
    broker: &TestBroker,
    key: &impl Credential,
    request: &CreateRequest,
) -> (Id, Value, TestResponse) {
    let mut authenticator = broker.enroll_soft_passkey().await;
    let first = create(broker, key, request).await;
    assert_eq!(first.automatic, None);
    let token = CapturingNotifier::token(&broker.capture.next().await);
    let page = broker.get(&format!("/approve/{token}")).await;
    assert!(page.body.contains("Always approve…"));
    let review = broker.get(&format!("/approve/{token}/automatic")).await;
    let repositories = match &request.access {
        Access::GithubToken(github) => github.repositories.as_slice(),
        _ => &[],
    };
    let input = json!({
        "approval":{"token":token,"window":request.window},
        "rule":{"agent":AGENT,"repositories":repositories,"cap":"15m","extras":null,"expires_at":null,"replace":null}
    });
    let begun = begin(broker, &input, &review).await;
    let (ceremony, credential) = TestBroker::sign(&mut authenticator, &begun);
    let finish = json!({"input":input,"ceremony":ceremony,"credential":credential});
    (first.id, finish, review)
}

pub(crate) async fn enable(
    broker: &TestBroker,
    key: &impl Credential,
    request: &CreateRequest,
) -> (Id, Id) {
    let (id, finish) = sign_approval_with_rule(broker, key, request).await;
    let finished = broker.post_json("/automatic/finish", &finish).await;
    assert_eq!(finished.status, StatusCode::OK, "{}", finished.body);
    let enabled = broker.audit_events("automatic_rule_enabled").await;
    let rule = serde_json::from_value(enabled.last().unwrap()["rule_id"].clone()).unwrap();
    (id, rule)
}

pub(crate) async fn revoke(broker: &TestBroker, key: &PrivateKey, grant: &Id) {
    let response = broker
        .api_signed(
            key,
            AGENT,
            "POST",
            &format!("/v1/grants/{grant}/revoke"),
            &[],
        )
        .await;
    assert_eq!(response.status, StatusCode::NO_CONTENT, "{}", response.body);
}
