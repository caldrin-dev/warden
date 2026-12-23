//! Minting under a grant: what is returned, what is refused and what the audit log
//! holds. GitHub is a local HTTPS server that answers as each test scripts.

use std::sync::Arc;

use axum::http::StatusCode;
use serde_json::{Value, json};
use warden_broker::github_app::GithubApi;
use warden_broker::policy::GithubAppKey;
use warden_broker::requests::Clock as _;
use warden_broker::testkit::github_app::{
    APP_ID, INSTALLATION_ID, RSA2048_PKCS8, minted_answer, token_answer,
};
use warden_broker::testkit::upstream::{Gate, HttpsUpstream, Received, Scripted};
use warden_broker::testkit::wait::HANG;
use warden_broker::testkit::{TestBroker, TestResponse};
use warden_broker_proto::Window;
use warden_broker_proto::github_token::{
    AMBIGUOUS_GRANT, HOURLY_LIMIT, INSTALLATION_LOST, NO_ACTIVE_GRANT, OLD_CLIENT,
    REPOSITORY_UNREACHABLE,
};

use super::permissions::{WITH_CHECKS, set, set_default};
use super::{
    approve, approve_repositories, configured, entries, fake_github, github_calls, installation,
};

const TOKEN: &str = "ghs_test_0123456789";
/// Repository 1001, which the grant of [`granted`] covers.
const REPO_A: &str = "example-owner/example-repo";
/// Repository 1002.
const REPO_B: &str = "example-owner/homebrew-tap";

/// A broker whose GitHub is `upstream`, with an agent `bot` holding a 30-day grant.
/// Returns the agent's key and the grant.
async fn granted() -> (Arc<TestBroker>, HttpsUpstream, String, String) {
    let upstream = fake_github().await;
    let api = GithubApi::pinned(
        upstream.origin().parse().unwrap(),
        upstream.origin().parse().unwrap(),
        upstream.ca_pem().as_bytes().to_vec(),
    );
    let (broker, key) = configured(TestBroker::with_github_api(api).await).await;
    let grant = approve(&broker, &upstream, "bot", Window::D30).await;
    (Arc::new(broker), upstream, key, grant)
}

/// What GitHub answers when it creates a token for repository 1001 that ends an hour
/// after the broker's clock.
fn created(broker: &TestBroker, token: &str) -> Scripted {
    created_for(broker, token, 1001, REPO_A)
}

/// As [`created`], for the repository `(id, name)`.
fn created_for(broker: &TestBroker, token: &str, id: u64, name: &str) -> Scripted {
    minted_answer(token, broker.clock.now() + 3600, &[(id, name)])
}

async fn mint(broker: &TestBroker, key: &str) -> TestResponse {
    mint_for(broker, key, REPO_A).await
}

async fn mint_for(broker: &TestBroker, key: &str, repository: &str) -> TestResponse {
    broker
        .api_post_json(key, "/v1/github-token", &json!({"repository": repository}))
        .await
}

/// The requests that asked GitHub for a token to mint (the approval's own look at
/// a repository is not one of them), oldest first.
fn mint_calls(upstream: &HttpsUpstream) -> Vec<Received> {
    github_calls(upstream)
        .into_iter()
        .filter(|call| {
            let body: Value = serde_json::from_slice(&call.body).unwrap();
            body["permissions"]["contents"] == "write"
        })
        .collect()
}

/// The repository ids a mint call asked for.
fn asked_ids(call: &Received) -> Value {
    serde_json::from_slice::<Value>(&call.body).unwrap()["repository_ids"].clone()
}

fn assert_refused(broker: &TestBroker, resp: &TestResponse, status: StatusCode, says: &str) {
    assert_eq!(resp.status, status, "{}", resp.body);
    assert!(resp.body.contains(says), "{}", resp.body);
    assert!(!resp.body.contains("ghs_"), "{}", resp.body);
    let refused = entries(broker, "github_token_refused");
    let last = refused.last().expect("a refusal entry");
    assert!(
        last["reason"].as_str().unwrap().contains(says),
        "{last}: {says}"
    );
}

/// Start a mint that GitHub holds, and wait until GitHub has it.
async fn held_mint(
    broker: &Arc<TestBroker>,
    upstream: &HttpsUpstream,
    key: &str,
) -> (Gate, tokio::task::JoinHandle<TestResponse>) {
    let gate = Gate::new();
    upstream.script_github_token(created(broker, TOKEN).held_by(&gate));
    let expected = github_calls(upstream).len() as u64 + 1;
    let call = tokio::spawn({
        let broker = broker.clone();
        let key = key.to_owned();
        async move { mint(&broker, &key).await }
    });
    upstream.wait_for_github_token_calls(expected).await;
    (gate, call)
}

#[tokio::test]
async fn mints_are_capped_per_agent_per_hour() {
    let upstream = fake_github().await;
    let api = GithubApi::pinned(
        upstream.origin().parse().unwrap(),
        upstream.origin().parse().unwrap(),
        upstream.ca_pem().as_bytes().to_vec(),
    );
    let (broker, key) = configured(TestBroker::with_github(api, 2).await).await;
    approve(&broker, &upstream, "bot", Window::D30).await;
    for _ in 0..2 {
        upstream.script_github_token(created(&broker, TOKEN));
        let resp = mint(&broker, &key).await;
        assert_eq!(resp.status, StatusCode::OK, "{}", resp.body);
    }
    let resp = mint(&broker, &key).await;
    assert_refused(&broker, &resp, StatusCode::TOO_MANY_REQUESTS, HOURLY_LIMIT);
    assert_eq!(
        mint_calls(&upstream).len(),
        2,
        "a refused mint costs GitHub nothing"
    );
    assert_eq!(entries(&broker, "github_token_minted").len(), 2);

    // The next hour starts afresh.
    let now = broker.clock.now();
    broker.clock.advance(3600 - now.rem_euclid(3600));
    upstream.script_github_token(created(&broker, TOKEN));
    let resp = mint(&broker, &key).await;
    assert_eq!(resp.status, StatusCode::OK, "{}", resp.body);
}

async fn revoke(broker: &TestBroker, grant: &str) {
    let revoked = broker
        .post_json(&format!("/grants/{grant}/revoke"), &json!({}))
        .await;
    assert_eq!(revoked.status, StatusCode::OK, "{}", revoked.body);
}

#[tokio::test]
async fn mint_returns_token_under_grant() {
    let (broker, upstream, key, grant) = granted().await;
    upstream.script_github_token(created(&broker, TOKEN));
    let resp = mint(&broker, &key).await;
    assert_eq!(resp.status, StatusCode::OK, "{}", resp.body);
    let token = resp.json();
    assert_eq!(token["token"], TOKEN);
    assert_eq!(token["grant_id"], grant);
    assert_eq!(token["expires_at"], broker.clock.now() + 3600);
    assert_eq!(token["repository"], REPO_A);
    assert_eq!(token["repository_id"], 1001);

    let received = mint_calls(&upstream);
    assert_eq!(received.len(), 1);
    assert_eq!(
        received[0].path_and_query,
        format!("/app/installations/{INSTALLATION_ID}/access_tokens")
    );

    let minted = entries(&broker, "github_token_minted");
    assert_eq!(minted.len(), 1);
    assert_eq!(minted[0]["grant_id"], grant);
    assert_eq!(minted[0]["agent"], "bot");
    assert_eq!(minted[0]["installation_id"], INSTALLATION_ID);
    assert_eq!(
        minted[0]["permissions"],
        json!([
            "contents:write",
            "issues:write",
            "metadata:read",
            "pull_requests:write"
        ])
    );
    assert_eq!(minted[0]["expires_at"], token["expires_at"]);
    assert_eq!(entries(&broker, "github_token_refused"), [] as [Value; 0]);
}

#[tokio::test]
async fn mint_without_grant_is_403_and_audited() {
    let (broker, key) = configured(TestBroker::new().await).await;
    let resp = mint(&broker, &key).await;
    assert_refused(&broker, &resp, StatusCode::FORBIDDEN, NO_ACTIVE_GRANT);
    let refused = entries(&broker, "github_token_refused");
    assert_eq!(refused[0]["agent"], "bot");
    assert_eq!(refused[0]["grant_id"], Value::Null);
    assert_eq!(entries(&broker, "github_token_minted"), [] as [Value; 0]);
}

#[tokio::test]
async fn mint_after_revoke_is_403() {
    let (broker, upstream, key, grant) = granted().await;
    revoke(&broker, &grant).await;
    let resp = mint(&broker, &key).await;
    assert_refused(&broker, &resp, StatusCode::FORBIDDEN, NO_ACTIVE_GRANT);
    assert!(mint_calls(&upstream).is_empty(), "GitHub was never asked");
}

#[tokio::test]
async fn mint_after_the_window_is_403() {
    let (broker, upstream, key, _) = granted().await;
    broker.clock.advance(30 * 86_400);
    let resp = mint(&broker, &key).await;
    assert_refused(&broker, &resp, StatusCode::FORBIDDEN, NO_ACTIVE_GRANT);
    assert!(mint_calls(&upstream).is_empty());
}

#[tokio::test]
async fn a_body_that_does_not_name_a_repository_is_refused_and_audited() {
    let (broker, upstream, key, _) = granted().await;
    for body in [
        json!({"repositories": ["x"]}),
        json!({"repository": "example-owner/example-repo", "extra": 1}),
        json!({"repository": "not a repository"}),
        json!({"repository": 7}),
        json!([]),
        json!("{}"),
        json!(null),
    ] {
        let resp = broker.api_post_json(&key, "/v1/github-token", &body).await;
        assert_refused(
            &broker,
            &resp,
            StatusCode::BAD_REQUEST,
            "the request body is not valid",
        );
        assert!(!resp.body.contains("repositories"), "{}", resp.body);
        assert!(!resp.body.contains("extra"), "{}", resp.body);
    }
    assert!(mint_calls(&upstream).is_empty());
}

#[tokio::test]
async fn revoked_during_mint_not_returned() {
    let (broker, upstream, key, grant) = granted().await;
    let (gate, call) = held_mint(&broker, &upstream, &key).await;
    revoke(&broker, &grant).await;
    gate.open();
    let resp = call.await.unwrap();
    assert_refused(
        &broker,
        &resp,
        StatusCode::CONFLICT,
        "grant revoked during the call",
    );
    // The token existed, so it is on record, and so is that it was not given out.
    assert_eq!(entries(&broker, "github_token_minted").len(), 1);
    let refused = entries(&broker, "github_token_refused");
    assert_eq!(refused[0]["grant_id"], grant);
}

#[tokio::test]
async fn expired_during_mint_not_returned() {
    let (broker, upstream, key, _) = granted().await;
    let (gate, call) = held_mint(&broker, &upstream, &key).await;
    broker.clock.advance(30 * 86_400);
    gate.open();
    let resp = call.await.unwrap();
    assert_refused(
        &broker,
        &resp,
        StatusCode::CONFLICT,
        "grant expired during the call",
    );
    assert_eq!(entries(&broker, "github_token_minted").len(), 1);
}

#[tokio::test]
async fn replaced_during_mint_not_returned() {
    let (broker, upstream, key, old) = granted().await;
    let (gate, call) = held_mint(&broker, &upstream, &key).await;
    let new = approve(&broker, &upstream, "bot", Window::D7).await;
    assert_ne!(new, old);
    gate.open();
    let resp = call.await.unwrap();
    assert_refused(
        &broker,
        &resp,
        StatusCode::CONFLICT,
        "grant revoked during the call",
    );
    assert_eq!(entries(&broker, "github_token_refused")[0]["grant_id"], old);
}

#[tokio::test]
async fn app_changed_since_approval_is_409() {
    let (broker, upstream, key, _) = granted().await;
    let other = GithubAppKey::new(APP_ID.to_owned(), INSTALLATION_ID + 1, RSA2048_PKCS8).unwrap();
    broker.backend.set_github_app(Some(other));
    let resp = mint(&broker, &key).await;
    assert_refused(
        &broker,
        &resp,
        StatusCode::CONFLICT,
        "the GitHub App changed; request a new grant",
    );
    assert!(mint_calls(&upstream).is_empty(), "no token for another App");
}

#[tokio::test]
async fn upstream_failure_is_503_without_echo_and_audited() {
    let (broker, upstream, key, grant) = granted().await;
    upstream.script_github_token(Scripted::with_body(
        401,
        r#"{"message":"bad credentials ghs_test_echoed eyJecho"}"#,
    ));
    let resp = mint(&broker, &key).await;
    assert_refused(
        &broker,
        &resp,
        StatusCode::SERVICE_UNAVAILABLE,
        "GitHub could not issue a token",
    );
    assert!(!resp.body.contains("echoed"), "{}", resp.body);
    assert!(!resp.body.contains("bad credentials"), "{}", resp.body);
    assert_eq!(
        entries(&broker, "github_token_refused")[0]["grant_id"],
        grant
    );
    assert_eq!(entries(&broker, "github_token_minted"), [] as [Value; 0]);
}

#[tokio::test]
async fn backend_failure_is_503_with_a_fixed_message() {
    let (broker, upstream, key, _) = granted().await;
    broker
        .backend
        .set_github_app_outage(Some("vault host vault.internal.example refused"));
    let resp = mint(&broker, &key).await;
    assert_refused(
        &broker,
        &resp,
        StatusCode::SERVICE_UNAVAILABLE,
        "secret backend unavailable",
    );
    assert!(!resp.body.contains("vault"), "{}", resp.body);
    let log = warden_broker::testkit::audit_text(broker.audit_path());
    assert!(!log.contains("vault.internal"), "{log}");
    assert!(mint_calls(&upstream).is_empty());
}

#[tokio::test]
async fn audit_never_contains_token_or_jwt() {
    let (broker, upstream, key, _) = granted().await;
    upstream.script_github_token(created(&broker, TOKEN));
    assert_eq!(mint(&broker, &key).await.status, StatusCode::OK);
    upstream.script_github_token(Scripted::with_body(
        401,
        r#"{"message":"ghs_test_echoed eyJecho"}"#,
    ));
    assert_eq!(
        mint(&broker, &key).await.status,
        StatusCode::SERVICE_UNAVAILABLE
    );
    // The JWT really was sent, so the scan below could have caught it.
    let sent = mint_calls(&upstream);
    assert_eq!(sent.len(), 2);
    assert!(sent.iter().all(|call| {
        call.headers["authorization"]
            .to_str()
            .unwrap()
            .contains("eyJ")
    }));
    let log = warden_broker::testkit::audit_text(broker.audit_path());
    assert!(!log.contains("ghs_test"), "{log}");
    assert!(!log.contains("eyJ"), "{log}");
}

#[tokio::test]
async fn client_disconnect_still_audits() {
    let (broker, upstream, key, _) = granted().await;
    let (gate, call) = held_mint(&broker, &upstream, &key).await;
    // The agent goes away while GitHub still holds the call.
    call.abort();
    assert!(call.await.unwrap_err().is_cancelled());
    gate.open();
    tokio::time::timeout(HANG, async {
        while entries(&broker, "github_token_minted").is_empty() {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("the mint is recorded although nobody is waiting for it");
}

#[tokio::test]
async fn refusals_past_the_limit_are_counted_instead_of_listed() {
    let (broker, key) = configured(TestBroker::new().await).await;
    for _ in 0..33 {
        assert_eq!(mint(&broker, &key).await.status, StatusCode::FORBIDDEN);
    }
    assert_eq!(entries(&broker, "github_token_refused").len(), 30);
    broker.state().requests.flush_refusals(true).await;
    let held = entries(&broker, "github_token_refusals_held");
    assert_eq!(held.len(), 1);
    assert_eq!(held[0]["agent"], "bot");
    assert_eq!(held[0]["count"], 3);
}

#[tokio::test]
async fn hourly_limit_survives_restart() {
    let upstream = fake_github().await;
    let api = GithubApi::pinned(
        upstream.origin().parse().unwrap(),
        upstream.origin().parse().unwrap(),
        upstream.ca_pem().as_bytes().to_vec(),
    );
    let (broker, key) = configured(TestBroker::with_github(api, 2).await).await;
    broker
        .insert_scoped_github_grant("bot", &[("example-owner/example-repo", 1001)])
        .await;
    for _ in 0..2 {
        upstream.script_github_token(created(&broker, TOKEN));
        let resp = mint(&broker, &key).await;
        assert_eq!(resp.status, StatusCode::OK, "{}", resp.body);
    }
    let broker = broker.restart().await;
    let resp = mint(&broker, &key).await;
    assert_refused(&broker, &resp, StatusCode::TOO_MANY_REQUESTS, HOURLY_LIMIT);
    assert_eq!(mint_calls(&upstream).len(), 2);
    let minted = entries(&broker, "github_token_minted");
    assert_eq!(minted.len(), 2);
    assert_eq!(minted[0]["repository"], "example-owner/example-repo");
    assert_eq!(minted[0]["repository_id"], 1001);
}

#[tokio::test]
async fn info_says_scoped_github_tokens() {
    let broker = TestBroker::new().await;
    let resp = broker
        .api_send(
            axum::http::Request::get("/v1/info")
                .body(axum::body::Body::empty())
                .unwrap(),
        )
        .await;
    assert_eq!(resp.status, StatusCode::OK, "{}", resp.body);
    assert_eq!(resp.json()["scoped_github_tokens"], true);
}

#[tokio::test]
async fn mints_for_the_named_repository() {
    let (broker, upstream, key, grant) = granted().await;
    upstream.script_github_token(created(&broker, TOKEN));
    let resp = mint(&broker, &key).await;
    assert_eq!(resp.status, StatusCode::OK, "{}", resp.body);
    let token = resp.json();
    assert_eq!(token["repository"], REPO_A);
    assert_eq!(token["repository_id"], 1001);
    assert_eq!(token["grant_id"], grant);

    let calls = mint_calls(&upstream);
    assert_eq!(calls.len(), 1);
    assert_eq!(asked_ids(&calls[0]), json!([1001]));
    let minted = entries(&broker, "github_token_minted");
    assert_eq!(minted[0]["repository"], REPO_A);
    assert_eq!(minted[0]["repository_id"], 1001);
}

#[tokio::test]
async fn mint_finds_grant_in_any_case() {
    let (broker, upstream, key, grant) = granted().await;
    upstream.script_github_token(created(&broker, TOKEN));
    let resp = mint_for(&broker, &key, "Example-Owner/Example-Repo").await;
    assert_eq!(resp.status, StatusCode::OK, "{}", resp.body);
    let token = resp.json();
    // The answer names the repository as the grant stores it.
    assert_eq!(token["repository"], REPO_A);
    assert_eq!(token["grant_id"], grant);
    assert_eq!(asked_ids(&mint_calls(&upstream)[0]), json!([1001]));
}

#[tokio::test]
async fn mint_refuses_repository_without_grant() {
    let (broker, upstream, key, _) = granted().await;
    let resp = mint_for(&broker, &key, REPO_B).await;
    assert_refused(&broker, &resp, StatusCode::FORBIDDEN, NO_ACTIVE_GRANT);
    assert!(mint_calls(&upstream).is_empty(), "nothing went to GitHub");
}

#[tokio::test]
async fn mint_uses_the_right_grant_of_two() {
    let (broker, upstream, key, grant_a) = granted().await;
    let grant_b =
        approve_repositories(&broker, &upstream, "bot", Window::D30, &[(1002, REPO_B)]).await;
    assert_ne!(grant_a, grant_b, "the two do not overlap, so both stay");

    upstream.script_github_token(created_for(&broker, TOKEN, 1002, REPO_B));
    let resp = mint_for(&broker, &key, REPO_B).await;
    assert_eq!(resp.status, StatusCode::OK, "{}", resp.body);
    assert_eq!(resp.json()["grant_id"], grant_b);
    assert_eq!(resp.json()["repository_id"], 1002);

    upstream.script_github_token(created(&broker, TOKEN));
    let resp = mint_for(&broker, &key, REPO_A).await;
    assert_eq!(resp.status, StatusCode::OK, "{}", resp.body);
    assert_eq!(resp.json()["grant_id"], grant_a);

    let calls = mint_calls(&upstream);
    assert_eq!(asked_ids(&calls[0]), json!([1002]));
    assert_eq!(asked_ids(&calls[1]), json!([1001]));
    let minted = entries(&broker, "github_token_minted");
    assert_eq!(minted[0]["grant_id"], grant_b);
    assert_eq!(minted[1]["grant_id"], grant_a);
}

#[tokio::test]
async fn mint_refuses_two_grants_covering_one_id() {
    let (broker, upstream, key, _) = granted().await;
    // Approving never leaves two, so this one is written straight into the database.
    broker
        .insert_scoped_github_grant("bot", &[(REPO_A, 1001)])
        .await;
    let resp = mint(&broker, &key).await;
    assert_refused(&broker, &resp, StatusCode::CONFLICT, AMBIGUOUS_GRANT);
    assert!(mint_calls(&upstream).is_empty(), "nothing went to GitHub");
    assert_eq!(entries(&broker, "github_token_minted"), [] as [Value; 0]);
    let refused = entries(&broker, "github_token_refused");
    assert!(refused[0]["grant_id"].is_string(), "{refused:?}");
}

#[tokio::test]
async fn mint_refuses_github_answer_for_other_id() {
    let (broker, upstream, key, grant) = granted().await;
    // The repository was deleted and recreated, or renamed and replaced: GitHub
    // answers for another one. The token is discarded and not retried.
    upstream.script_github_token(created_for(&broker, TOKEN, 1002, REPO_B));
    let resp = mint(&broker, &key).await;
    assert_refused(&broker, &resp, StatusCode::CONFLICT, REPOSITORY_UNREACHABLE);
    assert_eq!(mint_calls(&upstream).len(), 1, "no retry");
    assert_eq!(entries(&broker, "github_token_minted"), [] as [Value; 0]);
    assert_eq!(
        entries(&broker, "github_token_refused")[0]["grant_id"],
        grant
    );
    let log = warden_broker::testkit::audit_text(broker.audit_path());
    assert!(!log.contains("ghs_"), "{log}");
}

#[tokio::test]
async fn mint_reports_unreachable_repository() {
    let (broker, upstream, key, grant) = granted().await;
    upstream.script_github_token(Scripted::with_body(
        422,
        r#"{"message":"repository ghs_test_echoed is gone"}"#,
    ));
    let resp = mint(&broker, &key).await;
    assert_refused(&broker, &resp, StatusCode::CONFLICT, REPOSITORY_UNREACHABLE);
    assert!(!resp.body.contains("echoed"), "{}", resp.body);
    assert_eq!(mint_calls(&upstream).len(), 1, "no retry");
    assert_eq!(entries(&broker, "github_token_minted"), [] as [Value; 0]);
    assert_eq!(
        entries(&broker, "github_token_refused")[0]["grant_id"],
        grant
    );
}

/// GitHub refuses the whole mint when the installation no longer holds a permission
/// of the grant: the refusal names what is missing, not the repository.
#[tokio::test]
async fn mint_names_the_permissions_the_installation_lost() {
    let (broker, upstream, key, grant) = granted().await;
    upstream.script_github_token(Scripted::with_body(
        422,
        r#"{"message":"ghs_test_echoed is not granted"}"#,
    ));
    upstream.script_github_installation(installation(&[
        ("contents", "read"),
        ("metadata", "read"),
        ("pull_requests", "write"),
        ("ghs_unknown", "write"),
    ]));
    let resp = mint(&broker, &key).await;
    assert_refused(
        &broker,
        &resp,
        StatusCode::CONFLICT,
        &format!("{INSTALLATION_LOST}contents:write,issues:write"),
    );
    assert!(!resp.body.contains("echoed"), "{}", resp.body);
    assert!(!resp.body.contains(REPOSITORY_UNREACHABLE), "{}", resp.body);
    assert_eq!(mint_calls(&upstream).len(), 1, "no retry");
    assert_eq!(entries(&broker, "github_token_minted"), [] as [Value; 0]);
    assert_eq!(
        entries(&broker, "github_token_refused")[0]["grant_id"],
        grant
    );
}

/// When the installation cannot be read, the cause is not known and the refusal
/// stays the general one.
#[tokio::test]
async fn mint_refused_with_an_unreadable_installation_stays_general() {
    let (broker, upstream, key, _) = granted().await;
    upstream.script_github_token(Scripted::with_body(422, r#"{"message":"gone"}"#));
    upstream.script_github_installation(Scripted::with_body(500, "{}"));
    let resp = mint(&broker, &key).await;
    assert_refused(&broker, &resp, StatusCode::CONFLICT, REPOSITORY_UNREACHABLE);
    assert_eq!(mint_calls(&upstream).len(), 1, "no retry");
}

/// Asking what warden offers for a repository has its own limit, and takes nothing
/// from the hour's tokens.
#[tokio::test]
async fn repository_questions_do_not_use_the_token_budget() {
    let upstream = fake_github().await;
    let api = GithubApi::pinned(
        upstream.origin().parse().unwrap(),
        upstream.origin().parse().unwrap(),
        upstream.ca_pem().as_bytes().to_vec(),
    );
    let (broker, key) = configured(TestBroker::with_github(api, 1).await).await;
    approve(&broker, &upstream, "bot", Window::D30).await;
    for name in ["one", "two", "three"] {
        upstream.script_github_token(Scripted::with_body(422, "{}"));
        let path = format!("/v1/offers/repository/example-owner/{name}");
        assert_eq!(broker.api_get(&key, &path).await.status, StatusCode::OK);
    }
    upstream.script_github_token(created(&broker, TOKEN));
    let resp = mint(&broker, &key).await;
    assert_eq!(resp.status, StatusCode::OK, "{}", resp.body);
}

/// A mint GitHub refuses as unreachable still costs the agent one of its hour's
/// tokens, as every call that reaches GitHub does.
#[tokio::test]
async fn unreachable_repository_costs_the_hourly_budget() {
    let upstream = fake_github().await;
    let api = GithubApi::pinned(
        upstream.origin().parse().unwrap(),
        upstream.origin().parse().unwrap(),
        upstream.ca_pem().as_bytes().to_vec(),
    );
    let (broker, key) = configured(TestBroker::with_github(api, 1).await).await;
    approve(&broker, &upstream, "bot", Window::D30).await;
    upstream.script_github_token(Scripted::with_body(422, r#"{"message":"gone"}"#));
    let resp = mint(&broker, &key).await;
    assert_refused(&broker, &resp, StatusCode::CONFLICT, REPOSITORY_UNREACHABLE);
    let resp = mint(&broker, &key).await;
    assert_refused(&broker, &resp, StatusCode::TOO_MANY_REQUESTS, HOURLY_LIMIT);
    assert_eq!(mint_calls(&upstream).len(), 1);
}

/// Past the hour's tokens, a call never reads the App's key. One that names permissions
/// reads nothing of its item; one that names none reads the default, once.
#[tokio::test]
async fn mints_over_the_hourly_limit_read_no_app() {
    let upstream = fake_github().await;
    let (broker, key) =
        configured(TestBroker::with_github(super::api_of(&upstream), 1).await).await;
    approve(&broker, &upstream, "bot", Window::D30).await;
    upstream.script_github_token(created(&broker, TOKEN));
    assert_eq!(mint(&broker, &key).await.status, StatusCode::OK);

    let keys = broker.backend.github_app_reads();
    for (body, reads) in [
        (
            json!({"repository": REPO_A, "permissions": "contents:read"}),
            0,
        ),
        (json!({"repository": REPO_A}), 1),
    ] {
        let before = broker.backend.github_item_reads();
        let resp = broker.api_post_json(&key, "/v1/github-token", &body).await;
        assert_refused(&broker, &resp, StatusCode::TOO_MANY_REQUESTS, HOURLY_LIMIT);
        assert_eq!(broker.backend.github_item_reads() - before, reads, "{body}");
    }
    assert_eq!(broker.backend.github_app_reads(), keys);
}

/// While 1Password cannot be read, calls that name no permissions use up none of the
/// hour's tokens, only the calls of the minute, which are counted before the read.
#[tokio::test]
async fn an_outage_costs_calls_that_name_no_permissions_a_minute_at_most() {
    const PER_MINUTE: usize = 600;
    let upstream = fake_github().await;
    let (broker, key) =
        configured(TestBroker::with_github(super::api_of(&upstream), 1).await).await;
    approve(&broker, &upstream, "bot", Window::D30).await;

    broker
        .backend
        .set_github_app_outage(Some("1Password is down"));
    broker
        .backend
        .set_github_permissions_outage(Some("1Password is down"));
    for call in 0..PER_MINUTE {
        let resp = mint(&broker, &key).await;
        assert_eq!(
            resp.status,
            StatusCode::SERVICE_UNAVAILABLE,
            "{call}: {}",
            resp.body
        );
    }
    let reads = broker.backend.github_item_reads();
    let limited = mint(&broker, &key).await;
    assert_eq!(limited.status, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(limited.header("retry-after"), "60");
    assert_eq!(broker.backend.github_item_reads(), reads);

    broker.backend.set_github_app_outage(None);
    broker.backend.set_github_permissions_outage(None);
    broker.clock.advance(60);
    upstream.script_github_token(created(&broker, TOKEN));
    let resp = mint(&broker, &key).await;
    assert_eq!(resp.status, StatusCode::OK, "{}", resp.body);
}

#[tokio::test]
async fn old_cli_body_says_upgrade() {
    let (broker, upstream, key, _) = granted().await;
    let resp = broker
        .api_post_json(&key, "/v1/github-token", &json!({}))
        .await;
    assert_refused(&broker, &resp, StatusCode::BAD_REQUEST, OLD_CLIENT);
    assert!(mint_calls(&upstream).is_empty());
}

#[tokio::test]
async fn hourly_limit_is_per_agent_across_grants() {
    let upstream = fake_github().await;
    let api = GithubApi::pinned(
        upstream.origin().parse().unwrap(),
        upstream.origin().parse().unwrap(),
        upstream.ca_pem().as_bytes().to_vec(),
    );
    let (broker, key) = configured(TestBroker::with_github(api, 2).await).await;
    approve(&broker, &upstream, "bot", Window::D30).await;
    approve_repositories(&broker, &upstream, "bot", Window::D30, &[(1002, REPO_B)]).await;
    upstream.script_github_token(created(&broker, TOKEN));
    assert_eq!(mint_for(&broker, &key, REPO_A).await.status, StatusCode::OK);
    upstream.script_github_token(created_for(&broker, TOKEN, 1002, REPO_B));
    assert_eq!(mint_for(&broker, &key, REPO_B).await.status, StatusCode::OK);
    let paid = upstream.received().len();
    for repository in [REPO_A, REPO_B] {
        let resp = mint_for(&broker, &key, repository).await;
        assert_refused(&broker, &resp, StatusCode::TOO_MANY_REQUESTS, HOURLY_LIMIT);
    }
    // warden-47s. A narrower rank normally needs an extra GitHub lookup.
    let narrowed = broker
        .api_post_json(
            &key,
            "/v1/github-token",
            &json!({"repository": REPO_A, "permissions": "contents:read"}),
        )
        .await;
    assert_refused(
        &broker,
        &narrowed,
        StatusCode::TOO_MANY_REQUESTS,
        HOURLY_LIMIT,
    );
    assert_eq!(upstream.received().len(), paid);
    assert_eq!(mint_calls(&upstream).len(), 2);
}

/// A broker whose default is [`WITH_CHECKS`] and an agent `bot` holding a grant that
/// was approved under it. Returns the broker, GitHub and the agent's key.
async fn granted_with_checks() -> (Arc<TestBroker>, HttpsUpstream, String) {
    let upstream = fake_github().await;
    let api = GithubApi::pinned(
        upstream.origin().parse().unwrap(),
        upstream.origin().parse().unwrap(),
        upstream.ca_pem().as_bytes().to_vec(),
    );
    let (broker, key) = configured(TestBroker::with_github_api(api).await).await;
    set_default(&broker, WITH_CHECKS);
    approve(&broker, &upstream, "bot", Window::D30).await;
    (Arc::new(broker), upstream, key)
}

/// The permissions a mint call asked GitHub for, as `name:level` in name order.
fn asked_permissions(call: &Received) -> Vec<String> {
    let body: Value = serde_json::from_slice(&call.body).unwrap();
    let mut asked: Vec<String> = body["permissions"]
        .as_object()
        .unwrap()
        .iter()
        .map(|(name, level)| format!("{name}:{}", level.as_str().unwrap()))
        .collect();
    asked.sort();
    asked
}

fn answer_with(broker: &TestBroker, permissions: &[(&str, &str)]) -> Scripted {
    token_answer(
        TOKEN,
        broker.clock.now() + 3600,
        &[(1001, REPO_A)],
        permissions,
        "selected",
    )
}

#[tokio::test]
async fn plain_mint_follows_the_current_default_named_mint_the_grant() {
    let (broker, upstream, key) = granted_with_checks().await;
    // The owner narrows the default after the approval: a mint that names nothing
    // gets the default as it is now, limited to what the grant holds.
    set_default(&broker, "contents:write,metadata:read");
    upstream.script_github_token(answer_with(
        &broker,
        &[("contents", "write"), ("metadata", "read")],
    ));
    let resp = mint(&broker, &key).await;
    assert_eq!(resp.status, StatusCode::OK, "{}", resp.body);
    let calls = mint_calls(&upstream);
    assert_eq!(calls.len(), 1);
    assert_eq!(
        asked_permissions(&calls[0]).join(","),
        "contents:write,metadata:read",
        "the narrowed default, not the grant's set"
    );
    assert_eq!(resp.json()["permissions"], "contents:write,metadata:read");

    // A mint that names the grant's whole set still gets it.
    upstream.script_github_token(answer_with(
        &broker,
        &[
            ("checks", "read"),
            ("contents", "write"),
            ("issues", "write"),
            ("metadata", "read"),
            ("pull_requests", "write"),
        ],
    ));
    let resp = broker
        .api_post_json(
            &key,
            "/v1/github-token",
            &json!({"repository": REPO_A, "permissions": WITH_CHECKS}),
        )
        .await;
    assert_eq!(resp.status, StatusCode::OK, "{}", resp.body);
    let calls = mint_calls(&upstream);
    assert_eq!(asked_permissions(&calls[1]).join(","), WITH_CHECKS);
    assert_eq!(resp.json()["permissions"], WITH_CHECKS);
}

#[tokio::test]
async fn response_echoes_granted() {
    let (broker, upstream, key) = granted_with_checks().await;
    // GitHub grants less than was asked: no `checks`.
    upstream.script_github_token(answer_with(
        &broker,
        &[
            ("contents", "write"),
            ("issues", "write"),
            ("metadata", "read"),
            ("pull_requests", "write"),
        ],
    ));
    let resp = mint(&broker, &key).await;
    assert_eq!(resp.status, StatusCode::OK, "{}", resp.body);
    let granted = set(resp.json()["permissions"].as_str().unwrap());
    assert!(!granted.to_string().contains("checks"), "{granted}");
    let minted = entries(&broker, "github_token_minted");
    assert_eq!(
        minted[0]["permissions"],
        json!([
            "contents:write",
            "issues:write",
            "metadata:read",
            "pull_requests:write"
        ])
    );
}

#[tokio::test]
async fn legacy_grant_mints_legacy() {
    let (broker, upstream, key, _) = granted().await;
    set_default(&broker, WITH_CHECKS);
    upstream.script_github_token(created(&broker, TOKEN));
    let resp = mint(&broker, &key).await;
    assert_eq!(resp.status, StatusCode::OK, "{}", resp.body);
    let calls = mint_calls(&upstream);
    assert_eq!(
        asked_permissions(&calls[0]).join(","),
        "contents:write,issues:write,metadata:read,pull_requests:write"
    );
    assert_eq!(
        resp.json()["permissions"],
        "contents:write,issues:write,metadata:read,pull_requests:write"
    );
}

#[tokio::test]
async fn adding_an_account_keeps_the_old_grant_and_routes_the_same_repo_name() {
    let upstream = fake_github().await;
    let (broker, key) =
        configured(TestBroker::with_github(super::api_of(&upstream), 2).await).await;
    let old = approve(&broker, &upstream, "bot", Window::D30).await;
    let other = "example-org/example-repo";
    let second_id = INSTALLATION_ID + 1;
    broker.backend.set_github_accounts(vec![
        ("example-owner", super::github_app_key().0),
        (
            "example-org",
            GithubAppKey::new("987654".into(), second_id, RSA2048_PKCS8).unwrap(),
        ),
    ]);
    // Approval also reads this second App and its own installation.
    let mut second: Value =
        serde_json::from_slice(&super::installation_json(super::INSTALLATION)).unwrap();
    second["id"] = json!(second_id);
    second["app_id"] = json!(987_654);
    second["account"]["login"] = json!("example-org");
    upstream.answer_github_installation(Some(Scripted::with_body(200, second.to_string())));
    let new = approve_repositories(&broker, &upstream, "bot", Window::D30, &[(2001, other)]).await;
    upstream.answer_github_installation(Some(super::installation(super::INSTALLATION)));
    for (repo, id, installation, grant) in [
        (REPO_A, 1001, INSTALLATION_ID, old),
        (other, 2001, second_id, new),
    ] {
        upstream.script_github_token(created_for(&broker, TOKEN, id, repo));
        let resp = mint_for(&broker, &key, repo).await;
        assert_eq!(resp.status, StatusCode::OK);
        assert_eq!(resp.json()["grant_id"], grant);
        assert_eq!(
            upstream.received().last().unwrap().path_and_query,
            format!("/app/installations/{installation}/access_tokens")
        );
    }
    let limited = mint(&broker, &key).await;
    assert_refused(
        &broker,
        &limited,
        StatusCode::TOO_MANY_REQUESTS,
        HOURLY_LIMIT,
    );
}

#[tokio::test]
async fn changing_installation_during_mint_withholds_the_token() {
    let (broker, upstream, key, _) = granted().await;
    let (gate, call) = held_mint(&broker, &upstream, &key).await;
    broker.backend.set_github_app(Some(
        GithubAppKey::new(APP_ID.into(), INSTALLATION_ID + 1, RSA2048_PKCS8).unwrap(),
    ));
    gate.open();
    assert_refused(
        &broker,
        &call.await.unwrap(),
        StatusCode::CONFLICT,
        "the GitHub App changed",
    );
}

#[tokio::test]
async fn same_repository_id_under_a_new_owner_requires_new_approval() {
    let (broker, upstream, key, _) = granted().await;
    upstream.script_github_token(created_for(
        &broker,
        TOKEN,
        1001,
        "example-org/example-repo",
    ));
    assert_refused(
        &broker,
        &mint(&broker, &key).await,
        StatusCode::CONFLICT,
        REPOSITORY_UNREACHABLE,
    );
}
