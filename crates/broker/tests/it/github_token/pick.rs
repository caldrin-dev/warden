//! Which grant a token comes from when an agent holds several on one repository, and
//! with which permissions: a request that names none gets all that its grant holds, one
//! that names some gets those alone.

use std::sync::Arc;

use axum::http::StatusCode;
use serde_json::{Value, json};
use warden_broker::requests::Clock as _;
use warden_broker::testkit::github_app::token_answer;
use warden_broker::testkit::upstream::{Gate, HttpsUpstream, Scripted};
use warden_broker::testkit::{TestBroker, TestResponse};
use warden_broker_proto::Window;
use warden_broker_proto::github_token::OTHER_GRANT_APPLIES;

use super::extras::{REPO, allow, approve_with_extras};
use super::permissions::set_default;
use super::{approve, configured_on_fake, entries, github_calls, resolved};

const TOKEN: &str = "ghs_test_0123456789";

/// The owner's default in these tests.
const DEFAULT: &str = "contents:write,pull_requests:write";

/// All that the grant of [`with_actions`] holds.
const WITH_ACTIONS: [(&str, &str); 4] = [
    ("actions", "write"),
    ("contents", "write"),
    ("metadata", "read"),
    ("pull_requests", "write"),
];

/// [`WITH_ACTIONS`] as a mint call asks for it.
fn with_actions_asked() -> Value {
    WITH_ACTIONS.into_iter().collect()
}

/// A broker whose agent `bot` holds one grant for `REPO` with the default
/// [`DEFAULT`] and the extra `actions:write`. Returns the grant.
async fn with_actions() -> (Arc<TestBroker>, String, HttpsUpstream, String) {
    let (broker, key, upstream) = configured_on_fake().await;
    allow(&broker, DEFAULT, "actions:write");
    let grant = approve_with_extras(
        &broker,
        &upstream,
        Window::D7,
        "actions:write",
        &[("actions", "write")],
    )
    .await;
    (Arc::new(broker), key, upstream, grant)
}

/// A broker whose agent `bot` holds two grants for `REPO`: an everyday one for 30 days
/// and one with `workflows:write` for an hour. Returns both, everyday first.
async fn everyday_and_sensitive() -> (Arc<TestBroker>, String, HttpsUpstream, String, String) {
    let (broker, key, upstream) = configured_on_fake().await;
    allow(&broker, DEFAULT, "workflows:write");
    let everyday = approve(&broker, &upstream, "bot", Window::D30).await;
    let sensitive = approve_with_extras(
        &broker,
        &upstream,
        Window::H1,
        "workflows:write",
        &[("workflows", "write")],
    )
    .await;
    assert_ne!(everyday, sensitive, "other extras, so both stay");
    (Arc::new(broker), key, upstream, everyday, sensitive)
}

/// GitHub's answer to a mint for `REPO` with `granted`.
fn answer(broker: &TestBroker, granted: &[(&str, &str)]) -> Scripted {
    token_answer(
        TOKEN,
        broker.clock.now() + 3600,
        &[(1001, REPO)],
        granted,
        "selected",
    )
}

/// Mint for `REPO`, naming `permissions` if given.
async fn mint(broker: &TestBroker, key: &str, permissions: Option<&str>) -> TestResponse {
    let mut body = json!({"repository": REPO});
    if let Some(permissions) = permissions {
        body["permissions"] = json!(permissions);
    }
    broker.api_post_json(key, "/v1/github-token", &body).await
}

/// The calls that asked GitHub to mint, oldest first.
fn mint_calls(upstream: &HttpsUpstream) -> Vec<Value> {
    github_calls(upstream)
        .into_iter()
        .filter(|call| call.method == "POST" && call.path_and_query.ends_with("/access_tokens"))
        .map(|call| serde_json::from_slice::<Value>(&call.body).unwrap())
        .filter(|body| body["repository_ids"] == json!([1001]))
        .filter(|body| body["permissions"] != json!({"metadata": "read"}))
        .collect()
}

/// The permissions the last mint call asked GitHub for.
fn asked(upstream: &HttpsUpstream) -> Value {
    mint_calls(upstream).last().expect("a mint call")["permissions"].clone()
}

#[tokio::test]
async fn warden_47s_mint_only_narrows_to_a_supported_level() {
    let (broker, key, upstream) = configured_on_fake().await;
    let rights = "checks:write,workflows:write";
    allow(&broker, DEFAULT, rights);
    approve_with_extras(
        &broker,
        &upstream,
        Window::H1,
        rights,
        &[("checks", "write"), ("workflows", "write")],
    )
    .await;
    let refused = mint(&broker, &key, Some("workflows:read")).await;
    assert_eq!(refused.status, StatusCode::FORBIDDEN);
    assert_eq!(mint_calls(&upstream), [] as [Value; 0]);
    upstream.script_github_token(answer(&broker, &[("checks", "read"), ("metadata", "read")]));
    let accepted = mint(&broker, &key, Some("checks:read")).await;
    assert_eq!(accepted.status, StatusCode::OK);
    assert_eq!(asked(&upstream), json!({"checks":"read","metadata":"read"}));
}

#[tokio::test]
async fn new_permission_reaches_only_the_exact_approved_mint() {
    let (broker, key, upstream) = configured_on_fake().await;
    for ((name, level), minted) in [
        ("project_data_v2", "write"),
        ("repository_projects", "admin"),
    ]
    .into_iter()
    .zip(1..)
    {
        let right = format!("{name}:{level}");
        allow(&broker, DEFAULT, &right);
        let grant =
            approve_with_extras(&broker, &upstream, Window::H1, &right, &[(name, level)]).await;
        upstream.script_github_token(answer(&broker, &[(name, level), ("metadata", "read")]));
        let resp = mint(&broker, &key, Some(&right)).await;
        assert_eq!(resp.status, StatusCode::OK, "{}", resp.body);
        assert_eq!(resp.json()["grant_id"], grant);
        assert_eq!(asked(&upstream), json!({(name):level,"metadata":"read"}));
        let denied = mint(&broker, &key, Some("other_name:write")).await;
        assert_eq!(denied.status, StatusCode::FORBIDDEN);
        assert_eq!(mint_calls(&upstream).len(), minted);
    }
}

#[tokio::test]
async fn plain_request_gets_everything_its_grant_holds() {
    let (broker, key, upstream, grant) = with_actions().await;
    upstream.script_github_token(answer(&broker, &WITH_ACTIONS));
    let resp = mint(&broker, &key, None).await;
    assert_eq!(resp.status, StatusCode::OK, "{}", resp.body);
    assert_eq!(asked(&upstream), with_actions_asked());
    assert_eq!(
        resp.json()["permissions"],
        "actions:write,contents:write,metadata:read,pull_requests:write"
    );
    assert_eq!(resp.json()["grant_id"], grant);
}

/// What the owner approved is what the grant gives, until it ends or is revoked: a later
/// default is for later requests, a sensitive one too.
#[tokio::test]
async fn a_changed_default_changes_no_plain_token_of_a_live_grant() {
    let (broker, key, upstream, _) = with_actions().await;
    for default in [
        "contents:read",
        "contents:write,issues:write,pull_requests:write",
        "administration:write,contents:write,pull_requests:write,workflows:write",
    ] {
        set_default(&broker, default);
        upstream.script_github_token(answer(&broker, &WITH_ACTIONS));
        let resp = mint(&broker, &key, None).await;
        assert_eq!(resp.status, StatusCode::OK, "{default}: {}", resp.body);
        assert_eq!(asked(&upstream), with_actions_asked(), "{default}");
    }
}

#[tokio::test]
async fn named_extra_is_minted() {
    let (broker, key, upstream, grant) = with_actions().await;
    upstream.script_github_token(answer(
        &broker,
        &[("actions", "write"), ("metadata", "read")],
    ));
    let resp = mint(&broker, &key, Some("actions:write")).await;
    assert_eq!(resp.status, StatusCode::OK, "{}", resp.body);
    assert_eq!(
        asked(&upstream),
        json!({"actions": "write", "metadata": "read"})
    );
    assert_eq!(resp.json()["permissions"], "actions:write,metadata:read");
    assert_eq!(resp.json()["grant_id"], grant);
}

#[tokio::test]
async fn named_sensitive_uses_the_sensitive_grant() {
    let (broker, key, upstream, everyday, sensitive) = everyday_and_sensitive().await;
    upstream.script_github_token(answer(
        &broker,
        &[
            ("contents", "write"),
            ("metadata", "read"),
            ("workflows", "write"),
        ],
    ));
    let resp = mint(&broker, &key, Some("contents:write,workflows:write")).await;
    assert_eq!(resp.status, StatusCode::OK, "{}", resp.body);
    assert_eq!(resp.json()["grant_id"], sensitive);

    // Naming only what the everyday grant holds uses the everyday grant.
    upstream.script_github_token(answer(
        &broker,
        &[("contents", "write"), ("metadata", "read")],
    ));
    let resp = mint(&broker, &key, Some("contents:write")).await;
    assert_eq!(resp.status, StatusCode::OK, "{}", resp.body);
    assert_eq!(resp.json()["grant_id"], everyday);

    // Naming nothing uses the one that holds the extra the owner approved, as `git push`
    // must have it.
    upstream.script_github_token(answer(
        &broker,
        &[
            ("contents", "write"),
            ("metadata", "read"),
            ("pull_requests", "write"),
            ("workflows", "write"),
        ],
    ));
    let resp = mint(&broker, &key, None).await;
    assert_eq!(resp.status, StatusCode::OK, "{}", resp.body);
    assert_eq!(resp.json()["grant_id"], sensitive);
    assert_eq!(
        asked(&upstream),
        json!({"contents": "write", "metadata": "read", "pull_requests": "write", "workflows": "write"})
    );

    let minted = entries(&broker, "github_token_minted").await;
    let from: Vec<&Value> = minted.iter().map(|entry| &entry["grant_id"]).collect();
    assert_eq!(
        from,
        [&json!(sensitive), &json!(everyday), &json!(sensitive)]
    );
}

#[tokio::test]
async fn sensitive_grant_revoked_during_mint_gives_nothing() {
    let (broker, key, upstream, everyday, sensitive) = everyday_and_sensitive().await;
    let gate = Gate::new();
    upstream.script_github_token(
        answer(
            &broker,
            &[
                ("contents", "write"),
                ("metadata", "read"),
                ("workflows", "write"),
            ],
        )
        .held_by(&gate),
    );
    let expected = github_calls(&upstream).len() as u64 + 1;
    let call = tokio::spawn({
        let broker = broker.clone();
        let key = key.clone();
        async move { mint(&broker, &key, Some("contents:write,workflows:write")).await }
    });
    upstream.wait_for_github_token_calls(expected).await;
    let revoked = broker
        .post_json(&format!("/grants/{sensitive}/revoke"), &json!({}))
        .await;
    assert_eq!(revoked.status, StatusCode::OK, "{}", revoked.body);
    gate.open();

    let resp = call.await.unwrap();
    assert_eq!(resp.status, StatusCode::CONFLICT, "{}", resp.body);
    assert!(
        resp.body.contains("grant revoked during the call"),
        "{}",
        resp.body
    );
    assert!(!resp.body.contains("ghs_"), "{}", resp.body);
    // The everyday grant still holds `contents:write`, but the mint named
    // `workflows:write`, so the recheck finds no grant holding it: nothing is given.
    let refused = entries(&broker, "github_token_refused").await;
    let last = refused.last().expect("a refusal entry");
    assert_eq!(last["grant_id"], sensitive.as_str());
    assert!(
        last["reason"]
            .as_str()
            .unwrap()
            .contains("grant revoked during the call"),
        "{last}"
    );

    // The everyday grant was left as it was, and mints.
    upstream.script_github_token(answer(
        &broker,
        &[
            ("contents", "write"),
            ("metadata", "read"),
            ("pull_requests", "write"),
        ],
    ));
    let resp = mint(&broker, &key, None).await;
    assert_eq!(resp.status, StatusCode::OK, "{}", resp.body);
    assert_eq!(resp.json()["grant_id"], everyday);
}

#[tokio::test]
async fn less_privileged_grant_approved_during_mint_withholds_the_token() {
    let (broker, key, upstream, held) = with_actions().await;
    let gate = Gate::new();
    upstream.script_github_token(
        answer(
            &broker,
            &[
                ("contents", "write"),
                ("metadata", "read"),
                ("pull_requests", "write"),
            ],
        )
        .held_by(&gate),
    );
    let expected = github_calls(&upstream).len() as u64 + 1;
    let call = tokio::spawn({
        let broker = broker.clone();
        let key = key.clone();
        async move { mint(&broker, &key, Some(DEFAULT)).await }
    });
    upstream.wait_for_github_token_calls(expected).await;
    // A grant without extras is less privileged, and other extras leave `held` live.
    let everyday = approve(&broker, &upstream, "bot", Window::D30).await;
    assert_ne!(everyday, held);
    gate.open();

    let resp = call.await.unwrap();
    assert_eq!(resp.status, StatusCode::CONFLICT, "{}", resp.body);
    assert!(resp.body.contains(OTHER_GRANT_APPLIES), "{}", resp.body);
    assert!(!resp.body.contains("ghs_"), "{}", resp.body);
    let refused = entries(&broker, "github_token_refused").await;
    let last = refused.last().expect("a refusal entry");
    assert_eq!(last["grant_id"], held.as_str());
    assert_eq!(last["reason"], OTHER_GRANT_APPLIES, "{last}");
    let revoked_at: Option<i64> = sqlx::query_scalar("SELECT revoked_at FROM grants WHERE id = $1")
        .bind(held.as_str())
        .fetch_one(&broker.state().pool)
        .await
        .unwrap();
    assert_eq!(revoked_at, None, "the first grant was not revoked");
}

/// The owner approves another extra while a plain `git push` waits for GitHub: the newer
/// grant serves such calls from then on, so the token of the older one is withheld.
#[tokio::test]
async fn newer_grant_approved_during_a_plain_mint_withholds_the_token() {
    let (broker, key, upstream, held) = with_actions().await;
    allow(&broker, DEFAULT, "actions:write,checks:read");
    broker.clock.advance(60);
    let gate = Gate::new();
    upstream.script_github_token(answer(&broker, &WITH_ACTIONS).held_by(&gate));
    let expected = github_calls(&upstream).len() as u64 + 1;
    let call = tokio::spawn({
        let broker = broker.clone();
        let key = key.clone();
        async move { mint(&broker, &key, None).await }
    });
    upstream.wait_for_github_token_calls(expected).await;
    let newer = approve_with_extras(
        &broker,
        &upstream,
        Window::D7,
        "checks:read",
        &[("actions", "write"), ("checks", "read")],
    )
    .await;
    assert_ne!(newer, held);
    gate.open();

    let resp = call.await.unwrap();
    assert_eq!(resp.status, StatusCode::CONFLICT, "{}", resp.body);
    assert!(resp.body.contains(OTHER_GRANT_APPLIES), "{}", resp.body);
    assert!(!resp.body.contains("ghs_"), "{}", resp.body);
    let refused = entries(&broker, "github_token_refused").await;
    assert_eq!(refused.last().unwrap()["grant_id"], held.as_str());

    // The call made again gets the newer grant's token.
    let checks = [
        ("checks", "read"),
        ("contents", "write"),
        ("metadata", "read"),
        ("pull_requests", "write"),
    ];
    upstream.script_github_token(answer(&broker, &checks));
    let again = mint(&broker, &key, None).await;
    assert_eq!(again.status, StatusCode::OK, "{}", again.body);
    assert_eq!(again.json()["grant_id"], newer);
}

#[tokio::test]
async fn mint_rechecks_the_app_without_another_separate_permissions_lookup() {
    let (broker, key, upstream, grant) = with_actions().await;
    let gate = Gate::new();
    upstream.script_github_token(answer(&broker, &WITH_ACTIONS).held_by(&gate));
    let expected = github_calls(&upstream).len() as u64 + 1;
    let call = tokio::spawn({
        let broker = broker.clone();
        let key = key.clone();
        async move { mint(&broker, &key, None).await }
    });
    upstream.wait_for_github_token_calls(expected).await;
    // The complete App still loads, including its default permissions.
    // Only the separate permissions lookup is unavailable.
    broker
        .backend
        .set_github_permissions_outage(Some("the vault is unreachable"));
    gate.open();

    let resp = call.await.unwrap();
    assert_eq!(resp.status, StatusCode::OK, "{}", resp.body);
    assert_eq!(resp.json()["grant_id"], grant);
}

#[tokio::test]
async fn warden_47s_a_valid_permission_cannot_be_reclassified_after_approval() {
    let (broker, key, upstream, grant) = with_actions().await;
    // The full set still covers this value. Only the original request tells
    // us that actions:write, not contents:write, was an extra.
    for mutation in [
        "UPDATE grants SET view = json_set(view,'$.access.extra_permissions','contents:write,metadata:read') WHERE id = $1",
        "DELETE FROM github_permissions WHERE request_id = (SELECT request_id FROM grants WHERE id = $1)",
    ] {
        let original: String = sqlx::query_scalar("SELECT view FROM grants WHERE id = $1")
            .bind(&grant)
            .fetch_one(&broker.state().pool)
            .await
            .unwrap();
        sqlx::query(mutation)
            .bind(&grant)
            .execute(&broker.state().pool)
            .await
            .unwrap();
        let before = upstream.received().len();
        let response = mint(&broker, &key, Some("actions:write")).await;
        assert_eq!(
            response.status,
            StatusCode::INTERNAL_SERVER_ERROR,
            "{mutation}"
        );
        let renewed = broker
            .post_json(&format!("/grants/{grant}/renew"), &json!({}))
            .await;
        assert_eq!(
            renewed.status,
            StatusCode::INTERNAL_SERVER_ERROR,
            "{mutation}"
        );
        assert_eq!(upstream.received().len(), before);
        sqlx::query("UPDATE grants SET view = $1 WHERE id = $2")
            .bind(original)
            .bind(&grant)
            .execute(&broker.state().pool)
            .await
            .unwrap();
    }
}

#[tokio::test]
async fn unreadable_grant_permissions_refuse() {
    let (broker, key, upstream, _, sensitive) = everyday_and_sensitive().await;
    let pool = &broker.state().pool;
    let view: String = sqlx::query_scalar("SELECT view FROM grants WHERE id = $1")
        .bind(sensitive.as_str())
        .fetch_one(pool)
        .await
        .unwrap();
    let newer = view.replace("workflows:write", "new_thing:write,workflows:write");
    assert_ne!(newer, view);
    sqlx::query("UPDATE grants SET view = $1 WHERE id = $2")
        .bind(newer)
        .bind(sensitive.as_str())
        .execute(pool)
        .await
        .unwrap();

    // The everyday grant would serve a plain mint, but the sensitive one cannot be
    // read: skipping it would hide the corruption, so the mint refuses.
    let before = upstream.received().len();
    let resp = mint(&broker, &key, None).await;
    assert_eq!(
        resp.status,
        StatusCode::INTERNAL_SERVER_ERROR,
        "{}",
        resp.body
    );
    assert!(!resp.body.contains("new_thing"), "{}", resp.body);
    assert_eq!(upstream.received().len(), before, "GitHub was not asked");
    assert_eq!(
        entries(&broker, "github_token_minted").await,
        [] as [Value; 0]
    );
}

#[tokio::test]
async fn unreadable_grant_extras_refuse() {
    let (broker, key, upstream, _, sensitive) = everyday_and_sensitive().await;
    // Only the extras: the permissions still read, so only the pick's strict read of
    // the extras can refuse.
    sqlx::query(
        "UPDATE grants SET view = json_set(view, '$.access.extra_permissions', \
                 'new_thing:write,workflows:write') WHERE id = $1",
    )
    .bind(sensitive.as_str())
    .execute(&broker.state().pool)
    .await
    .unwrap();

    // The everyday grant would serve a plain mint, but the sensitive one cannot be
    // read: skipping it would hide the corruption, so the mint refuses.
    let before = upstream.received().len();
    let resp = mint(&broker, &key, None).await;
    assert_eq!(
        resp.status,
        StatusCode::INTERNAL_SERVER_ERROR,
        "{}",
        resp.body
    );
    assert!(!resp.body.contains("new_thing"), "{}", resp.body);
    assert_eq!(upstream.received().len(), before, "GitHub was not asked");
    assert_eq!(
        entries(&broker, "github_token_minted").await,
        [] as [Value; 0]
    );
}

/// Nothing says what the everyday grant gives, or even that it is a GitHub grant, so the
/// sensitive one must not stand in for it. Another agent mints on, and so does this one
/// once the owner has revoked the damaged grant.
#[tokio::test]
async fn a_damaged_grant_refuses_its_agents_mints_until_it_is_revoked() {
    let (broker, key, upstream, mut everyday, _) = everyday_and_sensitive().await;
    let helper = broker.add_agent("helper").await;
    approve(&broker, &upstream, "helper", Window::D30).await;
    for (n, sql) in [
        "UPDATE grants SET view = 'planted' WHERE id = $1",
        "UPDATE grants SET view = json_set(view, '$.access.kind', 'planted') WHERE id = $1",
    ]
    .into_iter()
    .enumerate()
    {
        if n > 0 {
            // The sensitive one is still there.
            upstream.clear_github_tokens();
            everyday = approve(&broker, &upstream, "bot", Window::D30).await;
        }
        let waiting = TestBroker::github_token_request("push the fix", Window::H1, &[REPO]);
        let (_, token) = broker.create_request("bot", waiting).await;
        sqlx::query(sql)
            .bind(everyday.as_str())
            .execute(&broker.state().pool)
            .await
            .unwrap();

        upstream.script_github_token(resolved(&broker, &[(1001, REPO)]));
        let page = broker.get(&format!("/approve/{token}")).await;
        assert_eq!(page.status, StatusCode::CONFLICT, "{sql}: {}", page.body);
        assert!(page.body.contains(&everyday), "{sql}: {}", page.body);
        assert!(!page.body.contains("planted"), "{sql}: {}", page.body);

        let before = upstream.received().len();
        for wanted in [None, Some("workflows:write")] {
            let refused = mint(&broker, &key, wanted).await;
            assert_eq!(
                refused.status,
                StatusCode::INTERNAL_SERVER_ERROR,
                "{sql}: {}",
                refused.body
            );
            assert!(!refused.body.contains("planted"), "{}", refused.body);
        }
        assert_eq!(upstream.received().len(), before, "GitHub was not asked");

        let granted = [
            ("contents", "write"),
            ("metadata", "read"),
            ("pull_requests", "write"),
        ];
        upstream.script_github_token(answer(&broker, &granted));
        let other = mint(&broker, &helper, None).await;
        assert_eq!(other.status, StatusCode::OK, "{sql}: {}", other.body);

        let revoked = broker
            .post_json(&format!("/grants/{everyday}/revoke"), &json!({}))
            .await;
        assert_eq!(revoked.status, StatusCode::OK, "{sql}: {}", revoked.body);
        upstream.script_github_token(answer(&broker, &granted));
        let minted = mint(&broker, &key, None).await;
        assert_eq!(minted.status, StatusCode::OK, "{sql}: {}", minted.body);
        assert_eq!(broker.deny(&token).await.status, StatusCode::OK, "{sql}");
    }
}

#[tokio::test]
async fn unreadable_default_refuses_a_plain_mint() {
    let (broker, key, upstream, _) = with_actions().await;
    // The App's key still reads, so only the refusal to compute the set without the
    // default keeps GitHub from being asked.
    broker
        .backend
        .set_github_permissions_outage(Some("the vault is unreachable"));
    let before = upstream.received().len();
    let resp = mint(&broker, &key, None).await;
    assert!(resp.status.is_server_error(), "{}", resp.body);
    assert_eq!(upstream.received().len(), before, "GitHub was not asked");
    assert_eq!(
        entries(&broker, "github_token_minted").await,
        [] as [Value; 0]
    );
}
