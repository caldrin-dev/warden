//! warden-umg: concurrent device clients share mints only within a live scope.

use crate::common::quiet;
use axum::body::Body;
use axum::http::{Request, StatusCode};
use serde_json::{Value, json};
use warden_broker::requests::Clock as _;
use warden_broker::testkit::github_app::minted_answer;
use warden_broker::testkit::upstream::{Gate, Scripted};
use warden_broker::testkit::{TestBroker, TestResponse, allow_fewer_token_calls};
use warden_broker_proto::Window;
use warden_broker_proto::github_token::{INSTALLATION_LOST, REPOSITORY_UNREACHABLE};

pub(super) const AGENT: &str = "build-agent";
const REPO: &str = "example-owner/example-repo";
pub(super) const REUSE: &str = "/v1/github-token?cache=reuse";
const REFRESH: &str = "/v1/github-token?cache=refresh";

/// Ask for a token as the device of [`AGENT`].
pub(super) async fn ask(broker: &TestBroker, path: &str, body: Value) -> TestResponse {
    broker
        .api_send(
            Request::post(path)
                .header("Authorization", "WardenDevice build-agent")
                .header(
                    "Tailscale-App-Capabilities",
                    r#"{"github.com/pecheriere/warden/device":[{"agent":"build-agent"}]}"#,
                )
                .header("Content-Type", "application/json")
                .body(Body::from(body.to_string()))
                .unwrap(),
        )
        .await
}

#[tokio::test]
async fn concurrent_helpers_share_the_last_mint_but_cannot_cross_scopes_or_revocation() {
    let upstream = super::fake_github().await;
    let (broker, _) =
        super::configured(TestBroker::with_github(super::api_of(&upstream), 1).await).await;
    let state = broker.state();
    warden_broker::agents::add_device(&state.pool, &state.audit, &AGENT.parse().unwrap())
        .await
        .unwrap();
    let other = "example-owner/another-repo";
    let grant = super::approve_repositories(
        &broker,
        &upstream,
        AGENT,
        Window::D7,
        &[(1001, REPO), (1002, other)],
    )
    .await;
    upstream.script_github_token(minted_answer(
        "ghs_device_0123456789",
        broker.clock.now() + 3600,
        &[(1001, REPO)],
    ));
    let get = || ask(&broker, REUSE, json!({"repository": REPO}));
    let (first, second) = tokio::join!(get(), get());
    for response in [first, second] {
        assert_eq!(response.status, StatusCode::OK, "{}", response.body);
        assert_eq!(response.json()["token"], "ghs_device_0123456789");
    }
    assert_eq!(broker.audit_events("github_token_minted").await.len(), 1);
    for (path, body) in [
        (REUSE, json!({"repository": other})),
        (
            REUSE,
            json!({"repository": REPO, "permissions":"contents:read"}),
        ),
        ("/v1/github-token", json!({"repository": REPO})),
        (REFRESH, json!({"repository": REPO})),
    ] {
        assert_eq!(
            ask(&broker, path, body).await.status,
            StatusCode::TOO_MANY_REQUESTS
        );
    }
    assert_eq!(get().await.status, StatusCode::OK);
    broker.backend.set_github_app(None);
    assert_ne!(get().await.status, StatusCode::OK);
    broker
        .backend
        .set_github_app(Some(warden_broker::testkit::github_app_key().0));
    assert_eq!(get().await.status, StatusCode::OK);
    let revoked = broker
        .post_json(&format!("/grants/{grant}/revoke"), &json!({}))
        .await;
    assert_eq!(revoked.status, StatusCode::OK);
    assert_eq!(get().await.status, StatusCode::FORBIDDEN);
    assert_eq!(super::github_calls(&upstream).len(), 2);
    super::approve(&broker, &upstream, AGENT, Window::D7).await;
    assert_eq!(get().await.status, StatusCode::TOO_MANY_REQUESTS);
}

#[tokio::test]
async fn failed_device_mint_releases_its_reservation_and_blocks_overlapping_refresh() {
    let (broker, _, upstream) = super::configured_on_fake().await;
    let state = broker.state();
    warden_broker::agents::add_device(&state.pool, &state.audit, &AGENT.parse().unwrap())
        .await
        .unwrap();
    super::approve(&broker, &upstream, AGENT, Window::D7).await;
    let gate = Gate::new();
    upstream.script_github_token(Scripted::status(503).held_by(&gate));
    let get = || ask(&broker, REUSE, json!({"repository": REPO}));
    let overlap = async {
        upstream.wait_for_github_token_calls(2).await;
        let result = ask(&broker, REFRESH, json!({"repository": REPO})).await;
        gate.open();
        result
    };
    let (original, refresh) = tokio::join!(get(), overlap);
    assert_eq!(original.status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(refresh.status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(super::github_calls(&upstream).len(), 2);
    upstream.script_github_token(minted_answer(
        "ghs_device_0123456789",
        broker.clock.now() + 3600,
        &[(1001, REPO)],
    ));
    assert_eq!(get().await.status, StatusCode::OK);
    assert_eq!(broker.audit_events("github_token_minted").await.len(), 1);
}

/// A call that waits for another's mint is told why that mint was refused. It neither
/// mints itself nor spends one of the hour's mints.
#[tokio::test]
async fn a_waiting_call_gets_the_refusal_it_waited_for() {
    let (broker, _, upstream) = super::configured_on_fake().await;
    let state = broker.state();
    warden_broker::agents::add_device(&state.pool, &state.audit, &AGENT.parse().unwrap())
        .await
        .unwrap();
    let grant = super::approve(&broker, &upstream, AGENT, Window::D7).await;
    for (answer, status, error) in [
        (
            Scripted::with_body(422, r#"{"message":"ghs_test_echoed is gone"}"#),
            StatusCode::CONFLICT,
            REPOSITORY_UNREACHABLE,
        ),
        (
            Scripted::status(503),
            StatusCode::SERVICE_UNAVAILABLE,
            "GitHub could not issue a token; try again later",
        ),
    ] {
        let calls = super::github_calls(&upstream).len();
        let refusals = broker.audit_events("github_token_refused").await.len();
        let gate = Gate::new();
        upstream.script_github_token(answer.held_by(&gate));
        let get = || ask(&broker, REUSE, json!({"repository": REPO}));
        let second = async {
            let minting = u64::try_from(calls + 1).unwrap();
            upstream.wait_for_github_token_calls(minting).await;
            let release = async {
                broker.wait_for_token_waiters(1).await;
                gate.open();
            };
            tokio::join!(get(), release).0
        };
        let (first, second) = tokio::join!(get(), second);
        for response in [first, second] {
            assert_eq!(response.status, status, "{}", response.body);
            assert_eq!(response.json()["error"], error);
        }
        assert_eq!(super::github_calls(&upstream).len(), calls + 1);
        let refused = broker.audit_events("github_token_refused").await;
        assert_eq!(refused.len(), refusals + 2, "{refused:?}");
        for entry in &refused[refusals..] {
            assert_eq!(entry["reason"], error);
            assert_eq!(entry["grant_id"], grant);
        }
    }
}

/// A forced refresh that is refused says nothing about the token already held, which a
/// call that waited for it gets, as one made a moment later would.
#[tokio::test]
async fn a_call_that_waited_for_a_refused_refresh_gets_the_usable_token() {
    let (broker, _, upstream) = super::configured_on_fake().await;
    let state = broker.state();
    warden_broker::agents::add_device(&state.pool, &state.audit, &AGENT.parse().unwrap())
        .await
        .unwrap();
    super::approve(&broker, &upstream, AGENT, Window::D7).await;
    upstream.script_github_token(minted_answer(
        "ghs_device_0123456789",
        broker.clock.now() + 3600,
        &[(1001, REPO)],
    ));
    let get = || ask(&broker, REUSE, json!({"repository": REPO}));
    assert_eq!(get().await.status, StatusCode::OK);
    let gate = Gate::new();
    upstream.script_github_token(Scripted::status(503).held_by(&gate));
    let reuse = async {
        upstream.wait_for_github_token_calls(3).await;
        let release = async {
            broker.wait_for_token_waiters(1).await;
            gate.open();
        };
        tokio::join!(get(), release).0
    };
    let refresh = ask(&broker, REFRESH, json!({"repository": REPO}));
    let (refresh, reuse) = tokio::join!(refresh, reuse);
    assert_eq!(refresh.status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(reuse.status, StatusCode::OK, "{}", reuse.body);
    assert_eq!(reuse.json()["token"], "ghs_device_0123456789");
    assert_eq!(super::github_calls(&upstream).len(), 3);
}

/// Once the App lost a permission, a plain call goes on with the rest, and a call that names
/// the whole set is refused by name: neither gets the other's answer.
#[tokio::test]
async fn a_reduced_plain_token_never_answers_a_call_that_names_the_whole_set() {
    let (broker, _, upstream) = super::configured_on_fake().await;
    let state = broker.state();
    warden_broker::agents::add_device(&state.pool, &state.audit, &AGENT.parse().unwrap())
        .await
        .unwrap();
    super::approve(&broker, &upstream, AGENT, Window::D7).await;
    let left = [
        ("contents", "write"),
        ("metadata", "read"),
        ("pull_requests", "write"),
    ];
    upstream.answer_github_installation(Some(super::installation(&left)));
    upstream.script_github_token(Scripted::with_body(422, "{}"));
    upstream.script_github_token(super::token_answer(
        "ghs_device_0123456789",
        broker.clock.now() + 3600,
        &[(1001, REPO)],
        &left,
        "selected",
    ));
    let plain = || ask(&broker, REUSE, json!({"repository": REPO}));
    let reduced = plain().await;
    assert_eq!(reduced.status, StatusCode::OK, "{}", reduced.body);
    assert_eq!(reduced.json()["lost"], json!(["issues:write"]));

    upstream.script_github_token(Scripted::with_body(422, "{}"));
    let whole = "contents:write,issues:write,metadata:read,pull_requests:write";
    let named = json!({"repository": REPO, "permissions": whole});
    let refused = ask(&broker, REUSE, named).await;
    assert_eq!(refused.status, StatusCode::CONFLICT, "{}", refused.body);
    let why = format!("{INSTALLATION_LOST}issues:write");
    assert!(refused.body.contains(&why), "{}", refused.body);

    // The plain token stays in use, and still says what it lacks.
    let calls = super::github_calls(&upstream).len();
    let again = plain().await;
    assert_eq!(again.json()["token"], "ghs_device_0123456789");
    assert_eq!(again.json()["lost"], json!(["issues:write"]));
    assert_eq!(super::github_calls(&upstream).len(), calls);
}

/// Every answer from the device cache reads the App's item again, so that it follows
/// the policy; how often one agent can cause that is bounded.
#[tokio::test]
async fn cached_answers_are_limited_per_agent_before_the_app_is_read() {
    const PER_MINUTE: u64 = 20;
    let _fewer = allow_fewer_token_calls(PER_MINUTE);
    let (broker, _, upstream) = quiet(super::configured_on_fake()).await;
    let state = broker.state();
    warden_broker::agents::add_device(&state.pool, &state.audit, &AGENT.parse().unwrap())
        .await
        .unwrap();
    super::approve(&broker, &upstream, AGENT, Window::D7).await;
    upstream.script_github_token(minted_answer(
        "ghs_device_0123456789",
        broker.clock.now() + 3600,
        &[(1001, REPO)],
    ));
    let get = || ask(&broker, REUSE, json!({"repository": REPO}));
    for call in 0..PER_MINUTE {
        let response = get().await;
        assert_eq!(response.status, StatusCode::OK, "{call}: {}", response.body);
    }

    broker.clock.advance(20);
    let reads = broker.backend.github_item_reads();
    let says = "too many GitHub token calls: at most 20 every 60 s for all of this agent's \
                sessions. Try again in 40 s";
    for path in [REUSE, REFRESH] {
        let limited = ask(&broker, path, json!({"repository": REPO})).await;
        assert_eq!(limited.status, StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(limited.header("retry-after"), "40");
        assert_eq!(limited.json()["error"], says);
    }
    assert_eq!(broker.backend.github_item_reads(), reads);
    let refused = broker.audit_events("github_token_refused").await;
    assert_eq!(refused.len(), 2, "{refused:?}");
    assert_eq!(refused[0]["reason"], says);

    // Another agent has its own allowance, and this one is let through when it was told.
    let other = broker.add_agent("other").await;
    super::approve_repositories(&broker, &upstream, "other", Window::D7, &[(1001, REPO)]).await;
    upstream.script_github_token(minted_answer(
        "ghs_other_0123456789",
        broker.clock.now() + 3600,
        &[(1001, REPO)],
    ));
    let minted = broker
        .api_post_json(&other, "/v1/github-token", &json!({"repository": REPO}))
        .await;
    assert_eq!(minted.status, StatusCode::OK, "{}", minted.body);
    broker.clock.advance(40);
    assert_eq!(get().await.status, StatusCode::OK);
    // The policy is still read at each use.
    broker.backend.set_github_app(None);
    assert_ne!(get().await.status, StatusCode::OK);
}
