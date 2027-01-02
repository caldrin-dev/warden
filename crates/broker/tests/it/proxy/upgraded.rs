//! API grants made by 0.28.0, which kept no record of what was left out because nothing
//! could be: they go on working after the upgrade, exactly as they were approved.

use crate::common::quiet;
use axum::http::StatusCode;
use serde_json::{Value, json};
use ssh_key::Algorithm;
use warden_broker::policy::AllowedMethods;
use warden_broker::requests::Clock as _;
use warden_broker::testkit::{HttpsUpstream, TestBroker, TestResponse};
use warden_broker_proto::{Access, Id, Window};

use super::{SECRET, call_as};
use crate::common::automatic::{AGENT, create, enable};

/// A broker whose item `svc` allows `GET`, `HEAD` and `POST`, and the item's digest.
async fn start() -> (TestBroker, HttpsUpstream, String) {
    let broker = TestBroker::new().await;
    let upstream = HttpsUpstream::start().await;
    let mut policy = upstream.policy("svc");
    policy.methods =
        AllowedMethods::Listed(["POST", "GET", "HEAD"].map(|m| m.parse().unwrap()).to_vec());
    let digest = policy.destination_digest();
    broker.backend.set_api_secret(policy, SECRET);
    (broker, upstream, digest)
}

/// Store the rows that 0.28.0 wrote for a request for `access` and the grant that `granted`
/// describes, in the columns it had. The approval link of a request that a rule decided
/// starts with `automatic:`.
async fn insert(broker: &TestBroker, access: &Value, granted: &Value, automatic: bool) -> Id {
    let (request, grant) = (Id::random(), Id::random());
    let now = broker.clock.now();
    let body = json!({"access": access, "window": "30m", "goal": "read the items"});
    let view = json!({
        "grant_id": grant,
        "not_before": now,
        "not_after": now + 1800,
        "access": granted,
    });
    let link = if automatic {
        format!("automatic:{request}")
    } else {
        request.to_string()
    };
    let pool = &broker.state().pool;
    sqlx::query(
        "INSERT INTO requests (id, agent, fingerprint, dedupe_key, body, approval_token_hash, \
                 status, created_at, expires_at, decided_at) \
                 VALUES ($1, 'bot', '42d5-403c-c2f0', $1, $2, $3, 'approved', $4, $4 + 600, $4)",
    )
    .bind(request.as_str())
    .bind(body.to_string())
    .bind(link)
    .bind(now)
    .execute(pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO grants (id, request_id, agent, window_secs, not_before, not_after, view) \
                 VALUES ($1, $2, 'bot', 1800, $3, $3 + 1800, $4)",
    )
    .bind(grant.as_str())
    .bind(request.as_str())
    .bind(now)
    .bind(view.to_string())
    .execute(pool)
    .await
    .unwrap();
    grant
}

fn assert_refused(answer: &TestResponse, why: &str) {
    assert_eq!(answer.status, StatusCode::BAD_REQUEST, "{}", answer.body);
    assert!(answer.body.contains(why), "{}", answer.body);
}

#[tokio::test]
async fn a_grant_of_0_28_0_still_works() {
    let (broker, upstream, digest) = quiet(start()).await;
    let key = broker.add_agent("bot").await;
    let mut grants = Vec::new();
    for (asked, methods, prefix) in [
        // Without `--methods`: the reading ones of the item.
        (json!({}), &["GET", "HEAD"][..], "/"),
        // With `--methods`, in the order they were asked.
        (json!({"methods": ["POST", "GET"]}), &["GET", "POST"], "/"),
        (
            json!({"path_prefix": "/v1/items"}),
            &["GET", "HEAD"],
            "/v1/items",
        ),
        (
            json!({"methods": ["POST"], "path_prefix": "/v1/items"}),
            &["POST"],
            "/v1/items",
        ),
    ] {
        for automatic in [false, true] {
            let mut access = json!({"kind": "api", "secret": "svc"});
            for (field, value) in asked.as_object().unwrap() {
                access[field] = value.clone();
            }
            let origin = upstream.url("");
            let granted = json!({
                "kind": "api", "secret": "svc", "origin": origin, "methods": methods,
                "path_prefix": prefix, "header": "authorization", "digest": digest,
            });
            let grant = insert(&broker, &access, &granted, automatic).await;
            let earlier = upstream.received().len();

            for method in ["GET", "HEAD", "POST"] {
                let url = upstream.url("/v1/items");
                let answer = call_as(&broker, &key, &grant, method, &url, None).await;
                if methods.contains(&method) {
                    assert_eq!(answer.status, StatusCode::OK, "{asked}: {}", answer.body);
                } else {
                    assert_refused(&answer, "method is not allowed");
                }
            }
            assert_eq!(
                upstream.received().len() - earlier,
                methods.len(),
                "{asked}"
            );
            if prefix != "/" {
                let url = upstream.url("/v1/other");
                let answer = call_as(&broker, &key, &grant, methods[0], &url, None).await;
                assert_refused(&answer, "path");
            }

            let listed = broker.api_get(&key, "/v1/grants").await;
            assert_eq!(listed.status, StatusCode::OK, "{}", listed.body);
            let all = listed.json();
            let mut all = all.as_array().unwrap().iter();
            let this = all.find(|listed| listed["grant_id"] == json!(grant));
            let this = this.unwrap_or_else(|| panic!("{asked}: {}", listed.body));
            assert_eq!(this["access"], granted, "{}", listed.body);
            assert_eq!(this.get("withheld"), None, "{}", listed.body);
            grants.push(grant);
        }
    }

    let page = broker.get("/grants").await.body;
    for grant in &grants {
        assert!(page.contains(grant.as_str()), "{grant}: {page}");
    }
    let goals = page.matches("read the items").count();
    assert_eq!(goals, grants.len(), "{page}");
    assert!(!page.contains("Unreadable"), "{page}");
    assert!(!page.contains("Approved in part"), "{page}");
}

/// The grants that a rule gives have no record either, and are written as 0.28.0 did.
#[tokio::test]
async fn a_grant_issued_by_a_rule_works_without_a_record() {
    let (broker, upstream, _) = quiet(start()).await;
    let key = broker.add_signing_agent(AGENT, Algorithm::Ed25519).await;
    let mut request = TestBroker::api_request("svc", "read the items", Window::M15);
    if let Access::Api { path_prefix, .. } = &mut request.access {
        *path_prefix = Some("/v1/items".to_owned());
    }
    enable(&broker, &key, &request).await;
    let issued = create(&broker, &key, &request).await;
    assert!(issued.automatic.is_some());
    let grants: Vec<String> = sqlx::query_scalar("SELECT id FROM grants")
        .fetch_all(&broker.state().pool)
        .await
        .unwrap();
    assert_eq!(grants.len(), 2);
    let records: i64 = sqlx::query_scalar(
        "SELECT (SELECT count(*) FROM trimmed_approvals) + (SELECT sum(accepts_partial)::bigint FROM requests)",
    )
    .fetch_one(&broker.state().pool)
    .await
    .unwrap();
    assert_eq!(records, 0);

    for grant in &grants {
        for (method, status) in [
            ("GET", StatusCode::OK),
            ("HEAD", StatusCode::OK),
            ("POST", StatusCode::BAD_REQUEST),
        ] {
            let call = json!({"method": method, "url": upstream.url("/v1/items"), "headers": []});
            let path = format!("/v1/grants/{grant}/http");
            let answer = broker
                .api_signed(&key, AGENT, "POST", &path, call.to_string().as_bytes())
                .await;
            assert_eq!(answer.status, status, "{method}: {}", answer.body);
        }
    }
}
