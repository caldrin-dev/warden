//! The item at call time: a changed, rotated or deleted policy, and a backend
//! that is down.

use axum::http::StatusCode;
use http::Method;
use serde_json::{Value, json};
use ssh_key::Algorithm;
use warden_broker::audit;
use warden_broker::policy::{AllowedMethods, ApiSecretPolicy, ValueFormat};
use warden_broker::proxy::ProxyLimits;
use warden_broker::testkit::{HttpsUpstream, TestBroker};
use warden_broker_proto::{Access, Window};

use super::{
    ROTATED, SECRET, approve_scoped, assert_response_clean, audit_events, call_as, get, proxied,
    proxy_calls, setup, setup_with,
};
use crate::common::automatic::{AGENT, create, enable};

const POLICY_CHANGED: &str = r#"{"error":"policy changed; request access again"}"#;

/// warden-49bn.10: an item that stops setting `methods` can be asked for any method, but no
/// grant or rule it already has gains one.
#[tokio::test]
async fn an_existing_get_grant_and_rule_make_no_post_when_the_item_takes_any_method() {
    let broker = TestBroker::new().await;
    let upstream = HttpsUpstream::start().await;
    let mut policy = upstream.policy("svc");
    policy.methods = AllowedMethods::Listed(vec![Method::GET]);
    broker.backend.set_api_secret(policy.clone(), SECRET);
    let key = broker.add_signing_agent(AGENT, Algorithm::Ed25519).await;
    let read = TestBroker::api_request("svc", "read the items", Window::M15);
    enable(&broker, &key, &read).await;
    let grant = create(&broker, &key, &read).await.automatic;
    assert!(grant.is_some());

    policy.methods = AllowedMethods::Any;
    broker.backend.set_api_secret(policy, SECRET);
    let grants: Vec<String> = sqlx::query_scalar("SELECT id FROM grants")
        .fetch_all(&broker.state().pool)
        .await
        .unwrap();
    for grant in &grants {
        for (method, status) in [("GET", StatusCode::OK), ("POST", StatusCode::BAD_REQUEST)] {
            let call = json!({"method": method, "url": upstream.url("/v1/items"), "headers": []});
            let path = format!("/v1/grants/{grant}/http");
            let answer = broker
                .api_signed(&key, AGENT, "POST", &path, call.to_string().as_bytes())
                .await;
            assert_eq!(answer.status, status, "{method}: {}", answer.body);
        }
    }
    let mut write = read.clone();
    if let Access::Api { methods, .. } = &mut write.access {
        *methods = Some(vec!["POST".to_owned()]);
    }
    assert_eq!(create(&broker, &key, &write).await.automatic, None);
    assert!(create(&broker, &key, &read).await.automatic.is_some());
}

/// The digest does not tell an item without `methods` from one that lists only `GET`, so a
/// call checks the grant's methods against the item too.
#[tokio::test]
async fn an_item_then_limited_to_get_refuses_a_post_grant() {
    let s = setup_with(ProxyLimits::default(), |p| p.methods = AllowedMethods::Any).await;
    let grant = approve_scoped(&s.broker, "bot", "svc", &["POST"], None).await;
    let url = s.upstream.url("/v1/items");
    let post = async || call_as(&s.broker, &s.key, &grant, "POST", &url, Some(b"{}")).await;
    assert_eq!(proxied(&post().await).0.status, 200);

    let mut limited = s.upstream.policy("svc");
    limited.methods = AllowedMethods::Listed(vec![Method::GET]);
    s.broker.backend.set_api_secret(limited, SECRET);
    let refused = post().await;
    assert_eq!(refused.status, StatusCode::CONFLICT, "{}", refused.body);
    assert_eq!(refused.body, POLICY_CHANGED);
    assert_eq!(s.upstream.received().len(), 1);
}

/// A named change to a policy.
type Change<'a> = (&'static str, Box<dyn Fn(&mut ApiSecretPolicy) + 'a>);

#[tokio::test]
async fn policy_change_after_approval_is_refused() {
    let s = setup().await;
    let other = HttpsUpstream::start().await;
    let original = s.upstream.policy("svc");
    let edits: Vec<Change<'_>> = vec![
        (
            "origin",
            Box::new(|p| p.origin = other.policy("svc").origin),
        ),
        (
            "path prefix",
            Box::new(|p| p.path_prefix = "/v1".to_owned()),
        ),
        (
            "methods",
            Box::new(|p| p.methods = AllowedMethods::Listed(vec![Method::GET])),
        ),
        (
            "extra method",
            Box::new(|p| {
                p.methods = AllowedMethods::Listed(vec![Method::GET, Method::POST, Method::DELETE]);
            }),
        ),
        (
            "header",
            Box::new(|p| p.header = http::HeaderName::from_static("x-api-key")),
        ),
        (
            "format",
            Box::new(|p| p.format = ValueFormat::parse("token {{secret}}").unwrap()),
        ),
        (
            "pinned CA",
            Box::new(|p| p.ca_pem = Some(other.ca_pem().to_owned())),
        ),
        ("CA unpinned", Box::new(|p| p.ca_pem = None)),
    ];
    for (what, change) in &edits {
        let mut changed = original.clone();
        change(&mut changed);
        s.broker.backend.set_api_secret(changed, SECRET);
        let resp = get(&s, "/v1/hello").await;
        assert_eq!(resp.status, StatusCode::CONFLICT, "{what}: {}", resp.body);
        assert_eq!(resp.body, POLICY_CHANGED, "{what}");
    }
    assert!(s.upstream.received().is_empty());
    assert!(other.received().is_empty());

    // Method order is not part of the destination.
    let mut reordered = original.clone();
    reordered.methods = AllowedMethods::Listed(vec![Method::POST, Method::GET]);
    s.broker.backend.set_api_secret(reordered, SECRET);
    let (proxied, _) = proxied(&get(&s, "/v1/hello").await);
    assert_eq!(proxied.status, 200);
    assert_eq!(s.upstream.received().len(), 1);
}

/// An item edited between two reads must not mix the old policy with the
/// new credential: the policy that is checked and the value that is sent
/// come from one read.
#[tokio::test]
async fn policy_and_value_come_from_one_read() {
    let s = setup().await;
    let elsewhere = HttpsUpstream::start().await;
    s.broker
        .backend
        .set_api_secret_after_next_read(elsewhere.policy("svc"), ROTATED);
    let (proxied, _) = proxied(&get(&s, "/v1/hello").await);
    assert_eq!(proxied.status, 200);
    let received = s.upstream.received();
    assert_eq!(received.len(), 1);
    assert_eq!(
        received[0].headers["authorization"],
        format!("Bearer {SECRET}")
    );

    // The edit is seen whole by the next call: the origin moved, so the
    // grant no longer holds and nothing is sent anywhere.
    let resp = get(&s, "/v1/hello").await;
    assert_eq!(resp.status, StatusCode::CONFLICT, "{}", resp.body);
    assert_eq!(resp.body, POLICY_CHANGED);
    assert_eq!(s.upstream.received().len(), 1);
    assert!(elsewhere.received().is_empty());
}

#[tokio::test]
async fn rotated_credential_is_used() {
    let s = setup().await;
    let (first, _) = proxied(&get(&s, "/v1/hello").await);
    assert_eq!(first.status, 200);
    s.broker
        .backend
        .set_api_secret(s.upstream.policy("svc"), ROTATED);
    let resp = get(&s, "/echo").await;
    assert_response_clean(&resp, ROTATED);
    let received = s.upstream.received();
    assert_eq!(
        received[0].headers["authorization"],
        format!("Bearer {SECRET}")
    );
    assert_eq!(
        received[1].headers["authorization"],
        format!("Bearer {ROTATED}")
    );
}

/// An item deleted in 1Password after approval is refused as a changed
/// policy, whatever the backend said, and the upstream is never contacted.
#[tokio::test]
async fn item_deleted_after_approval_is_refused() {
    let s = setup().await;
    s.broker.backend.remove_api_secret("svc");
    let resp = get(&s, "/v1/hello").await;
    assert_eq!(resp.status, StatusCode::CONFLICT, "{}", resp.body);
    assert_eq!(resp.body, POLICY_CHANGED);
    assert!(s.upstream.received().is_empty());
    let calls = proxy_calls(&s.broker).await;
    assert_eq!(calls.len(), 1);
    assert_eq!(calls[0]["status"], Value::Null);
    assert_eq!(calls[0]["outcome"], "policy changed; request access again");
    assert_eq!(
        audit_events(&s.broker, &["proxy_call_started"]).await,
        [] as [Value; 0]
    );
    audit::verify(&s.broker.state().pool).await.unwrap();

    // Nothing is left half done: with the item back, the grant works.
    s.broker
        .backend
        .set_api_secret(s.upstream.policy("svc"), SECRET);
    let (proxied, _) = proxied(&get(&s, "/v1/hello").await);
    assert_eq!(proxied.status, 200);
}

/// `GET /v1/offers` may list an item for a minute after it is gone. A call reads the
/// item itself, so it is refused at once.
#[tokio::test]
async fn an_item_still_listed_after_its_deletion_cannot_be_used() {
    let s = setup().await;
    let listed = async || {
        let offers = s.broker.api_get(&s.key, "/v1/offers").await.json();
        offers["api_secrets"][0]["name"].clone()
    };
    assert_eq!(listed().await, "svc");
    s.broker.backend.remove_api_secret("svc");
    let resp = get(&s, "/v1/hello").await;
    assert_eq!(resp.status, StatusCode::CONFLICT, "{}", resp.body);
    assert_eq!(resp.body, POLICY_CHANGED);
    assert!(s.upstream.received().is_empty());
    assert_eq!(listed().await, "svc");
}

/// A secret backend that is down at call time gives a fixed 503 that does
/// not carry the backend's own words; the call is audited and never sent.
#[tokio::test]
async fn backend_unavailable_at_call_time_is_a_fixed_503() {
    const DETAIL: &str = "connect to http://10.9.8.7:8080 refused for item \"svc\"";
    let s = setup().await;
    s.broker.backend.set_api_outage(Some(DETAIL));
    let resp = get(&s, "/v1/hello").await;
    assert_eq!(
        resp.status,
        StatusCode::SERVICE_UNAVAILABLE,
        "{}",
        resp.body
    );
    assert_eq!(resp.body, r#"{"error":"secret backend unavailable"}"#);
    assert!(!resp.body.contains("10.9.8.7"));
    assert!(s.upstream.received().is_empty());
    let calls = proxy_calls(&s.broker).await;
    assert_eq!(calls.len(), 1);
    assert_eq!(calls[0]["outcome"], "secret backend unavailable");
    let log = warden_broker::testkit::audit_text(&s.broker.state().pool).await;
    assert!(!log.contains("10.9.8.7"));
    assert_eq!(
        audit_events(&s.broker, &["proxy_call_started"]).await,
        [] as [Value; 0]
    );
    audit::verify(&s.broker.state().pool).await.unwrap();

    // The outage leaves no state behind: the next call succeeds.
    s.broker.backend.set_api_outage(None);
    let (proxied, _) = proxied(&get(&s, "/v1/hello").await);
    assert_eq!(proxied.status, 200);
}
