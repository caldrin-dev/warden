//! Commit signing through a broker that reads its key from 1Password Connect: what the
//! broker remembers of the key only ever answers for its public half.

use std::sync::{Arc, Mutex};

use axum::http::StatusCode;
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use serde_json::{Value, json};
use warden_broker::testkit::{TestBroker, TestResponse};
use warden_broker_proto::Window;
use warden_broker_proto::commit_signing::NOT_CONFIGURED;
use wiremock::matchers::{header, method, path};
use wiremock::{Mock, MockServer, Request, ResponseTemplate};

use crate::policy::{TOKEN, VAULT_ID, backend, connect_mock, ed25519_openssh, mount_item};

pub(super) const TAG: &str = "warden:commit-signing";

/// The item list Connect gives, which a test changes as the owner would.
type ItemList = Arc<Mutex<Value>>;

pub(super) fn summary(id: &str, tag: &str, state: Option<&str>) -> Value {
    json!({
        "id": id, "title": format!("item-{id}"), "category": "SSH_KEY", "state": state,
        "vault": {"id": VAULT_ID}, "tags": [tag]
    })
}

/// A Connect server whose items `cs1` and `cs2` hold two keys, listing `list`.
async fn connect_listing(list: &ItemList) -> MockServer {
    let server = connect_mock().await;
    let shown = Arc::clone(list);
    Mock::given(method("GET"))
        .and(path(format!("/v1/vaults/{VAULT_ID}/items")))
        .and(header("authorization", format!("Bearer {TOKEN}").as_str()))
        .respond_with(move |_: &Request| {
            ResponseTemplate::new(200).set_body_json(&*shown.lock().unwrap())
        })
        .mount(&server)
        .await;
    for id in ["cs1", "cs2"] {
        let item = json!({
            "id": id, "title": format!("item-{id}"), "vault": {"id": VAULT_ID}, "tags": [TAG],
            "fields": [{
                "id": "private_key", "type": "SSHKEY", "label": "private key",
                "value": ed25519_openssh()
            }]
        });
        mount_item(&server, id, &item).await;
    }
    server
}

/// How often Connect was asked for the item list, and for anything at all.
async fn asked(server: &MockServer) -> (usize, usize) {
    let requests = server.received_requests().await.unwrap();
    let lists = requests
        .iter()
        .filter(|r| r.url.path().ends_with("/items"))
        .count();
    (lists, requests.len())
}

pub(super) async fn sign(broker: &TestBroker, key: &str) -> TestResponse {
    let person = "build-agent <build-agent@example.com> 1800000000 +0000";
    let commit = format!(
        "tree 4b825dc642cb6eb9a060e54bf8d69288fbee4904\nauthor {person}\ncommitter {person}\n\n\
         Fix the thing\n"
    );
    let body = json!({"namespace": "git", "payload_b64": STANDARD.encode(commit)});
    broker
        .api_post_json(key, "/v1/commit-signing/sign", &body)
        .await
}

#[tokio::test]
async fn a_remembered_public_key_never_lets_a_changed_key_item_sign() {
    let usable = json!([summary("cs1", TAG, None)]);
    let list: ItemList = Arc::new(Mutex::new(usable.clone()));
    let server = connect_listing(&list).await;
    let broker = TestBroker::with_secret_backend(Arc::new(backend(&server))).await;
    let key = broker.add_agent("bot").await;
    let (_, token) = broker
        .create_request(
            "bot",
            TestBroker::commit_signing_request("sign my commits", Window::D30),
        )
        .await;
    let approved = broker.approve(&token, Window::D30).await;
    assert_eq!(approved.status, StatusCode::OK, "{}", approved.body);
    let public = async || broker.api_get(&key, "/v1/commit-signing/key").await;
    let first = public().await;
    assert_eq!(first.status, StatusCode::OK, "{}", first.body);

    for (change, listed, status) in [
        ("removed", json!([]), StatusCode::BAD_REQUEST),
        (
            "tag renamed",
            json!([summary("cs1", "warden:commit-signing-old", None)]),
            StatusCode::BAD_REQUEST,
        ),
        (
            "archived",
            json!([summary("cs1", TAG, Some("ARCHIVED"))]),
            StatusCode::BAD_REQUEST,
        ),
        (
            "ambiguous",
            json!([summary("cs1", TAG, None), summary("cs2", TAG, None)]),
            StatusCode::SERVICE_UNAVAILABLE,
        ),
        (
            "replaced",
            json!([summary("cs2", TAG, None)]),
            StatusCode::CONFLICT,
        ),
    ] {
        *list.lock().unwrap() = listed;
        let (lists, all) = asked(&server).await;
        let shown = public().await;
        assert_eq!(shown.body, first.body, "{change}");
        assert_eq!(asked(&server).await, (lists, all), "{change}: from memory");
        let refused = sign(&broker, &key).await;
        assert_eq!(refused.status, status, "{change}: {}", refused.body);
        assert!(!refused.body.contains("SSH SIGNATURE"), "{change}");
        assert_eq!(asked(&server).await.0, lists + 1, "{change}: one item list");
        assert_eq!(
            broker.audit_events("commit_signed").await.len(),
            0,
            "{change}"
        );
    }

    // The refusals are not remembered either: the next signature reads the item again.
    *list.lock().unwrap() = usable.clone();
    let lists = asked(&server).await.0;
    let signed = sign(&broker, &key).await;
    assert_eq!(signed.status, StatusCode::OK, "{}", signed.body);
    assert_eq!(asked(&server).await.0, lists + 1, "one item list");

    // The memory ends after a minute, and what a failed read found after 5 seconds.
    *list.lock().unwrap() = json!([]);
    broker.clock.advance(60);
    let gone = public().await;
    assert_eq!(gone.status, StatusCode::BAD_REQUEST, "{}", gone.body);
    assert!(gone.body.contains(NOT_CONFIGURED), "{}", gone.body);
    *list.lock().unwrap() = usable;
    broker.clock.advance(4);
    let before = asked(&server).await;
    assert_eq!(public().await.status, StatusCode::BAD_REQUEST);
    assert_eq!(asked(&server).await, before);
    broker.clock.advance(1);
    assert_eq!(public().await.body, first.body);
}
