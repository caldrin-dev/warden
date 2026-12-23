//! The native controller's commit signing, with the keys in 1Password Connect: how often
//! it asks for the item list, and that it signs only with a key of its own.

use std::sync::Arc;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};
use warden_broker::delegate;
use warden_broker::policy::{
    CA_UNREADABLE, PolicyError, RELEASE_UNREADABLE, SAME_AS_CA, SAME_AS_RELEASE, SecretBackend as _,
};
use warden_broker::requests::Clock as _;
use warden_broker::testkit::{TEST_OWNER, TestBroker};
use warden_broker_proto::DelegateName;
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

use crate::release::signing_item;
use crate::{VAULT_ID, backend, connect_mock, ed25519_openssh, mount_item, mount_items};

const PROJECT: &str = "33333333-3333-4333-8333-333333333333";
const SESSION: &str = "11111111-1111-4111-8111-111111111111";
const GENERATION: &str = "22222222-2222-4222-8222-222222222222";
const REPO: &str = "example/service";
const CREATE: &str = "/v1/delegate/native";
const COMMIT: &str = "tree 4b825dc642cb6eb9a060e54bf8d69288fbee4904\n\
    author Builder <builder@example.com> 1800000000 +0000\n\
    committer Builder <builder@example.com> 1800000000 +0000\n\nChange\n";

/// A vault with a commit signing key, an SSH CA key and a release signing key.
async fn connect_keys(commit: &str, ca: &str, release: &str) -> MockServer {
    let server = connect_mock().await;
    let items = [
        ("cs1", "warden:commit-signing"),
        ("ca1", "warden:ssh-ca"),
        ("rs1", "warden:release-signing"),
    ];
    let list: Vec<Value> = items
        .iter()
        .map(|(id, tag)| {
            json!({
                "id": id, "title": format!("item-{id}"), "category": "SSH_KEY",
                "vault": {"id": VAULT_ID}, "tags": [tag]
            })
        })
        .collect();
    mount_items(&server, &Value::Array(list)).await;
    for ((id, tag), key) in items.iter().zip([commit, ca]) {
        let item = json!({
            "id": id, "title": format!("item-{id}"), "vault": {"id": VAULT_ID}, "tags": [tag],
            "fields": [{
                "id": "private_key", "type": "SSHKEY", "label": "private key", "value": key
            }]
        });
        mount_item(&server, id, &item).await;
    }
    let item = signing_item("rs1", "example-owner/one", release);
    mount_item(&server, "rs1", &item).await;
    server
}

async fn item_lists(server: &MockServer) -> usize {
    server
        .received_requests()
        .await
        .unwrap()
        .iter()
        .filter(|r| r.url.path().ends_with("/items"))
        .count()
}

#[tokio::test]
async fn a_key_of_its_own_is_checked_against_one_item_list() {
    let (commit, other) = (ed25519_openssh(), ed25519_openssh());
    let third = ed25519_openssh();
    for (ca, release, refused) in [
        (other.as_str(), third.as_str(), None),
        (commit.as_str(), third.as_str(), Some(SAME_AS_CA)),
        ("not a key", third.as_str(), Some(CA_UNREADABLE)),
        (other.as_str(), commit.as_str(), Some(SAME_AS_RELEASE)),
        (other.as_str(), "not a key", Some(RELEASE_UNREADABLE)),
    ] {
        let server = connect_keys(&commit, ca, release).await;
        let read = backend(&server).commit_signing_key_of_its_own().await;
        match (read, refused) {
            (Ok(_), None) => {}
            (Err(PolicyError::CommitSigningKey(reason)), Some(expected)) => {
                assert_eq!(reason, expected);
            }
            (read, _) => panic!("expected {refused:?}, got {read:?}"),
        }
        assert_eq!(item_lists(&server).await, 1, "{refused:?}");
    }
}

/// An item that Connect lists but cannot give refuses the key: nothing says it differs.
#[tokio::test]
async fn a_key_that_could_not_be_compared_refuses() {
    for missing in ["ca1", "rs1"] {
        let server = connect_keys(&ed25519_openssh(), &ed25519_openssh(), &ed25519_openssh()).await;
        Mock::given(method("GET"))
            .and(path(format!("/v1/vaults/{VAULT_ID}/items/{missing}")))
            .respond_with(ResponseTemplate::new(500))
            .with_priority(1)
            .mount(&server)
            .await;
        let read = backend(&server).commit_signing_key_of_its_own().await;
        assert!(
            matches!(read, Err(PolicyError::Unavailable(_))),
            "{missing}: {read:?}"
        );
    }
}

/// What the item list says of the SSH CA decides whether there is a key to compare with:
/// no CA item is no CA, and a list that leaves it in doubt refuses.
#[tokio::test]
async fn the_listed_ssh_ca_decides_what_the_key_is_compared_with() {
    let listed = |id: &str, tag: &str| {
        json!({
            "id": id, "title": format!("item-{id}"), "category": "SSH_KEY",
            "vault": {"id": VAULT_ID}, "tags": [tag]
        })
    };
    let commit = listed("cs1", "warden:commit-signing");
    let ca = listed("ca1", "warden:ssh-ca");
    let mut unknown_state = ca.clone();
    unknown_state["state"] = json!("SOMETHING_NEW");
    let read_with = async |list: Value| {
        let server = connect_keys(&ed25519_openssh(), &ed25519_openssh(), &ed25519_openssh()).await;
        Mock::given(method("GET"))
            .and(path(format!("/v1/vaults/{VAULT_ID}/items")))
            .respond_with(ResponseTemplate::new(200).set_body_json(list))
            .with_priority(1)
            .mount(&server)
            .await;
        backend(&server).commit_signing_key_of_its_own().await
    };

    let none = read_with(json!([commit])).await;
    assert!(none.is_ok(), "{none:?}");
    let unknown = read_with(json!([commit, unknown_state])).await;
    assert!(
        matches!(unknown, Err(PolicyError::Unavailable(_))),
        "{unknown:?}"
    );
    let two = read_with(json!([commit, ca, listed("ca2", "warden:ssh-ca")])).await;
    assert!(
        matches!(&two, Err(PolicyError::CommitSigningKey(reason)) if reason == CA_UNREADABLE),
        "{two:?}"
    );
}

#[tokio::test]
async fn a_controller_signature_reads_the_item_list_once_for_each_check() {
    let server = connect_keys(&ed25519_openssh(), &ed25519_openssh(), &ed25519_openssh()).await;
    let broker = TestBroker::with_secret_backend(Arc::new(backend(&server))).await;
    let key = broker.add_delegate("controller").await;
    let scopes =
        json!([{"project": PROJECT, "repository": REPO, "permission": {"kind": "commit"}}]);
    delegate::configure(
        &broker.state().pool,
        &broker.state().audit,
        &DelegateName::try_from("controller".to_owned()).unwrap(),
        &serde_json::to_vec(&scopes).unwrap(),
        broker.clock.now(),
    )
    .await
    .unwrap();
    let now = broker.clock.now();
    let nonce = "00000001-4444-4444-8444-444444444444";
    let intent = json!({
        "version": 1, "provider": "codex", "session": SESSION, "generation": GENERATION,
        "project": PROJECT, "nonce": nonce, "repository": REPO, "issued": now,
        "expires": now + 300, "digest": hex::encode(Sha256::digest(COMMIT)),
        "action": {"kind": "commit"}
    });
    let created = broker.api_post_json(&key, CREATE, &intent).await;
    assert_eq!(created.status, StatusCode::OK, "{}", created.body);
    let fingerprint = created.json()["fingerprint"].clone();
    let approved = broker
        .api_post_json(
            &key,
            &format!("{CREATE}/{nonce}/decision"),
            &json!({"choice": "approve", "fingerprint": fingerprint}),
        )
        .await;
    assert_eq!(approved.status, StatusCode::OK, "{}", approved.body);

    let before = item_lists(&server).await;
    let used = broker
        .api_send(
            Request::post(format!("{CREATE}/{nonce}/use"))
                .header("Tailscale-User-Login", TEST_OWNER)
                .header("Authorization", format!("Bearer {key}"))
                .header("X-Controller-Session", SESSION)
                .header("X-Controller-Generation", GENERATION)
                .header("X-Operation", fingerprint.as_str().unwrap())
                .body(Body::from(COMMIT))
                .unwrap(),
        )
        .await;
    assert_eq!(used.status, StatusCode::OK, "{}", used.body);
    assert!(used.body.contains("SSH SIGNATURE"), "{}", used.body);
    // The approved key is checked as the use is spent, read again to sign, and checked
    // once more before the signature leaves: one item list each.
    assert_eq!(item_lists(&server).await - before, 3);
    assert_eq!(broker.audit_events("native_commit_signed").len(), 1);
}
