//! The native controller's operations and the approval of commit signing, with the policy
//! in 1Password Connect: how often they ask for the item list, and that commits are signed
//! only with a key of its own.

use std::sync::Arc;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};
use warden_broker::delegate;
use warden_broker::policy::{
    CA_UNREADABLE, PolicyError, RELEASE_UNREADABLE, SAME_AS_CA, SAME_AS_RELEASE, SecretBackend as _,
};
use warden_broker::requests::{Clock as _, RequestError};
use warden_broker::testkit::github_app::RSA2048_PKCS8;
use warden_broker::testkit::{TEST_OWNER, TestBroker, TestResponse};
use warden_broker_proto::{DelegateName, Window};
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

use crate::policy::github_app::{field, full, hold_item};
use crate::policy::release::signing_item;
use crate::policy::{
    ITEM_CA, ITEM_NAS, ITEM_PI, VAULT_ID, backend, ed25519_openssh, fill, host_key_line, list,
    mount_item, mount_items, mount_vault, set_field, target, with_targets,
};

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
    let server = MockServer::start().await;
    hold_keys(&server, commit, ca, release).await;
    server
}

/// Make `server` the vault of [`connect_keys`], whatever it held before.
async fn hold_keys(server: &MockServer, commit: &str, ca: &str, release: &str) {
    server.reset().await;
    mount_vault(server).await;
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
    mount_items(server, &Value::Array(list)).await;
    for ((id, tag), key) in items.iter().zip([commit, ca]) {
        let item = json!({
            "id": id, "title": format!("item-{id}"), "vault": {"id": VAULT_ID}, "tags": [tag],
            "fields": [{
                "id": "private_key", "type": "SSHKEY", "label": "private key", "value": key
            }]
        });
        mount_item(server, id, &item).await;
    }
    let item = signing_item("rs1", "example-owner/one", release);
    mount_item(server, "rs1", &item).await;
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
        // Who signs is told of the same key only. This item does not say it.
        let Err(PolicyError::CommitSigningKey(reason)) = backend(&server).commit_signer().await
        else {
            panic!("expected {refused:?}, got a signer");
        };
        match refused {
            Some(expected) => assert_eq!(reason, expected),
            None => assert!(reason.contains("tagger_name"), "{reason}"),
        }
        assert_eq!(item_lists(&server).await, 2, "{refused:?}");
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
    let broker = broker_with(&server).await;
    let controller = Controller::new(&broker, "controller", &json!({"kind": "commit"})).await;
    let fingerprint = controller
        .approved(&json!({"kind": "commit"}), COMMIT)
        .await;

    let before = item_lists(&server).await;
    let used = controller.spend(&fingerprint, COMMIT).await;
    assert_eq!(used.status, StatusCode::OK, "{}", used.body);
    assert!(used.body.contains("SSH SIGNATURE"), "{}", used.body);
    // The approved key is checked as the use is spent, read again to sign, and checked
    // once more before the signature leaves: one item list each.
    assert_eq!(item_lists(&server).await - before, 3);
    let signed = controller.broker.audit_events("native_commit_signed").await;
    assert_eq!(signed.len(), 1);
}

/// A broker with its policy in `server`.
async fn broker_with(server: &MockServer) -> TestBroker {
    TestBroker::with_secret_backend(Arc::new(backend(server))).await
}

/// A controller allowed one operation.
struct Controller<'a> {
    broker: &'a TestBroker,
    key: String,
}

impl<'a> Controller<'a> {
    const NONCE: &str = "00000001-4444-4444-8444-444444444444";

    async fn new(broker: &'a TestBroker, name: &str, permission: &Value) -> Self {
        let key = broker.add_delegate(name).await;
        let mut scope = json!({"project": PROJECT, "repository": REPO, "permission": permission});
        if permission["kind"] == "github" {
            scope["repository_id"] = json!(1001);
        }
        delegate::configure(
            &broker.state().pool,
            &broker.state().audit,
            &DelegateName::try_from(name.to_owned()).unwrap(),
            &serde_json::to_vec(&json!([scope])).unwrap(),
            broker.clock.now(),
        )
        .await
        .unwrap();
        Self { broker, key }
    }

    /// Ask to do `action` with `body`.
    async fn ask(&self, action: &Value, body: &str) -> TestResponse {
        let now = self.broker.clock.now();
        let intent = json!({
            "version": 1, "provider": "codex", "session": SESSION, "generation": GENERATION,
            "project": PROJECT, "nonce": Self::NONCE, "repository": REPO, "issued": now,
            "expires": now + 300, "digest": hex::encode(Sha256::digest(body)), "action": action
        });
        self.broker.api_post_json(&self.key, CREATE, &intent).await
    }

    /// Ask, have it approved, and return the fingerprint to use it with.
    async fn approved(&self, action: &Value, body: &str) -> String {
        let created = self.ask(action, body).await;
        assert_eq!(created.status, StatusCode::OK, "{}", created.body);
        let fingerprint = created.json()["fingerprint"].as_str().unwrap().to_owned();
        let approved = self
            .broker
            .api_post_json(
                &self.key,
                &format!("{CREATE}/{}/decision", Self::NONCE),
                &json!({"choice": "approve", "fingerprint": fingerprint}),
            )
            .await;
        assert_eq!(approved.status, StatusCode::OK, "{}", approved.body);
        fingerprint
    }

    async fn spend(&self, fingerprint: &str, body: &'static str) -> TestResponse {
        self.broker
            .api_send(
                Request::post(format!("{CREATE}/{}/use", Self::NONCE))
                    .header("Tailscale-User-Login", TEST_OWNER)
                    .header("Authorization", format!("Bearer {}", self.key))
                    .header("X-Controller-Session", SESSION)
                    .header("X-Controller-Generation", GENERATION)
                    .header("X-Operation", fingerprint)
                    .body(Body::from(body))
                    .unwrap(),
            )
            .await
    }
}

/// Logging in takes the target and what it logs in with from one item list, in either
/// mode. The host here hangs up, so nothing is read after the login.
#[tokio::test]
async fn a_controller_ssh_login_reads_the_item_list_once() {
    const BODY: &str = r#"{"command":"true"}"#;
    let host = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = host.local_addr().unwrap().to_string();
    let hang_up = tokio::spawn(async move { while host.accept().await.is_ok() {} });
    let server = MockServer::start().await;
    let broker = broker_with(&server).await;
    for (name, user, id, template) in [
        ("pi", "alice", "pi00000000000000000000000a", ITEM_PI),
        ("nas", "backup", "nas0000000000000000000000b", ITEM_NAS),
    ] {
        server.reset().await;
        mount_vault(&server).await;
        mount_items(&server, &list()).await;
        let mut item = fill(template, "{{HOST_KEY}}", &host_key_line());
        set_field(&mut item, "address", Some(&address));
        mount_item(&server, id, &item).await;
        let ca = fill(ITEM_CA, "{{PRIVATE_KEY}}", &ed25519_openssh());
        mount_item(&server, "ca000000000000000000000f00", &ca).await;
        let action = json!({"kind": "ssh", "target": name, "user": user});
        let controller = Controller::new(&broker, name, &action).await;
        let fingerprint = controller.approved(&action, BODY).await;

        let before = item_lists(&server).await;
        let used = controller.spend(&fingerprint, BODY).await;
        assert_eq!(used.status, StatusCode::SERVICE_UNAVAILABLE, "{name}");
        // The approved target is checked as the use is spent, then read to log in.
        assert_eq!(item_lists(&server).await - before, 2, "{name}");
    }
    hang_up.abort();
}

/// What a login needs is read only for a target that is accepted, and the target's own
/// problem is the one reported.
#[tokio::test]
async fn a_refused_target_loads_no_login_secret() {
    let server = with_targets().await;
    // No CA item can be read: asking for one would be an error.
    let connect = backend(&server);
    let refused = connect
        .ssh_target_for_login(&target("pi"), &|_| false)
        .await;
    assert!(matches!(refused, Ok(None)), "{refused:?}");
    assert_eq!(item_lists(&server).await, 1);
    let accepted = connect.ssh_target_for_login(&target("pi"), &|_| true).await;
    assert!(
        matches!(accepted, Err(PolicyError::Unavailable(_))),
        "{accepted:?}"
    );
    let unknown = connect
        .ssh_target_for_login(&target("ghost"), &|_| true)
        .await;
    assert!(
        matches!(unknown, Err(PolicyError::NotFound(_))),
        "{unknown:?}"
    );
    let bad = connect
        .ssh_target_for_login(&target("badmode"), &|_| true)
        .await;
    assert!(matches!(bad, Err(PolicyError::Invalid { .. })), "{bad:?}");
}

/// The GitHub destination takes the permissions and the App from one item list. A right
/// the owner does not allow is denied as before, also when the App's key is unusable.
#[tokio::test]
async fn a_controller_github_destination_reads_the_item_list_once() {
    let usable = std::str::from_utf8(RSA2048_PKCS8).unwrap();
    let server = MockServer::start().await;
    let broker = broker_with(&server).await;
    for (row, (key, right, status)) in [
        (usable, "metadata:read", StatusCode::OK),
        (usable, "pull_requests:read", StatusCode::FORBIDDEN),
        ("not a key", "pull_requests:read", StatusCode::FORBIDDEN),
        (
            "not a key",
            "metadata:read",
            StatusCode::SERVICE_UNAVAILABLE,
        ),
    ]
    .into_iter()
    .enumerate()
    {
        let mut fields = full(key.as_bytes());
        fields.push(field("default_permissions", "metadata:read"));
        fields.push(field("extra_permissions", "metadata:read"));
        server.reset().await;
        hold_item(&server, fields).await;
        let permission = json!({"kind": "github", "right": right});
        let controller = Controller::new(&broker, &format!("controller-{row}"), &permission).await;
        let path = if right == "metadata:read" {
            ""
        } else {
            "/pulls"
        };
        let action = json!({
            "kind": "github", "method": "GET", "path": format!("/repos/{REPO}{path}"),
            "right": right
        });
        let before = item_lists(&server).await;
        let asked = controller.ask(&action, "{}").await;
        assert_eq!(asked.status, status, "{key:.9} {right}: {}", asked.body);
        assert_eq!(item_lists(&server).await - before, 1, "{key:.9} {right}");
    }
}

/// What the owner approves a commit signing grant by takes one item list, and still
/// tells a key that cannot be used from one that is not a key of its own.
#[tokio::test]
async fn a_commit_signing_approval_reads_the_item_list_once() {
    let (commit, other) = (ed25519_openssh(), ed25519_openssh());
    let third = ed25519_openssh();
    let server = MockServer::start().await;
    let broker = broker_with(&server).await;
    for (row, (key, ca, release, refused)) in [
        (commit.as_str(), other.as_str(), third.as_str(), None),
        (&commit, &commit, &third, Some(Ok(SAME_AS_CA))),
        (&commit, "not a key", &third, Some(Ok(CA_UNREADABLE))),
        (&commit, &other, &commit, Some(Ok(SAME_AS_RELEASE))),
        (&commit, &other, "not a key", Some(Ok(RELEASE_UNREADABLE))),
        // Its own problem comes first, whatever is wrong with the others.
        (
            "not a key",
            "not a key",
            "not a key",
            Some(Err("commit signing key: item \"item-cs1\": ")),
        ),
    ]
    .into_iter()
    .enumerate()
    {
        hold_keys(&server, key, ca, release).await;
        let agent = format!("bot-{row}");
        broker.add_agent(&agent).await;
        let request = TestBroker::commit_signing_request("sign my commits", Window::D30);
        let (_, token) = broker.create_request(&agent, request).await;
        let before = item_lists(&server).await;
        let pending = broker.state().requests.pending_for_token(&token).await;
        match (&pending, refused) {
            (Ok(_), None) => {}
            (Err(RequestError::Rejected(reason)), Some(Ok(expected))) => {
                assert_eq!(reason, expected);
            }
            (Err(RequestError::Unavailable(detail)), Some(Err(expected))) => {
                assert!(detail.starts_with(expected), "{detail}");
            }
            _ => panic!("expected {refused:?}, got {pending:?}"),
        }
        assert_eq!(item_lists(&server).await - before, 1, "{refused:?}");
    }
}
