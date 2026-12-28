//! Who signs commits, as the item in 1Password Connect says it and as a launcher is told.

use std::sync::{Arc, Mutex};

use axum::http::StatusCode;
use serde_json::{Value, json};
use ssh_key::{PrivateKey, PublicKey, SshSig};
use warden_broker::policy::{CommitSigner, PolicyError, SecretBackend as _};
use warden_broker::testkit::{TestBroker, TestLauncher};
use warden_broker_proto::{Id, Window};
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, Request, ResponseTemplate};

use super::commit_signing::{TAG, sign, summary};
use crate::common::logs::Logs;
use crate::policy::{VAULT_ID, backend, connect_mock, ed25519_openssh, mount_item, mount_items};

const NAME: &str = "Example Builder";
const EMAIL: &str = "builder@example.com";

/// The commit signing item: the pair that signs, as `pem`, and `fields` beside it.
fn item(pem: &str, fields: &[(&str, &str)]) -> Value {
    let mut all = vec![json!({
        "id": "private_key", "type": "SSHKEY", "label": "private key", "value": pem
    })];
    all.extend(fields.iter().enumerate().map(
        |(n, (label, value))| json!({"id": format!("f{n}"), "type": "STRING", "label": label, "value": value}),
    ));
    json!({
        "id": "cs1", "title": "item-cs1", "vault": {"id": VAULT_ID}, "tags": [TAG], "fields": all
    })
}

/// A Connect server whose one item is what `shown` holds.
async fn connect_showing(shown: &Arc<Mutex<Value>>) -> MockServer {
    let server = connect_mock().await;
    mount_items(&server, &json!([summary("cs1", TAG, None)])).await;
    let shown = Arc::clone(shown);
    Mock::given(method("GET"))
        .and(path(format!("/v1/vaults/{VAULT_ID}/items/cs1")))
        .respond_with(move |_: &Request| {
            ResponseTemplate::new(200).set_body_json(&*shown.lock().unwrap())
        })
        .mount(&server)
        .await;
    server
}

/// The public half of `pem` on one line, without the comment.
fn public_line(pem: &str) -> String {
    let mut public = PrivateKey::from_openssh(pem).unwrap().public_key().clone();
    public.set_comment("");
    public.to_openssh().unwrap()
}

#[tokio::test]
async fn an_item_says_who_signs_only_if_it_does_so_in_full() {
    let pem = ed25519_openssh();
    let (long_name, long_email) = ("n".repeat(101), format!("{}@example.com", "a".repeat(243)));
    let shown = Arc::new(Mutex::new(Value::Null));
    let server = connect_showing(&shown).await;
    let read = async |fields: &[(&str, &str)]| {
        *shown.lock().unwrap() = item(&pem, fields);
        let read = backend(&server).commit_signer().await;
        // Signing asks for neither field.
        assert!(
            backend(&server)
                .commit_signing_key_of_its_own()
                .await
                .is_ok()
        );
        read
    };
    let told = read(&[("tagger_name", NAME), ("tagger_email", EMAIL)]).await;
    let expected = CommitSigner {
        name: NAME.to_owned(),
        email: EMAIL.to_owned(),
        public_key: public_line(&pem),
    };
    assert_eq!(told.unwrap(), expected);

    let name = ("tagger_name", NAME);
    let email = ("tagger_email", EMAIL);
    for (fields, at) in [
        (vec![], "tagger_name"),
        (vec![email], "tagger_name"),
        (vec![name], "tagger_email"),
        (vec![name, ("tagger_email", " ")], "tagger_email"),
        (vec![name, name, email], "tagger_name"),
        (vec![("tagger_name", "Builder <x"), email], "tagger_name"),
        (vec![("tagger_name", "two\nlines"), email], "tagger_name"),
        (vec![("tagger_name", &long_name), email], "tagger_name"),
        (vec![name, ("tagger_email", "nobody")], "tagger_email"),
        (vec![name, ("tagger_email", "a@b.c d@e.f")], "tagger_email"),
        (vec![name, ("tagger_email", "a@b.c>")], "tagger_email"),
        (vec![name, ("tagger_email", &long_email)], "tagger_email"),
    ] {
        let Err(PolicyError::CommitSigningKey(reason)) = read(&fields).await else {
            panic!("{at} was taken as it is");
        };
        assert!(reason.contains("item-cs1"), "{reason}");
        assert!(reason.contains(at), "{reason}");
        for (_, value) in fields.iter().filter(|(_, value)| *value != " ") {
            assert!(!reason.contains(value), "a reason quotes a field");
        }
    }
}

/// What a launcher writes into git's configuration verifies what warden signs, and nothing of the
/// private half gets out on the way.
#[tokio::test]
async fn a_launcher_is_told_the_signer_whose_commits_verify() {
    let logs = Logs::capture_all();
    let pem = ed25519_openssh();
    let whole = item(&pem, &[("tagger_name", NAME), ("tagger_email", EMAIL)]);
    let shown = Arc::new(Mutex::new(whole));
    let server = connect_showing(&shown).await;
    let broker = TestBroker::with_secret_backend(Arc::new(backend(&server))).await;
    let entries = json!([{"project": "33333333333333333333333333333333",
                          "repository": "example/service", "permission": {"kind": "commit"}}]);
    let launcher = TestLauncher::new(&broker, "desk-app", &entries).await;
    let register = async || {
        let body = launcher.registration(&Id::random());
        let answer = launcher.post("/v1/launch/register", &body).await;
        assert_eq!(answer.status, StatusCode::OK, "not registered");
        answer
    };
    let answer = register().await;
    let told = answer.json()["commit"].clone();
    assert_eq!(
        told,
        json!({"name": NAME, "email": EMAIL, "public_key": public_line(&pem)})
    );

    let agent = broker.add_agent("bot").await;
    let ask = TestBroker::commit_signing_request("sign my commits", Window::D30);
    let (_, link) = broker.create_request("bot", ask).await;
    let approved = broker.approve(&link, Window::D30).await;
    assert_eq!(approved.status, StatusCode::OK, "{}", approved.body);
    let known = broker.api_get(&agent, "/v1/commit-signing/key").await;
    assert_eq!(known.json()["public_key"], told["public_key"]);
    let signed = sign(&broker, &agent).await;
    assert_eq!(signed.status, StatusCode::OK, "{}", signed.body);
    let armored = signed.json()["signature"].as_str().unwrap().to_owned();
    let made_by = SshSig::from_pem(&armored).unwrap();
    let public = PublicKey::from_openssh(told["public_key"].as_str().unwrap()).unwrap();
    assert_eq!(made_by.public_key(), public.key_data());

    *shown.lock().unwrap() = item(&pem, &[("tagger_name", NAME), ("tagger_email", "nobody<")]);
    let left_out = register().await;
    assert_eq!(left_out.json().get("commit"), None);
    assert_eq!(sign(&broker, &agent).await.status, StatusCode::OK);
    let warned = logs
        .line_with("a launcher is not told who signs commits")
        .expect("a line about the item");
    assert!(warned.contains("item-cs1") && warned.contains("tagger_email"));
    assert_eq!(logs.count("nobody<"), 0);
    for line in pem.lines().filter(|line| !line.starts_with("-----")) {
        let is_out = answer.body.contains(line) || left_out.body.contains(line);
        assert!(!is_out, "an answer has a line of the private half");
        assert_eq!(
            logs.count(line),
            0,
            "the log has a line of the private half"
        );
    }
}

/// Nothing says then whether the key is one of its own, which is not the same as that it is not.
#[tokio::test]
async fn a_key_to_compare_with_that_cannot_be_read_is_an_outage() {
    let pem = ed25519_openssh();
    let whole = item(&pem, &[("tagger_name", NAME), ("tagger_email", EMAIL)]);
    for tag in ["warden:ssh-ca", "warden:release-signing"] {
        let server = connect_mock().await;
        let list = json!([summary("cs1", TAG, None), summary("other", tag, None)]);
        mount_items(&server, &list).await;
        mount_item(&server, "cs1", &whole).await;
        Mock::given(method("GET"))
            .and(path(format!("/v1/vaults/{VAULT_ID}/items/other")))
            .respond_with(ResponseTemplate::new(500))
            .mount(&server)
            .await;
        let read = backend(&server).commit_signer().await;
        assert!(
            matches!(read, Err(PolicyError::Unavailable(_))),
            "{tag}: {read:?}"
        );
    }
}

/// A key that could not sign is not told, and a backend that is down is not taken for no item.
#[tokio::test]
async fn a_backend_that_is_down_does_not_say_that_nobody_signs() {
    let server = connect_mock().await;
    mount_items(&server, &json!([summary("cs1", TAG, None)])).await;
    Mock::given(method("GET"))
        .and(path(format!("/v1/vaults/{VAULT_ID}/items/cs1")))
        .respond_with(ResponseTemplate::new(500))
        .mount(&server)
        .await;
    let read = backend(&server).commit_signer().await;
    assert!(matches!(read, Err(PolicyError::Unavailable(_))), "{read:?}");

    let none = connect_mock().await;
    mount_items(&none, &json!([])).await;
    let read = backend(&none).commit_signer().await;
    assert!(
        matches!(read, Err(PolicyError::NoCommitSigningKey)),
        "{read:?}"
    );
}
