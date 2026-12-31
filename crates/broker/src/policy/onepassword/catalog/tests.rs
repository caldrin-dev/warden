use getrandom::{SysRng, rand_core::UnwrapErr};
use secrecy::SecretString;
use serde_json::{Value, json};
use ssh_key::{Algorithm, LineEnding, PrivateKey};
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

use super::{COMMIT_SIGNING_TAG, Catalog, Entry, Item, OnePasswordConnect};
use crate::policy::{PolicyError, SecretBackend as _};

/// A backend whose catalog was made of the commit signing item with `fields` beside its pair.
async fn pinned(fields: &[Value]) -> (MockServer, OnePasswordConnect) {
    let pair = PrivateKey::random(&mut UnwrapErr(SysRng), Algorithm::Ed25519).unwrap();
    let mut all = vec![
        json!({"id": "private_key", "type": "SSHKEY", "label": "private key",
                              "value": pair.to_openssh(LineEnding::LF).unwrap().to_string()}),
    ];
    all.extend_from_slice(fields);
    let item = json!({"id": "cs1", "title": "signing", "tags": [COMMIT_SIGNING_TAG], "version": 1,
                      "vault": {"id": "vault1"}, "fields": all});
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/v1/vaults/vault1/items/cs1"))
        .respond_with(ResponseTemplate::new(200).set_body_json(&item))
        .mount(&server)
        .await;
    let read = Item::decode(item.to_string().as_bytes(), "vault1", "cs1").unwrap();
    let legacy = serde_json::from_value(item).unwrap();
    let entry = Entry::extract(read, legacy, COMMIT_SIGNING_TAG).unwrap();
    let url = server.uri().parse().unwrap();
    let bearer = SecretString::from("connect".to_owned());
    let mut client = OnePasswordConnect::new(url, bearer, "Warden".to_owned()).unwrap();
    client.catalog = Some(Box::new(Catalog([("cs1".to_owned(), entry)].into())));
    (server, client)
}

#[tokio::test]
async fn discovery_uses_only_public_cloudflare_bindings_without_reading_the_issuer() {
    let (server, mut client) = pinned(&[]).await;
    assert!(client.list_cloudflare().unwrap().is_empty());
    let entry = Entry {
        vault: "vault1".into(),
        name: "cloud".into(),
        kind: "warden:cloudflare".into(),
        policy: [
            ("account".into(), "1".repeat(32)),
            ("zones".into(), "2".repeat(32)),
        ]
        .into(),
        slots: [(
            "credential".into(),
            ("secret-slot".into(), "CONCEALED".into()),
        )]
        .into(),
    };
    client
        .catalog
        .as_mut()
        .unwrap()
        .0
        .insert("item".into(), entry.clone());
    assert_eq!(
        serde_json::to_value(client.list_cloudflare().unwrap()).unwrap(),
        json!([{"name":"cloud","account":"11111111111111111111111111111111"}])
    );
    client
        .catalog
        .as_mut()
        .unwrap()
        .0
        .insert("duplicate".into(), entry);
    assert!(client.list_cloudflare().is_err());
    assert!(server.received_requests().await.unwrap().is_empty());
}

/// The catalog records who signs, and an item that does not say it is recorded and signs too.
#[tokio::test]
async fn a_catalog_keeps_who_signs_commits() {
    let text = |label: &str, value: &str| json!({"id": format!("x{label}"), "type": "STRING", "label": label, "value": value});
    let (_server, client) = pinned(&[
        text("tagger_name", "Example Builder"),
        text("tagger_email", "builder@example.com"),
        text("note", "for the build hosts"),
    ])
    .await;
    let signer = client.commit_signer().await.unwrap();
    assert_eq!(signer.name, "Example Builder");
    assert_eq!(signer.email, "builder@example.com");
    let recorded = client.catalog.as_ref().unwrap().0["cs1"].policy.len();
    assert_eq!(recorded, 2);

    let (_server, client) = pinned(&[]).await;
    let signer = client.commit_signer().await;
    assert!(
        matches!(signer, Err(PolicyError::CommitSigningKey(_))),
        "{signer:?}"
    );
    assert!(client.commit_signing_key_of_its_own().await.is_ok());
}
