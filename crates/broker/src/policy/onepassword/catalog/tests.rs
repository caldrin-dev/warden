use getrandom::{SysRng, rand_core::UnwrapErr};
use secrecy::SecretString;
use serde_json::{Value, json};
use ssh_key::{Algorithm, LineEnding, PrivateKey};
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

use super::{COMMIT_SIGNING_TAG, Catalog, Entry, Item, OnePasswordConnect};
use crate::policy::{PolicyError, SecretBackend as _};

/// `stage-catalog` without `WARDEN_DEPLOYMENT` opens its database by itself.
#[cfg(feature = "testkit")]
#[tokio::test]
async fn no_catalog_is_staged_on_a_standalone_database() {
    use sqlx::postgres::{PgConnectOptions, PgSslMode};
    use sqlx::{ConnectOptions as _, Connection as _};

    let shared = PgConnectOptions::new().ssl_mode(PgSslMode::Disable);
    let name = format!("own_{}", warden_broker_proto::Id::random());
    let mut conn = shared.connect().await.unwrap();
    sqlx::query(sqlx::AssertSqlSafe(format!("CREATE DATABASE {name}")))
        .execute(&mut conn)
        .await
        .unwrap();
    conn.close().await.unwrap();
    let own = shared.database(&name);
    crate::store::fixture::connect_with(own.clone());
    OnePasswordConnect::catalog_pool()
        .await
        .unwrap()
        .close()
        .await;

    let mut conn = own.connect().await.unwrap();
    sqlx::query("CREATE SCHEMA warden_standalone")
        .execute(&mut conn)
        .await
        .unwrap();
    conn.close().await.unwrap();
    let error = OnePasswordConnect::catalog_pool().await.unwrap_err();
    assert!(error.to_string().contains("WARDEN_MODE"), "{error}");
}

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
    assert_eq!(client.list_cloudflare().unwrap(), []);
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
    let name = super::super::TargetName::try_from("cloud".to_owned()).unwrap();
    let binding = client.cloudflare_binding(&name).unwrap();
    assert!(binding.zones.contains(&"2".repeat(32)));
    client
        .catalog
        .as_mut()
        .unwrap()
        .0
        .insert("duplicate".into(), entry);
    assert!(client.list_cloudflare().is_err());
    assert!(client.cloudflare_binding(&name).is_err());
    assert!(server.received_requests().await.unwrap().is_empty());
}

impl OnePasswordConnect {
    /// A backend with an approved catalog, whose vault also holds the item `old-key` tagged
    /// `warden:aws`, which is no entry: for the tests of doctor.
    pub(crate) async fn with_a_leftover_aws_key() -> (MockServer, Self) {
        let (server, client) = pinned(&[]).await;
        for (at, body) in [
            ("/v1/vaults", json!([{"id": "vault1", "name": "Warden"}])),
            (
                "/v1/vaults/vault1/items",
                json!([{"id": "key1", "title": "old-key", "tags": ["warden:aws"]}]),
            ),
        ] {
            Mock::given(path(at))
                .respond_with(ResponseTemplate::new(200).set_body_json(body))
                .mount(&server)
                .await;
        }
        (server, client)
    }
}

/// The catalog no longer has the access key after an upgrade, and the key still works at AWS.
#[tokio::test]
async fn doctor_finds_an_aws_key_that_left_the_catalog_and_the_broker_does_not_ask() {
    const SAID: &str = "the item \"old-key\" holds an AWS access key that warden no longer uses: \
                        delete the item and its IAM user";
    let (server, mut client) = pinned(&[]).await;
    let answer = |at: &str, body: Value| {
        Mock::given(path(at.to_owned()))
            .respond_with(ResponseTemplate::new(200).set_body_json(body))
    };
    let vaults = json!([{"id": "vault1", "name": "Warden"}]);
    answer("/v1/vaults", vaults).mount(&server).await;
    // Connect cannot give the list.
    let unread = client.probe_vault_items().await;
    assert_eq!((unread.problems.len(), unread.unread.len()), (0, 1));

    let listed = json!([
        {"id": "cs1", "title": "signing", "tags": [COMMIT_SIGNING_TAG]},
        {"id": "key1", "title": "old-key", "tags": ["warden:aws"]},
        {"id": "key2", "title": "gone", "tags": ["warden:aws"], "state": "ARCHIVED"},
        {"id": "other", "title": "unrelated", "tags": ["aws"]},
    ]);
    let items = answer("/v1/vaults/vault1/items", listed);
    items.mount(&server).await;
    let found = client.probe_vault_items().await;
    assert_eq!(found.problems, [SAID]);
    assert_eq!(found.unread, Vec::<String>::new());
    // It keeps the broker from nothing.
    assert_eq!(client.probe_items().await.problems, Vec::<String>::new());
    let read = server.received_requests().await.unwrap();
    assert!(read.iter().all(|call| !call.url.path().contains("key1")));

    // While it is an entry, it is reported once.
    let entry = Entry {
        vault: "vault1".into(),
        name: "old-key".into(),
        kind: "warden:aws".into(),
        policy: [("region".into(), "eu-west-1".into())].into(),
        slots: std::collections::BTreeMap::new(),
    };
    let catalog = client.catalog.as_mut().unwrap();
    catalog.0.insert("key1".into(), entry);
    assert_eq!(client.probe_vault_items().await.problems, [SAID]);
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
