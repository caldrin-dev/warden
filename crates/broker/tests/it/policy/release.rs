//! The release signing and release App items, against a wiremock Connect server.

use std::sync::Arc;
use std::sync::atomic::AtomicUsize;
use std::sync::atomic::Ordering::SeqCst;

use axum::extract::Path;
use axum::routing::get;
use axum::{Json, Router};
use secrecy::SecretString;
use serde_json::{Value, json};
use tokio::sync::Barrier;
use warden_broker::policy::{
    CommitSigningProbe, OnePasswordConnect, PolicyError, RELEASE_UNREADABLE, ReleaseAppProbe,
    ReleaseSigningProbe, SAME_AS_RELEASE, SecretBackend,
};
use warden_broker::testkit::github_app::{APP_ID, RSA2048_PKCS8};
use warden_broker_proto::release::RepoName;
use wiremock::MockServer;

use crate::policy::{
    THROWAWAY_RSA_PKCS8, VAULT_ID, backend, connect_mock, ed25519_openssh, mount_item, mount_items,
};

fn repo(name: &str) -> RepoName {
    RepoName::try_from(name.to_owned()).unwrap()
}

fn summaries(tag: &str, ids: &[&str]) -> Value {
    Value::Array(
        ids.iter()
            .map(|id| {
                json!({
                    "id": id, "title": format!("item-{id}"), "category": "API_CREDENTIAL",
                    "vault": {"id": VAULT_ID}, "tags": [tag]
                })
            })
            .collect(),
    )
}

fn field(label: &str, value: &str) -> Value {
    json!({"id": format!("x{}", label.len()), "type": "CONCEALED", "label": label, "value": value})
}

pub(crate) fn signing_item(id: &str, repository: &str, private: &str) -> Value {
    json!({
        "id": id, "title": format!("item-{id}"), "vault": {"id": VAULT_ID},
        "tags": ["warden:release-signing"],
        "fields": [
            field("private_key", private),
            field("repository", repository),
            field("tagger_name", "Release Bot"),
            field("tagger_email", "release@example.com"),
        ]
    })
}

async fn with_signing_items(items: &[(&str, &str, String)]) -> MockServer {
    let server = connect_mock().await;
    let ids: Vec<&str> = items.iter().map(|(id, _, _)| *id).collect();
    mount_items(&server, &summaries("warden:release-signing", &ids)).await;
    for (id, repository, private) in items {
        mount_item(&server, id, &signing_item(id, repository, private)).await;
    }
    server
}

#[tokio::test]
async fn release_signing_loads_the_repository_that_matches() {
    let server = with_signing_items(&[
        ("rs1", "example-owner/one", ed25519_openssh()),
        ("rs2", "example-owner/two", ed25519_openssh()),
    ])
    .await;
    let key = backend(&server)
        .release_signing(&repo("Example-Owner/TWO"))
        .await
        .unwrap();
    assert_eq!(key.repository().as_str(), "example-owner/two");
    assert!(!key.publish());
}

#[tokio::test]
async fn one_bad_item_fails_every_repository() {
    let server = with_signing_items(&[
        ("rs1", "example-owner/one", ed25519_openssh()),
        ("rs2", "not a repository", ed25519_openssh()),
    ])
    .await;
    for name in ["example-owner/one", "example-owner/other"] {
        let err = backend(&server)
            .release_signing(&repo(name))
            .await
            .unwrap_err();
        assert!(
            matches!(&err, PolicyError::ReleaseKey(r) if r.contains("repository")),
            "{err:?}"
        );
    }
}

#[tokio::test]
async fn a_shared_key_fails_every_repository() {
    let shared = ed25519_openssh();
    let server = with_signing_items(&[
        ("rs1", "example-owner/one", shared.clone()),
        ("rs2", "example-owner/two", shared),
    ])
    .await;
    let err = backend(&server)
        .release_signing(&repo("example-owner/one"))
        .await
        .unwrap_err();
    assert!(matches!(err, PolicyError::ReleaseKey(_)), "{err:?}");
}

#[tokio::test]
async fn unknown_repository_is_not_configured() {
    let server = with_signing_items(&[("rs1", "example-owner/one", ed25519_openssh())]).await;
    let err = backend(&server)
        .release_signing(&repo("example-owner/unknown"))
        .await
        .unwrap_err();
    assert!(matches!(err, PolicyError::NoReleaseKey), "{err:?}");
}

#[tokio::test]
async fn release_app_loads() {
    let server = connect_mock().await;
    mount_items(&server, &summaries("warden:github-release-app", &["ra1"])).await;
    mount_item(
        &server,
        "ra1",
        &json!({
            "id": "ra1", "title": "release-app", "vault": {"id": VAULT_ID},
            "tags": ["warden:github-release-app"],
            "fields": [
                field("app_id", APP_ID),
                field("private_key", std::str::from_utf8(RSA2048_PKCS8).unwrap()),
            ]
        }),
    )
    .await;
    let app = backend(&server)
        .release_app(&repo("example-owner/one"))
        .await
        .unwrap();
    assert_eq!(app.app_id(), APP_ID);
}

#[tokio::test]
async fn no_release_app_is_not_configured() {
    let server = connect_mock().await;
    mount_items(&server, &summaries("warden:github-release-app", &[])).await;
    let err = backend(&server)
        .release_app(&repo("example-owner/one"))
        .await
        .unwrap_err();
    assert!(matches!(err, PolicyError::NoReleaseApp), "{err:?}");
}

#[tokio::test]
async fn two_release_apps_fail() {
    let server = connect_mock().await;
    mount_items(
        &server,
        &summaries("warden:github-release-app", &["ra1", "ra2"]),
    )
    .await;
    mount_item(&server, "ra1", &json!({"fields":[]})).await;
    mount_item(&server, "ra2", &json!({"fields":[]})).await;
    let err = backend(&server)
        .release_app(&repo("example-owner/one"))
        .await
        .unwrap_err();
    assert!(
        matches!(&err, PolicyError::ReleaseApp(r) if r.contains("exactly one")),
        "{err:?}"
    );
}

#[tokio::test]
async fn a_release_key_that_is_the_commit_signing_key_fails() {
    let shared = ed25519_openssh();
    let server = connect_mock().await;
    let mut list = summaries("warden:release-signing", &["rs1"]);
    list.as_array_mut().unwrap().extend(
        summaries("warden:commit-signing", &["cs1"])
            .as_array()
            .unwrap()
            .clone(),
    );
    mount_items(&server, &list).await;
    mount_item(
        &server,
        "rs1",
        &signing_item("rs1", "example-owner/one", &shared),
    )
    .await;
    mount_item(
        &server,
        "cs1",
        &json!({
            "id": "cs1", "title": "commit-signing", "vault": {"id": VAULT_ID},
            "tags": ["warden:commit-signing"],
            "fields": [{"id": "private_key", "type": "CONCEALED", "label": "private key", "value": shared}]
        }),
    )
    .await;
    let err = backend(&server)
        .release_signing(&repo("example-owner/one"))
        .await
        .unwrap_err();
    assert!(
        matches!(&err, PolicyError::ReleaseKey(r) if r.contains("commit signing key")),
        "{err:?}"
    );
}

/// Mount `release-signing` summaries plus one commit signing item holding `commit`.
async fn with_signing_items_and_commit_key(
    items: &[(&str, &str, String)],
    commit: &str,
) -> MockServer {
    let server = connect_mock().await;
    let mut list = summaries(
        "warden:release-signing",
        &items.iter().map(|(id, _, _)| *id).collect::<Vec<_>>(),
    );
    list.as_array_mut().unwrap().extend(
        summaries("warden:commit-signing", &["cs1"])
            .as_array()
            .unwrap()
            .clone(),
    );
    mount_items(&server, &list).await;
    for (id, repository, private) in items {
        mount_item(&server, id, &signing_item(id, repository, private)).await;
    }
    mount_item(
        &server,
        "cs1",
        &json!({
            "id": "cs1", "title": "commit-signing", "vault": {"id": VAULT_ID},
            "tags": ["warden:commit-signing"],
            "fields": [{"id": "private_key", "type": "CONCEALED", "label": "private key", "value": commit}]
        }),
    )
    .await;
    server
}

#[tokio::test]
async fn an_unreadable_commit_signing_key_fails_the_release_keys_closed() {
    let server = with_signing_items_and_commit_key(
        &[("rs1", "example-owner/one", ed25519_openssh())],
        "not a key",
    )
    .await;
    let err = backend(&server)
        .release_signing(&repo("example-owner/one"))
        .await
        .unwrap_err();
    assert!(
        matches!(&err, PolicyError::ReleaseKey(r) if r.contains("commit signing key")),
        "{err:?}"
    );
}

#[tokio::test]
async fn an_unreadable_ssh_ca_fails_the_release_keys_closed() {
    let server = connect_mock().await;
    let mut list = summaries("warden:release-signing", &["rs1"]);
    list.as_array_mut().unwrap().extend(
        summaries("warden:ssh-ca", &["ca1"])
            .as_array()
            .unwrap()
            .clone(),
    );
    mount_items(&server, &list).await;
    mount_item(
        &server,
        "rs1",
        &signing_item("rs1", "example-owner/one", &ed25519_openssh()),
    )
    .await;
    mount_item(
        &server,
        "ca1",
        &json!({
            "id": "ca1", "title": "ssh-ca", "vault": {"id": VAULT_ID},
            "tags": ["warden:ssh-ca"],
            "fields": [{"id": "private_key", "type": "CONCEALED", "label": "private key", "value": "not a key"}]
        }),
    )
    .await;
    let err = backend(&server)
        .release_signing(&repo("example-owner/one"))
        .await
        .unwrap_err();
    assert!(
        matches!(&err, PolicyError::ReleaseKey(r) if r.contains("SSH CA")),
        "{err:?}"
    );
}

#[tokio::test]
async fn the_probe_passes_with_no_items() {
    let server = connect_mock().await;
    mount_items(&server, &json!([])).await;
    assert_eq!(
        backend(&server).probe_release_signing().await,
        ReleaseSigningProbe::NotConfigured
    );
}

#[tokio::test]
async fn no_release_items_pass_even_when_the_commit_signing_key_is_unreadable() {
    let server = with_signing_items_and_commit_key(&[], "not a key").await;
    assert_eq!(
        backend(&server).probe_release_signing().await,
        ReleaseSigningProbe::NotConfigured
    );
}

#[tokio::test]
async fn the_probe_lists_repositories_and_never_a_key() {
    let (one, two) = (ed25519_openssh(), ed25519_openssh());
    let server = with_signing_items(&[
        ("rs1", "example-owner/one", one.clone()),
        ("rs2", "example-owner/two", two),
    ])
    .await;
    let probe = backend(&server).probe_release_signing().await;
    let ReleaseSigningProbe::Loaded { repositories } = &probe else {
        panic!("{probe:?}");
    };
    assert_eq!(repositories, &["example-owner/one", "example-owner/two"]);
    let shown = format!("{probe:?}");
    for line in one.lines().filter(|line| line.len() > 8) {
        assert!(!shown.contains(line), "a key line is in {shown}");
    }
    for value in ["Release Bot", "release@example.com", "SHA256:", "item-rs1"] {
        assert!(!shown.contains(value), "{value} is in {shown}");
    }
}

#[tokio::test]
async fn the_probe_fails_on_a_shared_key() {
    let shared = ed25519_openssh();
    let server = with_signing_items(&[
        ("rs1", "example-owner/one", shared.clone()),
        ("rs2", "example-owner/two", shared),
    ])
    .await;
    let probe = backend(&server).probe_release_signing().await;
    assert!(
        matches!(probe, ReleaseSigningProbe::Invalid(_)),
        "{probe:?}"
    );
}

#[tokio::test]
async fn the_probe_fails_on_the_commit_signing_key() {
    let shared = ed25519_openssh();
    let server =
        with_signing_items_and_commit_key(&[("rs1", "example-owner/one", shared.clone())], &shared)
            .await;
    let probe = backend(&server).probe_release_signing().await;
    let ReleaseSigningProbe::Invalid(reason) = &probe else {
        panic!("{probe:?}");
    };
    assert!(reason.contains("commit signing key"), "{reason}");
}

#[tokio::test]
async fn the_commit_signing_probe_fails_on_a_shared_or_unreadable_release_key() {
    let commit = ed25519_openssh();
    for (release, reason) in [
        (commit.as_str(), SAME_AS_RELEASE),
        ("not a key", RELEASE_UNREADABLE),
    ] {
        let items = [("rs1", "example-owner/one", release.to_owned())];
        let server = with_signing_items_and_commit_key(&items, &commit).await;
        assert_eq!(
            backend(&server).probe_commit_signing().await,
            CommitSigningProbe::Invalid(reason.to_owned())
        );
    }
}

#[tokio::test]
async fn a_signature_reads_the_item_list_once() {
    let items: Vec<(String, String)> = (0..3)
        .map(|i| (format!("rs{i}"), format!("example-owner/repo-{i}")))
        .collect();
    let items: Vec<(&str, &str, String)> = items
        .iter()
        .map(|(id, repository)| (id.as_str(), repository.as_str(), ed25519_openssh()))
        .collect();
    let commit = ed25519_openssh();
    let server = with_signing_items_and_commit_key(&items, &commit).await;
    let (key, release_keys) = backend(&server)
        .commit_signing_key_and_release_keys()
        .await
        .unwrap();
    let commit = ssh_key::PrivateKey::from_openssh(&commit).unwrap();
    assert!(key.is_same_key_as(commit.public_key()));
    assert_eq!(release_keys.unwrap().len(), 3);
    let requests = server.received_requests().await.unwrap();
    let lists = requests
        .iter()
        .filter(|r| r.url.path().ends_with("/items"))
        .count();
    assert_eq!(lists, 1);
    assert_eq!(requests.len(), 6, "vault lookup, item list, four items");
}

#[tokio::test]
async fn a_signature_tells_a_missing_commit_key_from_a_bad_release_key() {
    let bad = [("rs1", "example-owner/one", "not a key".to_owned())];
    let server = with_signing_items(&bad).await;
    let err = backend(&server)
        .commit_signing_key_and_release_keys()
        .await
        .unwrap_err();
    assert!(matches!(err, PolicyError::NoCommitSigningKey), "{err:?}");

    let server = with_signing_items_and_commit_key(&bad, &ed25519_openssh()).await;
    let (_, release_keys) = backend(&server)
        .commit_signing_key_and_release_keys()
        .await
        .unwrap();
    assert!(
        matches!(release_keys, Err(PolicyError::ReleaseKey(_))),
        "{release_keys:?}"
    );
}

/// A Connect server with `count` release signing items that answers a read of one only
/// once `together` reads are waiting. Also returns the most reads it saw waiting.
async fn connect_answering_in_groups(
    count: usize,
    together: usize,
) -> (OnePasswordConnect, Arc<AtomicUsize>) {
    let ids: Vec<String> = (0..count).map(|i| format!("rs{i}")).collect();
    let ids: Vec<&str> = ids.iter().map(String::as_str).collect();
    let list = summaries("warden:release-signing", &ids);
    let (waiting, most) = (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)));
    let barrier = Arc::new(Barrier::new(together));
    let seen = Arc::clone(&most);
    let item = move |Path((_, id)): Path<(String, String)>| async move {
        seen.fetch_max(waiting.fetch_add(1, SeqCst) + 1, SeqCst);
        barrier.wait().await;
        waiting.fetch_sub(1, SeqCst);
        let repository = format!("example-owner/{id}");
        Json(signing_item(&id, &repository, &ed25519_openssh()))
    };
    let router = Router::new()
        .route(
            "/v1/vaults",
            get(async || Json(json!([{"id": VAULT_ID, "name": "Warden"}]))),
        )
        .route(
            "/v1/vaults/{vault}/items",
            get(async move || Json(list.clone())),
        )
        .route("/v1/vaults/{vault}/items/{id}", get(item));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
    let connect = OnePasswordConnect::new(
        url.parse().unwrap(),
        SecretString::from("test-token"),
        "Warden".to_owned(),
    )
    .unwrap();
    (connect, most)
}

#[tokio::test]
async fn release_items_are_read_four_at_a_time() {
    // Read one by one, the first would never be answered.
    let (connect, most) = connect_answering_in_groups(8, 4).await;
    let keys = connect.release_signing_public_keys().await.unwrap();
    assert_eq!(keys.len(), 8);
    assert_eq!(most.load(SeqCst), 4);
}

#[tokio::test]
async fn the_release_app_probe_fails_on_two_items() {
    let server = connect_mock().await;
    mount_items(
        &server,
        &summaries("warden:github-release-app", &["ra1", "ra2"]),
    )
    .await;
    mount_item(&server, "ra1", &json!({"fields":[]})).await;
    mount_item(&server, "ra2", &json!({"fields":[]})).await;
    let probe = backend(&server).probe_release_app().await;
    assert!(matches!(probe, ReleaseAppProbe::Invalid(_)));
}

#[tokio::test]
async fn the_release_app_probe_reports_none() {
    let server = connect_mock().await;
    mount_items(&server, &json!([])).await;
    assert!(matches!(
        backend(&server).probe_release_app().await,
        ReleaseAppProbe::NotConfigured
    ));
}

#[tokio::test]
async fn the_release_app_probe_reports_the_app_id() {
    let server = connect_mock().await;
    mount_items(&server, &summaries("warden:github-release-app", &["ra1"])).await;
    mount_item(
        &server,
        "ra1",
        &json!({
            "id": "ra1", "title": "release-app", "vault": {"id": VAULT_ID},
            "tags": ["warden:github-release-app"],
            "fields": [
                field("app_id", APP_ID),
                field("private_key", std::str::from_utf8(RSA2048_PKCS8).unwrap()),
            ]
        }),
    )
    .await;
    assert!(matches!(
        backend(&server).probe_release_app().await,
        ReleaseAppProbe::Loaded { app_id } if app_id == APP_ID
    ));
}

/// The field an agents' App item has beside its id and key, unless a test says another.
const INSTALLATION: (&str, &str) = ("installation_id", "456");

/// A vault with one release App and one agents' App, each an App id and a private key,
/// the latter with the field `also` too.
async fn release_and_agent_app(
    release: (&str, &str),
    agent: (&str, &str),
    also: (&str, &str),
) -> MockServer {
    let server = connect_mock().await;
    let list = json!([
        summaries("warden:github-release-app", &["ra1"])[0],
        summaries("warden:github-app", &["ga1"])[0],
    ]);
    mount_items(&server, &list).await;
    let ids = |(app_id, key)| vec![field("app_id", app_id), field("private_key", key)];
    mount_item(
        &server,
        "ra1",
        &json!({"id": "ra1", "fields": ids(release)}),
    )
    .await;
    let mut fields = ids(agent);
    fields.push(field(also.0, also.1));
    mount_item(&server, "ga1", &json!({"id": "ga1", "fields": fields})).await;
    server
}

/// Why the release App is refused, by a request and by doctor alike.
async fn release_app_refusal(server: &MockServer) -> String {
    let policy = backend(server);
    let refused = policy.release_app(&repo("example-owner/one")).await;
    let Err(PolicyError::ReleaseApp(reason)) = refused else {
        panic!("expected a refused release App, got {refused:?}");
    };
    assert_eq!(
        policy.probe_release_app().await,
        ReleaseAppProbe::Invalid(reason.clone())
    );
    reason
}

#[tokio::test]
async fn the_agents_app_is_refused_as_the_release_app() {
    let key = std::str::from_utf8(RSA2048_PKCS8).unwrap();
    for (what, release, agent) in [
        ("same id", ("123", key), ("123", THROWAWAY_RSA_PKCS8)),
        (
            "same id, other case",
            ("Iv1.AB", key),
            ("Iv1.ab", THROWAWAY_RSA_PKCS8),
        ),
        // One item holds the App's number and the other its client id.
        ("same key", ("123", key), ("Iv1.ab", key)),
    ] {
        let server = release_and_agent_app(release, agent, INSTALLATION).await;
        let reason = release_app_refusal(&server).await;
        assert!(reason.contains("agents"), "{what}: {reason}");
        assert!(!reason.contains("PRIVATE KEY"), "{what}: {reason}");
    }
}

#[tokio::test]
async fn an_agents_app_that_cannot_be_read_refuses_the_release_app() {
    let key = std::str::from_utf8(RSA2048_PKCS8).unwrap();
    let agent = ("456", "invalid-pem-marker");
    let server = release_and_agent_app(("123", key), agent, INSTALLATION).await;
    let reason = release_app_refusal(&server).await;
    assert!(reason.contains("cannot be read"), "{reason}");
    assert!(!reason.contains("invalid-pem-marker"), "{reason}");
}

#[tokio::test]
async fn a_release_app_apart_from_the_agents_app_loads() {
    let key = std::str::from_utf8(RSA2048_PKCS8).unwrap();
    let agent = ("456", THROWAWAY_RSA_PKCS8);
    let server = release_and_agent_app(("123", key), agent, INSTALLATION).await;
    let policy = backend(&server);
    let app = policy.release_app(&repo("example-owner/one")).await;
    assert_eq!(app.unwrap().app_id(), "123");
}

/// Only the id and the key are compared: what else is wrong with the agents' item is
/// for token requests to refuse.
#[tokio::test]
async fn an_agents_app_item_wrong_elsewhere_still_compares() {
    let key = std::str::from_utf8(RSA2048_PKCS8).unwrap();
    for also in [
        ("extra_permissions", ""),
        ("default_permissions", "no-such-permission"),
        ("installation_id", "not-a-number"),
    ] {
        let agent = ("456", THROWAWAY_RSA_PKCS8);
        let server = release_and_agent_app(("123", key), agent, also).await;
        let app = backend(&server)
            .release_app(&repo("example-owner/one"))
            .await;
        assert_eq!(app.expect(also.0).app_id(), "123");

        let agent = ("123", THROWAWAY_RSA_PKCS8);
        let server = release_and_agent_app(("123", key), agent, also).await;
        let reason = release_app_refusal(&server).await;
        assert!(reason.contains("also the agents'"), "{}: {reason}", also.0);
    }
}

async fn routed_apps(entries: &[(&str, &[&str], &str)]) -> MockServer {
    let server = connect_mock().await;
    let ids: Vec<_> = entries.iter().map(|e| e.0).collect();
    mount_items(&server, &summaries("warden:github-release-app", &ids)).await;
    for &(id, owners, key) in entries {
        let mut fields = vec![field("app_id", id), field("private_key", key)];
        fields.extend(owners.iter().map(|owner| field("owner", owner)));
        mount_item(&server, id, &json!({"id":id,"fields":fields})).await;
    }
    server
}

#[tokio::test]
async fn release_apps_route_by_owner_without_fallback() {
    let key = std::str::from_utf8(RSA2048_PKCS8).unwrap();
    let entries: [(&str, &[&str], &str); 2] = [("101", &["Alpha"], key), ("202", &["beta"], key)];
    for count in 1..=2 {
        let server = routed_apps(&entries[..count]).await;
        let policy = backend(&server);
        assert_eq!(
            policy
                .release_app(&repo("ALPHA/tool"))
                .await
                .unwrap()
                .app_id(),
            "101"
        );
        if count == 2 {
            assert_eq!(
                policy
                    .release_app(&repo("Beta/tool"))
                    .await
                    .unwrap()
                    .app_id(),
                "202"
            );
            assert!(
                matches!(policy.probe_release_app().await, ReleaseAppProbe::Accounts(accounts) if accounts.len() == 2)
            );
        }
        assert!(matches!(
            policy.release_app(&repo("unknown/tool")).await,
            Err(PolicyError::NoReleaseApp)
        ));
    }
}

#[tokio::test]
async fn broken_sibling_blocks_release_even_for_matching_owner() {
    let key = std::str::from_utf8(RSA2048_PKCS8).unwrap();
    for (owners, pem) in [
        (&[][..], key),
        (&["ALPHA"], key),
        (&["bad/name"], key),
        (&["beta", "beta"], key),
        (&["beta"], "invalid-pem-marker"),
    ] {
        let server = routed_apps(&[("101", &["alpha"], key), ("202", owners, pem)]).await;
        let err = backend(&server)
            .release_app(&repo("alpha/tool"))
            .await
            .unwrap_err();
        assert!(matches!(err, PolicyError::ReleaseApp(_)));
        assert!(!err.to_string().contains("invalid-pem-marker"));
    }
}
