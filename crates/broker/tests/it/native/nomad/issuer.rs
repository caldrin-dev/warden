//! warden's own issuer in the vault: one item, whose key no other item has.
use super::fixture;
use crate::policy::{THROWAWAY_RSA_PKCS8 as OWN_KEY, api_item, with_items};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use warden_broker::policy::{PolicyError, SecretBackend as _};
use warden_broker::testkit::github_app::RSA2048_PKCS8;
use wiremock::MockServer;

/// A key that no other test item has. Making one takes as long as chance has it, so the issuer
/// has [`OWN_KEY`].
fn rsa_key() -> String {
    rcgen::KeyPair::generate_for(&rcgen::PKCS_RSA_SHA256)
        .unwrap()
        .serialize_pem()
}

fn issuer(key: &str) -> Value {
    json!({"id":"issuer1","tags":["warden:issuer"],"title":"issuer","fields":[
        {"label":"issuer","value":"https://issuer.example.org"},
        {"label":"jwt_key","value":key}
    ]})
}

fn app(tag: &str, key: &str) -> Value {
    json!({"id":"app1","tags":[tag],"title":"app","fields":[
        {"label":"app_id","value":"123456"},
        {"label":"installation_id","value":"7"},
        {"label":"private_key","value":key}
    ]})
}

/// That `items` give no issuer, and that doctor's one more problem names `parts`.
async fn refused(items: &[&Value], parts: &[&str]) {
    let (_server, backend) = with_items(items).await;
    let error = backend.issuer().await.unwrap_err();
    assert!(matches!(error, PolicyError::Invalid { .. }), "{error:?}");
    let probe = backend.probe_items().await;
    assert_eq!(probe.issuer, None);
    assert!(probe.problems.contains(&error.to_string()), "{probe:?}");
    for part in parts {
        assert!(error.to_string().contains(part), "{error}");
    }
}

#[tokio::test]
async fn an_issuer_with_a_key_of_its_own_is_read() {
    let (_upstream, nomad) = fixture().await;
    let (issuer, agents) = (issuer(OWN_KEY), app("warden:github-app", &rsa_key()));
    let mut releases = app("warden:github-release-app", &rsa_key());
    releases["id"] = json!("app2");
    releases["fields"][0]["value"] = json!("654321");
    let (_server, backend) = with_items(&[&issuer, &nomad, &agents, &releases]).await;
    let read = backend.issuer().await.unwrap();
    assert_eq!(read.url(), "https://issuer.example.org");
    assert_eq!(read.url(), read.published().issuer);
    let probe = backend.probe_items().await;
    assert_eq!(probe.problems, Vec::<String>::new());
    assert_eq!(probe.issuer, Some(read.published()));
}

/// What each request to Connect asked for, and how often.
async fn asked(server: &MockServer) -> BTreeMap<String, usize> {
    let mut asked = BTreeMap::new();
    for request in server.received_requests().await.unwrap() {
        *asked.entry(request.url.path().to_owned()).or_default() += 1;
    }
    asked
}

#[tokio::test]
async fn comparing_keys_reads_the_listing_and_each_nomad_item_once() {
    let (_upstream, nomad) = fixture().await;
    let issuer = issuer(OWN_KEY);
    let releases = app("warden:github-release-app", &rsa_key());
    let nomad_path = format!("/items/{}", nomad["id"].as_str().unwrap());
    let reads = |asked: &BTreeMap<String, usize>, end: &str| -> usize {
        let found = asked.iter().filter(|(path, _)| path.ends_with(end));
        found.map(|(_, count)| count).sum()
    };

    let (server, backend) = with_items(&[&issuer, &nomad, &releases]).await;
    backend.issuer().await.unwrap();
    let read = asked(&server).await;
    assert_eq!(reads(&read, "/items"), 1, "{read:?}");
    let once = reads(&read, &nomad_path);

    // Doctor reads every item. The issuer adds no read of a Nomad item to that.
    let (server, backend) = with_items(&[&issuer, &nomad, &releases]).await;
    backend.probe_items().await;
    let read = asked(&server).await;
    assert_eq!(reads(&read, &nomad_path), once, "{read:?}");
}

#[tokio::test]
async fn two_release_apps_of_one_owner_are_named_as_such() {
    let owned = |id: &str, app_id: &str, key: &str| {
        let mut releases = app("warden:github-release-app", key);
        releases["id"] = json!(id);
        releases["title"] = json!(id);
        releases["fields"][0]["value"] = json!(app_id);
        releases["fields"]
            .as_array_mut()
            .unwrap()
            .push(json!({"label":"owner","value":"example-owner"}));
        releases
    };
    let fixed = std::str::from_utf8(RSA2048_PKCS8).unwrap();
    let one = owned("app1", "123456", fixed);
    let two = owned("app2", "654321", &rsa_key());
    let parts = ["cannot be read or used", "duplicate release App owner"];
    refused(&[&issuer(OWN_KEY), &one, &two], &parts).await;
}

#[tokio::test]
async fn a_signer_shared_with_a_nomad_item_is_refused() {
    let (_upstream, mut nomad) = fixture().await;
    let shared = issuer(std::str::from_utf8(RSA2048_PKCS8).unwrap());
    refused(&[&shared, &nomad], &["issuer", "jwt_key", "Nomad"]).await;
    // Nor as the key of its TLS identity.
    let signer = OWN_KEY;
    let key = rcgen::KeyPair::from_pem(signer).unwrap();
    let cert = rcgen::CertificateParams::new(vec!["broker.example".to_owned()])
        .unwrap()
        .self_signed(&key)
        .unwrap();
    nomad["fields"][2]["value"] = json!(format!("{}{signer}", cert.pem()));
    refused(&[&issuer(signer), &nomad], &["jwt_key", "Nomad"]).await;
}

#[tokio::test]
async fn a_signer_shared_with_a_github_app_is_refused() {
    let key = OWN_KEY;
    for tag in ["warden:github-app", "warden:github-release-app"] {
        refused(&[&issuer(key), &app(tag, key)], &["jwt_key", "GitHub App"]).await;
    }
}

#[tokio::test]
async fn a_key_that_cannot_be_compared_refuses_the_issuer() {
    let (_upstream, mut nomad) = fixture().await;
    nomad["fields"][6]["value"] = json!("unreadable");
    let issuer = issuer(OWN_KEY);
    refused(&[&issuer, &nomad], &["Nomad", "cannot be read"]).await;
    let damaged = app("warden:github-app", "unreadable");
    refused(&[&issuer, &damaged], &["GitHub App", "cannot be read"]).await;
}

#[tokio::test]
async fn several_issuers_or_an_unknown_field_are_refused() {
    let one = issuer(OWN_KEY);
    let mut two = issuer(std::str::from_utf8(RSA2048_PKCS8).unwrap());
    two["id"] = json!("issuer2");
    two["title"] = json!("another");
    refused(&[&one, &two], &["warden:issuer", "2 items"]).await;
    let mut more = one.clone();
    more["fields"]
        .as_array_mut()
        .unwrap()
        .push(json!({"label":"audience","value":"any"}));
    refused(&[&more], &["issuer", "unknown"]).await;
}

#[tokio::test]
async fn a_vault_without_an_issuer_has_none_and_no_problem() {
    let (_server, backend) = with_items(&[&api_item()]).await;
    let error = backend.issuer().await.unwrap_err();
    assert!(matches!(error, PolicyError::NotFound(_)), "{error:?}");
    let probe = backend.probe_items().await;
    assert_eq!((probe.issuer, probe.problems), (None, Vec::new()));
}
