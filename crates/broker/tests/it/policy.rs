//! Policy from 1Password Connect, against a wiremock Connect server.

use getrandom::{SysRng, rand_core::UnwrapErr};
use secrecy::SecretString;
use serde_json::{Value, json};
use ssh_key::{Algorithm, LineEnding, PrivateKey};
use url::Url;
use warden_broker::policy::OnePasswordConnect;
use warden_broker_proto::TargetName;
use wiremock::matchers::{header, method, path, query_param};
use wiremock::{Mock, MockServer, ResponseTemplate};

mod api;
pub(crate) mod aws;
mod ca;
mod commit_signer;
mod commit_signing;
mod connect;
mod controller;
pub(crate) mod github_app;
mod listing;
mod relay;
mod release;
mod targets;

const TOKEN: &str = "eyJ-test-connect-token-do-not-leak";
const VAULT_ID: &str = "vault0000000000000000000a1";

const VAULTS: &str = include_str!("../fixtures/vaults.json");
const ITEMS: &str = include_str!("../fixtures/items.json");
const ITEM_PI: &str = include_str!("../fixtures/item-pi.json");
const ITEM_NAS: &str = include_str!("../fixtures/item-nas.json");
const ITEM_NOUSERS: &str = include_str!("../fixtures/item-nousers.json");
const ITEM_BADMODE: &str = include_str!("../fixtures/item-badmode.json");
const ITEM_CA: &str = include_str!("../fixtures/item-ca.json");
// Throwaway keys generated only for these tests; they protect nothing.
const THROWAWAY_RSA: &str = include_str!("../fixtures/throwaway-test-only-rsa.key");
const THROWAWAY_ENCRYPTED: &str =
    include_str!("../fixtures/throwaway-test-only-ed25519-encrypted.key");
const THROWAWAY_ECDSA: &str = include_str!("../fixtures/throwaway-test-only-ecdsa.key");
pub(crate) const THROWAWAY_RSA_PKCS8: &str =
    include_str!("../fixtures/throwaway-test-only-rsa-pkcs8.key");
const THROWAWAY_ECDSA_PKCS8: &str = include_str!("../fixtures/throwaway-test-only-ecdsa-pkcs8.key");

fn target(name: &str) -> TargetName {
    TargetName::try_from(name.to_owned()).unwrap()
}

fn host_key_line() -> String {
    PrivateKey::random(&mut UnwrapErr(SysRng), Algorithm::Ed25519)
        .unwrap()
        .public_key()
        .to_openssh()
        .unwrap()
}

/// Fill the `{{HOST_KEY}}` / `{{PRIVATE_KEY}}` placeholders, JSON-escaping.
fn fill(template: &str, placeholder: &str, value: &str) -> Value {
    let escaped = serde_json::to_string(value).unwrap();
    let escaped = &escaped[1..escaped.len() - 1];
    serde_json::from_str(&template.replace(placeholder, escaped)).unwrap()
}

fn ed25519_openssh() -> String {
    PrivateKey::random(&mut UnwrapErr(SysRng), Algorithm::Ed25519)
        .unwrap()
        .to_openssh(LineEnding::LF)
        .unwrap()
        .to_string()
}

async fn connect_mock() -> MockServer {
    let server = MockServer::start().await;
    mount_vault(&server).await;
    server
}

async fn mount_vault(server: &MockServer) {
    Mock::given(method("GET"))
        .and(path("/v1/vaults"))
        .and(query_param("filter", r#"name eq "Warden""#))
        .and(header("authorization", format!("Bearer {TOKEN}").as_str()))
        .respond_with(ResponseTemplate::new(200).set_body_string(VAULTS))
        .mount(server)
        .await;
}

async fn mount_items(server: &MockServer, list: &Value) {
    Mock::given(method("GET"))
        .and(path(format!("/v1/vaults/{VAULT_ID}/items")))
        .and(header("authorization", format!("Bearer {TOKEN}").as_str()))
        .respond_with(ResponseTemplate::new(200).set_body_json(list))
        .mount(server)
        .await;
}

async fn mount_item(server: &MockServer, id: &str, body: &Value) {
    Mock::given(method("GET"))
        .and(path(format!("/v1/vaults/{VAULT_ID}/items/{id}")))
        .and(header("authorization", format!("Bearer {TOKEN}").as_str()))
        .respond_with(ResponseTemplate::new(200).set_body_json(body))
        .mount(server)
        .await;
}

pub(crate) fn backend(server: &MockServer) -> OnePasswordConnect {
    OnePasswordConnect::new(
        Url::parse(&server.uri()).unwrap(),
        SecretString::from(TOKEN.to_owned()),
        "Warden".to_owned(),
    )
    .unwrap()
}

fn list() -> Value {
    serde_json::from_str(ITEMS).unwrap()
}

/// The item of the API secret `github`.
pub(super) fn api_item() -> Value {
    fill(
        include_str!("../fixtures/item-api.json"),
        "{{CREDENTIAL}}",
        "test-credential-0123456789abcdef",
    )
}

pub(super) async fn with_api_item(item: &Value) -> (MockServer, OnePasswordConnect) {
    with_items(&[item, &api_item()]).await
}

pub(super) async fn with_items(items: &[&Value]) -> (MockServer, OnePasswordConnect) {
    let server = MockServer::start().await;
    replace_items(&server, items).await;
    let connect = backend(&server);
    (server, connect)
}

pub(super) async fn replace_items(server: &MockServer, items: &[&Value]) {
    server.reset().await;
    mount_vault(server).await;
    mount_summaries(server, items).await;
    for v in items {
        mount_item(server, v["id"].as_str().unwrap(), v).await;
    }
}

async fn mount_summaries(server: &MockServer, items: &[&Value]) {
    let summaries: Vec<_> = items
        .iter()
        .map(|v| json!({"id":v["id"],"title":v["title"],"tags":v["tags"]}))
        .collect();
    mount_items(server, &json!(summaries)).await;
}

pub(super) async fn one_read_per_item(items: &[&Value]) -> (MockServer, OnePasswordConnect) {
    let server = connect_mock().await;
    mount_summaries(&server, items).await;
    for v in items {
        let id = v["id"].as_str().unwrap();
        Mock::given(method("GET"))
            .and(path(format!("/v1/vaults/{VAULT_ID}/items/{id}")))
            .and(header("authorization", format!("Bearer {TOKEN}").as_str()))
            .respond_with(ResponseTemplate::new(200).set_body_json(v))
            .up_to_n_times(1)
            .mount(&server)
            .await;
    }
    let connect = backend(&server);
    (server, connect)
}

pub(super) async fn single_item(item: &Value) -> (MockServer, OnePasswordConnect) {
    with_items(&[item]).await
}

pub(super) async fn replace_single_item(server: &MockServer, item: &Value) {
    replace_items(server, &[item]).await;
}

async fn with_targets() -> MockServer {
    let server = connect_mock().await;
    mount_items(&server, &list()).await;
    let key = host_key_line();
    for (id, body) in [
        ("pi00000000000000000000000a", ITEM_PI),
        ("nas0000000000000000000000b", ITEM_NAS),
        ("nousers000000000000000000c", ITEM_NOUSERS),
        ("badmode00000000000000000d0", ITEM_BADMODE),
    ] {
        mount_item(&server, id, &fill(body, "{{HOST_KEY}}", &key)).await;
    }
    server
}

/// Set (or with `None`, remove) the field labelled `label`.
fn set_field(item: &mut Value, label: &str, value: Option<&str>) {
    let fields = item["fields"].as_array_mut().unwrap();
    fields.retain(|f| f["label"] != label);
    if let Some(value) = value {
        fields.push(json!({
            "id": format!("f-{label}"), "type": "STRING", "label": label, "value": value
        }));
    }
}
