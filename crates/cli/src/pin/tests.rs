use super::{ServerKey, pinned};
use crate::client::fetch_info;
use crate::config::{self, Config};
use warden_broker::testkit::{AUDIENCE, Keyed, KeyedServer};

fn key(hex: &str) -> ServerKey {
    hex.parse().unwrap()
}

/// Why a client that pins `server`'s key cannot reach it, with every cause.
async fn why_refused(server: &KeyedServer) -> String {
    let client = pinned(reqwest::Client::builder(), &key(&server.key))
        .unwrap()
        .build()
        .unwrap();
    let url = server.url.join("v1/info").unwrap();
    format!(
        "{:#}",
        anyhow::Error::new(client.get(url).send().await.unwrap_err())
    )
}

/// A `server_key` that no server of these tests has.
fn other_key() -> ServerKey {
    key(&"ab".repeat(32))
}

#[tokio::test]
async fn only_the_pinned_key_is_accepted() {
    let mut server = KeyedServer::start(Keyed::Honest).await;

    // The right pin: answered, though the certificate names another host.
    let info = fetch_info(&server.url, Some(&key(&server.key)))
        .await
        .unwrap();
    assert_eq!(info.audience.as_str(), AUDIENCE);
    assert_eq!(server.request().await.unwrap(), "GET /v1/info HTTP/1.1");

    // Another pin: an error that names the server key, and no HTTP request.
    let refused = fetch_info(&server.url, Some(&other_key()))
        .await
        .unwrap_err()
        .to_string();
    assert!(refused.contains("server_key"), "{refused}");
    assert_eq!(server.request().await, None);

    // No pin: the public authorities decide, and they do not know the certificate.
    let refused = fetch_info(&server.url, None).await.unwrap_err().to_string();
    assert!(!refused.contains("server_key"), "{refused}");
    assert_eq!(server.request().await, None);
}

#[tokio::test]
async fn a_server_without_the_private_key_is_refused() {
    let mut server = KeyedServer::start(Keyed::SignsWithAnotherKey).await;

    let refused = why_refused(&server).await;

    assert!(refused.contains("BadSignature"), "{refused}");
    assert_eq!(server.request().await, None);
}

#[tokio::test]
async fn a_server_without_tls_13_is_refused() {
    let mut server = KeyedServer::start(Keyed::Tls12Only).await;

    let refused = why_refused(&server).await;

    assert!(refused.contains("ProtocolVersion"), "{refused}");
    assert_eq!(server.request().await, None);
}

/// A client with a pin sends nothing in clear, whatever URL it is given.
#[tokio::test]
async fn a_pinned_client_asks_over_tls_alone() {
    let client = pinned(reqwest::Client::builder(), &other_key())
        .unwrap()
        .build()
        .unwrap();

    let refused = client.get("http://127.0.0.1:1/").send().await.unwrap_err();

    assert!(refused.is_builder(), "{refused}");
}

#[test]
fn a_server_key_is_64_lowercase_hex_characters() {
    let good = "0123456789abcdef".repeat(4);
    assert_eq!(key(&good).to_string(), good);
    for bad in [
        String::new(),
        good[1..].to_owned(),
        format!("{good}0"),
        good.to_uppercase(),
        format!("{}g", &good[1..]),
        format!(" {}", &good[1..]),
    ] {
        assert!(bad.parse::<ServerKey>().is_err(), "{bad:?}");
    }
}

#[test]
fn the_pin_is_kept_and_checked() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("config.toml");
    let pin = "0123456789abcdef".repeat(4);
    let file = |server: &str, pin: &str| {
        format!("server = \"{server}\"\nagent = \"build-agent\"\nserver_key = \"{pin}\"\n")
    };
    let https = "https://warden.example.ts.net";

    let stored: Config = config::parse(&file(https, &pin)).unwrap();
    config::save_to(&path, &stored).unwrap();
    let loaded = config::load_existing_from(&path).unwrap().unwrap();
    assert_eq!(loaded.server_key, Some(key(&pin)));

    // A malformed pin is refused when the file is read.
    assert!(config::parse(&file(https, &pin[1..])).is_err());
    assert!(config::parse(&file(https, &pin.to_uppercase())).is_err());
    // A pin says which TLS key to accept, so there must be TLS.
    assert!(config::parse(&file("http://127.0.0.1:8080", &pin)).is_err());
}
