use url::Url;

use super::{replaceable, server_key};
use crate::config::{self, Config};
use crate::pin::ServerKey;

fn url(server: &str) -> Url {
    server.parse().unwrap()
}

fn key(digit: &str) -> ServerKey {
    digit.repeat(64).parse().unwrap()
}

fn stored(server: &str, pin: Option<&str>) -> Config {
    let pin = pin.map_or_else(String::new, |digit| {
        format!("server_key = \"{}\"\n", digit.repeat(64))
    });
    config::parse(&format!(
        "server = \"{server}\"\nagent = \"build-agent\"\n{pin}"
    ))
    .unwrap()
}

#[test]
fn a_login_without_the_option_keeps_the_pin_of_the_same_server() {
    let old = stored("https://warden.example.ts.net", Some("1"));
    let same = url("https://warden.example.ts.net/");

    assert_eq!(server_key(Some(&old), &same, None), Some(key("1")));
    // A given key takes its place.
    assert_eq!(
        server_key(Some(&old), &same, Some(key("2"))),
        Some(key("2"))
    );
}

#[test]
fn the_pin_of_another_server_is_not_carried_over() {
    let old = stored("https://warden.example.ts.net", Some("1"));
    let other = url("https://other.example.ts.net");

    assert_eq!(server_key(Some(&old), &other, None), None);
    assert_eq!(server_key(None, &other, None), None);
}

/// A bearer login replaces a configuration that cannot be read, but not one that may hold a
/// pin: dropping it would leave the next call to the public authorities.
#[test]
fn a_bearer_login_does_not_drop_a_pin_that_it_cannot_read() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("config.toml");
    assert!(replaceable(&path, false).unwrap().is_none());

    std::fs::write(&path, "not a configuration").unwrap();
    assert!(replaceable(&path, false).unwrap().is_none());

    std::fs::write(
        &path,
        "server = \"https://warden.example.ts.net\"\nagent = \"build-agent\"\n\
         server_key = \"abc\"\n",
    )
    .unwrap();
    assert!(replaceable(&path, false).is_err());
    // With the option, the given key takes its place.
    assert!(replaceable(&path, true).unwrap().is_none());
}
