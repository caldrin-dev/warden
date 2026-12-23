//! Reading what the App's installation holds, and what it is missing.

use super::super::{InstallationPermissions, MintError, installation_permissions};
use super::{NOW, set, upstream, verify};
use crate::testkit::github_app::{INSTALLATION_ID, github_app_key};
use crate::testkit::upstream::{Scripted, installation_json};

async fn read_installation(scripted: Scripted) -> Result<InstallationPermissions, MintError> {
    let (upstream, api) = upstream().await;
    upstream.script_github_installation(scripted);
    installation_permissions(&api, &github_app_key().0, NOW).await
}

#[tokio::test]
async fn installation_is_read_with_the_app_jwt() {
    let (upstream, api) = upstream().await;
    upstream.script_github_installation(Scripted::with_body(
        200,
        installation_json(&[("metadata", "read")]),
    ));
    let (key, public) = github_app_key();
    installation_permissions(&api, &key, NOW).await.unwrap();
    let received = upstream.received();
    assert_eq!(received.len(), 1);
    assert_eq!(received[0].method, "GET");
    assert_eq!(
        received[0].path_and_query,
        format!("/app/installations/{INSTALLATION_ID}")
    );
    let header = received[0]
        .headers
        .get("authorization")
        .unwrap()
        .to_str()
        .unwrap();
    verify(header.strip_prefix("Bearer ").unwrap(), &public);
}

#[tokio::test]
async fn installation_missing_lists_only_our_names() {
    let held = read_installation(Scripted::with_body(
        200,
        installation_json(&[
            ("contents", "write"),
            ("checks", "read"),
            ("metadata", "read"),
            ("organization_x", "admin"),
        ]),
    ))
    .await
    .unwrap();
    let missing: Vec<String> = held
        .missing(&set("actions:read,checks:write,contents:read"))
        .iter()
        .map(ToString::to_string)
        .collect();
    assert_eq!(missing, ["actions:read", "checks:write"]);
}

#[tokio::test]
async fn installation_level_beyond_write_covers_write() {
    let held = read_installation(Scripted::with_body(
        200,
        installation_json(&[("contents", "admin"), ("metadata", "read")]),
    ))
    .await
    .unwrap();
    let missing: Vec<String> = held
        .missing(&set("contents:write"))
        .iter()
        .map(ToString::to_string)
        .collect();
    assert_eq!(missing, Vec::<String>::new());
}

#[tokio::test]
async fn installation_read_failure_is_an_error() {
    let oversized = vec![b' '; 70 * 1024];
    for (scripted, expected) in [
        (Scripted::with_body(500, ""), MintError::Refused(500)),
        (Scripted::with_body(404, ""), MintError::Refused(404)),
        (Scripted::with_body(200, "{not json"), MintError::Malformed),
        (Scripted::with_body(200, "[]"), MintError::Malformed),
        (Scripted::with_body(200, oversized), MintError::TooLarge),
    ] {
        let err = read_installation(scripted).await.unwrap_err();
        assert_eq!(err, expected);
    }
}

#[tokio::test]
async fn installation_level_none_or_unknown_covers_nothing() {
    for level in ["none", "", "superuser"] {
        let held = read_installation(Scripted::with_body(
            200,
            installation_json(&[("contents", level), ("metadata", "read")]),
        ))
        .await
        .unwrap();
        let missing: Vec<String> = held
            .missing(&set("contents:read"))
            .iter()
            .map(ToString::to_string)
            .collect();
        assert_eq!(missing, ["contents:read"], "level {level:?}");
    }
}

#[tokio::test]
async fn installation_without_metadata_misses_metadata() {
    let held = read_installation(Scripted::with_body(
        200,
        installation_json(&[("contents", "write")]),
    ))
    .await
    .unwrap();
    let missing: Vec<String> = held
        .missing(&set("contents:read"))
        .iter()
        .map(ToString::to_string)
        .collect();
    assert_eq!(missing, ["metadata:read"]);
}

#[tokio::test]
async fn installation_permissions_debug_hides_github_names() {
    let held = read_installation(Scripted::with_body(
        200,
        installation_json(&[("contents", "write"), ("metadata", "read")]),
    ))
    .await
    .unwrap();
    let shown = format!("{held:?}");
    assert!(!shown.contains("contents"), "{shown}");
    assert!(shown.contains('2'), "{shown}");
}
