//! Releases whose tag is not `vX.Y.Z`: every step, and what the tag's name becomes in
//! paths, file names and the changelog.

use axum::http::StatusCode;
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use serde_json::json;

use super::{HEAD, PARENT, REPO, Shape, approved_tag, harness, repo};
use crate::common::quiet;

const DIGEST: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

/// Each tag, and its version as it is in file names.
const TAGS: [(&str, &str); 6] = [
    ("2026.12.1", "2026.12.1"),
    ("nightly", "nightly"),
    ("cli/v1.2.0", "cli-v1.2.0"),
    ("@example/cli@1.2.0", "example-cli-1.2.0"),
    ("a/$(id);b#c%2Fd&e", "a-id-b-c-2Fd-e"),
    ("sortie-d\u{e9}t\u{e9}", "sortie-d-t-"),
];

#[tokio::test]
async fn every_step_works_for_any_tag_name() {
    let h = quiet(harness(Shape::Everything)).await;
    let github = h.upstream.github_release();
    let repository = repo(REPO);
    for (tag, version) in TAGS {
        let release = approved_tag(&h, tag).await;
        let name = format!("warden-{version}-SHA256SUMS");
        assert_eq!(release.grant().steps.manifest, Some(name.clone()), "{tag}");
        let target = json!({"repository": REPO, "tag": tag});
        let tagged = h
            .broker
            .api_post_json(&h.agent_key, "/v1/release/tag", &target)
            .await;
        assert_eq!(tagged.status, StatusCode::OK, "{tag}: {}", tagged.body);
        let object = tagged.json()["object"].as_str().unwrap().to_owned();
        assert_eq!(github.ref_target(&repository, tag), Some(object), "{tag}");

        let draft = github.add_release(&repository, tag, true);
        let content = format!("{DIGEST}  warden-{version}-linux-amd64.tar.gz\n");
        let manifest = json!({
            "repository": REPO,
            "tag": tag,
            "name": name,
            "content_b64": STANDARD.encode(content.as_bytes()),
        });
        let signed = h
            .broker
            .api_post_json(&h.agent_key, "/v1/release/manifest", &manifest)
            .await;
        assert_eq!(signed.status, StatusCode::OK, "{tag}: {}", signed.body);

        let published = h
            .broker
            .api_post_json(&h.agent_key, "/v1/release/publish", &target)
            .await;
        assert_eq!(
            published.status,
            StatusCode::OK,
            "{tag}: {}",
            published.body
        );
        assert!(!github.release(&repository, draft).unwrap().draft, "{tag}");
    }
}

/// The section is the one headed by the whole tag, never that of the same version of
/// something else in the repository.
#[tokio::test]
async fn the_page_shows_the_section_and_the_tag_before_of_the_same_component() {
    let h = harness(Shape::Everything).await;
    let github = h.upstream.github_release();
    let repository = repo(REPO);
    github.add_file(
        &repository,
        HEAD,
        "CHANGELOG.md",
        b"## [1.2.0]\n\n- Another component.\n\n## [cli/v1.2.0]\n\n- The CLI.\n",
    );
    for tag in ["v1.1.0", "cli/v1.1.0", "cli/v1", "web/v1.1.9"] {
        github.add_lightweight_tag(&repository, tag, PARENT);
    }
    let request = warden_broker::testkit::TestBroker::release_request(
        "release the CLI",
        REPO,
        "cli/v1.2.0",
        HEAD,
        warden_broker_proto::Window::D1,
    );
    let (_, token) = h.broker.create_request("build-agent", request).await;
    let view = h
        .broker
        .state()
        .requests
        .pending_for_token(&token)
        .await
        .unwrap();
    let facts = view.release.unwrap();
    assert_eq!(facts.changelog.as_deref(), Some("- The CLI."));
    assert_eq!(facts.previous_tag.unwrap().as_str(), "cli/v1.1.0");
}

/// A name git refuses reaches neither GitHub nor the owner.
#[tokio::test]
async fn a_name_git_refuses_is_a_bad_request() {
    let h = harness(Shape::Everything).await;
    for tag in ["../heads/main", "-d", "a b", "v1.2.3\u{202e}", "v1.0.0-rc."] {
        let body = json!({
            "goal": "release",
            "access": {"kind": "release", "repository": REPO, "tag": tag, "commit": HEAD},
            "window": "1d",
        });
        let response = h
            .broker
            .api_post_json(&h.agent_key, "/v1/requests", &body)
            .await;
        assert_eq!(response.status, StatusCode::BAD_REQUEST, "{tag:?}");
    }
    assert!(h.upstream.github_release().record().is_empty());
}
