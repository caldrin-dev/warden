//! `warden request --file` for a GitHub token and a release, which only this broker, with its
//! fake GitHub, can give.

use std::process::Stdio;

use getrandom::{SysRng, rand_core::UnwrapErr};
use serde_json::{Value, json};
use ssh_key::{Algorithm, PrivateKey};
use warden_broker::policy::{ReleaseAppKey, ReleaseSigningKey};
use warden_broker::testkit::CapturingNotifier;
use warden_broker::testkit::github_app::{RSA2048_PKCS8, token_answer};
use warden_broker::testkit::github_release::INSTALLATION_ID;
use warden_broker_proto::release::RepoName;

use super::{REPO, REPO_ID, Setup, now, setup, text, wait};

const HEAD: &str = "0123456789abcdef0123456789abcdef01234567";

/// Have the broker able to tag and publish releases of [`REPO`], with [`HEAD`] on its default
/// branch.
fn offer_releases(s: &Setup) {
    let key = PrivateKey::random(&mut UnwrapErr(SysRng), Algorithm::Ed25519).unwrap();
    let release = ReleaseSigningKey::for_tests(REPO, key, None, true);
    s.broker.backend.add_release_key(release);
    let pem = std::str::from_utf8(RSA2048_PKCS8).unwrap();
    let app = ReleaseAppKey::new("987654".to_owned(), pem).unwrap();
    s.broker.backend.set_release_app(Some(app));

    let repository: RepoName = REPO.to_owned().try_into().unwrap();
    let github = s.upstream.github_release();
    github.install(&repository);
    github.add_commit(&repository, HEAD, "Fix it\n", "2026-11-07T10:30:00Z", &[]);
    github.set_default_branch(&repository, "main", HEAD);
    // The fake's own token has ended by the real time, which this broker keeps.
    let token = token_answer(
        "ghs_example_release_token",
        now() + 3600,
        &[(REPO_ID, REPO)],
        &[("contents", "write"), ("metadata", "read")],
        "selected",
    );
    let route = format!("/{INSTALLATION_ID}/access_tokens");
    github.answer_path_with(&route, token);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_github_token_and_a_release_are_asked_for_together() {
    let s = setup().await;
    offer_releases(&s);
    let file = s.machine.root.path().join("needs.json");
    let needs = json!([
        {"access": {"kind": "github_token", "repositories": [REPO]}, "secs": 3600},
        {"access": {"kind": "release", "repository": REPO, "tag": "v1.2.3", "commit": HEAD},
         "secs": 3600},
    ]);
    std::fs::write(&file, needs.to_string()).unwrap();
    let file = file.to_str().unwrap();
    let asking = s
        .machine
        .warden()
        .args(["request", "--json", "--file", file, "--goal", "Release it"])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let token = CapturingNotifier::token(&s.broker.capture.next().await);
    s.upstream.script_github_token(token_answer(
        "ghs_resolve_0123456789",
        now() + 3600,
        &[(REPO_ID, REPO)],
        &[("metadata", "read")],
        "selected",
    ));
    let mut passkey = s.broker.enroll_soft_passkey().await;
    let hour = json!({"approve": {"window": "1h"}});
    let decided = s
        .broker
        .decide_set(&mut passkey, &token, &[hour.clone(), hour])
        .await;
    assert!(decided.status.is_success(), "{}", decided.body);

    let out = wait(asking).await;
    assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
    let report: Value = serde_json::from_slice(&out.stdout).unwrap();
    for result in report["results"].as_array().unwrap() {
        assert_eq!(result["result"], "approved", "{report}");
        assert_eq!(result["covers_request"], true, "{report}");
    }
    let check = s
        .machine
        .warden()
        .args(["check", "--file", file])
        .output()
        .unwrap();
    assert_eq!(check.status.code(), Some(0), "{}", text(&check.stdout));
}
