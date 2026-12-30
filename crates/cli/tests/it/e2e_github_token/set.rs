//! `warden request --file` for a GitHub token and a release, which only this broker, with its
//! fake GitHub, can give.

use serde_json::{Value, json};
use warden_broker::testkit::CapturingNotifier;
use warden_broker::testkit::github_app::token_answer;

use super::{REPO, REPO_ID, now, setup, text};
use crate::common::{KillOnDrop, RELEASE_HEAD, offer_releases};

#[tokio::test(flavor = "multi_thread")]
async fn a_github_token_and_a_release_are_asked_for_together() {
    let s = setup().await;
    offer_releases(&s.broker, &s.upstream);
    let file = s.machine.root.path().join("needs.json");
    let needs = json!([
        {"access": {"kind": "github_token", "repositories": [REPO]}, "secs": 3600},
        {"access": {"kind": "release", "repository": REPO, "tag": "v1.2.3", "commit": RELEASE_HEAD},
         "secs": 3600},
    ]);
    std::fs::write(&file, needs.to_string()).unwrap();
    let file = file.to_str().unwrap();
    let mut asking = KillOnDrop::spawn(s.machine.warden().args([
        "request",
        "--json",
        "--file",
        file,
        "--goal",
        "Release it",
    ]));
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

    let stderr = asking.stderr();
    let out = asking.output(stderr).await;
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
