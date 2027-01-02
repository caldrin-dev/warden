//! A grant that ended because it went unused: the CLI says so and asks for a new one.

use std::process::Stdio;
use std::time::Duration;

use warden_broker::testkit::CapturingNotifier;
use warden_broker_proto::Window;

use super::{AGENT, REPO, REPO_ID, TOKEN, approve_for, get_grant, setup, text, wait};
use crate::common::all_at_once;

const NOTICE: &str = "ended because it went unused, so asking the owner for a new one";

/// Whether the CLI says that the last grant went unused is the only difference between
/// one that did and one that the owner revoked: it asks for a new one either way.
#[tokio::test(flavor = "multi_thread")]
async fn the_cli_says_that_the_earlier_grant_went_unused_and_asks_again() {
    all_at_once([true, false], |is_unused| async move {
        let s = setup().await;
        get_grant(&s).await;
        let requests = &s.broker.state().requests;
        if is_unused {
            for (secs, ended) in [(300, 0), (14 * 86_400, 1)] {
                let elapsed = Duration::from_secs(secs);
                assert_eq!(requests.end_unused_after(elapsed).await.unwrap(), ended);
            }
        } else {
            let held = requests.grants_for(&AGENT.parse().unwrap()).await.unwrap();
            let grant = &held[0].grant.grant_id;
            requests.revoke_grant(grant, "owner").await.unwrap();
        }

        let child = s
            .machine
            .warden()
            .args(["github", "token", "--repo", REPO])
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let link = CapturingNotifier::token(&s.broker.capture.next().await);
        let repository = (REPO_ID, REPO);
        approve_for(
            &s,
            &link,
            Window::D30,
            &[repository],
            &[(TOKEN, repository)],
        )
        .await;
        let out = wait(child).await;
        let said = text(&out.stderr);
        assert_eq!(out.status.code(), Some(0), "{said}");
        assert_eq!(text(&out.stdout), format!("{TOKEN}\n"), "only the token");
        assert_eq!(said.contains(NOTICE), is_unused, "{said}");
        if is_unused {
            let (notice, asking) = (said.find(NOTICE), said.find("waiting for approval"));
            assert!(notice < asking, "said before it asks: {said}");
        }
    })
    .await;
}
