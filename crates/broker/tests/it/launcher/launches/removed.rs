//! What the credential of a launch, and a registration under way, get once the app or its role is
//! removed.

use std::process::Command;

use serde_json::json;
use warden_broker::store;
use warden_broker::testkit::wait::within_hang;
use warden_broker::testkit::{TestBroker, TestLaunch, TestLauncher};
use warden_broker_proto::Id;

use super::{
    LEASE, PROJECT, REGISTER, close, closed, commits_in, nothing_is_registered, plainly_refused,
    refused, renew, renewed_until, until_waiting,
};
use crate::launcher::{StatusCode, lock_when_idle};

/// Where the owner removes the app `name`, or its role `launcher` only.
async fn page(broker: &TestBroker, name: &str, only_role: bool) -> String {
    let app: String = sqlx::query_scalar("SELECT id FROM trusted_apps WHERE name = $1")
        .bind(name)
        .fetch_one(&broker.state().pool)
        .await
        .unwrap();
    if only_role {
        format!("/apps/{app}/roles/launcher/remove")
    } else {
        format!("/apps/{app}/remove")
    }
}

/// The credential of `launch` opens nothing, though its lease would go on.
async fn is_over(broker: &TestBroker, launch: &TestLaunch) {
    let answer = renew(broker, launch).await;
    refused(&answer, StatusCode::GONE, "launch_over");
    // The removal ended it: asked before `close`, which would end an open one itself.
    assert_eq!(closed(broker).await, [launch.generation.to_string()]);
    let again = close(broker, launch).await;
    assert_eq!(again.status, StatusCode::NO_CONTENT, "{}", again.body);
    assert_eq!(closed(broker).await, [launch.generation.to_string()]);
}

#[tokio::test]
async fn a_removal_on_the_page_refuses_the_credentials_at_once() {
    for only_role in [false, true] {
        let broker = TestBroker::new().await;
        let entries = commits_in(&[PROJECT]);
        let launcher = TestLauncher::stored(&broker, "desk-app", &entries).await;
        let other = TestLauncher::stored(&broker, "other-app", &entries).await;
        let launch = launcher.register(&Id::random()).await;
        let kept = other.register(&Id::random()).await;
        broker.clock.advance(LEASE / 3);
        let path = page(&broker, "desk-app", only_role).await;
        let removed = broker.post_json(&path, &json!({})).await;
        assert_eq!(removed.status, StatusCode::OK, "{}", removed.body);
        is_over(&broker, &launch).await;
        renewed_until(&renew(&broker, &kept).await, kept.end_before + LEASE / 3);
    }
}

/// The command is a process of its own, which tells the running broker nothing.
#[tokio::test]
async fn a_removal_by_the_command_refuses_the_credentials_at_once() {
    let broker = TestBroker::new().await;
    let launcher = TestLauncher::stored(&broker, "desk-app", &commits_in(&[PROJECT])).await;
    let launch = launcher.register(&Id::random()).await;
    broker.clock.advance(LEASE / 3);
    let database = broker.directory().join("warden.db");
    let removed = Command::new(env!("CARGO_BIN_EXE_warden-server"))
        .args(["app", "remove", "desk-app"])
        .envs(warden_broker::testkit::postgres_env())
        .env("WARDEN_DEPLOYMENT", store::fixture::setting(database))
        .env_remove("WARDEN_PUBLIC_URL")
        .output()
        .unwrap();
    let said = String::from_utf8_lossy(&removed.stderr);
    assert!(removed.status.success(), "{said}");
    is_over(&broker, &launch).await;
}

/// The app was a launcher when everything was looked up, and is none when the launch would be
/// stored.
#[tokio::test]
async fn a_removal_during_the_lookups_registers_nothing() {
    for only_role in [false, true] {
        let broker = TestBroker::new().await;
        let launcher = TestLauncher::stored(&broker, "desk-app", &commits_in(&[PROJECT])).await;
        let body = launcher.registration(&Id::random());
        let path = page(&broker, "desk-app", only_role).await;
        let read = broker.backend.hold_next_commit_signing_read();
        let mut lock = lock_when_idle(&broker).await;
        // The lock goes to those who wait in the order in which they came.
        let (answer, removed, ()) = tokio::join!(
            launcher.post(REGISTER, &body),
            async {
                within_hang("the lookup of the signer", async {
                    while broker.backend.commit_signing_reads() < 1 {
                        tokio::task::yield_now().await;
                    }
                })
                .await;
                broker.post_json(&path, &json!({})).await
            },
            async {
                until_waiting(&mut lock, 1).await;
                drop(read);
                until_waiting(&mut lock, 2).await;
                lock.commit().await.unwrap();
            }
        );
        assert_eq!(removed.status, StatusCode::OK, "{}", removed.body);
        plainly_refused(&answer, StatusCode::FORBIDDEN);
        nothing_is_registered(&broker).await;
    }
}
