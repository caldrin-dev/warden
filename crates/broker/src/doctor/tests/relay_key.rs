//! What doctor reports of the relay's host key.

use std::io;
use std::path::PathBuf;

use warden_broker_proto::doctor::{Check, Report, Status};

use super::{Fake, RELAY, check, config, run};
use crate::doctor::{Asked, examine};
use crate::relay::host_key::HostKeyError;

const NAME: &str = "relay.host-key";

async fn with_the_relay(relay_host_key: fn() -> Result<String, HostKeyError>) -> Check {
    let fake = Fake {
        relay_host_key,
        ..Fake::healthy()
    };
    let report: Report = examine(&config(&RELAY), &fake, Asked::default()).await;
    check(&report, NAME).clone()
}

fn io_error(kind: io::ErrorKind) -> HostKeyError {
    HostKeyError::Io {
        setting: "WARDEN_RELAY_HOST_KEY_FILE",
        path: PathBuf::from("/run/secrets/relay-key"),
        source: kind.into(),
    }
}

#[tokio::test]
async fn the_key_is_named_by_its_fingerprint() {
    let passed = with_the_relay(|| Ok("SHA256:relay".to_owned())).await;
    assert_eq!(passed.status, Status::Pass);
    assert!(passed.detail.contains("SHA256:relay"), "{passed:?}");
}

#[tokio::test]
async fn a_key_the_server_refuses_fails() {
    let refused = with_the_relay(|| {
        Err(HostKeyError::Invalid {
            setting: "WARDEN_RELAY_HOST_KEY_FILE",
            path: PathBuf::from("/run/secrets/relay-key"),
            reason: "is encrypted",
        })
    })
    .await;
    assert_eq!(refused.status, Status::Fail);
    assert!(refused.detail.contains("is encrypted"), "{refused:?}");
    let missing = with_the_relay(|| Err(io_error(io::ErrorKind::NotFound))).await;
    assert_eq!(missing.status, Status::Fail);
}

/// The server refuses it too, unless it runs as another user: doctor says which one it was.
#[tokio::test]
async fn a_key_that_depends_on_the_user_fails_and_names_the_one_doctor_runs_as() {
    let unreadable = with_the_relay(|| Err(io_error(io::ErrorKind::PermissionDenied))).await;
    let of_another = with_the_relay(|| {
        Err(HostKeyError::Owner {
            setting: "WARDEN_RELAY_HOST_KEY_FILE",
            path: PathBuf::from("/run/secrets/relay-key"),
            owner: 65532,
        })
    })
    .await;
    assert!(of_another.detail.contains("65532"), "{of_another:?}");
    let this_user = format!("user {}", rustix::process::geteuid().as_raw());
    for failed in [unreadable, of_another] {
        assert_eq!(failed.status, Status::Fail, "{failed:?}");
        let action = failed.action.as_deref().unwrap();
        assert!(action.contains(&this_user), "{failed:?}");
    }
}

/// The server does not read it then, so a bad one stops nothing.
#[tokio::test]
async fn without_the_relay_its_key_is_not_checked() {
    let fake = Fake {
        relay_host_key: || Err(io_error(io::ErrorKind::NotFound)),
        ..Fake::healthy()
    };
    let report = run(&fake).await;
    assert!(!report.checks.iter().any(|c| c.name == NAME));
}
