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
async fn a_key_the_server_refuses_fails_and_one_doctor_cannot_read_was_not_checked() {
    let refused = with_the_relay(|| {
        Err(HostKeyError::Invalid {
            path: PathBuf::from("/run/secrets/relay-key"),
            reason: "is a symbolic link",
        })
    })
    .await;
    assert_eq!(refused.status, Status::Fail);
    assert!(refused.detail.contains("symbolic link"), "{refused:?}");
    let missing = with_the_relay(|| Err(io_error(io::ErrorKind::NotFound))).await;
    assert_eq!(missing.status, Status::Fail);
    let unreadable = with_the_relay(|| Err(io_error(io::ErrorKind::PermissionDenied))).await;
    assert_eq!(unreadable.status, Status::CouldNotCheck);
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
