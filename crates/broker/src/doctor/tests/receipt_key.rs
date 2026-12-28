//! What doctor reports of the receipt key.

use std::io;
use std::path::PathBuf;

use warden_broker_proto::doctor::{Check, Status};

use super::{Fake, check, config, run};
use crate::doctor::{Asked, examine};
use crate::relay::host_key::HostKeyError;

const NAME: &str = "approver.receipt-key";
const SET: [(&str, &str); 1] = [("WARDEN_RECEIPT_KEY_FILE", "/run/secrets/receipt-key")];

async fn with_the_setting(receipt_fingerprint: fn() -> Result<String, HostKeyError>) -> Check {
    let fake = Fake {
        receipt_fingerprint,
        ..Fake::healthy()
    };
    let report = examine(&config(&SET), &fake, Asked::default()).await;
    check(&report, NAME).clone()
}

#[tokio::test]
async fn without_the_setting_approver_devices_are_off() {
    let report = run(&Fake::healthy()).await;
    let off = check(&report, NAME);
    assert_eq!(off.status, Status::Pass);
    assert!(off.detail.contains("approver devices are off"), "{off:?}");
}

#[tokio::test]
async fn the_receipt_key_is_named_by_its_fingerprint() {
    let passed = with_the_setting(|| Ok("SHA256:receipt".to_owned())).await;
    assert_eq!(passed.status, Status::Pass);
    assert!(passed.detail.contains("SHA256:receipt"), "{passed:?}");
}

/// The server refuses it too, unless it runs as another user: doctor says which one it was.
#[tokio::test]
async fn a_receipt_key_that_depends_on_the_user_fails_and_names_the_one_doctor_runs_as() {
    let unreadable = with_the_setting(|| {
        Err(HostKeyError::Io {
            setting: "WARDEN_RECEIPT_KEY_FILE",
            path: PathBuf::from("/run/secrets/receipt-key"),
            source: io::ErrorKind::PermissionDenied.into(),
        })
    })
    .await;
    let of_another = with_the_setting(|| {
        Err(HostKeyError::Owner {
            setting: "WARDEN_RECEIPT_KEY_FILE",
            path: PathBuf::from("/run/secrets/receipt-key"),
            owner: 65532,
        })
    })
    .await;
    assert!(of_another.detail.contains("65532"), "{of_another:?}");
    let this_user = format!("user {}", rustix::process::geteuid().as_raw());
    for failed in [unreadable, of_another] {
        assert_eq!(failed.status, Status::Fail, "{failed:?}");
        assert!(failed.detail.contains("the same user"), "{failed:?}");
        let action = failed.action.as_deref().unwrap();
        assert!(action.contains(&this_user), "{failed:?}");
    }
}

#[tokio::test]
async fn an_unreadable_receipt_key_fails() {
    let failed = with_the_setting(|| {
        Err(HostKeyError::Io {
            setting: "WARDEN_RECEIPT_KEY_FILE",
            path: PathBuf::from("/run/secrets/receipt-key"),
            source: io::ErrorKind::NotFound.into(),
        })
    })
    .await;
    assert_eq!(failed.status, Status::Fail);
    assert!(
        failed.detail.contains("WARDEN_RECEIPT_KEY_FILE"),
        "{failed:?}"
    );
}
