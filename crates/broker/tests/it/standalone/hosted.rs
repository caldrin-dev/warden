//! The hosted service and its commands on a database of either mode, the real binary.

use warden_broker::store::standalone::{Found, look};
use warden_broker::store::{DEPLOYMENT, fixture};

use super::{run_prepare, snapshot};
use crate::common::own_database::OwnDatabase;

/// A full hosted environment. Nothing answers at its Connect address.
const HOSTED: [(&str, &str); 8] = [
    ("WARDEN_PUBLIC_URL", "https://warden.example.ts.net"),
    ("WARDEN_OWNER_LOGIN", "owner@example.com"),
    ("WARDEN_OP_CONNECT_URL", "http://127.0.0.1:9"),
    ("WARDEN_OP_CONNECT_TOKEN", "unused"),
    ("WARDEN_NOTIFY", "ntfy"),
    ("WARDEN_NOTIFY_NTFY_URL", "https://ntfy.invalid/warden"),
    ("WARDEN_API_LISTEN", "127.0.0.1:0"),
    ("WARDEN_APPROVAL_LISTEN", "127.0.0.1:0"),
];

#[tokio::test]
async fn hosted_commands_refuse_a_standalone_database() {
    let database = OwnDatabase::new().await;
    let role = database.service_role().await;
    let (code, said) = run_prepare(&database, &role.to_string());
    assert_eq!(code, Some(0), "{said}");
    fixture::connect_with(database.options(None));
    let Found::Current(deployment) = look().await.unwrap() else {
        panic!("not prepared");
    };
    let setting = deployment.to_string();
    let mut settings = HOSTED.to_vec();
    settings.push((DEPLOYMENT, &setting));
    // Doctor builds the client of Connect before it opens the database.
    settings.push(("WARDEN_CATALOG_REVISION", crate::doctor::REVISION));
    let file = tempfile::NamedTempFile::new().unwrap();
    let file = file.path().to_str().unwrap();
    let before = snapshot(&database.pool).await;
    for command in [
        &["serve"][..],
        &["init-database"],
        &["stage-catalog"],
        &["enroll"],
        &["agent", "add", "alpha"],
        &["agent", "list"],
        &["agent", "revoke", "alpha"],
        &["delegate", "add", "alpha"],
        &["app", "list"],
        &["launcher", "show", "alpha"],
        &["approver-device", "list"],
        &["passkey", "list"],
        &["audit", "verify"],
        &["audit", "import", file],
        &["audit", "accept"],
    ] {
        let output = database.run(&settings, command);
        assert_eq!(output.status.code(), Some(1), "{command:?}: {output:?}");
        let said = String::from_utf8_lossy(&output.stderr);
        assert!(said.contains("WARDEN_MODE"), "{command:?}: {output:?}");
        assert_eq!(snapshot(&database.pool).await, before, "{command:?}");
    }
    let output = database.run(&settings, &["doctor"]);
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    let report = String::from_utf8(output.stdout).unwrap();
    assert!(
        report
            .lines()
            .any(|line| line.contains("FAIL") && line.contains("database")),
        "{report}"
    );
    assert!(report.contains("WARDEN_MODE"), "{report}");
    assert_eq!(snapshot(&database.pool).await, before);
}

#[tokio::test]
async fn a_hosted_database_works_as_before() {
    let database = OwnDatabase::new().await;
    let made = database.run(&[], &["init-database"]);
    assert!(made.status.success(), "{made:?}");
    let setting = String::from_utf8(made.stdout).unwrap();
    let settings = [setting.trim_end().split_once('=').unwrap()];
    for command in [
        &["agent", "add", "alpha"][..],
        &["agent", "list"],
        &["audit", "verify"],
    ] {
        let output = database.run(&settings, command);
        assert!(output.status.success(), "{command:?}: {output:?}");
    }
}
