//! The probe, and the audit of refused opens and requests.

use std::fs::File;
use std::sync::Arc;

use super::{API_ENTRY, Setup, ca_policy, cert_entry, chmod, ed25519_pem, secret};
use crate::audit::AuditLog;
use crate::policy::local::{LocalBackend, LocalProbe};
use crate::policy::{CaProbe, PolicyError, SecretBackend};

#[tokio::test]
async fn the_probe_passes_a_good_setup() {
    let setup = Setup::new(&(ca_policy() + API_ENTRY));
    setup.secret("ssh-ca", &ed25519_pem());
    let probe = setup.backend.probe().await;
    assert!(probe.problems().is_empty(), "{probe:?}");
    let LocalProbe::Read {
        targets,
        api_secrets,
        ca,
        ..
    } = probe
    else {
        panic!("expected Read");
    };
    assert_eq!((targets, api_secrets), (1, 1));
    assert!(matches!(ca, CaProbe::Loaded { .. }));
}

#[tokio::test]
async fn the_probe_lists_every_problem_and_never_a_secret() {
    let policy = format!(
        "{API_ENTRY}\n[api_secrets.Bad_Name]\ncredential_file = \"x\"\n\
         [targets.pi]\nmode = \"cert\"\n"
    );
    let setup = Setup::new(&policy);
    chmod(&setup.secret_path("home-api"), 0o644);
    let probe = setup.backend.probe().await;
    let problems = probe.problems();
    assert_eq!(problems.len(), 3, "{problems:?}");
    let shown = problems.join("\n");
    assert!(shown.contains("home-api"), "{shown}");
    assert!(shown.contains("Bad_Name"), "{shown}");
    assert!(shown.contains("\"pi\""), "{shown}");
    Setup::assert_no_secret(&shown);
}

#[tokio::test]
async fn the_probe_lists_a_target_with_an_unusable_name() {
    let setup = Setup::new("[targets.Bad_Name]\nmode = \"cert\"\n");
    let probe = setup.backend.probe().await;
    let problems = probe.problems();
    assert_eq!(problems.len(), 1, "{problems:?}");
    assert!(problems[0].contains("Bad_Name"), "{problems:?}");
    assert!(problems[0].contains("target name"), "{problems:?}");
}

#[tokio::test]
async fn the_probe_tells_a_needed_ca_from_an_unneeded_one() {
    let needed = Setup::new(&cert_entry()).backend.probe().await;
    let LocalProbe::Read { ca, .. } = &needed else {
        panic!("expected Read");
    };
    assert_eq!(*ca, CaProbe::Missing { cert_targets: 1 });
    assert_eq!(needed.problems().len(), 1);

    let unneeded = Setup::new(API_ENTRY).backend.probe().await;
    let LocalProbe::Read { ca, .. } = &unneeded else {
        panic!("expected Read");
    };
    assert_eq!(*ca, CaProbe::NotNeeded);
    assert_eq!(unneeded.problems(), Vec::<String>::new());
}

#[tokio::test]
async fn open_refuses_and_audits_anything_invalid_and_never_a_secret() {
    let setup = Setup::new(API_ENTRY);
    chmod(&setup.secret_path("home-api"), 0o644);
    let pool = crate::store::open(&setup.root.join("warden.db"))
        .await
        .unwrap();
    let audit = Arc::new(AuditLog::open(&pool).await.unwrap());
    let error = LocalBackend::open(&setup.settings, audit.clone())
        .await
        .err()
        .unwrap();
    assert!(error.to_string().contains("home-api"), "{error}");
    let log = crate::testkit::audit_text(&pool).await;
    assert!(log.contains("local secret backend"), "{log}");
    assert!(log.contains("home-api"), "{log}");
    Setup::assert_no_secret(&log);

    chmod(&setup.secret_path("home-api"), 0o600);
    assert!(LocalBackend::open(&setup.settings, audit).await.is_ok());
}

#[tokio::test]
async fn a_refused_request_is_audited_but_an_unknown_name_is_not() {
    let setup = Setup::new(API_ENTRY);
    let pool = crate::store::open(&setup.root.join("warden.db"))
        .await
        .unwrap();
    let audit = Arc::new(AuditLog::open(&pool).await.unwrap());
    let backend = LocalBackend::open(&setup.settings, audit).await.unwrap();

    // Only the error is printed: an `Ok` would hold the secret.
    let Err(unknown) = backend.api_secret(&secret("absent")).await else {
        panic!("an unknown name was served");
    };
    assert!(
        matches!(unknown, PolicyError::UnknownSecret(_)),
        "{unknown}"
    );
    // Nor is a section that the policy does not have, which a launcher's registration asks for.
    let Err(none) = backend.commit_signer().await else {
        panic!("a signer that the policy does not have was served");
    };
    assert!(matches!(none, PolicyError::NoCommitSigningKey), "{none}");
    assert_eq!(crate::testkit::audit_text(&pool).await, "");

    chmod(&setup.secret_path("home-api"), 0o644);
    let Err(refused) = backend.api_secret(&secret("home-api")).await else {
        panic!("a secret readable by others was served");
    };
    assert!(matches!(refused, PolicyError::Invalid { .. }), "{refused}");
    let log = crate::testkit::audit_text(&pool).await;
    assert_eq!(log.lines().count(), 1, "{log}");
    assert!(log.contains("group or others"), "{log}");
    Setup::assert_no_secret(&log);
}

/// An agent's signing asks for the key itself: unlike a launcher's question of who signs, it is
/// refused on record.
#[tokio::test]
async fn a_missing_commit_signing_key_is_audited_for_signing() {
    let setup = Setup::new(API_ENTRY);
    let pool = crate::store::open(&setup.root.join("warden.db"))
        .await
        .unwrap();
    let audit = Arc::new(AuditLog::open(&pool).await.unwrap());
    let backend = LocalBackend::open(&setup.settings, audit).await.unwrap();

    let Err(none) = backend.commit_signing_key().await else {
        panic!("a key that the policy does not have was served");
    };
    assert!(matches!(none, PolicyError::NoCommitSigningKey), "{none}");
    let log = crate::testkit::audit_text(&pool).await;
    assert_eq!(log.lines().count(), 1, "{log}");
    assert!(log.contains("local secret backend"), "{log}");
    assert!(log.contains(&none.to_string()), "{log}");
}

/// Whoever can ask often cannot fill the server's log: its warnings share the allowance of the
/// audit entries.
#[tokio::test]
async fn the_log_is_warned_as_often_as_the_audit_log_is_written() {
    let setup = Setup::new(API_ENTRY);
    let pool = crate::store::open(&setup.root.join("warden.db"))
        .await
        .unwrap();
    let audit = Arc::new(AuditLog::open(&pool).await.unwrap());
    let backend = LocalBackend::open(&setup.settings, audit).await.unwrap();
    chmod(&setup.secret_path("home-api"), 0o644);
    let path = setup.root.join("log");
    let subscriber = tracing_subscriber::fmt()
        .with_writer(Arc::new(File::create(&path).unwrap()))
        .finish();
    let guard = tracing::subscriber::set_default(subscriber);

    for _ in 0..25 {
        assert!(backend.api_secret(&secret("home-api")).await.is_err());
    }
    drop(guard);

    let written = crate::testkit::audit_text(&pool).await.lines().count();
    let log = std::fs::read_to_string(&path).unwrap();
    let warned = log.matches("local secret backend refused").count();
    assert_eq!((warned, written), (10, 10), "{log}");
}

#[tokio::test]
async fn local_bad_list_is_a_probe_problem() {
    let policy = ca_policy() + "list = \"yes\"\n" + API_ENTRY + "list = \"Hidden\"\n";
    let setup = Setup::new(&policy);
    setup.secret("ssh-ca", &ed25519_pem());
    let problems = setup.backend.probe().await.problems();
    assert_eq!(problems.len(), 2, "{problems:?}");
    assert!(
        problems[0].contains("[targets.web-01]") && problems[0].contains("list"),
        "{problems:?}"
    );
    assert!(
        problems[1].contains("[api_secrets.home-api]") && problems[1].contains("list"),
        "{problems:?}"
    );
    let shown = problems.join("\n");
    assert!(
        !shown.contains("yes") && !shown.contains("Hidden"),
        "{shown}"
    );
}
