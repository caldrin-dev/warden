//! What doctor reports of the parent identity of a tailnet, against a fake of Tailscale.

use std::sync::Arc;

use warden_broker_proto::doctor::{Check, Status};

use super::{Fake, check, run};
use crate::policy::ItemsProbe;
use crate::testkit::tailscale::{FakeTailscale, ISSUER_URL, TOKEN_PREFIX, issuer};
use crate::testkit::{FakeBackend, ManualClock, TEST_START};

const NAME: &str = "tailscale.parent";
const LEFT: &str = "tailscale.children";

/// A doctor for one tailnet, whose parent has `scopes`.
async fn doctor(scopes: &[&str]) -> (Fake, FakeTailscale, String) {
    doctor_at(scopes, Arc::new(ManualClock::new(TEST_START))).await
}

/// [`doctor`], with the time at Tailscale of `clock`.
async fn doctor_at(scopes: &[&str], clock: Arc<ManualClock>) -> (Fake, FakeTailscale, String) {
    let tailscale = FakeTailscale::start_at(&issuer().jwks(None).unwrap(), clock).await;
    let parent = tailscale.add_parent(scopes, &["tag:ci"]);
    let backend = FakeBackend::default();
    backend.set_issuer(true);
    backend.set_tailscale("tailnet-01", Some(tailscale.target(&parent)));
    let fake = Fake {
        items: ItemsProbe {
            tailscale: 1,
            ..ItemsProbe::default()
        },
        tailnets: Some(backend),
        ..Fake::healthy()
    };
    (fake, tailscale, parent)
}

async fn parent_check(fake: &Fake) -> Check {
    let report = run(fake).await;
    let found = check(&report, NAME).clone();
    assert_eq!(found.action.is_some(), found.status != Status::Pass);
    let text = format!("{report:?}");
    assert!(
        !text.contains(TOKEN_PREFIX) && !text.contains("eyJ"),
        "{text}"
    );
    found
}

#[tokio::test]
async fn the_parent_and_its_ceiling_are_reported() {
    let (fake, tailscale, _) = doctor(&["federated_keys", "dns:read"]).await;
    let found = parent_check(&fake).await;
    assert_eq!(found.status, Status::Pass, "{found:?}");
    for named in ["tailnet-01", "example.ts.net", "dns:read", "tag:ci"] {
        assert!(found.detail.contains(named), "{named}: {found:?}");
    }
    // It made no identity, and the report says whom it asked.
    assert_eq!(tailscale.identities().len(), 1);
    assert!(run(&fake).await.effects.contains("Asked Tailscale"));
}

#[tokio::test]
async fn identities_that_calls_left_are_reported() {
    let clock = Arc::new(ManualClock::new(TEST_START));
    let (fake, tailscale, _) = doctor_at(&["federated_keys", "dns:read"], clock.clone()).await;
    let children = async || check(&run(&fake).await, LEFT).clone();
    assert_eq!(children().await.status, Status::Pass);

    let subject = format!("warden:tailscale:call:{}", "a".repeat(32));
    // A call under way has one.
    let _ = tailscale.add_identity(ISSUER_URL, &subject);
    let found = children().await;
    assert_eq!(found.status, Status::Pass, "{found:?}");
    assert!(found.detail.contains("under way are: 1."), "{found:?}");
    clock.set(TEST_START - 600);
    let _ = tailscale.add_identity("https://other.example.org", &subject);
    clock.set(TEST_START);
    assert_eq!(children().await.status, Status::Pass);

    clock.set(TEST_START - 600);
    let left = tailscale.add_identity(ISSUER_URL, &subject);
    clock.set(TEST_START);
    let found = children().await;
    assert_eq!(found.status, Status::CouldNotCheck, "{found:?}");
    let said = format!("Calls left 1 identity, whose token may still work: {left}.");
    assert!(found.detail.contains(&said), "{found:?}");
    // It deletes nothing itself.
    assert_eq!(tailscale.identities().len(), 4);

    let unread = serde_json::json!({"keys":[{"id":"kunreadCNTRL"}]});
    tailscale.answer_next("/keys", &unread);
    let found = children().await;
    assert_eq!(found.status, Status::CouldNotCheck, "{found:?}");
    assert!(found.detail.contains("cannot read 1 of"), "{found:?}");
    assert!(!found.detail.contains("Calls left"), "{found:?}");
    // One that it can read is named all the same.
    let old = serde_json::json!({"keys":[{"id":"kunreadCNTRL"},{"id":left,"subject":subject,
        "issuer":ISSUER_URL,"created":"2026-01-01T00:00:00Z"}]});
    tailscale.answer_next("/keys", &old);
    let found = children().await;
    assert!(found.detail.contains("cannot read 1 of"), "{found:?}");
    assert!(found.detail.contains(&said), "{found:?}");
    tailscale.fail_next("/keys", 403);
    let found = children().await;
    assert_eq!(found.status, Status::CouldNotCheck, "{found:?}");
    assert!(found.detail.contains("403"), "{found:?}");
}

#[tokio::test]
async fn without_a_tailnet_nothing_is_asked_or_reported() {
    let report = run(&Fake::healthy()).await;
    assert!(report.checks.iter().all(|check| check.name != NAME));
    assert!(!report.effects.contains("Tailscale"), "{}", report.effects);
}

#[tokio::test]
async fn a_parent_without_federated_keys_warns() {
    // With the first it can read what it holds, and with the second not even that.
    for scopes in [&["federated_keys:read", "dns"][..], &["dns"][..]] {
        let (fake, _tailscale, _) = doctor(scopes).await;
        let found = parent_check(&fake).await;
        assert_eq!(found.status, Status::CouldNotCheck, "{found:?}");
        assert!(found.detail.contains("`federated_keys`"), "{found:?}");
    }
}

/// Such a scope holds warden's own, so a call that warden does not know gets nothing of it.
#[tokio::test]
async fn a_parent_with_every_scope_at_once_warns() {
    for (scopes, broad) in [
        (&["all"][..], "`all`"),
        (&["federated_keys", "all:read", "dns"], "`all:read`"),
    ] {
        let (fake, _tailscale, _) = doctor(scopes).await;
        let found = parent_check(&fake).await;
        assert_eq!(found.status, Status::CouldNotCheck, "{found:?}");
        assert!(found.detail.contains(broad), "{found:?}");
        let action = found.action.unwrap();
        assert!(action.contains("one by one"), "{action}");
    }
}

#[tokio::test]
async fn a_target_without_an_issuer_fails() {
    let (fake, tailscale, _) = doctor(&["federated_keys"]).await;
    fake.tailnets.as_ref().unwrap().set_issuer(false);
    let found = parent_check(&fake).await;
    assert_eq!(found.status, Status::Fail, "{found:?}");
    assert!(found.detail.contains("warden:issuer"), "{found:?}");
    assert_eq!(tailscale.calls().len(), 0);
}

#[tokio::test]
async fn a_refused_exchange_fails_with_the_status() {
    let (fake, tailscale, parent) = doctor(&["federated_keys"]).await;
    tailscale.fail_next("/token-exchange", 401);
    let found = parent_check(&fake).await;
    assert_eq!(found.status, Status::Fail, "{found:?}");
    assert!(found.detail.contains("401"), "{found:?}");
    // So does a read that Tailscale refuses for another reason than the scope.
    tailscale.fail_next(&parent, 500);
    let found = parent_check(&fake).await;
    assert_eq!(found.status, Status::Fail, "{found:?}");
    assert!(found.detail.contains("500"), "{found:?}");
}

#[tokio::test]
async fn no_answer_or_no_list_is_not_a_verdict() {
    let (fake, tailscale, parent) = doctor(&["federated_keys"]).await;
    let nothing = serde_json::json!({});
    tailscale.answer_next("/token-exchange", &nothing);
    assert_eq!(parent_check(&fake).await.status, Status::CouldNotCheck);
    tailscale.answer_next(&parent, &serde_json::json!({"scopes": 1}));
    assert_eq!(parent_check(&fake).await.status, Status::CouldNotCheck);
    let backend = fake.tailnets.as_ref().unwrap();
    backend.set_tailscale_outage(Some("connect down"));
    assert_eq!(parent_check(&fake).await.status, Status::CouldNotCheck);
}
