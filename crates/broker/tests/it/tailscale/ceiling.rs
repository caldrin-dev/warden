//! What the parent identity holds, and how the broker keeps what it last read of it.

use std::collections::BTreeSet;
use std::time::Duration;

use serde_json::{Value, json};
use tokio::task::JoinHandle;
use warden_broker::policy::{PolicyError, SecretBackend as _};
use warden_broker::requests::sweep_with_step;
use warden_broker::tailscale::Ceiling;
use warden_broker::testkit::tailscale::{FakeTailscale, ISSUER_URL, issuer};
use warden_broker::testkit::wait::within_hang;
use warden_broker::testkit::{TEST_START, TestBroker};
use warden_broker_proto::TargetName;

use crate::policy::{api_item, with_items};

fn ceiling(scopes: &[&str], tags: &[&str]) -> Ceiling {
    Ceiling {
        scopes: owned(scopes).into_iter().collect(),
        tags: owned(tags).into_iter().collect(),
        read_at: TEST_START,
    }
}

fn owned(texts: &[&str]) -> Vec<String> {
    texts.iter().map(|text| (*text).to_owned()).collect()
}

fn missing(ceiling: &Ceiling, scopes: &[&str], tags: &[&str]) -> Option<String> {
    ceiling.allows(&owned(scopes), &owned(tags)).err()
}

#[test]
fn a_write_scope_covers_its_read() {
    let held = ceiling(&["devices:core", "dns:read"], &[]);
    assert_eq!(
        missing(&held, &["devices:core:read", "dns:read"], &[]),
        None
    );
    // Not the other way round, nor by a name that only starts the same.
    for scope in ["dns", "devices:core:read:read", "devices", "devices:routes"] {
        let named = missing(&held, &["devices:core", scope], &[]);
        assert_eq!(named.as_deref(), Some(scope));
    }
    assert_eq!(
        missing(&ceiling(&["all"], &[]), &["dns", "dns:read"], &[]),
        None
    );
}

#[test]
fn all_read_covers_no_write() {
    let held = ceiling(&["all:read"], &[]);
    let reads = &["all:read", "dns:read", "policy_file:read"];
    assert_eq!(missing(&held, reads, &[]), None);
    assert_eq!(
        missing(&held, &["dns:read", "dns"], &[]).as_deref(),
        Some("dns")
    );
    assert_eq!(missing(&held, &["all"], &[]).as_deref(), Some("all"));
}

#[test]
fn what_is_no_scope_is_never_covered() {
    let held = ceiling(&["all", "all:read", "dns", "dns:read"], &[]);
    for scope in ["dns:read:read", "all:read:read", ":read:read", ":read", ""] {
        let named = missing(&held, &["dns", scope], &[]);
        assert_eq!(named.as_deref(), Some(scope));
    }
}

#[test]
fn a_missing_tag_is_named() {
    let held = ceiling(&["all"], &["tag:ci"]);
    assert_eq!(missing(&held, &["auth_keys"], &["tag:ci"]), None);
    let named = missing(&held, &["auth_keys"], &["tag:ci", "tag:prod"]);
    assert_eq!(named.as_deref(), Some("tag:prod"));
}

#[test]
fn unknown_calls_never_get_federated_keys() {
    let held = ceiling(
        &["dns", "federated_keys", "federated_keys:read", "users:read"],
        &["tag:ci", "tag:prod"],
    );
    let (scopes, tags) = held.for_unknown();
    assert_eq!(scopes, ["dns", "users:read"]);
    assert_eq!(tags, ["tag:ci", "tag:prod"]);
    // Each of these holds it too.
    let held = ceiling(&["all", "all:read", "dns", "federated_keys"], &[]);
    assert_eq!(held.for_unknown().0, ["dns"]);
}

fn name() -> TargetName {
    "tailnet-01".parse().unwrap()
}

/// A broker whose one tailnet has a parent with `scopes`. Also the parent's ID.
async fn broker(scopes: &[&str]) -> (TestBroker, FakeTailscale, String) {
    let broker = TestBroker::new().await;
    let fake = FakeTailscale::start_at(&issuer().jwks(None).unwrap(), broker.clock.clone()).await;
    let parent = fake.add_parent(scopes, &["tag:ci"]);
    broker.backend.set_issuer(true);
    let target = fake.target(&parent);
    broker.backend.set_tailscale("tailnet-01", Some(target));
    (broker, fake, parent)
}

async fn refresh(broker: &TestBroker) {
    let state = broker.state();
    let (backend, clock) = (state.backend.as_ref(), state.clock.as_ref());
    state.ceilings.refresh(backend, clock).await;
}

/// The ceiling that the broker has of the target as it is now.
pub(super) async fn kept_of(broker: &TestBroker) -> Option<Ceiling> {
    let target = broker.backend.tailscale(&name()).await.unwrap();
    let ceilings = &broker.state().ceilings;
    ceilings.get(&name(), &target.destination)
}

async fn scopes(broker: &TestBroker) -> Option<BTreeSet<String>> {
    kept_of(broker).await.map(|ceiling| ceiling.scopes)
}

/// The sweep of `broker`, until told to stop.
pub(super) struct Sweep(tokio::sync::watch::Sender<bool>, JoinHandle<()>);

impl Sweep {
    pub(super) fn start(broker: &TestBroker) -> Self {
        let (stop, stopped) = tokio::sync::watch::channel(false);
        let sweeper = tokio::spawn(sweep_with_step(
            broker.state().requests.clone(),
            Duration::from_millis(5),
            stopped,
            Duration::ZERO,
        ));
        Self(stop, sweeper)
    }

    pub(super) async fn stop(self) {
        self.0.send(true).unwrap();
        within_hang("the sweep stopping", self.1).await.unwrap();
    }
}

/// How often the broker got to read what `parent` holds.
fn reads(fake: &FakeTailscale, parent: &str) -> usize {
    let path = format!("/keys/{parent}");
    let calls = fake.calls();
    let read = calls
        .iter()
        .filter(|call| call.path_and_query.contains(&path));
    read.count()
}

/// Wait until the broker has a ceiling with the scopes `wanted`.
async fn holds(broker: &TestBroker, wanted: &[&str]) {
    let wanted: BTreeSet<String> = owned(wanted).into_iter().collect();
    within_hang("the sweep reading the ceiling", async {
        while scopes(broker).await.as_ref() != Some(&wanted) {
            tokio::task::yield_now().await;
        }
    })
    .await;
}

#[tokio::test]
async fn the_broker_reads_the_ceiling_at_start_and_on_the_sweep() {
    let (broker, fake, parent) = broker(&["federated_keys", "dns"]).await;
    assert_eq!(scopes(&broker).await, None);
    let sweep = Sweep::start(&broker);
    holds(&broker, &["federated_keys", "dns"]).await;
    fake.change(&parent, &["federated_keys", "users:read"], &[]);
    broker.clock.advance(600);
    holds(&broker, &["federated_keys", "users:read"]).await;
    let kept = kept_of(&broker).await.unwrap();
    assert_eq!(kept.read_at, TEST_START + 600);
    // One read each time, however often the sweep ran.
    assert_eq!(reads(&fake, &parent), 2);
    sweep.stop().await;
}

/// Tailscale may not be in reach yet when the broker starts.
#[tokio::test]
async fn a_failed_read_is_tried_again_after_a_minute() {
    let (broker, fake, parent) = broker(&["federated_keys", "dns"]).await;
    fake.fail_next("/token-exchange", 503);
    let sweep = Sweep::start(&broker);
    within_hang("the first read", async {
        while fake.calls().is_empty() {
            tokio::task::yield_now().await;
        }
    })
    .await;
    assert_eq!(scopes(&broker).await, None);
    // The minute counts from the start of that read, which may still be ending.
    broker.clock.advance(60);
    holds(&broker, &["federated_keys", "dns"]).await;
    assert_eq!(reads(&fake, &parent), 1);
    sweep.stop().await;
}

#[tokio::test]
async fn a_ceiling_that_cannot_be_read_keeps_the_last_one_with_its_time() {
    let (broker, fake, parent) = broker(&["federated_keys", "dns"]).await;
    refresh(&broker).await;
    let first = kept_of(&broker).await.unwrap();
    assert_eq!(first.read_at, TEST_START);
    fake.change(&parent, &["federated_keys"], &[]);
    broker.clock.advance(600);

    for path in ["/token-exchange", &parent] {
        fake.fail_next(path, 503);
        refresh(&broker).await;
        assert_eq!(kept_of(&broker).await.as_ref(), Some(&first), "{path}");
    }
    // An answer without scopes is not a parent that may do nothing.
    for changed in [json!({}), json!({"scopes": [], "tags": []})] {
        fake.answer_next(&parent, &changed);
        refresh(&broker).await;
        assert_eq!(kept_of(&broker).await.as_ref(), Some(&first), "{changed}");
    }
    broker.backend.set_issuer(false);
    refresh(&broker).await;
    assert_eq!(kept_of(&broker).await, Some(first));

    broker.backend.set_issuer(true);
    refresh(&broker).await;
    let now = kept_of(&broker).await.unwrap();
    assert_eq!(now.read_at, TEST_START + 600);
    assert_eq!(now.for_unknown().0, Vec::<String>::new());
}

/// It would say what another identity may do.
#[tokio::test]
async fn the_ceiling_of_a_replaced_or_removed_target_is_not_kept() {
    let (broker, fake, _) = broker(&["federated_keys", "dns"]).await;
    refresh(&broker).await;
    assert!(scopes(&broker).await.is_some());
    let other = fake.add_parent(&["federated_keys"], &[]);
    let target = fake.target(&other);
    let destination = target.destination.clone();
    broker.backend.set_tailscale("tailnet-01", Some(target));
    // At once, not only from the next read on.
    assert_eq!(scopes(&broker).await, None);
    fake.fail_next("/token-exchange", 503);
    refresh(&broker).await;
    assert_eq!(scopes(&broker).await, None);
    refresh(&broker).await;
    assert!(scopes(&broker).await.is_some());
    broker.backend.set_tailscale("tailnet-01", None);
    refresh(&broker).await;
    let ceilings = &broker.state().ceilings;
    assert_eq!(ceilings.get(&name(), &destination), None);
}

fn item() -> Value {
    json!({"id":"tailnet1","tags":["warden:tailscale"],"title":"tailnet-01","fields":[
        {"label":"tailnet","value":"example.ts.net"},
        {"label":"parent","value":"TexampleCNTRL-k1CNTRL"},
        {"label":"description","value":"the lab"}
    ]})
}

#[tokio::test]
async fn a_target_is_read_from_its_item() {
    let (_server, backend) = with_items(&[&item(), &api_item()]).await;
    let target = backend.tailscale(&name()).await.unwrap();
    assert_eq!(target.tailnet, "example.ts.net");
    assert_eq!(target.parent, "TexampleCNTRL-k1CNTRL");
    assert_eq!(target.origin.as_str(), "https://api.tailscale.com/");
    let listed = backend.list_tailscale().await.unwrap();
    let [(listed_name, listed)] = listed.as_slice() else {
        panic!("one target: {listed:?}");
    };
    assert_eq!(*listed_name, name());
    assert_eq!(listed.destination, target.destination);
    let probe = backend.probe_items().await;
    assert_eq!((probe.tailscale, probe.problems), (1, vec![]));
    let other = "tailnet-02".parse().unwrap();
    let unknown = backend.tailscale(&other).await.unwrap_err();
    assert!(matches!(unknown, PolicyError::NotFound(_)), "{unknown}");
}

#[tokio::test]
async fn an_item_that_cannot_be_used_is_refused_and_reported() {
    let changed = |index: usize, field: Value| {
        let mut item = item();
        item["fields"][index] = field;
        item
    };
    let mut twin = item();
    twin["id"] = json!("tailnet2");
    for (items, named) in [
        (
            vec![changed(0, json!({"label":"tailnet","value":"a/b"}))],
            "tailnet",
        ),
        (
            vec![changed(1, json!({"label":"parent","value":""}))],
            "parent",
        ),
        // A secret has no place in it.
        (
            vec![changed(2, json!({"label":"api_key","value":"x"}))],
            "unknown",
        ),
        // Another host could use the passes that it gets at the real service.
        (
            vec![changed(
                2,
                json!({"label":"origin","value":"https://api.example.org"}),
            )],
            "unknown",
        ),
        (vec![item(), twin], "title"),
    ] {
        let items: Vec<&Value> = items.iter().collect();
        let (_server, backend) = with_items(&items).await;
        let error = backend.tailscale(&name()).await.unwrap_err().to_string();
        assert!(error.contains(named), "{error}");
        assert_eq!(backend.list_tailscale().await.unwrap().len(), 0);
        let probe = backend.probe_items().await;
        assert_eq!((probe.tailscale, probe.problems.len()), (0, 1), "{probe:?}");
        assert!(probe.problems[0].contains(named), "{probe:?}");
    }
}

#[tokio::test]
async fn the_fake_backend_has_the_issuer_of_the_fake() {
    let broker = TestBroker::new().await;
    assert!(broker.backend.issuer().await.is_err());
    broker.backend.set_issuer(true);
    assert_eq!(broker.backend.issuer().await.unwrap().url(), ISSUER_URL);
}
