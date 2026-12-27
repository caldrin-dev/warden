//! What the parent identity holds, and how the broker keeps what it last read of it.

use std::collections::BTreeSet;
use std::time::Duration;

use serde_json::{Value, json};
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
    assert_eq!(missing(&held, &["dns:read", "policy_file:read"], &[]), None);
    assert_eq!(
        missing(&held, &["dns:read", "dns"], &[]).as_deref(),
        Some("dns")
    );
    assert_eq!(missing(&held, &["all"], &[]).as_deref(), Some("all"));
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

fn scopes(broker: &TestBroker) -> Option<BTreeSet<String>> {
    let kept = broker.state().ceilings.get(&name());
    kept.map(|ceiling| ceiling.scopes)
}

#[tokio::test]
async fn the_broker_reads_the_ceiling_at_start_and_on_the_sweep() {
    let (broker, fake, parent) = broker(&["federated_keys", "dns"]).await;
    assert_eq!(scopes(&broker), None);
    let (stop, stopped) = tokio::sync::watch::channel(false);
    let sweeper = tokio::spawn(sweep_with_step(
        broker.state().requests.clone(),
        Duration::from_millis(5),
        stopped,
        Duration::ZERO,
    ));
    let holds = async |wanted: &[&str]| {
        let wanted: BTreeSet<String> = owned(wanted).into_iter().collect();
        within_hang("the sweep reading the ceiling", async {
            while scopes(&broker).as_ref() != Some(&wanted) {
                tokio::task::yield_now().await;
            }
        })
        .await;
    };
    holds(&["federated_keys", "dns"]).await;
    fake.change(&parent, &["federated_keys", "users:read"], &[]);
    broker.clock.advance(600);
    holds(&["federated_keys", "users:read"]).await;
    let kept = broker.state().ceilings.get(&name()).unwrap();
    assert_eq!(kept.read_at, TEST_START + 600);
    // A token and a read each time, however often the sweep ran.
    assert_eq!(fake.calls().len(), 4);
    stop.send(true).unwrap();
    within_hang("the sweep stopping", sweeper).await.unwrap();
}

#[tokio::test]
async fn a_ceiling_that_cannot_be_read_keeps_the_last_one_with_its_time() {
    let (broker, fake, parent) = broker(&["federated_keys", "dns"]).await;
    refresh(&broker).await;
    let first = broker.state().ceilings.get(&name()).unwrap();
    assert_eq!(first.read_at, TEST_START);
    fake.change(&parent, &["federated_keys"], &[]);
    broker.clock.advance(600);

    let kept = || broker.state().ceilings.get(&name());
    for path in ["/token-exchange", &parent] {
        fake.fail_next(path, 503);
        refresh(&broker).await;
        assert_eq!(kept().as_ref(), Some(&first), "{path}");
    }
    broker.backend.set_issuer(false);
    refresh(&broker).await;
    assert_eq!(kept(), Some(first));

    broker.backend.set_issuer(true);
    refresh(&broker).await;
    let now = kept().unwrap();
    assert_eq!(now.read_at, TEST_START + 600);
    assert_eq!(now.for_unknown().0, Vec::<String>::new());
}

/// It would say what another identity may do.
#[tokio::test]
async fn the_ceiling_of_a_replaced_or_removed_target_is_not_kept() {
    let (broker, fake, _) = broker(&["federated_keys", "dns"]).await;
    refresh(&broker).await;
    assert!(scopes(&broker).is_some());
    let other = fake.add_parent(&["federated_keys"], &[]);
    let target = fake.target(&other);
    broker.backend.set_tailscale("tailnet-01", Some(target));
    fake.fail_next("/token-exchange", 503);
    refresh(&broker).await;
    assert_eq!(scopes(&broker), None);
    refresh(&broker).await;
    assert!(scopes(&broker).is_some());
    broker.backend.set_tailscale("tailnet-01", None);
    refresh(&broker).await;
    assert_eq!(scopes(&broker), None);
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
