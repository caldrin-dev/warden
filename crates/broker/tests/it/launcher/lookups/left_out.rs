//! What a registration leaves out of its answer, what the log says of that, and which faults of an
//! item refuse the registration instead.

use warden_broker::testkit::ItemFault;

use super::*;

/// What the one line of a registration says.
const SAID: &str = "a launcher is not told of everything that its project is enrolled for";

#[tokio::test]
async fn one_line_says_what_was_left_out_and_why() {
    let logs = Logs::capture();
    let broker = TestBroker::new().await;
    let mut entries = vec![service(PROJECT, "monitor", "GET")];
    store_service(&broker, "monitor");
    for n in 1..=5 {
        let name = format!("faulty-{n}");
        store_service(&broker, &name);
        broker.backend.set_item_fault(&name, ItemFault::Invalid);
        entries.push(service(PROJECT, &name, "GET"));
    }
    let mut offer = FakeBackend::example_provider_offer();
    offer.name = "cluster".parse().unwrap();
    broker.backend.set_api_secret(offer, VALUE);
    store_target(&broker, target("build", "192.0.2.30", 22));
    store_target(&broker, target("long", &"a".repeat(301), 22));
    let mut unknown = target("no-keys", "192.0.2.31", 22);
    unknown.host_keys.clear();
    store_target(&broker, unknown);
    entries.extend([
        service(PROJECT, "cluster", "GET"),
        service(PROJECT, "missing", "GET"),
        ssh(PROJECT, "build", "backup"),
        ssh(PROJECT, "build", "stranger"),
        ssh(PROJECT, "long", "backup"),
        ssh(PROJECT, "no-keys", "backup"),
    ]);
    let launcher = TestLauncher::stored(&broker, "desk-app", &json!(entries)).await;
    let found = reachable(&register(&launcher).await);
    assert_eq!(found["services"].as_array().unwrap().len(), 1);
    assert_eq!(found["ssh"].as_array().unwrap().len(), 1);

    assert_eq!(logs.count(SAID), 1);
    let line = logs.line_with(SAID).unwrap();
    assert!(line.contains(PROJECT), "{line}");
    assert!(line.contains("left_out=9"), "{line}");
    // Of many with one reason only the first few are named.
    for part in [
        "the item cannot be used: 5 (service faulty-1, service faulty-2, service faulty-3, …)",
        "it stands for the API of a provider: 1 (service cluster)",
        "the target does not take the user: 1 (stranger on target build)",
        "the host is too long: 1 (target long)",
        "the target has no host keys: 1 (target no-keys)",
    ] {
        assert!(line.contains(part), "{part}: {line}");
    }
    // What is not there is no fault of an item.
    assert!(!line.contains("missing"), "{line}");
}

/// Nothing says whether an item that cannot be read is the one that the project needs, so the
/// launcher is not told that it is not there.
#[tokio::test]
async fn an_item_that_cannot_be_read_refuses_the_registration() {
    let broker = TestBroker::new().await;
    for name in ["monitor", "faulty"] {
        store_service(&broker, name);
    }
    let entries = json!([
        service(PROJECT, "monitor", "GET"),
        service(PROJECT, "faulty", "GET"),
    ]);
    let launcher = TestLauncher::stored(&broker, "desk-app", &entries).await;
    broker
        .backend
        .set_item_fault("faulty", ItemFault::Unreadable);
    let answer = register(&launcher).await;
    refused(&answer, StatusCode::SERVICE_UNAVAILABLE, "unavailable");
    assert!(!answer.body.contains("faulty"), "{}", answer.body);
    nothing_is_registered(&broker).await;

    broker.backend.set_item_fault("faulty", ItemFault::Invalid);
    let found = reachable(&register(&launcher).await);
    assert_eq!(found["services"].as_array().unwrap().len(), 1);
    assert_eq!(found["services"][0]["service"], "monitor");
}

/// Without the keys to compare with, nothing says that the key of the signer is one of its own.
#[tokio::test]
async fn a_key_that_cannot_be_compared_refuses_the_registration() {
    let broker = TestBroker::new().await;
    broker
        .backend
        .set_commit_tagger("Example Builder", "builder@example.com");
    let launcher = TestLauncher::stored(&broker, "desk-app", &commits_in(&[PROJECT])).await;
    let down = Some("connect down");
    for (ca, release) in [(down, None), (None, down)] {
        broker.backend.set_ca_outage(ca);
        broker.backend.set_release_signing_outage(release);
        let answer = register(&launcher).await;
        refused(&answer, StatusCode::SERVICE_UNAVAILABLE, "unavailable");
        nothing_is_registered(&broker).await;
    }
    broker.backend.set_release_signing_outage(None);
    let found = reachable(&register(&launcher).await);
    assert_eq!(found["commit"]["email"], "builder@example.com");
}

/// The same names in two apps, each with places of its own.
#[tokio::test]
async fn an_app_is_told_only_what_it_is_enrolled_for_itself() {
    let broker = TestBroker::new().await;
    for name in ["monitor", "elsewhere"] {
        store_service(&broker, name);
    }
    store_target(&broker, target("build", "192.0.2.30", 22));
    broker
        .backend
        .set_commit_tagger("Example Builder", "builder@example.com");
    let first = json!([service(PROJECT, "monitor", "GET")]);
    let mut second = commits_in(&[PROJECT]);
    second.as_array_mut().unwrap().extend([
        service(PROJECT, "elsewhere", "GET"),
        ssh(PROJECT, "build", "backup"),
    ]);
    let one = TestLauncher::stored(&broker, "desk-app", &first).await;
    let two = TestLauncher::stored(&broker, "other-app", &second).await;
    let of_one = reachable(&register(&one).await);
    assert_eq!(
        of_one,
        json!({"services": [{"service": "monitor", "origin": "https://monitor.example.com:8443"}]})
    );
    let of_two = reachable(&register(&two).await);
    let services = of_two["services"].as_array().unwrap();
    assert_eq!(services.len(), 1);
    assert_eq!(services[0]["service"], "elsewhere");
    assert_eq!(of_two["ssh"][0]["target"], "build");
    assert_eq!(of_two["commit"]["name"], "Example Builder");
}
