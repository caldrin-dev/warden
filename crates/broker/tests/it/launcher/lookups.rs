//! What the answer to a registration says of what the project may reach.

use serde_json::{Value, json};
use sqlx::PgPool;
use warden_broker::policy::{RelayCredential, SshTarget};
use warden_broker::testkit::{
    FakeBackend, TestBroker, TestLauncher, TestResponse, hold_write_lock,
};
use warden_broker_proto::Id;
use zeroize::Zeroizing;

use super::StatusCode;
use super::launches::{
    LEASE, OTHER_PROJECT, PROJECT, REGISTER, commits_in, nothing_is_registered, refused, stored,
    until_waiting,
};
use crate::common::logs::Logs;

mod bounds;
mod left_out;

/// The value of every item that the tests store, which no answer may have.
const VALUE: &str = "the value of an item";

fn service(project: &str, name: &str, method: &str) -> Value {
    json!({"project": project, "repository": "example/service",
           "permission": {"kind": "api", "service": name, "method": method, "prefix": "/v1"}})
}

fn ssh(project: &str, target: &str, user: &str) -> Value {
    json!({"project": project, "repository": "example/service",
           "permission": {"kind": "ssh", "target": target, "user": user}})
}

fn store_service(broker: &TestBroker, name: &str) {
    let mut policy = FakeBackend::example_api_secret();
    policy.name = name.parse().unwrap();
    policy.origin = url::Url::parse(&format!("https://{name}.example.com:8443"))
        .unwrap()
        .origin();
    broker.backend.set_api_secret(policy, VALUE);
}

fn target(name: &str, host: &str, port: u16) -> SshTarget {
    SshTarget {
        name: name.parse().unwrap(),
        host: host.to_owned(),
        port,
        ..FakeBackend::relay_target()
    }
}

fn store_target(broker: &TestBroker, target: SshTarget) {
    let value = RelayCredential::Password(Zeroizing::new(VALUE.to_owned()));
    broker.backend.set_relay_target(target, value);
}

/// What a registration that worked says beside the credential and the lease.
#[track_caller]
fn reachable(answer: &TestResponse) -> Value {
    assert_eq!(answer.status, StatusCode::OK, "not registered");
    assert!(!answer.body.contains(VALUE), "it has a value");
    let mut body = answer.json();
    let fields = body.as_object_mut().unwrap();
    for field in ["credential", "end_before", "renew_after_secs"] {
        assert!(fields.remove(field).is_some(), "{field}");
    }
    body
}

async fn register(launcher: &TestLauncher<'_>) -> TestResponse {
    let body = launcher.registration(&Id::random());
    launcher.post(REGISTER, &body).await
}

#[tokio::test]
async fn a_registration_returns_what_the_project_may_reach() {
    let broker = TestBroker::new().await;
    for name in ["monitor", "elsewhere", "not-enrolled"] {
        store_service(&broker, name);
    }
    store_target(&broker, target("build", "192.0.2.30", 2222));
    store_target(&broker, target("other", "192.0.2.31", 22));
    let mut offer = FakeBackend::example_provider_offer();
    offer.name = "cluster".parse().unwrap();
    broker.backend.set_api_secret(offer, VALUE);
    broker
        .backend
        .set_commit_tagger("Example Builder", "builder@example.com");
    let mut entries = commits_in(&[PROJECT]);
    entries.as_array_mut().unwrap().extend([
        service(PROJECT, "monitor", "GET"),
        service(PROJECT, "monitor", "POST"),
        service(PROJECT, "missing", "GET"),
        service(PROJECT, "cluster", "GET"),
        ssh(PROJECT, "build", "backup"),
        // The target does not take this user, so no call as that one could be made.
        ssh(PROJECT, "build", "stranger"),
        ssh(PROJECT, "gone", "backup"),
        service(OTHER_PROJECT, "elsewhere", "GET"),
        ssh(OTHER_PROJECT, "other", "backup"),
    ]);
    let launcher = TestLauncher::new(&broker, "desk-app", &entries).await;
    let reads = broker.backend.policy_reads();
    let answer = register(&launcher).await;
    assert_eq!(
        reachable(&answer),
        json!({
            "services": [{"service": "monitor", "origin": "https://monitor.example.com:8443"}],
            "ssh": [{"target": "build", "user": "backup", "host": "192.0.2.30", "port": 2222}],
            "commit": {
                "name": "Example Builder",
                "email": "builder@example.com",
                "public_key": enrolled_signer(&broker),
            },
        })
    );
    // Each name of the project once, and no value of any item.
    assert_eq!(broker.backend.policy_reads() - reads, 5);
    assert_eq!(broker.backend.relay_reads_started(), 0);
    assert_eq!(broker.backend.commit_signing_reads(), 1);
}

/// The signer's public key as git has it, without the comment.
fn enrolled_signer(broker: &TestBroker) -> String {
    let mut public = broker.backend.commit_signing_public_key();
    public.set_comment("");
    public.to_openssh().unwrap()
}

/// The entry of one project says nothing of who signs for another.
#[tokio::test]
async fn a_project_that_may_not_sign_commits_is_not_told_who_does() {
    let broker = TestBroker::new().await;
    store_service(&broker, "monitor");
    broker
        .backend
        .set_commit_tagger("Example Builder", "builder@example.com");
    let entries = json!([
        service(PROJECT, "monitor", "GET"),
        {"project": OTHER_PROJECT, "repository": "example/service",
         "permission": {"kind": "commit"}},
    ]);
    let launcher = TestLauncher::new(&broker, "desk-app", &entries).await;
    let found = reachable(&register(&launcher).await);
    assert_eq!(found.get("commit"), None);
    assert_eq!(found["services"].as_array().unwrap().len(), 1);
    assert_eq!(broker.backend.commit_signing_reads(), 0);
}

#[tokio::test]
async fn an_item_that_does_not_say_who_signs_is_left_out() {
    let logs = Logs::capture_all();
    let broker = TestBroker::new().await;
    let launcher = TestLauncher::new(&broker, "desk-app", &commits_in(&[PROJECT])).await;
    let said = "a launcher is not told who signs commits";
    assert_eq!(reachable(&register(&launcher).await), json!({}));
    let line = logs.line_with(said).expect("a line about the item");
    assert!(line.contains("commit-signing"), "{line}");
    assert!(line.contains("tagger_name"), "{line}");

    // Nor is a key told that could not sign, as it is also another one.
    broker
        .backend
        .set_commit_tagger("Example Builder", "builder@example.com");
    let own = broker.backend.commit_signing_private_key();
    let shared = broker.backend.ca_private_key();
    broker.backend.set_commit_signing_key(Some(shared));
    assert_eq!(reachable(&register(&launcher).await), json!({}));
    assert_eq!(logs.count(said), 2);

    // Without an item there is nothing to put right.
    broker.backend.set_commit_signing_key(None);
    assert_eq!(reachable(&register(&launcher).await), json!({}));
    assert_eq!(logs.count(said), 2);

    broker.backend.set_commit_signing_key(Some(own));
    let found = reachable(&register(&launcher).await);
    assert_eq!(found["commit"]["public_key"], enrolled_signer(&broker));
}

#[tokio::test]
async fn a_project_that_reaches_nothing_by_name_needs_no_backend() {
    let broker = TestBroker::new().await;
    let entries = json!([{"project": PROJECT, "repository": "example/service",
                          "repository_id": 1, "permission": {"kind": "fetch"}}]);
    let launcher = TestLauncher::new(&broker, "desk-app", &entries).await;
    broker.backend.set_api_outage(Some("connect down"));
    broker.backend.set_target_outage(Some("connect down"));
    broker
        .backend
        .set_commit_signing_outage(Some("connect down"));
    let answer = register(&launcher).await;
    assert_eq!(reachable(&answer), json!({}));
}

#[tokio::test]
async fn a_backend_that_does_not_answer_registers_nothing() {
    let broker = TestBroker::new().await;
    store_service(&broker, "monitor");
    store_target(&broker, target("build", "192.0.2.30", 22));
    broker
        .backend
        .set_commit_tagger("Example Builder", "builder@example.com");
    let mut entries = commits_in(&[PROJECT]);
    entries.as_array_mut().unwrap().extend([
        service(PROJECT, "monitor", "GET"),
        ssh(PROJECT, "build", "backup"),
    ]);
    let launcher = TestLauncher::new(&broker, "desk-app", &entries).await;
    let body = launcher.registration(&Id::random());
    let down = Some("connect down at vault.example");
    for (services, targets, signer) in [
        (down, None, None),
        (None, down, None),
        (None, None, down),
        (down, down, down),
    ] {
        broker.backend.set_api_outage(services);
        broker.backend.set_target_outage(targets);
        broker.backend.set_commit_signing_outage(signer);
        let answer = launcher.post(REGISTER, &body).await;
        refused(&answer, StatusCode::SERVICE_UNAVAILABLE, "unavailable");
        assert!(!answer.body.contains("vault.example"), "{}", answer.body);
        nothing_is_registered(&broker).await;
    }
    broker.backend.set_api_outage(None);
    broker.backend.set_target_outage(None);
    broker.backend.set_commit_signing_outage(None);
    let answer = launcher.post(REGISTER, &body).await;
    let found = reachable(&answer);
    assert_eq!(found["commit"]["email"], "builder@example.com");
    assert_eq!(found["services"].as_array().unwrap().len(), 1);
    assert_eq!(found["ssh"].as_array().unwrap().len(), 1);
    assert_eq!(stored(&broker).await.len(), 1);
}

/// The backend is asked only for a registration that could be made.
#[tokio::test]
async fn a_registration_that_is_refused_reads_nothing_of_the_backend() {
    let broker = TestBroker::new().await;
    store_service(&broker, "monitor");
    let entries = json!([service(PROJECT, "monitor", "GET")]);
    let launcher = TestLauncher::new(&broker, "desk-app", &entries).await;
    let body = launcher.registration(&Id::random());
    reachable(&launcher.post(REGISTER, &body).await);
    let reads = broker.backend.policy_reads();
    let again = launcher.post(REGISTER, &body).await;
    refused(&again, StatusCode::CONFLICT, "conflict");
    let mut other = launcher.registration(&Id::random());
    other["project"] = json!(OTHER_PROJECT);
    let answer = launcher.post(REGISTER, &other).await;
    refused(&answer, StatusCode::FORBIDDEN, "not_enrolled");
    assert_eq!(broker.backend.policy_reads(), reads);
}

/// What was looked up is of an enrolment that is not there any more, so it is not told.
#[tokio::test]
async fn an_enrolment_that_changes_during_the_lookups_registers_nothing() {
    let broker = TestBroker::new().await;
    for name in ["monitor", "elsewhere"] {
        store_service(&broker, name);
    }
    let first = json!([service(PROJECT, "monitor", "GET")]);
    let launcher = TestLauncher::new(&broker, "desk-app", &first).await;
    let pool: &PgPool = &broker.state().pool;
    let body = launcher.registration(&Id::random());
    for (next, status, code) in [
        (
            json!([service(PROJECT, "elsewhere", "GET")]),
            StatusCode::SERVICE_UNAVAILABLE,
            "unavailable",
        ),
        (
            json!([service(OTHER_PROJECT, "monitor", "GET")]),
            StatusCode::FORBIDDEN,
            "not_enrolled",
        ),
    ] {
        launcher.enrol(&first).await;
        let mut lock = hold_write_lock(pool).await;
        let is_first = tokio::sync::Notify::new();
        // The lock goes to those who wait in the order in which they came, and the registration
        // looks everything up before it waits.
        let reads = broker.backend.policy_reads();
        let (answer, (), ()) = tokio::join!(
            async {
                is_first.notified().await;
                launcher.post(REGISTER, &body).await
            },
            async { launcher.enrol(&next).await },
            async {
                until_waiting(&mut lock, 1).await;
                is_first.notify_one();
                until_waiting(&mut lock, 2).await;
                assert_eq!(broker.backend.policy_reads(), reads + 1, "{code}");
                lock.commit().await.unwrap();
            }
        );
        refused(&answer, status, code);
        nothing_is_registered(&broker).await;
    }
    launcher.enrol(&first).await;
    let found = reachable(&launcher.post(REGISTER, &body).await);
    assert_eq!(found["services"][0]["service"], "monitor");
}

/// One entry for each name and user, whatever else is enrolled, and at most the whole enrolment.
#[tokio::test]
async fn a_full_enrolment_is_looked_up_once_for_each_name() {
    let broker = TestBroker::new().await;
    let mut entries = Vec::new();
    for n in 0..512 {
        let name = format!("service-{n}");
        store_service(&broker, &name);
        entries.push(service(PROJECT, &name, "GET"));
        entries.push(service(PROJECT, &name, "POST"));
    }
    let launcher = TestLauncher::new(&broker, "desk-app", &json!(entries)).await;
    let reads = broker.backend.policy_reads();
    let answer = register(&launcher).await;
    let found = reachable(&answer);
    assert_eq!(found["services"].as_array().unwrap().len(), 512);
    assert_eq!(broker.backend.policy_reads() - reads, 512);
    assert!(answer.body.len() < 64 * 1024, "{}", answer.body.len());
}

/// An item that is too long to be a place is as one that is not there.
#[tokio::test]
async fn a_host_that_is_too_long_is_left_out() {
    let broker = TestBroker::new().await;
    store_target(&broker, target("build", &"a".repeat(300), 22));
    store_target(&broker, target("long", &"a".repeat(301), 22));
    let entries = json!([
        ssh(PROJECT, "build", "backup"),
        ssh(PROJECT, "long", "backup")
    ]);
    let launcher = TestLauncher::new(&broker, "desk-app", &entries).await;
    let found = reachable(&register(&launcher).await);
    let targets = found["ssh"].as_array().unwrap();
    assert_eq!(targets.len(), 1);
    assert_eq!(targets[0]["target"], "build");
}

/// A launch lives on what is enrolled now, not on what its registration was told.
#[tokio::test]
async fn a_withdrawn_project_refuses_the_next_use_of_its_credential() {
    let broker = TestBroker::new().await;
    store_service(&broker, "monitor");
    let entries = json!([service(PROJECT, "monitor", "GET")]);
    let launcher = TestLauncher::new(&broker, "desk-app", &entries).await;
    let launch = launcher.register(&Id::random()).await;
    launcher
        .enrol(&json!([service(OTHER_PROJECT, "monitor", "GET")]))
        .await;
    broker.clock.advance(LEASE / 3);
    let answer = super::launches::renew(&broker, &launch).await;
    refused(&answer, StatusCode::FORBIDDEN, "not_enrolled");
}
