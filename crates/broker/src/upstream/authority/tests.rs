use std::time::Duration;

use serde_json::json;
use sha2::{Digest as _, Sha256};
use tokio::time::Instant;
use warden_broker_proto::DelegateName;

use super::{DelegateUse, Failure, Step, Use};
use crate::delegate::{self, requests::Entry};
use crate::requests::Clock as _;
use crate::testkit::TestBroker;

const PROJECT: &str = "33333333-3333-4333-8333-333333333333";
const COMMIT: &str = "tree 4b825dc642cb6eb9a060e54bf8d69288fbee4904\n\
    author Builder <builder@example.com> 1800000000 +0000\n\
    committer Builder <builder@example.com> 1800000000 +0000\n\nChange\n";

fn sha256(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

fn controller() -> DelegateName {
    "controller".to_owned().try_into().unwrap()
}

/// Allow `kind` to the controller, for one repository.
async fn configure(broker: &TestBroker, kind: &str) {
    let policy = json!([{"project":PROJECT,"repository":"example/service",
        "permission":{"kind":kind}}]);
    let (state, now) = (broker.state(), broker.clock.now());
    let policy = policy.to_string();
    delegate::configure(
        &state.pool,
        &state.audit,
        &controller(),
        policy.as_bytes(),
        now,
    )
    .await
    .unwrap();
}

/// A commit of the controller that is approved and in use. It was asked for with the digest
/// of `asked`.
async fn in_use(broker: &TestBroker, asked: &[u8]) -> Entry {
    let (state, now, name) = (broker.state(), broker.clock.now(), controller());
    let verifier = sha256(b"controller");
    delegate::add_audited(&state.pool, &state.audit, &name, &verifier, now)
        .await
        .unwrap();
    configure(broker, "commit").await;
    let intent = json!({"version":1,"provider":"codex","project":PROJECT,
        "session":"11111111-1111-4111-8111-111111111111",
        "generation":"22222222-2222-4222-8222-222222222222",
        "nonce":"44444444-4444-4444-8444-444444444444",
        "repository":"example/service","issued":now,"expires":now + 300,
        "action":{"kind":"commit"},"digest":sha256(asked)});
    let key = state.backend.commit_signing_key_of_its_own().await.unwrap();
    let entry = Entry {
        fingerprint: sha256(intent.to_string().as_bytes()),
        intent: serde_json::from_value(intent).unwrap(),
        state: "approved".into(),
        revision: 1,
        destination: key.policy().unwrap().destination_digest(),
        deadline: Instant::now() + Duration::from_secs(300),
    };
    sqlx::query(
        "INSERT INTO native_requests(delegate,nonce,generation,revision,envelope,fingerprint,
             destination,expires,state,changed,created)
         VALUES($1,$2,$3,$4,'{}',$5,$6,$7,'consumed',$8,$8)",
    )
    .bind(name.as_str())
    .bind(&entry.intent.nonce)
    .bind(&entry.intent.generation)
    .bind(entry.revision)
    .bind(&entry.fingerprint)
    .bind(&entry.destination)
    .bind(entry.intent.expires)
    .bind(now)
    .execute(&state.pool)
    .await
    .unwrap();
    entry
}

fn of<'a>(broker: &'a TestBroker, delegate: &'a DelegateName, entry: &'a Entry) -> Use<'a> {
    Use::Delegate(DelegateUse {
        state: broker.state(),
        delegate,
        entry,
    })
}

#[tokio::test]
async fn a_use_stops_at_its_deadline_and_with_its_authority() {
    let (broker, name) = (TestBroker::new().await, controller());
    let mut entry = in_use(&broker, COMMIT.as_bytes()).await;
    let now = broker.clock.now();
    of(&broker, &name, &entry).live().await.unwrap();

    broker.clock.set(entry.intent.expires - 1);
    of(&broker, &name, &entry).live().await.unwrap();
    broker.clock.set(entry.intent.expires);
    let late = of(&broker, &name, &entry).live().await;
    assert!(matches!(late, Err(Failure::Expired)), "{late:?}");

    // The deadline holds even if the clock is set back.
    broker.clock.set(now);
    of(&broker, &name, &entry).live().await.unwrap();
    let deadline = std::mem::replace(&mut entry.deadline, Instant::now());
    let late = of(&broker, &name, &entry).live().await;
    assert!(matches!(late, Err(Failure::Expired)), "{late:?}");

    entry.deadline = deadline;
    of(&broker, &name, &entry).live().await.unwrap();
    delegate::revoke(&broker.state().pool, &name, now)
        .await
        .unwrap();
    let revoked = of(&broker, &name, &entry).live().await;
    assert!(matches!(revoked, Err(Failure::Expired)), "{revoked:?}");
}

/// What a step is changes nothing for a delegate. What an adapter checked itself does.
#[tokio::test]
async fn a_delegate_is_checked_alike_before_every_step() {
    let (broker, name) = (TestBroker::new().await, controller());
    let entry = in_use(&broker, COMMIT.as_bytes()).await;
    for step in [Step::Before, Step::Call] {
        let grant = of(&broker, &name, &entry);
        grant.before_send(step).await.unwrap();
        grant.before_checked_send(step).await.unwrap();
    }
    broker.backend.set_commit_signing_key(None);
    for step in [Step::Before, Step::Call] {
        let grant = of(&broker, &name, &entry);
        assert!(grant.before_send(step).await.is_err());
        grant.before_checked_send(step).await.unwrap();
    }
    configure(&broker, "commit").await;
    for step in [Step::Before, Step::Call] {
        let grant = of(&broker, &name, &entry);
        assert!(grant.before_send(step).await.is_err());
        assert!(grant.before_checked_send(step).await.is_err());
    }
}

/// So an audit entry made from it is true, whatever the caller compared before.
#[tokio::test]
async fn a_signature_comes_with_the_digest_of_the_bytes_it_signs() {
    let (broker, name) = (TestBroker::new().await, controller());
    let entry = in_use(&broker, b"something else").await;
    let grant = of(&broker, &name, &entry);
    let signed = crate::upstream::sign(&grant, COMMIT.into()).await.unwrap();
    assert_eq!(signed.payload_sha256, sha256(COMMIT.as_bytes()));
    assert_ne!(signed.payload_sha256, entry.intent.digest);
}
