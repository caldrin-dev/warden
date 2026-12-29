use std::time::Duration;

use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};
use ssh_key::Algorithm;
use tokio::time::Instant;
use warden_broker_proto::DelegateName;

use super::{DelegateUse, Failure, Step, Use};
use crate::delegate::{self, intent::Action, requests::Entry};
use crate::github_app::GithubApi;
use crate::requests::Clock as _;
use crate::test_keys::random_key;
use crate::testkit::github_app::token_answer;
use crate::testkit::upstream::Scripted;
use crate::testkit::{HttpsUpstream, TestBroker, github_app_key};
use crate::upstream::github;

const PROJECT: &str = "33333333-3333-4333-8333-333333333333";
const SESSION: &str = "11111111-1111-4111-8111-111111111111";
const GENERATION: &str = "22222222-2222-4222-8222-222222222222";
const ISSUES: &str = "/repos/example/service/issues";
const NO_BODY: &[u8] = br#"{"query":[],"body_b64":""}"#;
const COMMIT: &str = "tree 4b825dc642cb6eb9a060e54bf8d69288fbee4904\n\
    author Builder <builder@example.com> 1800000000 +0000\n\
    committer Builder <builder@example.com> 1800000000 +0000\n\nChange\n";

fn sha256(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

fn controller() -> DelegateName {
    "controller".to_owned().try_into().unwrap()
}

fn commits() -> Value {
    json!({"project":PROJECT,"repository":"example/service","permission":{"kind":"commit"}})
}

/// Reading the issues of the repository: the action, and the scope that permits it.
fn issues() -> (Value, Value) {
    let action = json!({"kind":"github_rest","method":"GET","path":ISSUES,"right":"issues:read"});
    let scope = json!({"project":PROJECT,"repository":"example/service","repository_id":1001,
        "session":SESSION,"generation":GENERATION,"permission":action});
    (action, scope)
}

/// Allow `scope` to the controller, and nothing else.
async fn configure(broker: &TestBroker, scope: &Value) {
    let (state, now) = (broker.state(), broker.clock.now());
    let policy = json!([scope]).to_string();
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

/// `action` of the controller, approved for `destination` and in use. `scope` permits it. It
/// was asked for with the digest of `asked`.
async fn consumed(
    broker: &TestBroker,
    (action, scope): (Value, Value),
    destination: String,
    asked: &[u8],
) -> Entry {
    let (state, now, name) = (broker.state(), broker.clock.now(), controller());
    let verifier = sha256(b"controller");
    delegate::add_audited(&state.pool, &state.audit, &name, &verifier, now)
        .await
        .unwrap();
    configure(broker, &scope).await;
    let intent = json!({"version":1,"provider":"codex","project":PROJECT,
        "session":SESSION,"generation":GENERATION,
        "nonce":"44444444-4444-4444-8444-444444444444",
        "repository":"example/service","issued":now,"expires":now + 300,
        "action":action,"digest":sha256(asked)});
    let entry = Entry {
        fingerprint: sha256(intent.to_string().as_bytes()),
        intent: serde_json::from_value(intent).unwrap(),
        state: "approved".into(),
        revision: 1,
        destination,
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

/// A commit of the controller that is approved and in use. It was asked for with the digest
/// of `asked`.
async fn in_use(broker: &TestBroker, asked: &[u8]) -> Entry {
    let backend = &broker.state().backend;
    let key = backend.commit_signing_key_of_its_own().await.unwrap();
    let destination = key.policy().unwrap().destination_digest();
    let commit = (json!({"kind":"commit"}), commits());
    consumed(broker, commit, destination, asked).await
}

/// The approved reading of the issues, in use, at a GitHub that answers it.
async fn reading_issues() -> (TestBroker, HttpsUpstream, Entry) {
    let upstream = HttpsUpstream::start().await;
    let api = GithubApi::pinned(
        upstream.origin().parse().unwrap(),
        upstream.origin().parse().unwrap(),
        upstream.ca_pem().as_bytes().to_vec(),
    );
    let broker = TestBroker::with_github_api(api).await;
    let app = github_app_key().0;
    let destination = app.policy().destination_digest();
    broker.backend.set_github_app(Some(app));
    upstream.script_github_token(token_answer(
        "fixture-token",
        broker.clock.now() + 3600,
        &[(1001, "example/service")],
        &[("issues", "read")],
        "selected",
    ));
    upstream.script_route(ISSUES, Scripted::with_body(200, "[]"));
    let entry = consumed(&broker, issues(), destination, NO_BODY).await;
    (broker, upstream, entry)
}

fn of<'a>(broker: &'a TestBroker, delegate: &'a DelegateName, entry: &'a Entry) -> Use<'a> {
    Use::Delegate(DelegateUse {
        state: broker.state(),
        delegate,
        entry,
    })
}

/// [`Use::before_checked_send`] of an adapter that sends to the approved destination.
async fn before_checked_send(grant: &Use<'_>, step: Step) -> Result<(), Failure> {
    let Use::Delegate(own) = grant else {
        unreachable!()
    };
    let compared = grant.same_destination(&own.entry.destination)?;
    grant.before_checked_send(step, &compared).await
}

#[tokio::test]
async fn only_the_approved_destination_is_the_same() {
    let (broker, name) = (TestBroker::new().await, controller());
    let entry = in_use(&broker, COMMIT.as_bytes()).await;
    let grant = of(&broker, &name, &entry);
    assert!(grant.same_destination(&entry.destination).is_ok());
    let other = grant.same_destination(&sha256(b"another"));
    assert!(matches!(other, Err(Failure::Denied)));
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

/// Neither step may be sent once the approval has ended, although the ceiling and the
/// destination are still those that were approved.
async fn assert_ended(grant: &Use<'_>) {
    for step in [Step::Before, Step::Call] {
        let sent = grant.before_send(step).await;
        assert!(matches!(sent, Err(Failure::Expired)), "{sent:?}");
        let sent = before_checked_send(grant, step).await;
        assert!(matches!(sent, Err(Failure::Expired)), "{sent:?}");
    }
}

#[tokio::test]
async fn no_step_is_sent_past_the_deadline() {
    let (broker, name) = (TestBroker::new().await, controller());
    let mut entry = in_use(&broker, COMMIT.as_bytes()).await;
    entry.deadline = Instant::now();
    assert_ended(&of(&broker, &name, &entry)).await;
}

#[tokio::test]
async fn no_step_is_sent_once_its_request_is_revoked() {
    let (broker, name) = (TestBroker::new().await, controller());
    let entry = in_use(&broker, COMMIT.as_bytes()).await;
    let revoked = sqlx::query("UPDATE native_requests SET state='revoked' WHERE nonce=$1")
        .bind(&entry.intent.nonce)
        .execute(&broker.state().pool)
        .await
        .unwrap();
    assert_eq!(revoked.rows_affected(), 1);
    assert_ended(&of(&broker, &name, &entry)).await;
}

/// What a step is changes nothing for a delegate. What an adapter checked itself does.
#[tokio::test]
async fn a_delegate_is_checked_alike_before_every_step() {
    let (broker, name) = (TestBroker::new().await, controller());
    let entry = in_use(&broker, COMMIT.as_bytes()).await;
    let grant = of(&broker, &name, &entry);
    for step in [Step::Before, Step::Call] {
        grant.before_send(step).await.unwrap();
        before_checked_send(&grant, step).await.unwrap();
    }
    let other = random_key(Algorithm::Ed25519);
    broker.backend.set_commit_signing_key(Some(other));
    for step in [Step::Before, Step::Call] {
        let sent = grant.before_send(step).await;
        assert!(matches!(sent, Err(Failure::Denied)), "{sent:?}");
        before_checked_send(&grant, step).await.unwrap();
    }
    configure(&broker, &commits()).await;
    for step in [Step::Before, Step::Call] {
        let sent = grant.before_send(step).await;
        assert!(matches!(sent, Err(Failure::Denied)), "{sent:?}");
        let sent = before_checked_send(&grant, step).await;
        assert!(matches!(sent, Err(Failure::Expired)), "{sent:?}");
    }
}

/// So an audit entry made from it is true.
#[tokio::test]
async fn a_signature_comes_with_the_digest_of_the_bytes_it_signs() {
    let (broker, name) = (TestBroker::new().await, controller());
    let entry = in_use(&broker, COMMIT.as_bytes()).await;
    let grant = of(&broker, &name, &entry);
    let signed = crate::upstream::sign(&grant, COMMIT.into()).await.unwrap();
    assert_eq!(signed.payload_sha256, sha256(COMMIT.as_bytes()));
}

/// Whatever the caller compared before.
#[tokio::test]
async fn a_commit_that_was_not_approved_is_not_signed() {
    let (broker, name) = (TestBroker::new().await, controller());
    let entry = in_use(&broker, b"something else").await;
    let grant = of(&broker, &name, &entry);
    let reads = broker.backend.commit_signing_reads();
    let refused = crate::upstream::sign(&grant, COMMIT.into()).await;
    assert!(matches!(refused, Err(Failure::Denied)));
    assert_eq!(broker.backend.commit_signing_reads(), reads);
}

#[tokio::test]
async fn a_commit_is_not_signed_with_another_key_or_once_revoked() {
    let (broker, name) = (TestBroker::new().await, controller());
    let entry = in_use(&broker, COMMIT.as_bytes()).await;
    let grant = of(&broker, &name, &entry);
    delegate::revoke(&broker.state().pool, &name, broker.clock.now())
        .await
        .unwrap();
    let refused = crate::upstream::sign(&grant, COMMIT.into()).await;
    assert!(matches!(refused, Err(Failure::Expired)));
    let other = random_key(Algorithm::Ed25519);
    broker.backend.set_commit_signing_key(Some(other));
    let refused = crate::upstream::sign(&grant, COMMIT.into()).await;
    assert!(matches!(refused, Err(Failure::Denied)));
}

#[tokio::test]
async fn github_is_sent_only_the_approved_action_on_the_approved_repository() {
    let (broker, upstream, entry) = reading_issues().await;
    let name = controller();
    let grant = of(&broker, &name, &entry);
    let approved = &entry.intent;
    let other_repository = "example/other".to_owned().try_into().unwrap();
    let other_action = Action::GithubRest {
        method: "GET".to_owned(),
        path: "/repos/example/service/pulls".to_owned(),
        right: "issues:read".to_owned(),
    };
    for (repository, action) in [
        (&other_repository, &approved.action),
        (&approved.repository, &other_action),
    ] {
        let call = github::repository_call(repository, action, NO_BODY).unwrap();
        let sent = github::execute(&grant, call).await;
        assert!(matches!(sent, Err(Failure::Denied)), "{sent:?}");
        assert!(upstream.received().is_empty());
    }
    let call = github::repository_call(&approved.repository, &approved.action, NO_BODY).unwrap();
    github::execute(&grant, call).await.unwrap();
    assert_eq!(upstream.received().len(), 2);
}

#[tokio::test]
async fn a_changed_ceiling_gives_no_github_rights() {
    let (broker, _upstream, entry) = reading_issues().await;
    let name = controller();
    let grant = of(&broker, &name, &entry);
    assert_eq!(grant.github().await.unwrap().repository_id, 1001);
    // It permits the same, but the approval was given under the one before.
    configure(&broker, &issues().1).await;
    let need = grant.github().await.map(|need| need.repository_id);
    assert!(matches!(need, Err(Failure::Denied)), "{need:?}");
}

#[tokio::test]
async fn a_certificate_names_the_delegate_by_a_digest_and_the_request_by_its_nonce() {
    let (broker, name) = (TestBroker::new().await, controller());
    let entry = in_use(&broker, COMMIT.as_bytes()).await;
    let (agent, id) = of(&broker, &name, &entry).certificate_id().unwrap();
    let digest = agent.as_str().strip_prefix("ctl-").unwrap();
    assert_eq!(digest.len(), 24);
    assert_eq!(digest, &sha256(b"controller")[..24]);
    assert_eq!(id.as_str(), "44444444444444448444444444444444");
}
