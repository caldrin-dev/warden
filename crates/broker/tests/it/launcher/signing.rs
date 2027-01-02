//! One signature on one commit: what is signed, by which key, and what keeps a signature from being
//! given out.

use std::convert::Infallible;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use axum::body::{Body, Bytes};
use futures_util::{StreamExt as _, stream};
use getrandom::{SysRng, rand_core::UnwrapErr};
use serde_json::{Value, json};
use sha1::{Digest as _, Sha1};
use ssh_key::{Algorithm, HashAlg, PrivateKey, PublicKey, SshSig};
use tokio::sync::oneshot::Sender;
use warden_broker::testkit::hold_write_lock;
use warden_broker::testkit::wait::within_hang;
use warden_broker::testkit::{
    TestBroker, TestLaunch, TestLauncher, TestResponse, break_audit_log, repair_audit_log,
};
use warden_broker_proto::Id;
use warden_broker_proto::launch::call::{CreateCall, MAX_COMMIT_BYTES, Shown};
use warden_broker_proto::launch::{LIVE_SECS, LaunchRegistered};
use warden_broker_proto::operation::Digest;

use super::endings::APP;
use super::github::held::owner_revokes;
use super::github::{REPOSITORY, approved_as, hand_over, handing_over, may, told, wait_for_owner};
use super::launches::{PROJECT, REGISTER, refused};
use super::{StatusCode, overtaken, until_waiting};

const HEADERS: &str = "tree 4b825dc642cb6eb9a060e54bf8d69288fbee4904\n\
                       parent 1111111111111111111111111111111111111111\n\
                       author Builder <builder@example.com> 1800000000 +0000\n\
                       committer Builder <builder@example.com> 1800000000 +0000\n";

const TAG: &str = "object 1111111111111111111111111111111111111111\ntype commit\ntag v1.0.0\n\
                   tagger Builder <builder@example.com> 1800000000 +0000\n\nRelease\n";

const MANIFEST: &str = "{\"repository\":\"example/service\",\"tag\":\"v1.0.0\"}\n";

fn commit(message: &str) -> Vec<u8> {
    format!("{HEADERS}\n{message}\n").into_bytes()
}

fn may_sign() -> Value {
    json!({"project": PROJECT, "repository": REPOSITORY, "permission": {"kind": "commit"}})
}

/// A launcher that may have commits signed, and may open issues.
async fn signer_as<'a>(name: &str, broker: &'a TestBroker) -> (TestLauncher<'a>, TestLaunch) {
    let mut entries = may(&["issues:write"]);
    entries.as_array_mut().unwrap().push(may_sign());
    let launcher = TestLauncher::stored(broker, name, &entries).await;
    let launch = launcher.register(&Id::random()).await;
    (launcher, launch)
}

/// The launcher of these tests, and of the matrix of what ends a call.
pub(super) async fn signer(broker: &TestBroker) -> (TestLauncher<'_>, TestLaunch) {
    signer_as(APP, broker).await
}

/// What asks for a signature on `bytes`, of which the owner is shown `object`.
fn asking_as(launch: &TestLaunch, object: &Shown, bytes: &[u8]) -> Value {
    json!({
        "generation": launch.generation, "nonce": Id::random(), "repository": REPOSITORY,
        "call": {"kind": "commit", "object": object}, "digest": Digest::of(bytes),
    })
}

fn signing(launch: &TestLaunch, bytes: &[u8]) -> CreateCall {
    serde_json::from_value(asking_as(launch, &Shown::of(bytes), bytes)).unwrap()
}

/// A commit of [`signer`], for the matrix of what ends a call.
pub(super) fn a_commit(launch: &TestLaunch) -> (CreateCall, Vec<u8>) {
    let bytes = commit("Fix the build");
    (signing(launch, &bytes), bytes)
}

fn random_key() -> PrivateKey {
    PrivateKey::random(&mut UnwrapErr(SysRng), Algorithm::Ed25519).unwrap()
}

/// The object ID of the commit that git writes from `bytes` with `signature` in its header.
fn signed_id(bytes: &[u8], signature: &str) -> String {
    let commit = std::str::from_utf8(bytes).unwrap();
    let (headers, message) = commit.split_once("\n\n").unwrap();
    let signature = signature.trim_end().replace('\n', "\n ");
    let object = format!("{headers}\ngpgsig {signature}\n\n{message}");
    let object = format!("commit {}\0{object}", object.len());
    hex::encode(Sha1::digest(object.as_bytes()))
}

/// That `answer` has a signature on `bytes` by `signer`, and nothing beside what git needs of it.
#[track_caller]
fn assert_signed(answer: &TestResponse, bytes: &[u8], signer: &PublicKey) {
    assert_eq!(answer.status, StatusCode::OK, "{}", answer.body);
    let said = answer.json();
    let fields: Vec<_> = said.as_object().unwrap().keys().collect();
    assert_eq!(fields, ["commit", "public_key", "signature"]);
    let public = PublicKey::from_openssh(said["public_key"].as_str().unwrap()).unwrap();
    assert_eq!(public.key_data(), signer.key_data());
    let armored = said["signature"].as_str().unwrap();
    let signature = SshSig::from_pem(armored).unwrap();
    public.verify("git", bytes, &signature).unwrap();
    assert!(public.verify("file", bytes, &signature).is_err());
    assert_eq!(said["commit"], signed_id(bytes, armored));
}

/// That `answer` says that nobody knows, and has no signature.
#[track_caller]
fn assert_unknown(answer: &TestResponse) {
    refused(answer, StatusCode::BAD_GATEWAY, "uncertain");
    assert!(!answer.body.contains("SIGNATURE"), "it has a signature");
}

/// That `operation` can still be used.
async fn is_kept(broker: &TestBroker, launch: &TestLaunch, operation: &Id) {
    let said = told(broker, launch, operation).await;
    assert_eq!(said["status"], "approved", "{said}");
}

/// Once the only call is spent.
async fn spent(broker: &TestBroker) {
    let phase = "SELECT phase FROM proxy_operations";
    within_hang("the use of the approval", async {
        while sqlx::query_scalar::<_, String>(phase)
            .fetch_one(&broker.state().pool)
            .await
            .unwrap()
            != "consumed"
        {
            tokio::task::yield_now().await;
        }
    })
    .await;
}

/// What a use of `operation` with `bytes` gives if `meanwhile` happens once it is spent, before the
/// key is read that would sign.
async fn while_signing(
    broker: &TestBroker,
    launch: &TestLaunch,
    used: (&Id, &[u8]),
    meanwhile: impl AsyncFnOnce(),
) -> TestResponse {
    let then = async |release| {
        meanwhile().await;
        drop(release);
    };
    once_spent(broker, launch, used, then).await
}

/// What it gives if `ending` is stored right after the entry of the signature, before the use is on
/// record as completed. The database gives the write lock in the order in which it is asked for, and
/// `ending` asks while the entry waits for it.
async fn once_on_record(
    broker: &TestBroker,
    launch: &TestLaunch,
    used: (&Id, &[u8]),
    ending: impl Future<Output = ()>,
) -> TestResponse {
    let then = async |release| {
        let mut lock = hold_write_lock(broker.operator()).await;
        drop(release);
        until_waiting(&mut lock, 1).await;
        let goes_on = async {
            until_waiting(&mut lock, 2).await;
            lock.commit().await.unwrap();
        };
        tokio::join!(ending, goes_on);
    };
    once_spent(broker, launch, used, then).await
}

/// What a use of `operation` with `bytes` gives if `then` happens once it is spent. The key is read
/// that would sign once `then` drops what it gets.
async fn once_spent(
    broker: &TestBroker,
    launch: &TestLaunch,
    (operation, bytes): (&Id, &[u8]),
    then: impl AsyncFnOnce(Sender<()>),
) -> TestResponse {
    let (held, holds) = tokio::sync::oneshot::channel();
    let using = hand_over(broker, launch, operation.as_str(), bytes.to_vec());
    let using = overtaken(broker, using, async |_| {
        // The destination was compared by now, so the next read is that of the signer.
        let release = broker.backend.hold_next_commit_signing_read();
        assert!(held.send(release).is_ok());
    });
    let change = async {
        let release = holds.await.unwrap();
        spent(broker).await;
        then(release).await;
    };
    tokio::join!(using, change).0
}

/// What two uses give that both found their approval unused and the key as it was approved, before
/// either was spent.
async fn at_once(broker: &TestBroker, uses: [(&TestLaunch, &Id, Vec<u8>); 2]) -> [TestResponse; 2] {
    let before = broker.backend.commit_signing_reads();
    let read = async |times: usize| {
        within_hang("reads of the signing key", async {
            while broker.backend.commit_signing_reads() < before + times {
                tokio::task::yield_now().await;
            }
        })
        .await;
    };
    let [first, second] =
        uses.map(|(launch, operation, bytes)| hand_over(broker, launch, operation.as_str(), bytes));
    let held = broker.backend.hold_next_commit_signing_read();
    let later = async {
        read(1).await;
        let held_too = broker.backend.hold_next_commit_signing_read();
        let release = async {
            read(2).await;
            drop((held, held_too));
        };
        tokio::join!(second, release).0
    };
    tokio::join!(first, later).into()
}

#[tokio::test]
async fn only_a_commit_object_is_signed() {
    let _few = warden_broker::testkit::few_sessions();
    let broker = TestBroker::new().await;
    broker
        .backend
        .set_commit_tagger("Builder", "builder@example.com");
    let (launcher, launch) = signer(&broker).await;
    let registration = launcher.registration(&Id::random());
    let registered = launcher.post(REGISTER, &registration).await;
    let registered: LaunchRegistered = serde_json::from_value(registered.json()).unwrap();
    let key = PublicKey::from_openssh(&registered.commit.unwrap().public_key).unwrap();

    // Nobody is asked about what is seen to be no commit.
    let before = broker.capture.rung().len();
    for other in [TAG, MANIFEST, "", HEADERS] {
        let asked = asking_as(&launch, &Shown::of(other.as_bytes()), other.as_bytes());
        let answer = launch.post(&broker, "/v1/launch/create", &asked).await;
        refused(&answer, StatusCode::BAD_REQUEST, "invalid");
    }
    assert_eq!(broker.capture.rung().len(), before);
    // An app can hide what it is, and the owner may approve it: it is still not signed.
    for other in [TAG, MANIFEST] {
        let hidden = asking_as(&launch, &Shown::unshown(other.as_bytes()), other.as_bytes());
        let hidden = serde_json::from_value(hidden).unwrap();
        let operation = approved_as(&broker, &launch, &hidden).await;
        let answer = hand_over(&broker, &launch, operation.as_str(), other.into()).await;
        refused(&answer, StatusCode::BAD_REQUEST, "invalid");
        is_kept(&broker, &launch, &operation).await;
    }

    let (asked, bytes) = a_commit(&launch);
    let operation = approved_as(&broker, &launch, &asked).await;
    let trailing = [&bytes[..], b"\n"].concat();
    for other in [trailing, commit("Fix the bill"), TAG.into(), Vec::new()] {
        let answer = hand_over(&broker, &launch, operation.as_str(), other).await;
        refused(&answer, StatusCode::BAD_REQUEST, "invalid");
    }
    is_kept(&broker, &launch, &operation).await;
    let answer = hand_over(&broker, &launch, operation.as_str(), bytes.clone()).await;
    assert_signed(&answer, &bytes, &key);

    let again = hand_over(&broker, &launch, operation.as_str(), bytes).await;
    refused(&again, StatusCode::CONFLICT, "conflict");
    let said = told(&broker, &launch, &operation).await;
    assert_eq!(said["status"], "completed", "{said}");
}

/// Git would show another text than the owner was shown.
#[tokio::test]
async fn a_commit_in_another_encoding_is_not_signed() {
    let broker = TestBroker::new().await;
    let (_launcher, launch) = signer(&broker).await;
    let encoded = |name: &str| {
        let message = "Fix ~{<:Ky2;~} it";
        format!("{HEADERS}encoding {name}\n\n{message}\n").into_bytes()
    };
    let before = broker.capture.rung().len();
    for name in ["HZ-GB-2312", "IBM037"] {
        let bytes = encoded(name);
        let asked = asking_as(&launch, &Shown::of(&bytes), &bytes);
        let answer = launch.post(&broker, "/v1/launch/create", &asked).await;
        refused(&answer, StatusCode::BAD_REQUEST, "invalid");
        assert!(answer.body.contains("UTF-8"), "{}", answer.body);
    }
    assert_eq!(broker.capture.rung().len(), before);
    // Only its bytes say it of one that has its size and its hash alone.
    for name in ["HZ-GB-2312", "IBM037"] {
        let bytes = encoded(name);
        let hidden = asking_as(&launch, &Shown::unshown(&bytes), &bytes);
        let hidden = serde_json::from_value(hidden).unwrap();
        let operation = approved_as(&broker, &launch, &hidden).await;
        let answer = hand_over(&broker, &launch, operation.as_str(), bytes).await;
        refused(&answer, StatusCode::BAD_REQUEST, "invalid");
        is_kept(&broker, &launch, &operation).await;
    }
    let entries = broker.audit_events("launch_commit_signed").await;
    assert!(entries.is_empty(), "{entries:?}");

    let bytes = encoded("UTF-8");
    let operation = approved_as(&broker, &launch, &signing(&launch, &bytes)).await;
    let answer = hand_over(&broker, &launch, operation.as_str(), bytes.clone()).await;
    assert_signed(&answer, &bytes, &broker.backend.commit_signing_public_key());
}

/// The page compares the committer with the one that warden's own item names, if it names any.
#[tokio::test]
async fn the_owner_is_told_that_the_committer_is_not_the_signer() {
    let broker = TestBroker::new().await;
    let (_launcher, launch) = signer(&broker).await;
    let other =
        "The committer is not Release Bot &lt;bot@example.com&gt;, for whom Warden’s key signs.";
    for (tagger, is_said) in [
        (None, false),
        (Some(("Builder", "builder@example.com")), false),
        (Some(("Release Bot", "bot@example.com")), true),
    ] {
        if let Some((name, email)) = tagger {
            broker.backend.set_commit_tagger(name, email);
        }
        let (asked, _) = a_commit(&launch);
        let (_, link) = wait_for_owner(&broker, &launch, &asked).await;
        let page = broker.get(&format!("/approve/{link}")).await.body;
        assert!(page.contains("Fix the build"), "{page}");
        assert_eq!(page.contains(other), is_said, "{tagger:?}: {page}");
        assert_eq!(page.contains("for whom Warden’s key"), is_said, "{page}");
    }
}

/// The key and whom it signs for are of one reading of its item, so that a change cannot pair the
/// one with the other's.
#[tokio::test]
async fn asking_reads_the_signing_key_once() {
    let broker = TestBroker::new().await;
    let (_launcher, launch) = signer(&broker).await;
    broker
        .backend
        .set_commit_tagger("Release Bot", "bot@example.com");
    let before = broker.backend.commit_signing_reads();
    let (asked, _) = a_commit(&launch);
    wait_for_owner(&broker, &launch, &asked).await;
    assert_eq!(broker.backend.commit_signing_reads() - before, 1);
}

/// The page and what refreshes it say the same of one that is approved.
#[tokio::test]
async fn access_does_not_say_that_a_signature_is_sent() {
    let broker = TestBroker::new().await;
    let (_launcher, launch) = signer(&broker).await;
    let (asked, _) = a_commit(&launch);
    approved_as(&broker, &launch, &asked).await;
    for path in ["/grants", "/grants/live"] {
        let said = broker.get(path).await.body;
        assert!(said.contains("Approved, not signed yet"), "{path}: {said}");
        assert!(!said.contains("not sent yet"), "{path}: {said}");
    }
}

/// Neither the owner nor the app is told that something was to be sent.
#[tokio::test]
async fn an_approval_that_lapsed_was_not_signed_in_time() {
    let broker = TestBroker::new().await;
    let (_launcher, launch) = signer(&broker).await;
    let (asked, bytes) = a_commit(&launch);
    let operation = approved_as(&broker, &launch, &asked).await;
    broker.clock.advance(LIVE_SECS);

    let said = told(&broker, &launch, &operation).await;
    assert_eq!(said["status"], "expired", "{said}");
    let reason = "it was approved, and not signed in time";
    assert_eq!(said["ended"]["reason"], reason, "{said}");
    let answer = hand_over(&broker, &launch, operation.as_str(), bytes).await;
    assert!(!answer.body.contains("SIGNATURE"), "it has a signature");
    let history = broker.get("/history").await.body;
    assert!(history.contains("<span>Never signed</span>"), "{history}");
    for never in ["Never sent", "not sent", "Not sent"] {
        assert!(!history.contains(never), "{never}: {history}");
    }
}

/// The entry says which bytes and which key, and nobody keeps who made the commit or what it says.
#[tokio::test]
async fn a_signature_is_on_record_without_the_commit() {
    let broker = TestBroker::new().await;
    let (launcher, launch) = signer(&broker).await;
    let (asked, bytes) = a_commit(&launch);
    let (operation, link) = wait_for_owner(&broker, &launch, &asked).await;
    let key = broker.backend.commit_signing_public_key();
    let fingerprint = key.fingerprint(HashAlg::Sha256).to_string();
    let page = broker.get(&format!("/approve/{link}")).await.body;
    for shown in [
        "Fix the build",
        "Builder &lt;builder@example.com&gt;",
        &fingerprint,
    ] {
        assert!(page.contains(shown), "{shown}: {page}");
    }
    super::github::approve(&broker, &link).await;
    let answer = hand_over(&broker, &launch, operation.as_str(), bytes.clone()).await;
    assert_signed(&answer, &bytes, &key);

    let entries = broker.audit_events("launch_commit_signed").await;
    let expected = json!({"type": "launch_commit_signed", "app_id": launcher.id().await,
                          "operation": operation, "payload_sha256": Digest::of(&bytes),
                          "key_fingerprint": fingerprint});
    assert_eq!(entries, [expected]);
    // Nobody answered over HTTP, and nothing ran.
    let entries = broker.audit_events("proxy_operation").await;
    let done = entries.iter().find(|entry| entry["outcome"] == "completed");
    let done = done.unwrap();
    assert_eq!(
        (done.get("http_status"), done.get("exit_status")),
        (None, None)
    );
    let history = broker.get("/history").await.body;
    assert!(history.contains("Warden signed the commit"), "{history}");
    let audit = serde_json::to_string(&broker.audit_entries().await).unwrap();
    for text in [&history, &audit] {
        for private in ["builder@example.com", "Fix the build", "SSH SIGNATURE"] {
            assert!(!text.contains(private), "{private}: {text}");
        }
    }

    // The ledger needs an HTTP status of whatever was answered. Nobody is told of this one.
    let changed = sqlx::query("UPDATE proxy_operations SET http_status = 500")
        .execute(broker.operator())
        .await
        .unwrap();
    assert_eq!(changed.rows_affected(), 1);
    assert_eq!(broker.get("/history").await.body, history);
}

#[tokio::test]
async fn a_signature_without_its_entry_is_not_given() {
    let broker = TestBroker::new().await;
    let (_launcher, launch) = signer(&broker).await;
    let (asked, bytes) = a_commit(&launch);
    let operation = approved_as(&broker, &launch, &asked).await;
    let pool = &broker.state().pool;
    let breaks = async || break_audit_log(pool).await;
    let answer = while_signing(&broker, &launch, (&operation, &bytes), breaks).await;
    refused(&answer, StatusCode::BAD_GATEWAY, "uncertain");
    assert!(!answer.body.contains("SIGNATURE"), "it has a signature");
    let said = told(&broker, &launch, &operation).await;
    assert_eq!(said["status"], "uncertain", "{said}");

    repair_audit_log(pool).await;
    let again = hand_over(&broker, &launch, operation.as_str(), bytes).await;
    refused(&again, StatusCode::CONFLICT, "conflict");
    let entries = broker.audit_events("launch_commit_signed").await;
    assert!(entries.is_empty(), "{entries:?}");
}

#[tokio::test]
async fn a_changed_signing_key_after_the_approval_signs_nothing() {
    let broker = TestBroker::new().await;
    let (launcher, launch) = signer(&broker).await;
    let (asked, bytes) = a_commit(&launch);
    let operation = approved_as(&broker, &launch, &asked).await;
    let using = || hand_over(&broker, &launch, operation.as_str(), bytes.clone());
    let own = broker.backend.commit_signing_private_key();

    for other in [Some(random_key()), None] {
        broker.backend.set_commit_signing_key(other);
        refused(&using().await, StatusCode::CONFLICT, "changed");
    }
    broker.backend.set_commit_signing_key(Some(own.clone()));
    launcher.enrol(&may(&["issues:write"])).await;
    refused(&using().await, StatusCode::FORBIDDEN, "not_enrolled");
    // Given again, it is another permission.
    let mut entries = may(&["issues:write"]);
    entries.as_array_mut().unwrap().push(may_sign());
    launcher.enrol(&entries).await;
    refused(&using().await, StatusCode::FORBIDDEN, "not_enrolled");
    is_kept(&broker, &launch, &operation).await;

    // Also between the use of the approval and the signature.
    let (asked, bytes) = a_commit(&launch);
    let operation = approved_as(&broker, &launch, &asked).await;
    let using = hand_over(&broker, &launch, operation.as_str(), bytes);
    let answer = overtaken(&broker, using, async |_| {
        broker.backend.set_commit_signing_key(Some(random_key()));
    })
    .await;
    refused(&answer, StatusCode::BAD_GATEWAY, "not_sent");
    let history = broker.get("/history").await.body;
    assert!(history.contains("The commit was not signed"), "{history}");
    let entries = broker.audit_events("launch_commit_signed").await;
    assert!(entries.is_empty(), "{entries:?}");
}

/// The limit is that of the app, whichever launch has the commit signed. Other apps have their own.
#[tokio::test]
async fn a_day_has_its_signatures() {
    let _few = warden_broker::testkit::few_sessions();
    let broker = TestBroker::with_commit_signing_per_day(1).await;
    let (launcher, launch) = signer(&broker).await;
    let (_, of_other) = signer_as("other-app", &broker).await;
    let (asked, bytes) = a_commit(&launch);
    let first = approved_as(&broker, &launch, &asked).await;
    let answer = hand_over(&broker, &launch, first.as_str(), bytes).await;
    assert_eq!(answer.status, StatusCode::OK, "{}", answer.body);

    let sibling = launcher.register(&Id::random()).await;
    let (asked, bytes) = a_commit(&sibling);
    let second = approved_as(&broker, &sibling, &asked).await;
    let answer = hand_over(&broker, &sibling, second.as_str(), bytes).await;
    refused(&answer, StatusCode::TOO_MANY_REQUESTS, "busy");
    is_kept(&broker, &sibling, &second).await;

    let (asked, bytes) = a_commit(&of_other);
    let third = approved_as(&broker, &of_other, &asked).await;
    let answer = hand_over(&broker, &of_other, third.as_str(), bytes).await;
    assert_eq!(answer.status, StatusCode::OK, "{}", answer.body);
    let entries = broker.audit_events("launch_commit_signed").await;
    assert_eq!(entries.len(), 2);
}

/// Its state while it is sent is this one: nothing leaves warden, but its approval is spent.
#[tokio::test]
async fn a_commit_whose_approval_ends_before_it_is_signed_has_no_signature() {
    let broker = TestBroker::new().await;
    let (_launcher, launch) = signer(&broker).await;
    let (asked, bytes) = a_commit(&launch);
    let operation = approved_as(&broker, &launch, &asked).await;
    let revokes = async || {
        let said = owner_revokes(&broker, &launch, &operation).await;
        let truth = "Revoked. If the launcher already has the signature, it stays valid.";
        assert_eq!(said, truth);
    };
    let answer = while_signing(&broker, &launch, (&operation, &bytes), revokes).await;
    assert_unknown(&answer);
    let said = told(&broker, &launch, &operation).await;
    assert_eq!(said["status"], "uncertain", "{said}");
    let history = broker.get("/history").await.body;
    assert!(history.contains("Signature outcome unknown"), "{history}");
}

/// Nor has one whose launch or whose app is gone by then.
#[tokio::test]
async fn a_commit_whose_launch_or_app_goes_before_it_is_signed_has_no_signature() {
    let _few = warden_broker::testkit::few_sessions();
    let broker = TestBroker::new().await;
    let (launcher, launch) = signer(&broker).await;
    let launcher = launcher.kept();
    let mut scenes = broker.into_scenes().await;
    for app_goes in [false, true] {
        let broker = scenes.next().await;
        let launcher = launcher.on(&broker);
        let (asked, bytes) = a_commit(&launch);
        let operation = approved_as(&broker, &launch, &asked).await;
        let app = launcher.id().await;
        let goes = async || {
            let ended = if app_goes {
                let path = format!("/apps/{app}/remove");
                broker.post_json(&path, &json!({})).await
            } else {
                let end = json!({"generation": launch.generation});
                launch.post(&broker, "/v1/launch/close", &end).await
            };
            assert!(ended.status.is_success(), "{}", ended.body);
        };
        let answer = while_signing(&broker, &launch, (&operation, &bytes), goes).await;
        assert_unknown(&answer);
        let entries = broker.audit_events("launch_commit_signed").await;
        assert!(entries.is_empty(), "{app_goes}: {entries:?}");
        let history = broker.get("/history").await.body;
        assert!(history.contains("Signature outcome unknown"), "{history}");
    }
}

/// The entry is there, as warden signed, and the signature is not given out.
#[tokio::test]
async fn a_commit_whose_approval_ends_once_it_is_on_record_has_no_signature() {
    let broker = TestBroker::new().await;
    let (_launcher, launch) = signer(&broker).await;
    let (asked, bytes) = a_commit(&launch);
    let operation = approved_as(&broker, &launch, &asked).await;
    let revokes = async {
        owner_revokes(&broker, &launch, &operation).await;
    };
    let answer = once_on_record(&broker, &launch, (&operation, &bytes), revokes).await;
    assert_unknown(&answer);
    let entries = broker.audit_events("launch_commit_signed").await;
    assert_eq!(entries.len(), 1, "{entries:?}");
    let entries = broker.audit_events("proxy_operation").await;
    let done = entries.iter().any(|entry| entry["outcome"] == "completed");
    assert!(!done, "{entries:?}");
    let said = told(&broker, &launch, &operation).await;
    assert_eq!(said["status"], "uncertain", "{said}");
    let history = broker.get("/history").await.body;
    assert!(history.contains("Signature outcome unknown"), "{history}");
}

#[tokio::test]
async fn two_uses_of_one_approval_at_once_give_one_signature() {
    let broker = TestBroker::new().await;
    let (_launcher, launch) = signer(&broker).await;
    let (asked, bytes) = a_commit(&launch);
    let operation = approved_as(&broker, &launch, &asked).await;
    let uses = [(); 2].map(|()| (&launch, &operation, bytes.clone()));
    let mut answers = at_once(&broker, uses).await;
    answers.sort_by_key(|answer| answer.status);
    let [signed, other] = answers;
    assert_signed(&signed, &bytes, &broker.backend.commit_signing_public_key());
    refused(&other, StatusCode::CONFLICT, "conflict");
    let entries = broker.audit_events("launch_commit_signed").await;
    assert_eq!(entries.len(), 1, "{entries:?}");
}

/// Neither use found the limit reached before the other was spent.
#[tokio::test]
async fn two_uses_at_once_share_the_last_signature_of_the_day() {
    let broker = TestBroker::with_commit_signing_per_day(1).await;
    let (launcher, launch) = signer(&broker).await;
    let sibling = launcher.register(&Id::random()).await;
    let mut calls = Vec::new();
    for launch in [&launch, &sibling] {
        let (asked, bytes) = a_commit(launch);
        calls.push((launch, approved_as(&broker, launch, &asked).await, bytes));
    }
    let [one, other] = &calls[..] else {
        panic!("two calls");
    };
    let uses = [one, other].map(|(launch, operation, bytes)| (*launch, operation, bytes.clone()));
    let answers = at_once(&broker, uses).await;
    let late = usize::from(answers[0].status == StatusCode::OK);
    let signer = broker.backend.commit_signing_public_key();
    assert_signed(&answers[1 - late], &calls[1 - late].2, &signer);
    refused(&answers[late], StatusCode::TOO_MANY_REQUESTS, "busy");
    is_kept(&broker, calls[late].0, &calls[late].1).await;
    let entries = broker.audit_events("launch_commit_signed").await;
    assert_eq!(entries.len(), 1, "{entries:?}");
}

#[tokio::test]
async fn a_commit_that_cannot_be_signed_asks_nobody() {
    let broker = TestBroker::new().await;
    let (launcher, launch) = signer(&broker).await;
    let before = broker.capture.rung().len();
    let asks = async || {
        let asked = json!(a_commit(&launch).0);
        launch.post(&broker, "/v1/launch/create", &asked).await
    };
    let own = broker.backend.commit_signing_private_key();
    // One that is there and must sign nothing else is no key to sign with either.
    for unusable in [None, Some(broker.backend.ca_private_key())] {
        broker.backend.set_commit_signing_key(unusable);
        refused(&asks().await, StatusCode::BAD_REQUEST, "not_configured");
    }
    broker.backend.set_commit_signing_key(Some(own));

    let long = vec![b'a'; MAX_COMMIT_BYTES + 1];
    let asked = asking_as(&launch, &Shown::of(&long), &long);
    let answer = launch.post(&broker, "/v1/launch/create", &asked).await;
    refused(&answer, StatusCode::BAD_REQUEST, "invalid");

    launcher.enrol(&may(&["issues:write"])).await;
    let not_enrolled = json!({"status": "refused", "reason": "not_enrolled"});
    assert_eq!(asks().await.json(), not_enrolled);
    assert_eq!(broker.capture.rung().len(), before);
}

/// The owner is shown the size and the hash of one that is too long to read, and it is signed up to
/// the longest.
#[tokio::test]
async fn a_long_commit_is_signed_and_a_longer_one_is_not_read() {
    let broker = TestBroker::new().await;
    let (_launcher, launch) = signer(&broker).await;
    let bytes = commit(&"a".repeat(MAX_COMMIT_BYTES - HEADERS.len() - 2));
    assert_eq!(bytes.len(), MAX_COMMIT_BYTES);
    let asked = signing(&launch, &bytes);
    let operation = approved_as(&broker, &launch, &asked).await;
    // Nothing is taken of a body after the byte that is one too many.
    let longer = Bytes::from([&bytes[..], b"a"].concat());
    let went_on = Arc::new(AtomicBool::new(false));
    let seen = went_on.clone();
    let rest = stream::once(async move {
        seen.store(true, Ordering::SeqCst);
        Ok::<_, Infallible>(Bytes::from_static(b"a"))
    });
    let body = Body::from_stream(stream::iter([Ok(longer)]).chain(rest));
    let answer = broker
        .api_send(handing_over(&launch, operation.as_str(), body))
        .await;
    refused(&answer, StatusCode::BAD_REQUEST, "invalid");
    assert!(!went_on.load(Ordering::SeqCst), "it was read on");
    is_kept(&broker, &launch, &operation).await;
    let answer = hand_over(&broker, &launch, operation.as_str(), bytes.clone()).await;
    let key = broker.backend.commit_signing_public_key();
    assert_signed(&answer, &bytes, &key);
}
