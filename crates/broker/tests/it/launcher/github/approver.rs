//! What a device or a passkey approved is worth nothing to a launcher once that device or passkey was
//! removed: whoever stole it may have approved it.

use warden_broker::approval::passkeys;
use warden_broker::testkit::TrustedAppKey;
use warden_broker::testkit::upstream::Gate;
use warden_broker_proto::launch::call::Call;

use super::super::{AGENT, overtaken};
use super::*;
use crate::approver_decisions::{Phone, begin, decide, receipt};
use crate::approver_display::screen;

/// How the owner approved a call.
pub(in crate::launcher) enum Approver {
    Device(Id),
    Passkey(String),
}

impl Approver {
    /// End the trust in it, as the owner does.
    pub(in crate::launcher) async fn remove(&self, broker: &TestBroker) {
        let state = broker.state();
        match self {
            Self::Device(id) => {
                let path = format!("/devices/{id}/remove");
                let removed = broker.post_json(&path, &json!({})).await;
                assert_eq!(removed.status, StatusCode::OK, "{}", removed.body);
            }
            Self::Passkey(id) => passkeys::remove(&state.pool, &state.audit, id)
                .await
                .unwrap(),
        }
    }
}

const KINDS: [&str; 2] = ["a device", "a passkey"];

/// The operation of the call that creates an issue, which the owner approved on `kind`.
pub(in crate::launcher) async fn approved_on(
    kind: &str,
    broker: &TestBroker,
    launch: &TestLaunch,
) -> (Id, Approver) {
    let asked = launch.asking(broker, &issue("a new one")).await;
    approved_call_on(kind, broker, launch, &asked).await
}

/// The operation of `asked`, which the owner approved on `kind`.
pub(in crate::launcher) async fn approved_call_on(
    kind: &str,
    broker: &TestBroker,
    launch: &TestLaunch,
    asked: &CreateCall,
) -> (Id, Approver) {
    if kind == "a passkey" {
        let operation = approved_as(broker, launch, asked).await;
        let mut enrolled = passkeys::list(&broker.state().pool).await.unwrap();
        assert_eq!(enrolled.len(), 1);
        return (operation, Approver::Passkey(enrolled.remove(0).id));
    }

    let screen = screen(broker, AGENT).await;
    let (operation, _, phone) = approved_by_phone(broker, &screen, launch, asked).await;
    (operation, Approver::Device(phone))
}

/// The operation of `asked`, which the owner approved on a new phone, by what it shows by `screen`,
/// signs and is told. With the call as it waited, for copies of it, and the device that the phone is.
pub(in crate::launcher) async fn approved_by_phone(
    broker: &TestBroker,
    screen: &TrustedAppKey,
    launch: &TestLaunch,
    asked: &CreateCall,
) -> (Id, HeldCall, Id) {
    let _t = warden_broker::testkit::timed("PHONE");
    let phone = Phone::enrol(broker, screen).await;
    let (operation, _) = wait_for_owner(broker, launch, asked).await;
    let status = told(broker, launch, &operation).await;
    let request: Id = serde_json::from_value(status["request"].clone()).unwrap();
    let held = broker.held_call(&request);
    let begun = begin(broker, screen, &phone, (&request, "none")).await;
    let answer = decide(broker, screen, &phone, &begun).await;
    let once = match asked.call {
        Call::Ssh { .. } => "Approved for one command.",
        Call::Commit { .. } => "Approved for one signature.",
        Call::Github { .. }
        | Call::Fetch {}
        | Call::PushRefs {}
        | Call::Push { .. }
        | Call::Api { .. } => "Approved for one call.",
    };
    assert_eq!(receipt(&phone, &begun, &answer).1, once);
    assert_eq!(told(broker, launch, &operation).await["status"], "approved");
    (operation, held, phone.id)
}

/// The phase of the one call.
async fn phase(broker: &TestBroker) -> String {
    sqlx::query_scalar("SELECT phase FROM proxy_operations")
        .fetch_one(&broker.state().pool)
        .await
        .unwrap()
}

#[tokio::test]
async fn an_approval_ends_with_the_trust_in_who_gave_it() {
    let (broker, upstream) = TestBroker::with_sessions(2, at_github(10)).await;
    let (_, launch) = launcher(&broker, "launch-app", &["issues:write"]).await;
    let mut scenes = broker.into_scenes().await;
    for kind in KINDS {
        let broker = scenes.next().await;
        upstream.forget();
        let (operation, approver) = approved_on(kind, &broker, &launch).await;
        approver.remove(&broker).await;

        // The app and the owner are told so before anybody tries.
        let status = told(&broker, &launch, &operation).await;
        assert_eq!(status["status"], "revoked", "{kind}");
        let ended = json!({"by": "approver removed",
                           "reason": "the device or passkey that approved it was removed"});
        assert_eq!(status["ended"], ended, "{kind}");
        assert!(status.get("use_before").is_none(), "{kind}: {status}");
        let request = status["request"].as_str().unwrap();
        let access = broker.get("/grants").await.body;
        assert!(!access.contains(request), "{kind}: {access}");
        let history = broker.get("/history").await.body;
        assert!(history.contains("Never sent"), "{kind}: {history}");

        let answer = use_call(&broker, &launch, &operation, &issue("a new one")).await;
        refused(&answer, StatusCode::CONFLICT, "ended");
        assert!(upstream.received().is_empty(), "{kind}");
        assert_eq!(phase(&broker).await, "revoked", "{kind}");
        let became = became(&broker, &operation).await;
        assert_eq!(became.len(), 1, "{kind}: {became:?}");
        assert_eq!(became[0].0, "revoked", "{kind}");
    }
}

/// The last look before the approval is spent is in the transaction that spends it.
#[tokio::test]
async fn an_approver_that_is_removed_right_before_the_approval_is_spent_counts() {
    let (broker, upstream) = at_github(10).await;
    let (_, launch) = launcher(&broker, "launch-app", &["issues:write"]).await;
    let mut scenes = broker.into_scenes().await;
    for kind in KINDS {
        let broker = scenes.next().await;
        upstream.forget();
        let (operation, _) = approved_on(kind, &broker, &launch).await;
        let payload = issue("a new one");
        let using = use_call(&broker, &launch, &operation, &payload);
        let answer = overtaken(&broker, using, async |conn| {
            let removal = if kind == "a device" {
                "UPDATE approver_devices SET removed_at = 1"
            } else {
                "DELETE FROM passkeys"
            };
            sqlx::query(removal).execute(conn).await.unwrap();
        })
        .await;
        refused(&answer, StatusCode::CONFLICT, "ended");
        assert!(upstream.received().is_empty(), "{kind}");
        assert_eq!(phase(&broker).await, "approved", "{kind}");
    }
}

/// While GitHub mints the credential. It then reads as one that may have been sent, as with
/// everything else that ends a call under way.
#[tokio::test]
async fn an_approver_that_is_removed_during_the_mint_stops_the_call() {
    let (broker, upstream) = TestBroker::with_sessions(2, at_github(10)).await;
    let (_, launch) = launcher(&broker, "launch-app", &["issues:write"]).await;
    let mut scenes = broker.into_scenes().await;
    for kind in KINDS {
        let broker = scenes.next().await;
        upstream.forget();
        let (operation, approver) = approved_on(kind, &broker, &launch).await;
        let gate = Gate::new();
        upstream.script_github_token(minted(&broker, &[("issues", "write")]).held_by(&gate));
        let change = async {
            within_hang("the mint", upstream.wait_for_github_token_calls(1)).await;
            approver.remove(&broker).await;
            gate.open();
        };
        let payload = issue("a new one");
        let using = use_call(&broker, &launch, &operation, &payload);
        let (answer, ()) = tokio::join!(using, change);
        refused(&answer, StatusCode::BAD_GATEWAY, "uncertain");
        assert!(calls(&upstream).is_empty(), "{kind}");
        assert_eq!(phase(&broker).await, "consumed", "{kind}");
        let status = told(&broker, &launch, &operation).await;
        assert_eq!(status["status"], "uncertain", "{kind}");
    }
}
