//! What becomes of a call while GitHub holds its answer, or that of the mint before it. Once the
//! approval is spent, nobody is told that the call was not sent unless that is certain, and nothing
//! sends it again.

use warden_broker::testkit::upstream::Gate;

use super::super::launches::LEASE;
use super::*;

/// Return once GitHub has the call itself.
pub(in crate::launcher) async fn until_called(upstream: &HttpsUpstream) {
    within_hang("the call", upstream.wait_for_request(is_call)).await;
}

/// Have GitHub hold its answer to the call that creates an issue until the gate opens.
fn holds_the_call(broker: &TestBroker, upstream: &HttpsUpstream) -> Gate {
    let gate = Gate::new();
    holds_by(&gate, broker, upstream);
    gate
}

/// As [`holds_the_call`], for one more call, until `gate` opens.
pub(in crate::launcher) fn holds_by(gate: &Gate, broker: &TestBroker, upstream: &HttpsUpstream) {
    mints(broker, upstream, &[("issues", "write")]);
    upstream.script_route(ISSUES, Scripted::with_body(201, "{}").held_by(gate));
}

/// That nobody knows what became of the spent call `operation`, and nothing sends it again.
async fn uncertain(broker: &TestBroker, launch: &TestLaunch, operation: &Id) {
    let phase: String = sqlx::query_scalar("SELECT phase FROM proxy_operations")
        .fetch_one(&broker.state().pool)
        .await
        .unwrap();
    assert_eq!(phase, "consumed");
    let status = told(broker, launch, operation).await;
    assert_eq!(status["status"], "uncertain");
    let again = use_call(broker, launch, operation, &issue("a new one")).await;
    refused(&again, StatusCode::CONFLICT, "conflict");
}

/// On Access, where the call is listed for as long as it runs. Returns what the owner is told.
pub(in crate::launcher) async fn owner_revokes(
    broker: &TestBroker,
    launch: &TestLaunch,
    operation: &Id,
) -> String {
    let status = told(broker, launch, operation).await;
    let path = format!("/requests/{}/revoke", status["request"].as_str().unwrap());
    let answer = broker.post_json(&path, &json!({})).await;
    assert!(answer.status.is_success(), "{}", answer.body);
    answer.json()["message"].as_str().unwrap().to_owned()
}

#[tokio::test]
async fn an_owner_who_revokes_a_call_under_way_is_not_told_that_it_was_not_sent() {
    let _few = warden_broker::testkit::few_sessions();
    let (broker, upstream) = at_github(10).await;
    let (_, launch) = launcher(&broker, "desk-app", &["issues:write"]).await;
    let mut scenes = broker.into_scenes().await;
    for (held, sent) in [("the mint", 0), ("the call", 1)] {
        let broker = scenes.next().await;
        upstream.forget();
        let payload = issue("a new one");
        let operation = approved(&broker, &launch, &payload).await;
        let gate = if held == "the mint" {
            let gate = Gate::new();
            let credential = minted(&broker, &[("issues", "write")]);
            upstream.script_github_token(credential.held_by(&gate));
            gate
        } else {
            holds_the_call(&broker, &upstream)
        };
        let change = async {
            if held == "the mint" {
                within_hang(held, upstream.wait_for_github_token_calls(1)).await;
            } else {
                until_called(&upstream).await;
            }
            let said = owner_revokes(&broker, &launch, &operation).await;
            assert_eq!(
                said,
                "Revoked. What was already sent may still take effect."
            );
            gate.open();
        };
        let using = use_call(&broker, &launch, &operation, &payload);
        let (answer, ()) = tokio::join!(using, change);
        refused(&answer, StatusCode::BAD_GATEWAY, "uncertain");
        uncertain(&broker, &launch, &operation).await;
        assert_eq!(calls(&upstream).len(), sent, "{held}");
        let outcomes = became(&broker, &operation).await;
        let outcomes: Vec<_> = outcomes.iter().map(|(what, _)| what.as_str()).collect();
        assert_eq!(outcomes, ["consumed", "stopped"], "{held}");
    }
}

/// The lease ends by the clock alone: nothing is written, and nobody calls the broker.
#[tokio::test]
async fn a_launch_that_lapses_during_the_mint_stops_its_call() {
    let (broker, upstream) = at_github(10).await;
    let (_, launch) = launcher(&broker, "desk-app", &["issues:write"]).await;
    broker.clock.advance(LEASE - 1);
    let payload = issue("a new one");
    let operation = approved(&broker, &launch, &payload).await;
    let gate = Gate::new();
    upstream.script_github_token(minted(&broker, &[("issues", "write")]).held_by(&gate));
    let change = async {
        within_hang("the mint", upstream.wait_for_github_token_calls(1)).await;
        broker.clock.advance(1);
        gate.open();
    };
    let using = use_call(&broker, &launch, &operation, &payload);
    let (answer, ()) = tokio::join!(using, change);
    refused(&answer, StatusCode::BAD_GATEWAY, "uncertain");
    assert!(calls(&upstream).is_empty());
}

/// Neither an app that goes away nor a broker that is started again makes the call one to send
/// again.
#[tokio::test]
async fn a_call_whose_app_or_broker_goes_away_is_uncertain() {
    let _few = warden_broker::testkit::few_sessions();
    let (broker, upstream) = at_github(10).await;
    let (_, launch) = launcher(&broker, "desk-app", &["issues:write"]).await;
    let mut scenes = broker.into_scenes().await;
    for is_restarted in [false, true] {
        let mut broker = scenes.next().await;
        upstream.forget();
        let payload = issue("a new one");
        let operation = approved(&broker, &launch, &payload).await;
        let gate = holds_the_call(&broker, &upstream);
        tokio::select! {
            answer = use_call(&broker, &launch, &operation, &payload) => {
                panic!("answered: {}", answer.body)
            }
            () = until_called(&upstream) => {}
        }
        if is_restarted {
            broker = broker.restart().await;
        }
        gate.open();
        uncertain(&broker, &launch, &operation).await;
        assert_eq!(calls(&upstream).len(), 1);
    }
}

#[tokio::test]
async fn a_call_under_way_is_never_cancelled() {
    let (broker, upstream) = at_github(10).await;
    let (_, launch) = launcher(&broker, "desk-app", &["issues:write"]).await;
    let payload = issue("a new one");
    let operation = approved(&broker, &launch, &payload).await;
    let gate = holds_the_call(&broker, &upstream);
    let cancel = async || {
        let named = json!({"generation": launch.generation, "operation": operation});
        let answer = launch.post(&broker, "/v1/launch/cancel", &named).await;
        answer.json()["status"].clone()
    };
    let change = async {
        until_called(&upstream).await;
        assert_eq!(cancel().await, "uncertain");
        gate.open();
    };
    let using = use_call(&broker, &launch, &operation, &payload);
    let (answer, ()) = tokio::join!(using, change);
    // It went on to its end.
    assert_eq!(answer.status, StatusCode::OK, "{}", answer.body);
    assert_eq!(cancel().await, "completed");
}

#[tokio::test]
async fn an_approval_that_cannot_be_stored_as_used_sends_nothing() {
    let (broker, upstream) = at_github(10).await;
    let (_, launch) = launcher(&broker, "desk-app", &["issues:write"]).await;
    let payload = issue("a new one");
    let operation = approved(&broker, &launch, &payload).await;
    let refuse = "ALTER TABLE proxy_operations ADD CONSTRAINT unusable CHECK (phase <> 'consumed')";
    sqlx::query(refuse)
        .execute(broker.operator())
        .await
        .unwrap();
    let answer = use_call(&broker, &launch, &operation, &payload).await;
    refused(&answer, StatusCode::SERVICE_UNAVAILABLE, "unconfirmed");
    // Its words send the app to the status, which says that it can be used.
    kept("not stored", &broker, &upstream, &launch, &operation).await;
}

/// GitHub may have carried out a call that it never answered, not even with a status.
#[tokio::test]
async fn a_connection_that_breaks_before_the_answer_leaves_the_call_uncertain() {
    let (broker, upstream) = at_github(10).await;
    let (_, launch) = launcher(&broker, "desk-app", &["issues:write"]).await;
    let payload = issue("a new one");
    let operation = approved(&broker, &launch, &payload).await;
    mints(&broker, &upstream, &[("issues", "write")]);
    upstream.script_route(ISSUES, Scripted::unanswered());
    let answer = use_call(&broker, &launch, &operation, &payload).await;
    refused(&answer, StatusCode::BAD_GATEWAY, "uncertain");
    uncertain(&broker, &launch, &operation).await;
    assert_eq!(calls(&upstream).len(), 1);
}
