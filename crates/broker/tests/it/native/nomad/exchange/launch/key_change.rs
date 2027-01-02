//! What a new key of the agent does to the calls approved for the old one, and what is left of
//! the cause that ended a call first.

use futures_util::future::join_all;
use warden_broker::agents::{AgentPublicKey, set_key_audited};
use warden_broker::operation::Ledger;
use warden_broker::requests::{Clock as _, FAR_FUTURE};
use warden_broker::test_keys::random_key;
use warden_broker::testkit::upstream::Gate;
use warden_broker::testkit::wait::until;
use warden_broker::testkit::{break_audit_log, look_at_calls_sooner, repair_audit_log};
use warden_broker_proto::operation::Principal;

use super::access::{assert_none_listed, history, revoke};
use super::deploy::{execute, propose};
use super::requests::PATH;
use super::rules::{always, asked, call, deployment, project, proposal, relaunch, state, stop};
use super::{Algorithm, Fixture, PrivateKey, Scripted, StatusCode, Value, json, operation};
use super::{request, token};

const CAUSE: &str = "agent key changed";

/// Make `key` the key of the launcher's agent, as `warden-server agent set-key` does.
pub(super) async fn set_key(f: &Fixture, key: &PrivateKey) {
    let public = AgentPublicKey::parse(&key.public_key().to_openssh().unwrap()).unwrap();
    let state = f.broker.state();
    let now = f.broker.clock.now();
    let waiting = set_key_audited(&state.pool, &state.audit, &f.agent, &public, now).await;
    assert_eq!(waiting.unwrap(), None);
}

/// The outcome of each entry about the end of an operation, with its cause.
async fn ended(f: &Fixture) -> Vec<(String, String)> {
    f.broker.state().requests.flush_waiting_entries().await;
    let entries = f.broker.audit_events("proxy_operation").await;
    let text = |value: &Value| value.as_str().unwrap().to_owned();
    let ended = entries.iter().filter(|entry| !entry["by"].is_null());
    let mut ended: Vec<_> = ended
        .map(|entry| (text(&entry["outcome"]), text(&entry["by"])))
        .collect();
    ended.sort_unstable();
    ended
}

fn all_by(outcomes: &[&str], by: &str) -> Vec<(String, String)> {
    let outcomes = outcomes.iter();
    outcomes
        .map(|outcome| ((*outcome).to_owned(), by.to_owned()))
        .collect()
}

/// The status of the call `encoded` in the ledger, whose launcher may have no key any more.
async fn phase(f: &Fixture, encoded: &Value) -> (String, Option<String>) {
    sqlx::query_as("SELECT phase, ended_by FROM proxy_operations WHERE operation=$1")
        .bind(operation(encoded).scope().operation.as_str())
        .fetch_one(&f.broker.state().pool)
        .await
        .unwrap()
}

/// The new key ends what a rule approved, the call that runs included. A call that the owner
/// approved once is left as it is, like a grant that the owner approved once.
#[tokio::test]
async fn a_new_key_ends_the_calls_of_the_agents_rules() {
    let _often = look_at_calls_sooner();
    let mut f = Fixture::new().await;
    let body = proposal(&f, &request());
    let (_, _, unsent) = always(&f, "create", &body).await;
    let nodes = call("GET", "/v1/nodes", "");
    let (once, url, _) = f.propose_request(&nodes).await;
    f.approve(&url).await;
    let running = f.post("create", &body).await.json();
    assert_eq!(running["status"], "approved");
    let login = Scripted::with_body(200, token().to_string());
    f.upstream.script_route("/v1/acl/login", login);
    // Never opened: only the new key can end the call.
    let gate = Gate::new();
    let held = Scripted::with_body(200, "[]").held_by(&gate);
    f.upstream.script_route(PATH, held);
    let old = f.key.clone();
    let new = random_key(Algorithm::Ed25519);
    let send = json!({"operation_b64":running["operation_b64"],"request":request()});
    let change = async {
        until("the call reaches Nomad", || {
            let received = f.upstream.received();
            received.iter().any(|call| call.path_and_query == PATH)
        })
        .await;
        set_key(&f, &new).await;
    };
    let (reply, ()) = tokio::join!(f.post("use", &send), change);
    assert!(!reply.status.is_success(), "{}", reply.body);

    assert_eq!(state(&f).await, "needs_review");
    assert_eq!(ended(&f).await, all_by(&["revoked", "stopped"], CAUSE));
    let approved = ("approved".to_owned(), None);
    assert_eq!(phase(&f, &once["operation_b64"]).await, approved);
    let page = history(&f).await;
    let said = format!(" · {CAUSE}</span>");
    assert_eq!(page.matches(&said).count(), 1, "{page}");

    // The agent reads it with its new key.
    f.key = new;
    let id: String = sqlx::query_scalar(
        "SELECT request_id FROM proxy_operations WHERE ended_by=$1 AND phase='revoked'",
    )
    .bind(CAUSE)
    .fetch_one(&f.broker.state().pool)
    .await
    .unwrap();
    let told = f.api("GET", &format!("/v1/requests/{id}")).await.json();
    assert_eq!(told["status"], "revoked", "{told}");
    let reason = "this agent got a new key, which stopped the automatic approval rule behind it";
    assert_eq!(told["ended"], json!({"by":CAUSE,"reason":reason}));

    // The launch is for the old key. Not even its return makes the ended call usable again.
    set_key(&f, &old).await;
    f.key = old;
    let late = json!({"operation_b64":unsent["operation_b64"],"request":request()});
    assert_eq!(f.post("use", &late).await.status, StatusCode::FORBIDDEN);
    assert_eq!(f.status(&unsent).await, "revoked");
    assert_eq!(f.status(&once).await, "approved");
    assert_eq!(ended(&f).await.len(), 2);
}

/// A deployment whose plan was answered ends with the step that was allowed and not sent.
#[tokio::test]
async fn a_new_key_ends_a_deployment_between_its_steps() {
    let mut f = Fixture::new().await;
    let (_, _, first) = always(&f, "deploy", &deployment(&f, "one", false)).await;
    let project = project(&f).await;
    relaunch(&mut f, &project, "example/service").await;
    let body = deployment(&f, "two", false);
    let root = f.post("deploy", &body).await.json();
    assert_eq!(root["status"], "approved");
    let plan =
        json!({"JobModifyIndex":8,"Diff":{"ID":"demo","Type":"Edited"},"FailedTGAllocs":null});
    let planned = execute(&f, &root["operation_b64"], &body["plan"], plan).await;
    assert_eq!(planned, StatusCode::OK);
    let registration = propose(&f, &body["run"]).await.json();
    assert_eq!(registration["status"], "approved");

    let old = f.key.clone();
    set_key(&f, &random_key(Algorithm::Ed25519)).await;

    let revoked = ("revoked".to_owned(), Some(CAUSE.to_owned()));
    for step in [&first, &root, &registration] {
        assert_eq!(phase(&f, &step["operation_b64"]).await, revoked);
    }
    assert_eq!(ended(&f).await, all_by(&["revoked"; 3], CAUSE));
    // Not with the old key back either.
    set_key(&f, &old).await;
    assert_eq!(
        propose(&f, &body["run"]).await.status,
        StatusCode::FORBIDDEN
    );
}

/// Setting the key that the agent has changes nothing, for its rules as for their calls.
#[tokio::test]
async fn the_same_key_ends_nothing() {
    let f = Fixture::new().await;
    let body = proposal(&f, &request());
    let (_, _, unsent) = always(&f, "create", &body).await;
    set_key(&f, &f.key).await;
    assert_eq!(state(&f).await, "enabled");
    assert_eq!(f.status(&unsent).await, "approved");
    assert_eq!(asked(&f, "create", &body).await, "approved");
    assert_eq!(ended(&f).await, []);
}

/// A key change that the audit log cannot record changes neither the key nor what the rules
/// approved.
#[tokio::test]
async fn a_key_change_that_cannot_be_recorded_ends_nothing() {
    let f = Fixture::new().await;
    let body = proposal(&f, &request());
    let (_, _, unsent) = always(&f, "create", &body).await;
    let new = random_key(Algorithm::Ed25519);
    let public = AgentPublicKey::parse(&new.public_key().to_openssh().unwrap()).unwrap();
    let state_of = f.broker.state();
    let agent = "launcher".parse().unwrap();
    let now = f.broker.clock.now();

    break_audit_log(&state_of.pool).await;
    let refused = set_key_audited(&state_of.pool, &state_of.audit, &agent, &public, now).await;
    assert!(refused.is_err());
    repair_audit_log(&state_of.pool).await;

    assert_eq!(state(&f).await, "enabled");
    // Asked with the old key, which still works.
    assert_eq!(f.status(&unsent).await, "approved");
    assert_eq!(ended(&f).await, []);
}

/// What can end a call again after its launch closed.
#[derive(Clone, Copy, Debug)]
enum Later {
    RuleRemoved,
    KeyChanged,
    AgentRevoked,
    OwnerRevokes,
}

/// A launch that closes while the clock is wrong records nothing. It ended its call all the
/// same, and what happens later does not change what the agent reads.
#[tokio::test]
async fn a_closed_launch_stays_what_ended_its_call() {
    let rows = [
        Later::RuleRemoved,
        Later::KeyChanged,
        Later::AgentRevoked,
        Later::OwnerRevokes,
    ];
    let launches = Fixture::several(rows.len()).await;
    let calls = join_all(launches.iter().map(async |f| {
        let body = proposal(f, &request());
        let (rule, _, unsent) = Box::pin(always(f, "create", &body)).await;
        (rule, unsent)
    }))
    .await;
    let clock = &launches[0].broker.clock;
    let now = clock.now();
    clock.set(FAR_FUTURE);
    for f in &launches {
        // Below the route, which the clock can go wrong behind.
        let ledger = Ledger::new(f.broker.state());
        let who = Principal::Agent(f.agent.clone());
        ledger.close(&who, &f.generation).await.unwrap();
    }
    clock.set(now);
    for ((f, (rule, unsent)), later) in launches.iter().zip(&calls).zip(rows) {
        let told = f.post("status", unsent).await.json();
        assert_eq!(told["ended"]["by"], "launch closed", "{later:?}: {told}");

        match later {
            Later::RuleRemoved => {
                stop(f, rule, "delete").await;
                assert_eq!(f.post("status", unsent).await.json(), told);
            }
            Later::KeyChanged => set_key(f, &random_key(Algorithm::Ed25519)).await,
            Later::AgentRevoked => {
                let requests = &f.broker.state().requests;
                requests.revoke_agent(&f.agent).await.unwrap();
            }
            Later::OwnerRevokes => {
                // Access no longer offers it, but a page that was open before does.
                assert_none_listed(f).await;
                let id: String = sqlx::query_scalar(
                    "SELECT request_id FROM proxy_operations WHERE operation=$1",
                )
                .bind(
                    operation(&unsent["operation_b64"])
                        .scope()
                        .operation
                        .as_str(),
                )
                .fetch_one(&f.broker.state().pool)
                .await
                .unwrap();
                let over = revoke(f, &id).await;
                assert_eq!(over.status, StatusCode::CONFLICT, "{}", over.body);
            }
        }
        let left = ("approved".to_owned(), None);
        let stored = phase(f, &unsent["operation_b64"]).await;
        assert_eq!(stored, left, "{later:?}");
        assert_eq!(ended(f).await, [], "{later:?}");
    }
}
