//! What becomes of a call after the owner decided: what its app is told, for how long an approval is
//! good, and all that ends it. None is sent here.

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use http::Method;
use http::uri::PathAndQuery;
use ssh_key::Algorithm;
use warden_broker::operation::{Error, Ledger};
use warden_broker_proto::operation::{Operation, Request as Sent, Transport};

use super::*;

/// A call of `launch` that the owner approved with the passkey.
async fn approved(broker: &TestBroker, launch: &TestLaunch) -> (Id, RequestId) {
    let (operation, request, link) = rung(broker, launch).await;
    approve(broker, &link).await;
    (operation, request)
}

/// All that the ledger has of its only call.
async fn row(broker: &TestBroker) -> Value {
    sqlx::query_scalar("SELECT to_jsonb(o) FROM proxy_operations o")
        .fetch_one(&broker.state().pool)
        .await
        .unwrap()
}

/// What the audit log says ended approved calls, and by what.
async fn ends(broker: &TestBroker) -> Vec<(Value, Value)> {
    let mut entries = broker.audit_events("proxy_operation").await;
    entries.retain(|entry| entry["outcome"] != "approved");
    let end = |entry: Value| (entry["outcome"].clone(), entry["by"].clone());
    entries.into_iter().map(end).collect()
}

#[tokio::test]
async fn asking_again_for_an_approved_call_gives_the_same_approval() {
    let broker = TestBroker::new().await;
    let (_, launch) = with_calls(&broker, "desk-app").await;
    let asked = launch.asking(&broker, &issue("a title")).await;
    let (operation, request, _) = waiting(&create(&broker, &launch, &asked).await);
    until_rung(&broker, 1).await;
    let link = CapturingNotifier::token(&broker.capture.rung()[0]);
    approve(&broker, &link).await;
    let use_before = broker.clock.now() + LIVE_SECS;
    let expected = json!({"status": "approved", "operation": operation, "request": request,
                          "use_before": use_before});
    broker.clock.advance(LIVE_SECS - 1);
    let answer = create(&broker, &launch, &asked).await;
    assert_eq!(answer.status, StatusCode::OK, "{}", answer.body);
    assert_eq!(answer.json(), expected);
    let mut other = launch.asking(&broker, &issue("another title")).await;
    other.nonce = asked.nonce.clone();
    let answer = create(&broker, &launch, &other).await;
    refused(&answer, StatusCode::CONFLICT, "conflict");

    broker.clock.advance(1);
    let answer = create(&broker, &launch, &asked).await;
    refused(&answer, StatusCode::CONFLICT, "decided");
    assert_eq!(stored(&broker).await, 1);
}

#[tokio::test]
async fn a_denied_call_says_so() {
    let broker = TestBroker::new().await;
    let (_, launch) = with_calls(&broker, "desk-app").await;
    let asked = launch.asking(&broker, &issue("a title")).await;
    let (operation, request, _) = waiting(&create(&broker, &launch, &asked).await);
    until_rung(&broker, 1).await;
    let link = CapturingNotifier::token(&broker.capture.rung()[0]);
    for _ in 1..WAITING {
        waiting(&create_new(&broker, &launch).await);
    }
    let answer = create_new(&broker, &launch).await;
    refused(&answer, StatusCode::TOO_MANY_REQUESTS, "busy");
    let target = broker.page_target_digest(&link).await;
    let deny = broker.deny(&link).await;
    assert_eq!(deny.status, StatusCode::OK, "{}", deny.body);

    let expected = json!({"status": "denied", "request": request,
                          "ended": {"by": "owner", "reason": "the owner denied it"}});
    assert_eq!(told(&broker, &launch, &operation).await, expected);
    // The same call is not asked for again, and its place is free for another.
    let answer = create(&broker, &launch, &asked).await;
    refused(&answer, StatusCode::CONFLICT, "decided");
    waiting(&create_new(&broker, &launch).await);
    let begin = broker.begin_approval_for(&link, Window::M15, &target);
    let begin = begin.await;
    assert_eq!(begin.status, StatusCode::NOT_FOUND, "{}", begin.body);
    assert_eq!(begin.json(), json!({ "error": NOT_PENDING }));
    assert_eq!(stored(&broker).await, 0);
    assert_eq!(approvals(&broker).await, Vec::<Value>::new());
}

/// An approval is good for as long as any other, also one that comes in the last second.
#[tokio::test]
async fn a_waiting_call_gets_the_ordinary_time() {
    let broker = TestBroker::new().await;
    let (launcher, renewed) = with_calls(&broker, "desk-app").await;
    let left = launcher.register(&Id::random()).await;
    let (kept, _, first) = rung(&broker, &renewed).await;
    let (lost, _, second) = rung(&broker, &left).await;
    broker.clock.advance(LEASE - 1);
    assert_eq!(renew(&broker, &renewed).await.status, StatusCode::OK);
    approve(&broker, &first).await;
    approve(&broker, &second).await;
    let use_before = broker.clock.now() + LIVE_SECS;
    for (launch, operation) in [(&renewed, &kept), (&left, &lost)] {
        let told = told(&broker, launch, operation).await;
        assert_eq!(told["status"], "approved");
        assert_eq!(told["use_before"], use_before);
    }

    // It never outlives its launch.
    broker.clock.advance(1);
    let told_lost = told(&broker, &left, &lost).await;
    assert_eq!(told_lost["status"], "revoked");
    assert_eq!(told_lost["ended"]["by"], "launch not renewed");
    assert_eq!(told_lost["use_before"], Value::Null);
    broker.clock.advance(LIVE_SECS - 2);
    let told_kept = told(&broker, &renewed, &kept).await;
    assert_eq!(told_kept["status"], "approved");
    broker.clock.advance(1);
    let told_kept = told(&broker, &renewed, &kept).await;
    assert_eq!(told_kept["status"], "expired");
    assert_eq!(told_kept["ended"]["by"], "not sent in time");
}

#[tokio::test]
async fn an_app_gives_up_its_approved_call() {
    let broker = TestBroker::new().await;
    let (launcher, launch) = with_calls(&broker, "desk-app").await;
    let (_, stranger) = with_calls(&broker, "other-app").await;
    let sibling = launcher.register(&Id::random()).await;
    let (operation, request) = approved(&broker, &launch).await;
    let before = row(&broker).await;
    for other in [&stranger, &sibling] {
        let answer = name_call(&broker, other, CANCEL, &operation).await;
        refused(&answer, StatusCode::NOT_FOUND, "not_found");
    }
    assert_eq!(row(&broker).await, before);

    let expected = json!({"status": "cancelled", "request": request,
                          "ended": {"by": "agent",
                                    "reason": "the launcher withdrew it after it was approved"}});
    for _ in 0..2 {
        let answer = name_call(&broker, &launch, CANCEL, &operation).await;
        assert_eq!(answer.status, StatusCode::OK, "{}", answer.body);
        assert_eq!(answer.json(), expected);
    }
    assert_eq!(told(&broker, &launch, &operation).await, expected);
    let row = row(&broker).await;
    assert_eq!(row["phase"], "revoked");
    assert_eq!(row["stopped"], true);
    assert_eq!(row["ended_by"], "agent");
    assert_eq!(ends(&broker).await, [(json!("revoked"), json!("agent"))]);
}

/// The owner finds the approval on Access, and takes it back there.
#[tokio::test]
async fn the_owner_revokes_an_approved_call() {
    let broker = TestBroker::new().await;
    let (_, launch) = with_calls(&broker, "desk-app").await;
    let (operation, request) = approved(&broker, &launch).await;
    let revoke = format!("/requests/{request}/revoke");
    let access = broker.get("/grants").await;
    assert_eq!(access.status, StatusCode::OK, "{}", access.body);
    assert!(access.body.contains("desk-app"), "{}", access.body);
    assert!(access.body.contains(request.as_str()), "{}", access.body);
    let answer = broker.post_json(&revoke, &json!({})).await;
    assert!(answer.status.is_success(), "{}", answer.body);

    let told = told(&broker, &launch, &operation).await;
    assert_eq!(told["status"], "revoked");
    assert_eq!(told["ended"]["by"], "owner");
    assert_eq!(told["use_before"], Value::Null);
    assert_eq!(ends(&broker).await, [(json!("revoked"), json!("owner"))]);
    let history = broker.get("/history").await.body;
    let label = "Session (from the launcher)";
    assert!(history.contains(label), "{history}");
}

#[tokio::test]
async fn the_end_of_its_launch_ends_an_approved_call() {
    let _few = warden_broker::testkit::few_sessions();
    let mut broker = TestBroker::new().await;
    let mut ended = Vec::new();
    for (what, by) in [
        ("closed", "launch closed"),
        ("without the role", "launch closed"),
        ("removed", "launch closed"),
        ("lapsed", "launch not renewed"),
        ("restarted", "broker restarted"),
    ] {
        // Each time another app of the same name.
        let (_, launch) = with_calls(&broker, "desk-app").await;
        // So that its own time is not over with the lease.
        broker.clock.advance(LEASE - 1);
        let (operation, _) = approved(&broker, &launch).await;
        let (name, now) = ("desk-app".parse().unwrap(), broker.clock.now());
        let pool = broker.state().pool.clone();
        match what {
            "closed" => close(&broker, &launch).await,
            "without the role" => {
                let role = Some(AppRole::Launcher);
                assert!(remove_app(&pool, &name, role, now).await.is_ok());
            }
            "removed" => assert!(remove_app(&pool, &name, None, now).await.is_ok()),
            "lapsed" => {
                broker.clock.advance(1);
                assert_eq!(broker.state().requests.sweep_launches().await.unwrap(), 1);
            }
            _ => broker = broker.restart().await,
        }
        // The operator's command leaves its entries for the broker to write.
        broker.state().requests.flush_waiting_entries().await;
        let row: Value =
            sqlx::query_scalar("SELECT to_jsonb(o) FROM proxy_operations o WHERE operation = $1")
                .bind(operation.as_str())
                .fetch_one(&broker.state().pool)
                .await
                .unwrap();
        assert_eq!(row["phase"], "revoked", "{what}");
        assert_eq!(row["ended_by"], by, "{what}");
        ended.push((json!("revoked"), json!(by)));
        assert_eq!(ends(&broker).await, ended, "{what}");
        if what != "removed" {
            let (pool, now) = (&broker.state().pool, broker.clock.now());
            assert!(remove_app(pool, &name, None, now).await.is_ok(), "{what}");
        }
    }
}

/// The call of an app has a route of its own. What sends the calls of agents refuses it: for an
/// agent, and for the app with the credential of its launch.
#[tokio::test]
async fn what_sends_the_calls_of_agents_refuses_an_approved_call_of_an_app() {
    let broker = TestBroker::new().await;
    let agent = broker.add_signing_agent(AGENT, Algorithm::Ed25519).await;
    let (_, launch) = with_calls(&broker, "desk-app").await;
    let (operation, _) = approved(&broker, &launch).await;
    let before = row(&broker).await;
    let envelope: Vec<u8> = sqlx::query_scalar("SELECT envelope FROM proxy_operations")
        .fetch_one(&broker.state().pool)
        .await
        .unwrap();
    let encoded = STANDARD.encode(&envelope);
    let sent = json!({"transport": "http", "method": "POST", "path_and_query": ISSUES,
                      "headers": [], "body_b64": STANDARD.encode(r#"{"title":"a new one"}"#)});
    let used: Result<warden_broker_proto::launch::Execute, _> =
        serde_json::from_value(json!({"operation_b64": encoded, "request": sent}));
    let (used, reference) = (json!(used.unwrap()), json!({ "operation_b64": encoded }));
    let is_refused = async |answer: TestResponse, what: &str| {
        assert_eq!(answer.status, StatusCode::FORBIDDEN, "{what}");
        assert_eq!(answer.json(), json!({"error": "launch refused"}), "{what}");
        assert_eq!(row(&broker).await, before, "{what}");
    };
    // The agent is one that the broker knows, and each body is one that the route reads. `use` looks
    // among the calls of agents that the broker holds, and the others look at whose the call is.
    let path = format!("/v1/requests/{}", Id::random());
    let known = broker.api_signed(&agent, AGENT, "GET", &path, b"").await;
    assert_eq!(known.status, StatusCode::NOT_FOUND, "{}", known.body);
    for (path, body) in [
        ("/v1/launch/use", &used),
        ("/v1/launch/abandon", &reference),
        (CANCEL, &reference),
        (STATUS, &reference),
    ] {
        let bytes = body.to_string().into_bytes();
        let answer = broker.api_signed(&agent, AGENT, "POST", path, &bytes).await;
        is_refused(answer, path).await;
    }
    // This takes the signature of an agent only, whatever the body.
    let answer = launch.post(&broker, "/v1/launch/use", &used).await;
    is_refused(answer, "by the launch").await;
    // This one is for apps too, which name a call by its operation.
    let answer = launch.post(&broker, "/v1/launch/abandon", &reference).await;
    refused(&answer, StatusCode::BAD_REQUEST, "invalid");
    assert_eq!(row(&broker).await, before);

    // The ledger sends what an agent's call commits to, and that of an app commits to something else.
    // So this refuses the right bytes too, and says nothing of a way that is made for the calls of
    // apps.
    let op = Operation::decode(&envelope).unwrap();
    let path = PathAndQuery::from_static(ISSUES);
    let request = Sent {
        transport: Transport::Http,
        method: &Method::POST,
        host: None,
        path_and_query: &path,
        headers: &[],
        body: br#"{"title":"a new one"}"#,
    };
    let ledger = Ledger::new(broker.state());
    let sent = ledger.consume(&op, op.scope(), request).await;
    assert!(matches!(sent, Err(Error::Refused)));
    assert_eq!(row(&broker).await, before);
    assert_eq!(ends(&broker).await, Vec::<(Value, Value)>::new());
    let told = told(&broker, &launch, &operation).await;
    assert_eq!(told["status"], "approved");
}
