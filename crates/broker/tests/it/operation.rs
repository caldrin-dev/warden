//! Owner authorization against real PostgreSQL and a software authenticator.
use http::{Method, uri::PathAndQuery};
use warden_broker::{
    operation::{Error, Ledger, Status},
    testkit::{TEST_ORIGIN, TEST_START, TestBroker},
};
use warden_broker_proto::{
    Id,
    operation::{Operation, Principal, Provider, Request, Scope, Transport},
};
use webauthn_authenticator_rs::WebauthnAuthenticator as _;

static POST: Method = Method::POST;
static PATH: PathAndQuery = PathAndQuery::from_static("/v1/jobs");

fn request() -> Request<'static> {
    Request {
        transport: Transport::Http,
        method: &POST,
        path_and_query: &PATH,
        headers: &[],
        body: b"private-payload",
    }
}

async fn pending() -> (TestBroker, Operation) {
    let broker = TestBroker::new().await;
    broker.add_agent("worker").await;
    let scope = Scope {
        audience: broker.state().audience.clone(),
        principal: Principal::Agent("worker".parse().unwrap()),
        session: Id::random(),
        generation: Id::random(),
        project: Id::random(),
        repository: "example/service".parse().unwrap(),
        target: "cluster".parse().unwrap(),
        provider: Provider::Nomad {
            region: "global".into(),
            namespace: "build".into(),
        },
        destination: "d".repeat(64).parse().unwrap(),
        authority: "e".repeat(64).parse().unwrap(),
        output: "f".repeat(64).parse().unwrap(),
        operation: Id::random(),
        nonce: Id::random(),
        issued: TEST_START,
        deployment: None,
        dispatch_before: TEST_START + 300,
        end_before: TEST_START + 900,
    };
    let op = Ledger::new(broker.state())
        .create(&scope, request())
        .await
        .unwrap();
    (broker, op)
}

async fn approve(broker: &TestBroker, op: &Operation) {
    let ledger = Ledger::new(broker.state());
    let mut auth = broker.enroll_soft_passkey().await;
    let (id, options) = ledger.begin(op).await.unwrap();
    let credential = auth
        .do_authentication(TEST_ORIGIN.parse().unwrap(), options)
        .unwrap();
    ledger.approve(op, &id, &credential).await.unwrap();
}

#[tokio::test]
async fn ceremony_is_consumed_even_on_substitution_and_denial_wins() {
    let (broker, op) = pending().await;
    let ledger = Ledger::new(broker.state());
    let mut auth = broker.enroll_soft_passkey().await;
    let (id, options) = ledger.begin(&op).await.unwrap();
    let credential = auth
        .do_authentication(TEST_ORIGIN.parse().unwrap(), options)
        .unwrap();
    let substituted = Operation::bind(
        op.scope(),
        Request {
            body: b"changed",
            ..request()
        },
        TEST_START,
    )
    .unwrap();
    for attempt in [&substituted, &op] {
        assert!(matches!(
            ledger.approve(attempt, &id, &credential).await,
            Err(Error::Authentication(_))
        ));
    }
    let (id, options) = ledger.begin(&op).await.unwrap();
    let credential = auth
        .do_authentication(TEST_ORIGIN.parse().unwrap(), options)
        .unwrap();
    ledger.deny(&op).await.unwrap();
    assert!(matches!(
        ledger.approve(&op, &id, &credential).await,
        Err(Error::Refused)
    ));
    assert_eq!(ledger.status(&op).await.unwrap(), Status::Denied);
}

#[tokio::test]
async fn only_one_consumer_can_dispatch_the_approved_bytes() {
    let (broker, op) = pending().await;
    let ledger = Ledger::new(broker.state());
    let scope = op.scope();
    let consume = || ledger.consume(&op, scope, request());
    assert!(matches!(consume().await, Err(Error::Refused)));
    approve(&broker, &op).await;
    let mut changed = scope.clone();
    changed.output = "1".repeat(64).parse().unwrap();
    assert!(ledger.consume(&op, &changed, request()).await.is_err());
    assert!(
        ledger
            .consume(
                &op,
                scope,
                Request {
                    body: b"changed",
                    ..request()
                }
            )
            .await
            .is_err()
    );
    let (a, b) = tokio::join!(consume(), consume());
    assert_ne!(a.is_ok(), b.is_ok());
    let result = a
        .or(b)
        .unwrap()
        .run(
            || async { Some(scope.clone()) },
            async |guard| {
                guard.before_send().await.unwrap();
                Some(42)
            },
        )
        .await;
    assert_eq!(result.unwrap(), 42);
    assert_eq!(ledger.status(&op).await.unwrap(), Status::Completed);
    assert!(consume().await.is_err());
    broker.state().requests.flush_waiting_entries().await;
    let events = broker.audit_events("proxy_operation").await;
    assert_eq!(
        events
            .iter()
            .map(|e| e["outcome"].as_str().unwrap())
            .collect::<Vec<_>>(),
        ["pending", "approved", "consumed", "completed"]
    );
    assert!(
        !serde_json::to_string(&events)
            .unwrap()
            .contains("private-payload")
    );
}

#[tokio::test]
async fn restart_cannot_repeat_a_write_with_a_lost_reply() {
    let (broker, op) = pending().await;
    approve(&broker, &op).await;
    let scope = op.scope();
    let dispatch = Ledger::new(broker.state())
        .consume(&op, scope, request())
        .await
        .unwrap();
    assert!(matches!(
        dispatch
            .run(
                || async { Some(scope.clone()) },
                async |guard| {
                    guard.before_send().await.unwrap();
                    None::<()>
                }
            )
            .await,
        Err(Error::Uncertain)
    ));
    let broker = broker.restart().await;
    let ledger = Ledger::new(broker.state());
    assert_eq!(ledger.status(&op).await.unwrap(), Status::Uncertain);
    assert!(ledger.consume(&op, scope, request()).await.is_err());
    assert!(ledger.create(scope, request()).await.is_err());
    let mut again = scope.clone();
    again.operation = Id::random();
    assert!(ledger.create(&again, request()).await.is_err());
}

#[tokio::test]
async fn closing_generation_stops_active_stream_and_future_requests() {
    let (broker, op) = pending().await;
    approve(&broker, &op).await;
    let ledger = Ledger::new(broker.state());
    let scope = op.scope();
    let dispatch = ledger.consume(&op, scope, request()).await.unwrap();
    let result = dispatch
        .run(
            || async { Some(scope.clone()) },
            async |guard| {
                guard.before_send().await.unwrap();
                ledger
                    .close(&scope.principal, &scope.generation)
                    .await
                    .unwrap();
                std::future::pending::<Option<()>>().await
            },
        )
        .await;
    assert!(matches!(result, Err(Error::Uncertain)));
    assert_eq!(ledger.status(&op).await.unwrap(), Status::Uncertain);
    let mut next = scope.clone();
    next.operation = Id::random();
    next.nonce = Id::random();
    assert!(ledger.create(&next, request()).await.is_err());
    next.generation = Id::random();
    let fresh = ledger.create(&next, request()).await.unwrap();
    ledger.cancel(&fresh).await.unwrap();
    assert_eq!(ledger.status(&fresh).await.unwrap(), Status::Cancelled);
    assert!(ledger.begin(&fresh).await.is_err());
}

#[tokio::test]
async fn delegate_has_no_approval_ceiling_and_revocation_blocks_use() {
    let (broker, op) = pending().await;
    let ledger = Ledger::new(broker.state());
    let mut scope = op.scope().clone();
    scope.principal = Principal::Delegate("worker".parse().unwrap());
    scope.operation = Id::random();
    scope.nonce = Id::random();
    assert!(ledger.create(&scope, request()).await.is_err());
    broker.add_delegate("worker").await;
    let op = ledger.create(&scope, request()).await.unwrap();
    assert!(ledger.consume(&op, &scope, request()).await.is_err());
    approve(&broker, &op).await;
    broker.revoke_delegate("worker").await;
    assert!(ledger.consume(&op, &scope, request()).await.is_err());
}

#[tokio::test]
async fn delayed_dispatch_checks_deadline() {
    let (broker, op) = pending().await;
    approve(&broker, &op).await;
    let ledger = Ledger::new(broker.state());
    let scope = op.scope();
    let dispatch = ledger.consume(&op, scope, request()).await.unwrap();
    broker.clock.advance(300);
    let result = dispatch
        .run(|| async { Some(scope.clone()) }, async |_| Some(()))
        .await;
    assert!(matches!(result, Err(Error::Refused)));
    ledger.revoke(&op).await.unwrap();
    assert_eq!(ledger.status(&op).await.unwrap(), Status::Uncertain);
}

#[tokio::test]
async fn revocation_during_exchange_prevents_the_application_request() {
    let (broker, op) = pending().await;
    approve(&broker, &op).await;
    let ledger = Ledger::new(broker.state());
    let scope = op.scope();
    let dispatch = ledger.consume(&op, scope, request()).await.unwrap();
    let result = dispatch
        .run(
            || async { Some(scope.clone()) },
            async |guard| {
                ledger.revoke(&op).await.unwrap();
                assert!(matches!(guard.before_send().await, Err(Error::Refused)));
                None::<()>
            },
        )
        .await;
    assert!(matches!(result, Err(Error::Uncertain)));
}

#[tokio::test]
async fn changed_policy_after_consumption_refuses_dispatch() {
    let (broker, op) = pending().await;
    approve(&broker, &op).await;
    let ledger = Ledger::new(broker.state());
    let scope = op.scope();
    let dispatch = ledger.consume(&op, scope, request()).await.unwrap();
    let mut changed = scope.clone();
    changed.authority = "1".repeat(64).parse().unwrap();
    let result = dispatch
        .run(|| async { Some(changed.clone()) }, async |_| Some(()))
        .await;
    assert!(matches!(result, Err(Error::Refused)));
}

// warden-wnic.1: the log takes no entry until the trigger is dropped.
async fn hold_audit(broker: &TestBroker) {
    sqlx::raw_sql("CREATE TRIGGER hold_it BEFORE INSERT ON audit_entries FOR EACH ROW EXECUTE FUNCTION test_refuse()")
        .execute(&broker.state().pool).await.unwrap();
}

#[tokio::test]
async fn a_refused_consumption_record_cannot_dispatch() {
    let (broker, op) = pending().await;
    approve(&broker, &op).await;
    hold_audit(&broker).await;
    let ledger = Ledger::new(broker.state());
    assert!(matches!(
        ledger.consume(&op, op.scope(), request()).await,
        Err(Error::Unavailable)
    ));
}

#[tokio::test]
async fn an_approval_whose_entry_is_refused_is_not_made_later_either() {
    let (broker, op) = pending().await;
    let ledger = Ledger::new(broker.state());
    let mut auth = broker.enroll_soft_passkey().await;
    let (id, options) = ledger.begin(&op).await.unwrap();
    let credential = auth
        .do_authentication(TEST_ORIGIN.parse().unwrap(), options)
        .unwrap();
    hold_audit(&broker).await;
    let result = ledger.approve(&op, &id, &credential).await;
    sqlx::raw_sql("DROP TRIGGER hold_it ON audit_entries")
        .execute(&broker.state().pool)
        .await
        .unwrap();
    assert!(matches!(result, Err(Error::Unavailable)));
    // Nothing waits that could still say that it was approved, or make it so.
    let requests = &broker.state().requests;
    assert_eq!(requests.unwritten_entry_count().await.unwrap(), 0);
    let log = warden_broker::testkit::audit_text(&broker.state().pool).await;
    assert!(!log.contains(r#""outcome":"approved""#), "{log}");
    assert!(matches!(
        ledger.consume(&op, op.scope(), request()).await,
        Err(Error::Refused)
    ));
    assert!(matches!(ledger.status(&op).await, Ok(Status::Pending)));
}

#[tokio::test]
async fn an_unconfirmed_change_to_an_operation_is_not_called_unavailable() {
    let (broker, op) = pending().await;
    approve(&broker, &op).await;
    crate::unconfirmed::confirm_no_commit(&broker).await;
    let ledger = Ledger::new(broker.state());
    let consumed = ledger.consume(&op, op.scope(), request()).await.map(drop);
    let revoked = ledger.revoke(&op).await;
    for changed in [consumed, revoked] {
        crate::unconfirmed::assert_unknown(&changed.unwrap_err().to_string());
    }
}

#[tokio::test]
async fn revocation_during_final_launch_check_blocks_send() {
    use std::sync::atomic::{AtomicBool, Ordering};

    let (broker, op) = pending().await;
    approve(&broker, &op).await;
    let ledger = Ledger::new(broker.state());
    let scope = op.scope();
    let dispatch = ledger.consume(&op, scope, request()).await.unwrap();
    let exchanged = AtomicBool::new(false);
    let result = dispatch
        .run(
            || async {
                if exchanged.swap(false, Ordering::SeqCst) {
                    ledger.revoke(&op).await.unwrap();
                }
                Some(scope.clone())
            },
            async |guard| {
                exchanged.store(true, Ordering::SeqCst);
                assert!(matches!(guard.before_send().await, Err(Error::Refused)));
                None::<()>
            },
        )
        .await;
    assert!(matches!(result, Err(Error::Uncertain)));
}

#[tokio::test]
async fn lost_launch_during_exchange_blocks_application_send() {
    let (broker, op) = pending().await;
    approve(&broker, &op).await;
    let scope = op.scope();
    let dispatch = Ledger::new(broker.state())
        .consume(&op, scope, request())
        .await
        .unwrap();
    let active = std::sync::atomic::AtomicBool::new(true);
    let result = dispatch
        .run(
            || async {
                active
                    .load(std::sync::atomic::Ordering::SeqCst)
                    .then(|| scope.clone())
            },
            async |guard| {
                active.store(false, std::sync::atomic::Ordering::SeqCst);
                assert!(matches!(guard.before_send().await, Err(Error::Refused)));
                None::<()>
            },
        )
        .await;
    assert!(matches!(result, Err(Error::Uncertain)));
}
