//! What an approved call may do, against real PostgreSQL. Its approval on the owner's page is
//! tested with the launcher, in `native::nomad::exchange::launch`.
use crate::common::quiet;
use http::{Method, uri::PathAndQuery};
use warden_broker::{
    operation::{Error, Ledger, Sent, Status},
    requests::{Clock as _, FAR_FUTURE},
    testkit::{TEST_START, TestBroker},
};
use warden_broker_proto::{
    Id,
    operation::{Operation, Principal, Provider, Request, Scope, Transport},
};

static POST: Method = Method::POST;
static PATH: PathAndQuery = PathAndQuery::from_static("/v1/jobs");

fn request() -> Request<'static> {
    Request {
        transport: Transport::Http,
        method: &POST,
        host: None,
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
        target: Some("cluster".parse().unwrap()),
        provider: Some(Provider::Nomad {
            region: "global".into(),
            namespace: "build".into(),
        }),
        destination: "d".repeat(64).parse().unwrap(),
        authority: "e".repeat(64).parse().unwrap(),
        output: "f".repeat(64).parse().unwrap(),
        operation: Id::random(),
        nonce: Id::random(),
        issued: TEST_START,
        call: None,
        deployment: None,
        dispatch_before: TEST_START + 300,
        end_before: TEST_START + 900,
    };
    let op = Operation::bind(&scope, request(), TEST_START).unwrap();
    (broker, op)
}

async fn approve(broker: &TestBroker, op: &Operation) {
    broker.approve_call(op).await.unwrap();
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
                Sent::Answered(200)
            },
        )
        .await;
    assert_eq!(result.unwrap(), 200);
    assert_eq!(ledger.status(&op).await.unwrap(), Some(Status::Completed));
    assert!(consume().await.is_err());
    broker.state().requests.flush_waiting_entries().await;
    let events = broker.audit_events("proxy_operation").await;
    assert_eq!(
        events
            .iter()
            .map(|e| e["outcome"].as_str().unwrap())
            .collect::<Vec<_>>(),
        ["approved", "consumed", "completed"]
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
                    Sent::<u16>::Unknown
                }
            )
            .await,
        Err(Error::Uncertain)
    ));
    let broker = broker.restart().await;
    let ledger = Ledger::new(broker.state());
    assert_eq!(ledger.status(&op).await.unwrap(), Some(Status::Uncertain));
    assert!(ledger.consume(&op, scope, request()).await.is_err());
    assert!(broker.approve_call(&op).await.is_err());
    let mut again = scope.clone();
    again.operation = Id::random();
    let again = Operation::bind(&again, request(), TEST_START).unwrap();
    assert!(broker.approve_call(&again).await.is_err());
}

/// Consume the approval of `op` and have its send return `sent`.
async fn dispatched(ledger: Ledger<'_>, op: &Operation, sent: Sent<u16>) -> Result<u16, Error> {
    let scope = op.scope();
    let dispatch = ledger.consume(op, scope, request()).await.unwrap();
    dispatch
        .run(|| async { Some(scope.clone()) }, async |_| sent)
        .await
}

/// The phase of the only call, what ended it and the status of warden's refused login.
async fn row(broker: &TestBroker) -> (String, Option<String>, Option<i64>) {
    sqlx::query_as("SELECT phase, ended_by, login_status FROM proxy_operations")
        .fetch_one(&broker.state().pool)
        .await
        .unwrap()
}

#[tokio::test]
async fn never_sent_is_recorded_and_can_be_asked_again() {
    let (broker, op) = pending().await;
    approve(&broker, &op).await;
    let ledger = Ledger::new(broker.state());
    let sent = dispatched(ledger, &op, Sent::Never(Some(403))).await;
    assert!(matches!(sent, Err(Error::NeverSent(Some(403)))), "{sent:?}");
    assert_eq!(
        row(&broker).await,
        ("revoked".into(), Some("login refused".into()), Some(403))
    );
    let status = ledger.status(&op).await.unwrap();
    assert_eq!(status, Some(Status::NeverSent(Some(403))));
    broker.state().requests.flush_waiting_entries().await;
    let events = broker.audit_events("proxy_operation").await;
    let last = events.last().unwrap();
    assert_eq!(last["outcome"], "never-sent");
    assert_eq!(last["by"], "login refused");
    assert_eq!(last["http_status"], 403);
    // The approval is spent.
    assert!(ledger.consume(&op, op.scope(), request()).await.is_err());
    let mut again = op.scope().clone();
    again.operation = Id::random();
    again.nonce = Id::random();
    let again = Operation::bind(&again, request(), TEST_START).unwrap();
    approve(&broker, &again).await;
    let status = ledger.status(&again).await.unwrap();
    assert_eq!(status, Some(Status::Approved));
}

#[tokio::test]
async fn unknown_still_reads_as_uncertain() {
    let (broker, op) = pending().await;
    approve(&broker, &op).await;
    let ledger = Ledger::new(broker.state());
    let sent = dispatched(ledger, &op, Sent::Unknown).await;
    assert!(matches!(sent, Err(Error::Uncertain)), "{sent:?}");
    assert_eq!(row(&broker).await, ("consumed".into(), None, None));
}

#[tokio::test]
async fn a_revocation_during_a_refused_login_keeps_its_cause() {
    let (broker, op) = pending().await;
    approve(&broker, &op).await;
    let ledger = Ledger::new(broker.state());
    let scope = op.scope();
    let dispatch = ledger.consume(&op, scope, request()).await.unwrap();
    let result = dispatch
        .run(
            || async { Some(scope.clone()) },
            async |_| {
                ledger.revoke(&op).await.unwrap();
                Sent::<u16>::Never(Some(403))
            },
        )
        .await;
    assert!(matches!(result, Err(Error::Uncertain)), "{result:?}");
    let (_, ended_by, login) = row(&broker).await;
    assert_eq!((ended_by.as_deref(), login), (Some("owner"), None));
}

#[tokio::test]
async fn a_restart_revokes_what_was_approved_and_not_sent() {
    let (broker, op) = pending().await;
    approve(&broker, &op).await;
    let broker = broker.restart().await;
    let ledger = Ledger::new(broker.state());
    assert_eq!(ledger.status(&op).await.unwrap(), Some(Status::Revoked));
    assert!(ledger.consume(&op, op.scope(), request()).await.is_err());
    let events = broker.audit_events("proxy_operation").await;
    assert_eq!(events.last().unwrap()["outcome"], "revoked");
}

/// Its time was over before its launch closed, so it expired. A clock that is then set back
/// does not make it usable.
#[tokio::test]
async fn an_expired_call_of_a_closed_launch_stays_unusable() {
    let (broker, op) = pending().await;
    approve(&broker, &op).await;
    let ledger = Ledger::new(broker.state());
    let scope = op.scope();
    broker.clock.advance(900);
    ledger
        .close(&scope.principal, &scope.generation)
        .await
        .unwrap();
    assert_eq!(ledger.status(&op).await.unwrap(), Some(Status::Expired));
    broker.clock.set(TEST_START);
    assert_eq!(ledger.status(&op).await.unwrap(), Some(Status::Revoked));
    assert!(ledger.consume(&op, scope, request()).await.is_err());
}

/// A start with a wrong clock cannot tell which calls expired, so it calls none revoked.
#[tokio::test]
async fn a_restart_with_a_wrong_clock_ends_no_call() {
    let (broker, op) = pending().await;
    approve(&broker, &op).await;
    broker.clock.advance(900);
    let now = broker.clock.now();
    broker.clock.set(FAR_FUTURE);
    let broker = broker.restart().await;
    broker.clock.set(now);
    let status = Ledger::new(broker.state()).status(&op).await.unwrap();
    assert_eq!(status, Some(Status::Expired));
    broker.state().requests.flush_waiting_entries().await;
    assert_eq!(broker.audit_events("proxy_operation").await.len(), 1);
}

/// As a grant, a call that was not sent can be revoked whatever the time. One that was sent
/// and whose time is over is left alone: nothing of it runs.
#[tokio::test]
async fn the_owner_revokes_an_unsent_call_whatever_the_time() {
    for sent in [false, true] {
        let (broker, op) = quiet(pending()).await;
        approve(&broker, &op).await;
        let ledger = Ledger::new(broker.state());
        if sent {
            drop(ledger.consume(&op, op.scope(), request()).await.unwrap());
        }
        broker.clock.advance(900);
        assert!(ledger.cancel(&op).await.is_err());
        assert_eq!(ledger.revoke(&op).await.is_err(), sent);
        // The clock was wrong, and is set right.
        broker.clock.set(TEST_START);
        let status = if sent {
            Status::Uncertain
        } else {
            Status::Revoked
        };
        assert_eq!(ledger.status(&op).await.unwrap(), Some(status));
        assert!(ledger.consume(&op, op.scope(), request()).await.is_err());
    }
}

/// The database refuses a record that says two things about the end of an operation.
#[tokio::test]
async fn the_ledger_holds_no_contradiction() {
    let (broker, op) = pending().await;
    approve(&broker, &op).await;
    let pool = &broker.state().pool;
    let (answered, ended) = ("proxy_operations_answered", "proxy_operations_ended");
    for (change, constraint) in [
        ("phase='completed'", answered),
        ("http_status=200", answered),
        ("phase='consumed', http_status=200", answered),
        // A single call is over once it was answered.
        (
            "phase='revoked', stopped=true, ended_by='owner', http_status=200",
            answered,
        ),
        // The agent and the end of a launch leave a deployment whose plan was answered.
        (
            "deployment=true, phase='revoked', stopped=true, ended_by='agent', http_status=200",
            answered,
        ),
        (
            "phase='completed', http_status=0",
            "proxy_operations_http_status_check",
        ),
        ("phase='revoked'", ended),
        ("stopped=true", ended),
        ("ended_by='owner'", ended),
        // Of the call of a trusted app only.
        (
            "phase='revoked', stopped=true, ended_by='approver removed'",
            ended,
        ),
        (
            "stopped=true, ended_by='nobody'",
            "proxy_operations_ended_by_check",
        ),
    ] {
        let sql = format!("UPDATE proxy_operations SET {change}");
        let changed = sqlx::query(sqlx::AssertSqlSafe(sql)).execute(pool).await;
        let error = changed.unwrap_err();
        let refused = error.as_database_error().unwrap().constraint();
        assert_eq!(refused, Some(constraint), "{change}: {error}");
    }
    for by in [
        "owner",
        "automatic approval rule stopped",
        "agent key changed",
    ] {
        let revoked = "UPDATE proxy_operations SET deployment=true, phase='revoked',
                               stopped=true, ended_by=$1, http_status=200";
        sqlx::query(revoked).bind(by).execute(pool).await.unwrap();
    }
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
                std::future::pending::<Sent<u16>>().await
            },
        )
        .await;
    assert!(matches!(result, Err(Error::Uncertain)));
    assert_eq!(ledger.status(&op).await.unwrap(), Some(Status::Uncertain));
    let mut next = scope.clone();
    next.operation = Id::random();
    next.nonce = Id::random();
    let late = Operation::bind(&next, request(), TEST_START).unwrap();
    assert!(broker.approve_call(&late).await.is_err());
    next.generation = Id::random();
    let fresh = Operation::bind(&next, request(), TEST_START).unwrap();
    approve(&broker, &fresh).await;
    ledger.cancel(&fresh).await.unwrap();
    assert_eq!(ledger.status(&fresh).await.unwrap(), Some(Status::Revoked));
    assert!(ledger.consume(&fresh, &next, request()).await.is_err());
}

#[tokio::test]
async fn delegate_has_no_approval_ceiling_and_revocation_blocks_use() {
    let (broker, op) = pending().await;
    let ledger = Ledger::new(broker.state());
    let mut scope = op.scope().clone();
    scope.principal = Principal::Delegate("worker".parse().unwrap());
    scope.operation = Id::random();
    scope.nonce = Id::random();
    let op = Operation::bind(&scope, request(), TEST_START).unwrap();
    assert!(broker.approve_call(&op).await.is_err());
    broker.add_delegate("worker").await;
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
        .run(
            || async { Some(scope.clone()) },
            async |_| Sent::Answered(200),
        )
        .await;
    assert!(matches!(result, Err(Error::Refused)));
    ledger.revoke(&op).await.unwrap();
    assert_eq!(ledger.status(&op).await.unwrap(), Some(Status::Uncertain));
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
                Sent::<u16>::Unknown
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
        .run(
            || async { Some(changed.clone()) },
            async |_| Sent::Answered(200),
        )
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
                Sent::<u16>::Unknown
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
                Sent::<u16>::Unknown
            },
        )
        .await;
    assert!(matches!(result, Err(Error::Uncertain)));
}
