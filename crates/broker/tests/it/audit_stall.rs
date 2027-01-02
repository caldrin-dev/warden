//! Ending access does not wait for the audit log, however long the log takes.
//!
//! An append here hangs until the test lets it go, with no time limit of its own, as on a
//! disk that has stalled. What a change has done is read from the database while the log
//! still hangs. The timeouts only stop a test from hanging when the code under test is
//! wrong: they are far beyond anything correct code waits for.

use std::sync::Arc;
use std::time::Duration;

use axum::http::StatusCode;
use warden_broker::requests::{
    self, AuditOutcome, Clock, RequestError, RequestLimits, SystemClock,
};
use warden_broker::testkit::{FakeBackend, TestBroker};
use warden_broker_proto::{AgentName, Id, RequestStatus, Window};

use warden_broker::testkit::wait::{HANG, within_hang};

use crate::common::hung::{HungLog, SHORT_STATEMENT, USUAL_STATEMENT};

/// How long a change waits for its entries here: shorter than the real 2 s, so that these
/// tests do not wait it out. The log hangs throughout, so the change gives up the same way
/// however long it waits.
const SHORT_WRITE_WAIT: Duration = Duration::from_millis(5);

fn bot() -> AgentName {
    AgentName::try_from("bot".to_owned()).unwrap()
}

/// Wait until `query`, which counts rows, finds one.
async fn until_row(broker: &TestBroker, query: &'static str, what: &str) {
    tokio::time::timeout(HANG, async {
        while sqlx::query_scalar::<_, i64>(query)
            .fetch_one(&broker.state().pool)
            .await
            .unwrap()
            == 0
        {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap_or_else(|_| panic!("{what}, with an append held"));
}

async fn has_entry(broker: &TestBroker, kind: &str) -> bool {
    broker.audit_types().await.iter().any(|t| t == kind)
}

async fn until_recorded(broker: &TestBroker, kind: &str) {
    tokio::time::timeout(HANG, async {
        while !has_entry(broker, kind).await {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap_or_else(|_| panic!("no {kind} entry"));
}

/// A broker with agent `bot` (its key returned too), holding an approved API grant.
async fn api_grant() -> (TestBroker, String, Id) {
    let broker = TestBroker::new().await;
    broker
        .backend
        .set_api_secret(FakeBackend::example_api_secret(), "not-a-real-secret");
    let key = broker.add_agent("bot").await;
    let (created, token) = broker
        .create_request(
            "bot",
            TestBroker::api_request("github", "list issues", Window::M15),
        )
        .await;
    until_recorded(&broker, "notified").await;
    let approved = broker.approve(&token, Window::M15).await;
    assert_eq!(approved.status, StatusCode::OK, "{}", approved.body);
    let status = broker
        .state()
        .requests
        .status(&bot(), &created.id, Duration::ZERO)
        .await
        .unwrap();
    let RequestStatus::Approved(view) = status else {
        panic!("expected approved");
    };
    broker
        .state()
        .requests
        .set_audit_write_wait(SHORT_WRITE_WAIT)
        .await;
    (broker, key, view.grant_id)
}

/// Have the log hang, and start a change that gives access. Its append hangs with the write
/// lock held when this returns: the writer that whatever ends access must get past. It hangs
/// until [`HungLog::end_one_before`] ends it, and each append after it for a shorter time.
async fn other_writer_hangs(broker: &TestBroker) -> HungLog {
    let state = broker.state();
    state.audit.set_statement_wait(USUAL_STATEMENT);
    state.requests.set_audit_write_wait(SHORT_WRITE_WAIT).await;
    let hung = HungLog::new(&state.pool).await;
    let passkeys = state.passkeys.clone();
    drop(tokio::spawn(async move {
        passkeys.create_enrollment_code().await
    }));
    hung.until_hung(1).await;
    state.audit.set_statement_wait(SHORT_STATEMENT);
    hung
}

/// The entry `kind`, which waits, is written once the log answers again.
async fn follows_once_it_answers(broker: &TestBroker, hung: HungLog, kind: &str) {
    assert!(!has_entry(broker, kind).await, "the log hangs");
    hung.let_go().await;
    broker.state().audit.set_statement_wait(USUAL_STATEMENT);
    within_hang("writing what waits", async {
        while !has_entry(broker, kind).await {
            // As the sweep does.
            broker.state().requests.flush_waiting_entries().await;
        }
    })
    .await;
}

#[tokio::test]
async fn revoking_a_grant_commits_and_answers_while_the_log_hangs() {
    let (broker, key, grant) = api_grant().await;
    let hung = other_writer_hangs(&broker).await;

    let requests = &broker.state().requests;
    let revoke = Box::pin(hung.end_one_before(requests.revoke_grant(&grant, "owner")));
    let revoke = within_hang("revoking", revoke).await;
    assert_eq!(revoke.unwrap(), AuditOutcome::Missing);
    // Its own append hung too.
    hung.until_hung(2).await;
    let refused = broker
        .api_post_json(
            &key,
            &format!("/v1/grants/{grant}/http"),
            &serde_json::json!({"method": "GET", "url": "https://api.example.com/x", "headers": []}),
        )
        .await;
    assert_eq!(refused.status, StatusCode::CONFLICT, "{}", refused.body);
    follows_once_it_answers(&broker, hung, "grant_revoked").await;
}

#[tokio::test]
async fn revoking_an_agent_commits_and_answers_while_the_log_hangs() {
    let (broker, key, _grant) = api_grant().await;
    let hung = other_writer_hangs(&broker).await;

    let requests = &broker.state().requests;
    let bot = bot();
    let revoke = Box::pin(hung.end_one_before(requests.revoke_agent(&bot)));
    let revoke = within_hang("revoking", revoke).await;
    assert_eq!(revoke.unwrap(), AuditOutcome::Missing);
    hung.until_hung(2).await;
    until_row(
        &broker,
        "SELECT COUNT(*) FROM grants WHERE revoked_at IS NOT NULL",
        "its grant was not revoked",
    )
    .await;
    let refused = broker.api_get(&key, "/v1/grants").await;
    assert_eq!(refused.status, StatusCode::UNAUTHORIZED, "{}", refused.body);
    follows_once_it_answers(&broker, hung, "agent_revoked").await;
}

/// What `warden-server agent revoke` does, from a process of its own.
#[tokio::test]
async fn the_agent_revoke_command_path_commits_and_answers_while_the_log_hangs() {
    let (broker, key, _grant) = api_grant().await;
    let audit = broker.state().audit.clone();
    let hung = other_writer_hangs(&broker).await;

    let pool = &broker.state().pool;
    let bot = bot();
    let revoke =
        Box::pin(hung.end_one_before(requests::revoke_agent(pool, &bot, broker.clock.now())));
    let revoked = within_hang("revoking", revoke).await.unwrap();
    let refused = broker.api_get(&key, "/v1/grants").await;
    assert_eq!(refused.status, StatusCode::UNAUTHORIZED, "{}", refused.body);

    let clock: Arc<dyn Clock> = Arc::new(SystemClock);
    let writing =
        requests::write_entries_within(pool, &audit, &revoked.entries, &clock, SHORT_WRITE_WAIT);
    let written = within_hang("writing the entries", writing).await;
    assert_eq!(written.outcome, AuditOutcome::Missing);
    hung.until_hung(2).await;
    assert_ne!(requests::unwritten_entries(pool).await.unwrap().len(), 0);
    follows_once_it_answers(&broker, hung, "agent_revoked").await;
}

#[tokio::test]
async fn denying_commits_and_answers_while_the_log_hangs() {
    let broker = TestBroker::new().await;
    broker.add_agent("bot").await;
    let (_, to_deny) = broker
        .create_request("bot", TestBroker::pi_request("restart", Window::M15))
        .await;
    until_recorded(&broker, "notified").await;
    let hung = other_writer_hangs(&broker).await;

    let denied = Box::pin(hung.end_one_before(broker.state().requests.deny(&to_deny)));
    let denied = within_hang("denying", denied).await;
    assert_eq!(denied.unwrap(), AuditOutcome::Missing);
    hung.until_hung(2).await;
    until_row(
        &broker,
        "SELECT COUNT(*) FROM requests WHERE status = 'denied'",
        "the request was not denied",
    )
    .await;
    follows_once_it_answers(&broker, hung, "denied").await;
}

/// The sweep drives expiry and the writing of waiting entries: a refusal count that
/// cannot be written must hold up neither.
#[tokio::test]
async fn the_sweep_goes_on_while_a_refusal_count_is_held() {
    let broker = TestBroker::with_request_limits(RequestLimits {
        max_pending: 1,
        max_new: 10,
        window_secs: 600,
    })
    .await;
    broker.add_agent("bot").await;
    broker
        .create_request("bot", TestBroker::pi_request("restart", Window::M15))
        .await;
    until_recorded(&broker, "notified").await;
    broker
        .backend
        .set_api_secret(FakeBackend::example_api_secret(), "not-a-real-secret");
    // The first refusal is recorded at once, and the second is counted.
    for _ in 0..2 {
        let refused = TestBroker::api_request("github", "list issues", Window::M15);
        let got = broker.state().requests.create(&bot(), refused).await;
        assert!(matches!(got, Err(RequestError::Limited(_))));
    }
    let audit = broker.state().audit.clone();
    let stall = audit.stall_appends(|event| {
        matches!(
            event,
            warden_broker::audit::AuditEvent::RequestLimited { .. }
        )
    });

    // The count is due, and the sweep gets held writing it.
    broker.clock.advance(60);
    let (stop, stopped) = tokio::sync::watch::channel(false);
    let sweeper = tokio::spawn(requests::sweep_loop(
        broker.state().requests.clone(),
        Duration::from_millis(10),
        stopped,
    ));
    stall.until_holding(1).await;

    // Later ticks still expire a request and write its entry.
    broker.clock.advance(1800);
    until_row(
        &broker,
        "SELECT COUNT(*) FROM requests WHERE status = 'expired'",
        "the sweep did not expire the request",
    )
    .await;
    until_recorded(&broker, "expired").await;
    tokio::time::timeout(HANG, async {
        while broker
            .state()
            .requests
            .unwritten_entry_count()
            .await
            .unwrap()
            > 0
        {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("the sweep did not write the waiting entry");
    assert_eq!(stall.holding(), 1);

    drop(stall);
    stop.send(true).unwrap();
    sweeper.await.unwrap();
}
