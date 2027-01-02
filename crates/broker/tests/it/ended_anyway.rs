//! What ends access takes effect whatever keeps the audit log from taking its entry. The
//! entry waits, the owner's page says so, and it is in the log once when that works again.

use std::sync::Arc;
use std::time::Duration;

use warden_broker::approval::passkeys::Assertion;
use warden_broker::audit::{self, AuditEvent};
use warden_broker::requests::{
    self, AuditOutcome, Clock, FAR_FUTURE, RequestError, Requests, sha256_hex,
};
use warden_broker::testkit::{
    TestBroker, break_audit_log, hold_write_lock, repair_audit_log, wait,
};
use warden_broker_proto::{
    AgentName, CreateRequest, GrantAccess, GrantView, Id, RequestStatus, SshGrant, UnixUser,
    Window, fingerprint,
};

use crate::common::hung::HungLog;

/// What keeps the log from taking an entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Fault {
    /// The chain does not end with the last entry recorded.
    Refused,
    /// The database refuses each insert, as without the INSERT grant.
    Insert,
    /// The clock can date no entry.
    Clock,
    /// Each insert hangs in the database, with the write lock held.
    Hang,
}

/// How long what ends access waits for a log that hangs here: shorter than the real 2 s, and
/// given up in the same way.
const HUNG_WRITE: Duration = Duration::from_millis(5);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Ending {
    RevokeGrant,
    RevokeAgent,
    /// `warden-server agent revoke`.
    RevokeAgentCommand,
    Deny,
    Cancel,
    Expire,
}

impl Ending {
    /// Whether what ends was given before.
    fn is_of_a_grant(self) -> bool {
        matches!(
            self,
            Self::RevokeGrant | Self::RevokeAgent | Self::RevokeAgentCommand
        )
    }

    /// How the request ends, and the kind of the entry that says so.
    fn expected(self) -> (RequestStatus, &'static str) {
        match self {
            Self::RevokeGrant => (RequestStatus::Revoked, "grant_revoked"),
            Self::RevokeAgent | Self::RevokeAgentCommand => {
                (RequestStatus::Revoked, "agent_revoked")
            }
            Self::Deny => (RequestStatus::Denied, "denied"),
            Self::Cancel => (RequestStatus::Cancelled, "request_cancelled"),
            Self::Expire => (RequestStatus::Expired, "expired"),
        }
    }

    /// How many entries it makes. Revoking an agent also says which of its requests ended.
    fn entries(self) -> usize {
        1 + usize::from(matches!(self, Self::RevokeAgent | Self::RevokeAgentCommand))
    }

    /// How many appends hang in its case: that of the denial, that of the ending, and after
    /// each the one that tries again to write what waits. The command leaves its own entries
    /// to the latter.
    fn hangs(self) -> i64 {
        4 - i64::from(self == Self::RevokeAgentCommand)
    }
}

/// An agent of its own for each ending, with two requests: the first is denied, then the
/// second ends as `ending` says.
struct Case {
    ending: Ending,
    agent: AgentName,
    first: (Id, String),
    second: (Id, String),
}

/// The two requests of an agent.
fn asked() -> [CreateRequest; 2] {
    [
        TestBroker::commit_signing_request("first", Window::D30),
        TestBroker::pi_request("second", Window::H1),
    ]
}

impl Case {
    async fn new(broker: &TestBroker, ending: Ending, name: &str) -> Self {
        broker.add_agent(name).await;
        let [first, second] = asked();
        let (first, first_token) = broker.create_request(name, first).await;
        let (second, second_token) = broker.create_request(name, second).await;
        Self {
            ending,
            agent: name.parse().unwrap(),
            first: (first.id, first_token),
            second: (second.id, second_token),
        }
    }

    /// The case of another agent, whose requests are stored as those of `self` are. The broker
    /// notified nobody of them, and the log has no entry of them.
    async fn another(&self, broker: &TestBroker, ending: Ending, name: &str) -> Self {
        broker.add_agent(name).await;
        let agent: AgentName = name.parse().unwrap();
        let store = async |like: &Id, asked: CreateRequest| {
            let (id, token) = (Id::random(), Id::random().to_string());
            let stored = sqlx::query(
                "INSERT INTO requests (id, agent, fingerprint, dedupe_key, body, \
                     approval_token_hash, status, created_at, expires_at) \
                 SELECT $1, $2, $3, $2 || substr(dedupe_key, length(agent) + 1), $4, $5, \
                     status, created_at, expires_at \
                 FROM requests WHERE id = $6",
            )
            .bind(id.as_str())
            .bind(name)
            .bind(fingerprint(&agent, &asked).as_str())
            .bind(serde_json::to_string(&asked).unwrap())
            .bind(sha256_hex(&token))
            .bind(like.as_str())
            .execute(&broker.state().pool)
            .await
            .unwrap();
            assert_eq!(stored.rows_affected(), 1);
            (id, token)
        };
        let [first, second] = asked();
        Self {
            ending,
            first: store(&self.first.0, first).await,
            second: store(&self.second.0, second).await,
            agent,
        }
    }

    /// Approve the second request, as the page does once the passkey has signed.
    async fn approve(&self, broker: &TestBroker) {
        let now = broker.clock.now();
        let grant = GrantView {
            grant_id: Id::random(),
            not_before: now,
            not_after: now + 900,
            withheld: None,
            access: GrantAccess::Ssh(SshGrant {
                certificate: "ssh-ed25519-cert-v01@openssh.com AAAA".to_owned(),
                host: "192.0.2.10".to_owned(),
                port: 22,
                user: UnixUser::try_from("alice".to_owned()).unwrap(),
                host_keys: vec![],
            }),
        };
        let state = broker.state();
        let assertion = Assertion::by_test_passkey(&state.pool, "passkey").await;
        let (token, requests) = (&self.second.1, &state.requests);
        let approved = requests.mark_approved(token, Window::M15, grant, assertion, &[]);
        Box::pin(approved).await.unwrap();
    }

    async fn status(&self, broker: &TestBroker, id: &Id) -> RequestStatus {
        let requests = &broker.state().requests;
        let status = requests.status(&self.agent, id, Duration::ZERO).await;
        status.unwrap()
    }

    /// End the second request. Returns what the owner is told of the entry, if anything.
    async fn end(&self, broker: &TestBroker, fault: Fault) -> Option<AuditOutcome> {
        let requests = &broker.state().requests;
        let pool = &broker.state().pool;
        let (id, token) = &self.second;
        match self.ending {
            Ending::RevokeGrant => {
                // From the table: nothing is live by an unusable clock.
                let grant: String = sqlx::query_scalar("SELECT id FROM grants WHERE agent = $1")
                    .bind(self.agent.as_str())
                    .fetch_one(pool)
                    .await
                    .unwrap();
                let grant = Id::try_from(grant).unwrap();
                Some(requests.revoke_grant(&grant, "owner").await.unwrap())
            }
            Ending::RevokeAgent => Some(requests.revoke_agent(&self.agent).await.unwrap()),
            Ending::RevokeAgentCommand => {
                let clock: Arc<dyn Clock> = Arc::clone(&broker.clock) as _;
                let revoked = requests::revoke_agent(pool, &self.agent, clock.now())
                    .await
                    .unwrap();
                let (audit, entries) = (&broker.state().audit, &revoked.entries);
                let written = if fault == Fault::Hang {
                    requests::write_entries_within(pool, audit, entries, &clock, HUNG_WRITE).await
                } else {
                    requests::write_entries(pool, audit, entries, &clock).await
                };
                Some(written.outcome)
            }
            Ending::Deny => Some(requests.deny(token).await.unwrap()),
            Ending::Cancel => {
                requests.cancel(&self.agent, id).await.unwrap();
                None
            }
            Ending::Expire => {
                broker.clock.advance(24 * 3600);
                assert_eq!(requests.sweep_expired().await.unwrap(), 1);
                None
            }
        }
    }
}

async fn sql(broker: &TestBroker, statement: &'static str) {
    sqlx::raw_sql(statement)
        .execute(&broker.state().pool)
        .await
        .unwrap();
}

/// Bring `fault` about. What this returns is part of it.
async fn begin_fault(broker: &TestBroker, fault: Fault) -> Option<HungLog> {
    let pool = &broker.state().pool;
    match fault {
        Fault::Refused => break_audit_log(pool).await,
        Fault::Insert => {
            sql(
                broker,
                "CREATE TRIGGER refuse_it BEFORE INSERT ON audit_entries \
                 FOR EACH ROW EXECUTE FUNCTION test_refuse()",
            )
            .await;
        }
        Fault::Clock => broker.clock.set(FAR_FUTURE),
        Fault::Hang => {
            let state = broker.state();
            state.requests.set_audit_write_wait(HUNG_WRITE).await;
            return Some(HungLog::new(pool).await);
        }
    }
    None
}

/// End `fault`, which began at `now` with `hung`.
async fn end_fault(broker: &TestBroker, fault: Fault, now: i64, hung: Option<HungLog>) {
    match fault {
        Fault::Refused => repair_audit_log(&broker.state().pool).await,
        Fault::Insert => sql(broker, "DROP TRIGGER refuse_it ON audit_entries").await,
        Fault::Clock => broker.clock.set(now),
        Fault::Hang => hung.unwrap().let_go().await,
    }
}

/// How many entries the owner's page says are not in the log.
async fn warned_of(broker: &TestBroker) -> Option<usize> {
    let page = broker.get("/grants").await;
    let (_, warning) = page.body.split_once("Not in the audit log. </strong>")?;
    let (count, _) = warning.split_once(" audit log entries ").unwrap();
    Some(count.parse().unwrap())
}

async fn waiting(requests: &Requests) -> usize {
    let count = requests.unwritten_entry_count().await.unwrap();
    usize::try_from(count).unwrap()
}

/// Deny the first request of `case`, and end its second while the append of that denial hangs
/// with the write lock held. The append ends only once the ending is seen waiting for the lock,
/// and each append after it once it hangs. When all have, no writer is left that could wait for
/// the lock in the place of the next ending.
async fn ends_behind_a_hung_append(
    broker: &TestBroker,
    case: &Case,
    hung: &HungLog,
) -> (Result<AuditOutcome, RequestError>, Option<AuditOutcome>) {
    let state = broker.state();
    let pool = &state.pool;
    let before = hung.count().await;
    let ending = async {
        hung.until_hung(before + 1).await;
        hung.end_one_before(case.end(broker, Fault::Hang)).await
    };
    let all = before + case.ending.hangs();
    let later_appends = async {
        for count in before + 2..=all {
            hung.until_hung(count).await;
            hung.end_one().await;
        }
    };
    let denial = state.requests.deny(&case.first.1);
    let (denied, ended, ()) = tokio::join!(denial, ending, later_appends);
    // And the last leaves the lock to the next, with the log as it was.
    let other = hold_write_lock(pool).await;
    other.rollback().await.unwrap();
    assert_eq!(hung.count().await, all, "appends that hung");
    (denied, ended)
}

/// The kinds of the entries in the log after number `before`, then of those that wait. One
/// statement reads both, so an entry that is being moved is in one of the two.
async fn new_and_waiting(pool: &sqlx::PgPool, before: u64) -> Vec<String> {
    sqlx::query_scalar(
        "SELECT kind FROM ( \
             SELECT 1 AS place, seq AS id, line::jsonb -> 'event' ->> 'type' AS kind \
             FROM audit_entries WHERE seq > $1 \
             UNION ALL SELECT 2, id, event::jsonb ->> 'type' FROM unwritten_audit) entries \
         WHERE kind <> 'error' ORDER BY place, id",
    )
    .bind(i64::try_from(before).unwrap())
    .fetch_all(pool)
    .await
    .unwrap()
}

/// Deny the first request of `case`, then end its second, with `fault`. Access has ended and
/// the entries wait, after the `before` that did already. Returns how many wait now.
async fn ends(
    broker: &TestBroker,
    case: &Case,
    (fault, hung): (Fault, Option<&HungLog>),
    before: usize,
) -> usize {
    let what = format!("{:?} with {fault:?}", case.ending);
    let requests = &broker.state().requests;
    let (denied, outcome) = if let Some(hung) = hung {
        Box::pin(ends_behind_a_hung_append(broker, case, hung)).await
    } else {
        let denied = requests.deny(&case.first.1).await;
        assert_eq!(waiting(requests).await, before + 1, "{what}");
        (denied, case.end(broker, fault).await)
    };
    assert_eq!(denied.unwrap(), AuditOutcome::Missing, "{what}");
    if let Some(outcome) = outcome {
        assert_eq!(outcome, AuditOutcome::Missing, "{what}");
    }
    let after = before + 1 + case.ending.entries();
    assert_eq!(waiting(requests).await, after, "{what}");
    if fault != Fault::Clock {
        let status = case.status(broker, &case.second.0).await;
        assert_eq!(status, case.ending.expected().0, "{what}");
    }
    assert_eq!(warned_of(broker).await, Some(after), "{what}");
    after
}

/// Do each of `endings` with `fault`, on one broker. Access has ended and the entries wait.
/// They are written once the fault is gone, in order.
async fn all_end(fault: Fault, endings: &[Ending]) {
    let broker = TestBroker::new().await;
    let (first, others) = endings.split_first().unwrap();
    let mut cases = vec![Case::new(&broker, *first, "bot-0").await];
    for (ending, n) in others.iter().zip(1..) {
        let name = format!("bot-{n}");
        let case = cases[0].another(&broker, *ending, &name).await;
        cases.push(case);
    }
    broker.wait_for_audit_kind("notified", 2).await;
    for case in cases.iter().filter(|case| case.ending.is_of_a_grant()) {
        case.approve(&broker).await;
    }
    let requests = &broker.state().requests;
    let pool = &broker.state().pool;
    let before = audit::verify(pool).await.unwrap().seq;
    let now = broker.clock.now();

    let hung = begin_fault(&broker, fault).await;
    let mut entries = 0;
    for case in &cases {
        entries = Box::pin(ends(&broker, case, (fault, hung.as_ref()), entries)).await;
    }

    end_fault(&broker, fault, now, hung).await;
    for case in &cases {
        let what = format!("{:?} with {fault:?}", case.ending);
        let status = case.status(&broker, &case.second.0).await;
        assert_eq!(status, case.ending.expected().0, "{what}");
        let status = case.status(&broker, &case.first.0).await;
        assert_eq!(status, RequestStatus::Denied, "{what}");
    }
    // The write that hung goes on once it is let go, and moves entries at once.
    if fault != Fault::Hang {
        assert_eq!(audit::verify(pool).await.unwrap().seq, before, "{fault:?}");
    }
    let all = new_and_waiting(pool, before).await;
    assert_eq!(all.len(), entries, "{fault:?}: {all:?}");
    // As the sweep does. One pass writes all that waits, except that a sweep leaves it to a
    // write that is under way, and one that hung ends its pass at the entry that it could not
    // write. Whatever moves an entry, it is always in one of the two, once and in order.
    requests.set_audit_write_wait(wait::HANG).await;
    let passes = wait::within_hang("writing what waits", async {
        let mut passes = 0;
        while waiting(requests).await > 0 {
            requests.flush_waiting_entries().await;
            passes += 1;
            assert_eq!(new_and_waiting(pool, before).await, all, "{fault:?}");
        }
        passes
    })
    .await;
    if fault != Fault::Hang {
        assert_eq!(passes, 1, "{fault:?}");
    }
    assert_eq!(warned_of(&broker).await, None, "{fault:?}");
    audit::verify(pool).await.unwrap();
    let written: Vec<String> = warden_broker::testkit::audit_entries(pool)
        .await
        .iter()
        .skip(usize::try_from(before).unwrap())
        .map(|line| line["event"]["type"].as_str().unwrap().to_owned())
        .filter(|kind| kind != "error")
        .collect();
    assert_eq!(written.len(), entries, "{fault:?}: {written:?}");
    let mut left = written.as_slice();
    for case in &cases {
        let (of_it, after) = left.split_at(1 + case.ending.entries());
        let expected = ["denied", case.ending.expected().1];
        assert_eq!(of_it[..2], expected, "{:?}: {written:?}", case.ending);
        left = after;
    }
}

/// Expiring comes last, as it moves the clock by a day.
const EVERY: [Ending; 6] = [
    Ending::RevokeGrant,
    Ending::RevokeAgent,
    Ending::RevokeAgentCommand,
    Ending::Deny,
    Ending::Cancel,
    Ending::Expire,
];

/// What waited in memory and in the database when the server stops is stored once.
#[tokio::test]
async fn a_clean_stop_stores_what_waits_in_memory_once() {
    let broker = TestBroker::new().await;
    let state = broker.state();
    let ended = |n: usize| AuditEvent::Error {
        context: "test".to_owned(),
        message: format!("event {n}"),
    };
    break_audit_log(&state.pool).await;
    assert!(state.audit.append_late(ended(0)).await);
    sql(&broker, "ALTER TABLE unwritten_audit RENAME TO away").await;
    for n in 1..4 {
        assert!(!state.audit.append_late(ended(n)).await);
    }
    sql(&broker, "ALTER TABLE away RENAME TO unwritten_audit").await;
    repair_audit_log(&state.pool).await;

    for _ in 0..2 {
        state.requests.flush_held_at_shutdown().await;
        assert_eq!(state.audit.queued_entries(), 0);
    }
    // The next start writes what waited in the database.
    state.requests.flush_waiting_entries().await;
    audit::verify(&state.pool).await.unwrap();
    let written = warden_broker::testkit::audit_entries(&state.pool).await;
    let messages: Vec<_> = written
        .iter()
        .map(|line| line["event"]["message"].as_str().unwrap())
        .filter(|message| message.starts_with("event "))
        .collect();
    assert_eq!(messages, ["event 1", "event 2", "event 3", "event 0"]);
}

#[tokio::test]
async fn access_ends_with_a_refused_chain() {
    Box::pin(all_end(Fault::Refused, &EVERY)).await;
}

#[tokio::test]
async fn access_ends_when_inserts_into_the_log_are_refused() {
    Box::pin(all_end(Fault::Insert, &EVERY)).await;
}

/// Nothing expires by an unusable clock, as it would only until that is repaired.
#[tokio::test]
async fn access_ends_with_an_unusable_clock() {
    Box::pin(all_end(Fault::Clock, &EVERY[..5])).await;
}

/// Two appends hang one after the other, each with the write lock held: that of one before the
/// ending, and that of the ending. The database ends each, which is the test's doing here, as
/// waiting for its limit takes longer. The limit is checked.
#[tokio::test]
async fn access_ends_while_appends_hang() {
    Box::pin(all_end(Fault::Hang, &EVERY)).await;
}
