//! Each cause that can end a call while it waits for the owner, brought about for real: History,
//! the answer to the agent and the audit log name the same one.

use futures_util::future::join_all;

use super::access::history;
use super::{Fixture, StatusCode, json, request, within_hang};

/// What ends the call.
#[derive(Debug, Clone, Copy, PartialEq)]
enum End {
    Denied,
    Withdrawn,
    CallerLeft,
    Closed,
    Lapsed,
    Restarted,
    AgentRevoked,
    NoAnswer,
    NotNotified,
}

/// An end with the status, the cause and the reason that the agent reads, what History says, and
/// the kind of the audit entry.
type Told = (
    End,
    &'static str,
    &'static str,
    &'static str,
    &'static str,
    &'static str,
);

const CAUSES: [Told; 9] = [
    (
        End::Denied,
        "denied",
        "owner",
        "the owner denied it",
        "Denied by owner",
        "denied",
    ),
    (
        End::Withdrawn,
        "cancelled",
        "agent",
        "the agent withdrew it",
        "Cancelled by the agent.",
        "request_cancelled",
    ),
    (
        End::CallerLeft,
        "cancelled",
        "caller timeout",
        "the command stopped waiting, or lost contact with warden, before the owner decided",
        "The command stopped waiting, or lost contact with warden, before you answered.",
        "request_ended",
    ),
    (
        End::Closed,
        "cancelled",
        "launch closed",
        "its launch ended before the owner decided",
        "Its launch ended before you answered.",
        "request_ended",
    ),
    (
        End::Lapsed,
        "cancelled",
        "launch not renewed",
        "its launch was not renewed, so it ended before the owner decided",
        "Its launch was not renewed, so it ended before you answered.",
        "request_ended",
    ),
    (
        End::Restarted,
        "cancelled",
        "broker restarted",
        "the broker restarted before the owner decided",
        "The broker restarted before you answered.",
        "request_ended",
    ),
    (
        End::AgentRevoked,
        "revoked",
        "agent revoked",
        "this agent was revoked before the owner decided",
        "Its agent was revoked before you answered.",
        "agent_revoked",
    ),
    (
        End::NoAnswer,
        "expired",
        "no answer",
        "the owner did not answer within 30 minutes",
        "You did not answer within 30 minutes.",
        "expired",
    ),
    (
        End::NotNotified,
        "error",
        "not notified",
        "the owner could not be notified",
        "warden could not notify you of it.",
        "notify_failed",
    ),
];

/// Ask for a call in `f` and bring about `end`, which needs no time and ends no other call.
async fn end_at_once(f: &Fixture, end: End) {
    let (reference, url, _) = f.propose().await;
    let done = match end {
        End::Denied => f.broker.post_json(&format!("{url}/deny"), &json!({})).await,
        End::Withdrawn => f.post("cancel", &reference).await,
        End::CallerLeft => f.post("abandon", &reference).await,
        End::Closed => f.post("close", &json!({"generation":f.generation})).await,
        End::AgentRevoked => {
            let requests = &f.broker.state().requests;
            requests.revoke_agent(&f.agent).await.unwrap();
            return;
        }
        _ => unreachable!("{end:?} takes time or the whole broker"),
    };
    assert!(done.status.is_success(), "{end:?}: {}", done.body);
}

/// Ask for a call of which the owner cannot be notified.
async fn end_untold(f: &Fixture) {
    f.broker.capture.set_outage(true);
    let mut done = f.broker.state().requests.bus().subscribe();
    let create = json!({"generation": f.generation, "request": request()});
    let created = f.post("create", &create).await;
    assert_eq!(created.status, StatusCode::OK, "{}", created.body);
    within_hang("the notification to fail", done.recv())
        .await
        .unwrap();
    f.broker.capture.set_outage(false);
}

/// Ask for a call in each of the two launches, of which only `unanswered` is renewed.
async fn end_over_time(lapsed: &Fixture, unanswered: &Fixture) {
    let (clock, requests) = (&lapsed.broker.clock, &lapsed.broker.state().requests);
    lapsed.propose().await;
    unanswered.propose().await;
    clock.advance(800);
    unanswered.renew().await;
    clock.advance(100);
    assert_eq!(requests.sweep_launches().await.unwrap(), 1);
    clock.advance(700);
    unanswered.renew().await;
    clock.advance(200);
    assert_eq!(requests.sweep_expired().await.unwrap(), 1);
}

async fn only_request(f: &Fixture) -> String {
    sqlx::query_scalar("SELECT id FROM requests WHERE agent = $1")
        .bind(f.launcher())
        .fetch_one(&f.broker.state().pool)
        .await
        .unwrap()
}

/// The kinds of entry that say what ended a request.
const KINDS: [&str; 5] = [
    "denied",
    "request_cancelled",
    "request_ended",
    "expired",
    "notify_failed",
];

/// Assert that the one call of `f` reads everywhere as `told` says, once `of_kind` entries of
/// that kind are written.
async fn assert_reads(f: &Fixture, told: Told, of_kind: usize) {
    let (end, status, by, reason, said, kind) = told;
    let id = only_request(f).await;
    let history = history(f).await;
    assert!(history.contains(said), "{end:?}: {history}");

    let answer = f.api("GET", &format!("/v1/requests/{id}")).await;
    if end == End::AgentRevoked {
        // It is told nothing at all any more, so only the owner reads the cause.
        assert_eq!(answer.status, StatusCode::UNAUTHORIZED, "{}", answer.body);
    } else {
        assert_eq!(answer.json()["status"], status, "{end:?}");
        let cause = json!({"by": by, "reason": reason});
        assert_eq!(answer.json()["ended"], cause, "{end:?}");
    }
    let stored: (String, String) =
        sqlx::query_as("SELECT status, ended_by FROM requests WHERE id = $1")
            .bind(&id)
            .fetch_one(&f.broker.state().pool)
            .await
            .unwrap();
    assert_eq!(stored, (status.to_owned(), by.to_owned()), "{end:?}");

    let mut entries = f.broker.wait_for_audit_kind(kind, of_kind).await;
    assert_eq!(entries.len(), of_kind, "{end:?}: {entries:?}");
    if kind == "agent_revoked" {
        assert_eq!(entries[0]["agent"], f.launcher());
    } else {
        entries.retain(|entry| entry["id"] == id);
        assert_eq!(entries.len(), 1, "{end:?}: {entries:?}");
    }
    if kind == "request_ended" {
        assert_eq!(entries[0]["by"], by, "{end:?}");
    }
    // No other entry says that something else ended it.
    for other in KINDS {
        let entries = f.broker.audit_events(other).await;
        let count = entries.iter().filter(|entry| entry["id"] == id).count();
        assert_eq!(count, usize::from(other == kind), "{end:?}: {other}");
    }
}

/// How many of `ends` leave an entry of `kind`.
fn count_of(kind: &str, ends: &[Told]) -> usize {
    ends.iter().filter(|told| told.5 == kind).count()
}

#[tokio::test]
async fn every_cause_reads_the_same_everywhere() {
    // The broker restarts last, and only for one launch that is registered then.
    let mut causes = CAUSES.to_vec();
    let last = CAUSES.iter().position(|told| told.0 == End::Restarted);
    let restarted = causes.remove(last.unwrap());
    let launches = Fixture::several(causes.len()).await;
    let f = |end: End| &launches[causes.iter().position(|told| told.0 == end).unwrap()];
    end_untold(f(End::NotNotified)).await;
    let at_once = [
        End::Denied,
        End::Withdrawn,
        End::CallerLeft,
        End::Closed,
        End::AgentRevoked,
    ];
    join_all(at_once.map(|end| end_at_once(f(end), end))).await;
    end_over_time(f(End::Lapsed), f(End::NoAnswer)).await;

    join_all(
        launches
            .iter()
            .zip(&causes)
            .map(|(f, told)| Box::pin(assert_reads(f, *told, count_of(told.5, &causes)))),
    )
    .await;
    let waiting = launches[0].another("waiting").await;
    waiting.propose().await;
    drop(launches);
    let f = waiting.restarted().await;
    assert_reads(&f, restarted, count_of(restarted.5, &CAUSES)).await;
    for kind in KINDS {
        let count = f.broker.audit_events(kind).await.len();
        assert_eq!(count, count_of(kind, &CAUSES), "{kind}");
    }
}
