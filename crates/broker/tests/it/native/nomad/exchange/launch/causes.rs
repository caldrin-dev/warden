//! Each cause that can end a call while it waits for the owner, brought about for real: History,
//! the answer to the agent and the audit log name the same one.

use super::{Fixture, StatusCode, json, request, within_hang};

/// What ends the call.
#[derive(Debug, Clone, Copy)]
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

/// Ask for a call in a new launch and bring about `end`. Returns the id of its request too.
async fn ended(end: End) -> (Fixture, String) {
    let mut f = Fixture::new().await;
    if matches!(end, End::NotNotified) {
        f.broker.capture.set_outage(true);
        let mut done = f.broker.state().requests.bus().subscribe();
        let create = json!({"generation": f.generation, "request": request()});
        let created = f.post("create", &create).await;
        assert_eq!(created.status, StatusCode::OK, "{}", created.body);
        within_hang("the notification to fail", done.recv())
            .await
            .unwrap();
        let id = only_request(&f).await;
        return (f, id);
    }
    let (reference, url, _) = f.propose().await;
    let id = only_request(&f).await;
    let requests = &f.broker.state().requests;
    let done = match end {
        End::Denied => f.broker.post_json(&format!("{url}/deny"), &json!({})).await,
        End::Withdrawn => f.post("cancel", &reference).await,
        End::CallerLeft => f.post("abandon", &reference).await,
        End::Closed => f.post("close", &json!({"generation":f.generation})).await,
        End::Lapsed => {
            f.broker.clock.advance(900);
            assert_eq!(requests.sweep_launches().await.unwrap(), 1);
            return (f, id);
        }
        End::Restarted => {
            f.broker = f.broker.restart().await;
            return (f, id);
        }
        End::AgentRevoked => {
            let agent = "launcher".parse().unwrap();
            requests.revoke_agent(&agent).await.unwrap();
            return (f, id);
        }
        End::NoAnswer => {
            f.wait(30).await;
            assert_eq!(requests.sweep_expired().await.unwrap(), 1);
            return (f, id);
        }
        End::NotNotified => unreachable!("made above"),
    };
    assert!(done.status.is_success(), "{end:?}: {}", done.body);
    (f, id)
}

async fn only_request(f: &Fixture) -> String {
    sqlx::query_scalar("SELECT id FROM requests")
        .fetch_one(&f.broker.state().pool)
        .await
        .unwrap()
}

#[tokio::test]
async fn every_cause_reads_the_same_everywhere() {
    for (end, status, by, reason, said, kind) in CAUSES {
        let (f, id) = Box::pin(ended(end)).await;

        let history = f.broker.get("/history").await;
        assert!(history.body.contains(said), "{end:?}: {}", history.body);

        let answer = f.api("GET", &format!("/v1/requests/{id}")).await;
        if matches!(end, End::AgentRevoked) {
            // It is told nothing at all any more, so only the owner reads the cause.
            assert_eq!(answer.status, StatusCode::UNAUTHORIZED, "{}", answer.body);
        } else {
            assert_eq!(answer.json()["status"], status, "{end:?}");
            let cause = json!({"by": by, "reason": reason});
            assert_eq!(answer.json()["ended"], cause, "{end:?}");
        }
        let stored: (String, String) = sqlx::query_as("SELECT status, ended_by FROM requests")
            .fetch_one(&f.broker.state().pool)
            .await
            .unwrap();
        assert_eq!(stored, (status.to_owned(), by.to_owned()), "{end:?}");

        let entries = f.broker.wait_for_audit_kind(kind, 1).await;
        assert_eq!(entries.len(), 1, "{end:?}: {entries:?}");
        match kind {
            "agent_revoked" => assert_eq!(entries[0]["agent"], "launcher"),
            "request_ended" => {
                assert_eq!(entries[0]["id"], id, "{end:?}");
                assert_eq!(entries[0]["by"], by, "{end:?}");
            }
            _ => assert_eq!(entries[0]["id"], id, "{end:?}"),
        }
        // No other entry says that something else ended it.
        for other in [
            "denied",
            "request_cancelled",
            "request_ended",
            "expired",
            "notify_failed",
        ] {
            let count = f.broker.audit_events(other).await.len();
            assert_eq!(count, usize::from(other == kind), "{end:?}: {other}");
        }
    }
}
