//! Each cause that can end a request while it waits for the owner, brought about for real: the
//! CLI, the answer of the broker, History and the audit log name the same one. The causes that
//! only a call of `warden launch` can have are in the tests of the broker.

use warden_broker::testkit::wait::within_hang;

use super::*;
use crate::guidance::request_ended;

#[derive(Debug, Clone, Copy)]
enum End {
    Denied,
    Withdrawn,
    Unheard,
    NoAnswer,
    NotNotified,
    NoRepositories,
}

/// An end with its cause, what the CLI says, what History says, and the kind of the audit entry.
type Told = (End, &'static str, &'static str, &'static str, &'static str);

const CAUSES: [Told; 6] = [
    (
        End::Denied,
        "owner",
        "request denied by the owner. Do not send the same request again or look for another way \
         in: ask the owner what to change",
        "Denied by owner",
        "denied",
    ),
    (
        End::Withdrawn,
        "agent",
        "request cancelled: the agent withdrew it. If the task still needs it, run the command \
         again",
        "Cancelled by the agent.",
        "request_cancelled",
    ),
    (
        End::Unheard,
        "caller timeout",
        "request cancelled: the command stopped waiting, or lost contact with warden, before the \
         owner decided. If the task still needs it, run the command again",
        "The command stopped waiting, or lost contact with warden, before you answered.",
        "request_ended",
    ),
    (
        End::NoAnswer,
        "no answer",
        "request expired: the owner did not answer within 30 minutes. Tell the owner you need the \
         access, and try again later, not in a loop",
        "You did not answer within 30 minutes.",
        "expired",
    ),
    (
        End::NotNotified,
        "not notified",
        "could not notify the owner",
        "warden could not notify you of it.",
        "notify_failed",
    ),
    (
        End::NoRepositories,
        "no repositories named",
        "request expired: it named no repositories. Tell the owner you need the access, and try \
         again later, not in a loop",
        "It named no repositories, which warden no longer accepts.",
        "github_unscoped_ended",
    ),
];

/// Make a request and bring about `end`. Returns its id.
async fn ended(broker: &TestBroker, client: &Client, end: End) -> Id {
    let requests = &broker.state().requests;
    if matches!(end, End::NoRepositories) {
        let id = broker.insert_legacy_github_request("bot").await;
        assert_eq!(requests.end_unscoped_github().await.unwrap(), 1);
        return id;
    }
    broker.capture.set_outage(matches!(end, End::NotNotified));
    let request = TestBroker::pi_request("restart the backup job", Window::M30);
    let id = client.create(&request).await.unwrap().id;
    if matches!(end, End::NotNotified) {
        // The owner is notified after the answer.
        within_hang("the notification to fail", async {
            while client.status(&id, 0).await.unwrap().status == RequestStatus::Pending {
                tokio::task::yield_now().await;
            }
        })
        .await;
        return id;
    }
    let token = CapturingNotifier::token(&broker.capture.next().await);
    match end {
        End::Denied => {
            let denied = broker.deny(&token).await;
            assert!(denied.status.is_success(), "{}", denied.body);
        }
        End::Withdrawn => client.cancel(&id).await.unwrap(),
        End::Unheard => {
            let requests = requests.clone().with_unheard_after(Duration::ZERO);
            drop(requests.listen(&id).await);
            within_hang("the request to end", async {
                while requests.cancel_unheard().await.unwrap() == 0 {
                    tokio::task::yield_now().await;
                }
            })
            .await;
        }
        End::NoAnswer => {
            broker.clock.advance(1800);
            assert_eq!(requests.sweep_expired().await.unwrap(), 1);
        }
        End::NotNotified | End::NoRepositories => unreachable!("made above"),
    }
    id
}

#[tokio::test(flavor = "multi_thread")]
async fn every_cause_reads_the_same_everywhere() {
    let broker = TestBroker::new().await;
    let key = broker.add_agent("bot").await;
    let urls = broker.spawn_behind_serve().await;
    let client = Client::new(&urls.api, Auth::Bearer(Zeroizing::new(key)), None).unwrap();
    // One after the other, so that what is new in History is of this end.
    let mut before = broker.get("/history").await.body;
    for (end, by, said, history, kind) in CAUSES {
        assert!(!before.contains(history), "{end:?}: {before}");
        let id = ended(&broker, &client, end).await;

        let answer = client.status(&id, 0).await.unwrap();
        let cause = answer.ended.as_ref().unwrap();
        assert_eq!(cause.by, by, "{end:?}");
        if let RequestStatus::Error { message } = &answer.status {
            // It has a message of its own, which the CLI prints.
            assert!(message.contains(said), "{end:?}: {message}");
        } else {
            assert_eq!(request_ended(&answer.status, Some(cause)), said, "{end:?}");
        }
        before = broker.get("/history").await.body;
        assert!(before.contains(history), "{end:?}: {before}");
        let entries = broker.wait_for_audit_kind(kind, 1).await;
        assert_eq!(entries.len(), 1, "{end:?}: {entries:?}");
        let named = if matches!(end, End::NoRepositories) {
            "request_id"
        } else {
            "id"
        };
        assert_eq!(entries[0][named], id.as_str(), "{end:?}");
        if kind == "request_ended" {
            assert_eq!(entries[0]["by"], by, "{end:?}");
        }
    }
}
