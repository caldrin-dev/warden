//! What ended a request, as its owner and its agent read it everywhere.

use axum::http::StatusCode;
use serde_json::{Value, json};
use warden_broker::testkit::{TestBroker, TestResponse};
use warden_broker_proto::{Id, Window};

/// A stored cause, with the status of its request, the title and the sentence for the owner,
/// the reason for the agent, and the filter of History that finds it.
type Told = (
    &'static str,
    &'static str,
    &'static str,
    &'static str,
    &'static str,
    &'static str,
);

const CAUSES: [Told; 9] = [
    (
        "agent",
        "cancelled",
        "Cancelled",
        "Cancelled by the agent.",
        "the agent withdrew it",
        "cancelled",
    ),
    (
        "launch closed",
        "cancelled",
        "Cancelled",
        "Its launch ended before you answered.",
        "its launch ended before the owner decided",
        "cancelled",
    ),
    (
        "launch not renewed",
        "cancelled",
        "Cancelled",
        "Its launch was not renewed, so it ended before you answered.",
        "its launch was not renewed, so it ended before the owner decided",
        "cancelled",
    ),
    (
        "broker restarted",
        "cancelled",
        "Cancelled",
        "The broker restarted before you answered.",
        "the broker restarted before the owner decided",
        "cancelled",
    ),
    (
        "caller timeout",
        "cancelled",
        "Caller timeout",
        "The command stopped waiting, or lost contact with warden, before you answered.",
        "the command stopped waiting, or lost contact with warden, before the owner decided",
        "caller_timeout",
    ),
    (
        "no answer",
        "expired",
        "Expired",
        "You did not answer within 30 minutes.",
        "the owner did not answer within 30 minutes",
        "expired",
    ),
    (
        "no repositories named",
        "expired",
        "Expired",
        "It named no repositories, which warden no longer accepts.",
        "it named no repositories",
        "expired",
    ),
    (
        "agent revoked",
        "revoked",
        "Revoked",
        "Its agent was revoked before you answered.",
        "this agent was revoked before the owner decided",
        "revoked",
    ),
    (
        "not notified",
        "error",
        "Failed",
        "warden could not notify you of it.",
        "the owner could not be notified",
        "error",
    ),
];

async fn pending() -> (TestBroker, String, Id, String) {
    let broker = TestBroker::new().await;
    let key = broker.add_agent("bot").await;
    let request = TestBroker::pi_request("restart the backup job", Window::M15);
    let (created, token) = broker.create_request("bot", request).await;
    (broker, key, created.id, token)
}

/// What an open page that shows the requests `shown` is told.
async fn live(broker: &TestBroker, shown: &str) -> TestResponse {
    broker.get(&format!("/pending/live?shown={shown}")).await
}

async fn ended(broker: &TestBroker, id: &Id) -> Value {
    live(broker, id.as_str()).await.json()["ended"].clone()
}

#[tokio::test]
async fn every_cause_is_told_in_the_same_words_everywhere() {
    let (broker, key, id, token) = pending().await;
    for (by, status, title, text, reason, outcome) in CAUSES {
        sqlx::query("UPDATE requests SET status = $1, ended_by = $2")
            .bind(status)
            .bind(by)
            .execute(&broker.state().pool)
            .await
            .unwrap();
        // An open page has one line for it, which says the title unless the sentence does.
        let on_page = if ["agent", "agent revoked"].contains(&by) {
            text.to_owned()
        } else {
            format!("{title}. {text}")
        };
        assert_eq!(
            ended(&broker, &id).await,
            json!([{"id": id, "title": title, "text": on_page}]),
            "{by}"
        );
        let link = broker.get(&format!("/approve/{token}")).await;
        assert_eq!(link.status, StatusCode::NOT_FOUND, "{by}");
        assert!(link.body.contains(title), "{by}: {}", link.body);
        assert!(link.body.contains(text), "{by}: {}", link.body);
        let history = broker.get(&format!("/history?outcome={outcome}")).await;
        assert!(history.body.contains(text), "{by}: {}", history.body);
        let api = broker.api_get(&key, &format!("/v1/requests/{id}")).await;
        assert_eq!(
            api.json()["ended"],
            json!({"by": by, "reason": reason}),
            "{by}"
        );
    }
}

#[tokio::test]
async fn a_time_that_ran_out_is_told_before_and_after_the_sweep() {
    let (broker, key, id, _) = pending().await;
    assert_eq!(ended(&broker, &id).await, Value::Null);
    broker.clock.advance(1800);
    let path = format!("/v1/requests/{id}");
    for swept in [false, true] {
        if swept {
            broker.state().requests.sweep_expired().await.unwrap();
            let answer = broker.api_get(&key, &path).await.json();
            assert_eq!(answer["status"], "expired");
            assert_eq!(answer["ended"]["by"], "no answer");
        }
        let told = ended(&broker, &id).await;
        assert_eq!(told[0]["title"], "Expired", "{swept}: {told}");
        assert_eq!(
            told[0]["text"],
            "Expired. You did not answer within 30 minutes."
        );
    }
}

/// An open page asks about what it shows, and is told nothing but how that ended.
#[tokio::test]
async fn an_open_page_is_told_how_its_requests_ended_and_no_more() {
    let (broker, _, denied, token) = pending().await;
    broker.add_agent("other").await;
    let request = TestBroker::pi_request("read the disk usage", Window::M15);
    let (waiting, _) = broker.create_request("other", request).await;
    assert_eq!(broker.deny(&token).await.status, StatusCode::OK);

    let unknown = Id::random();
    let asked = live(&broker, &format!("{denied},{},{unknown}", waiting.id)).await;
    assert_eq!(
        asked.json(),
        json!({
            "requests": [{"id": waiting.id, "remaining": 1800}],
            "ended": [
                {"id": denied, "title": "Denied", "text": "You denied it."},
                {"id": unknown, "title": "Ended", "text": "It no longer waits for you."},
            ],
        })
    );
    let not_asked = live(&broker, "").await.json();
    assert_eq!(not_asked.get("ended"), None, "{not_asked}");
    let malformed = live(&broker, "not-an-id").await;
    assert_eq!(malformed.status, StatusCode::BAD_REQUEST);
}

/// The owner decided on another device. The link, which can be seen by others, does not say how.
#[tokio::test]
async fn an_open_page_is_told_what_was_decided() {
    let (broker, _, id, token) = pending().await;
    for (status, title, text) in [
        ("denied", "Denied", "You denied it."),
        ("approved", "Approved", "It was approved."),
        ("revoked", "Revoked", "It was approved, and then revoked."),
        ("error", "Failed", "It failed, and History says why."),
    ] {
        sqlx::query(
            "UPDATE requests SET status = $1,
                    ended_by = CASE WHEN $1 = 'denied' THEN 'owner' END",
        )
        .bind(status)
        .execute(&broker.state().pool)
        .await
        .unwrap();
        assert_eq!(
            ended(&broker, &id).await,
            json!([{"id": id, "title": title, "text": text}]),
            "{status}"
        );
        let link = broker.get(&format!("/approve/{token}")).await;
        assert_eq!(link.status, StatusCode::NOT_FOUND, "{status}");
        assert!(!link.body.contains(text), "{status}: {}", link.body);
    }
}

/// Only the call of a trusted app has a nonce in its row.
#[tokio::test]
async fn no_request_of_an_agent_ends_by_a_nonce() {
    let (broker, _, _, _) = pending().await;
    let ended = "UPDATE requests SET status = 'cancelled', ended_by = 'nonce used'";
    let ended = sqlx::query(ended).execute(&broker.state().pool).await;
    let refused = ended.unwrap_err().into_database_error().unwrap();
    assert_eq!(refused.constraint(), Some("requests_ended_by_check"));
}

/// One damaged record does not keep the page from hearing of the others.
#[tokio::test]
async fn a_cause_that_cannot_be_read_hides_no_other() {
    let (broker, _, id, token) = pending().await;
    assert_eq!(broker.deny(&token).await.status, StatusCode::OK);
    sqlx::raw_sql(
        "ALTER TABLE requests DROP CONSTRAINT requests_ended_by_check;
         UPDATE requests SET ended_by = 'damaged'",
    )
    .execute(&broker.state().pool)
    .await
    .unwrap();
    let told = ended(&broker, &id).await;
    assert_eq!(told[0]["title"], "Ended", "{told}");
}
