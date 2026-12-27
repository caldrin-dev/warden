//! A set of which one request is damaged in the database.

use axum::http::StatusCode;
use serde_json::{Value, json};

use super::{Set, approve, leave_out};

/// What makes a request unreadable while its ID still says which one it is.
const DAMAGES: [&str; 2] = [
    "UPDATE requests SET body = 'not json' WHERE id = $1",
    "UPDATE requests SET fingerprint = 'not one' WHERE id = $1",
];

/// Leaves a request that can be read whole.
const DAMAGED_SET: &str = "UPDATE requests SET set_id = 'not an id' WHERE id = $1";

impl Set {
    async fn damage(&self, how: &'static str, at: usize) {
        let damaged = sqlx::query(how)
            .bind(&self.ids[at])
            .execute(&self.broker.state().pool)
            .await
            .unwrap();
        assert_eq!(damaged.rows_affected(), 1, "{how}");
    }

    async fn assert_stored(&self, expected: [&str; 3], how: &str) {
        for (id, expected) in self.ids.iter().zip(expected) {
            let query = "SELECT status FROM requests WHERE id = $1";
            let pool = &self.broker.state().pool;
            let status: String = sqlx::query_scalar(query)
                .bind(id)
                .fetch_one(pool)
                .await
                .unwrap();
            assert_eq!(status, expected, "{how}");
        }
    }
}

/// Also when it is the first, from which the page takes what is the same for all.
#[tokio::test]
async fn the_others_are_decided_and_the_damaged_one_is_denied() {
    for how in DAMAGES {
        for at in [0, 2] {
            let mut set = Set::waiting().await;
            let whole = set
                .entries(&[approve("15m"), approve("15m"), approve("15m")])
                .await;
            set.damage(how, at).await;
            let page = set.page().await;
            assert_eq!(page.status, StatusCode::OK, "{how}: {}", page.body);
            assert!(!page.body.contains("not json"), "{}", page.body);
            assert_eq!(page.body.matches("cannot read what is stored").count(), 1);
            assert_eq!(page.body.matches("value=\"approve\"").count(), 2);

            // Neither a page from before the damage nor a made up answer approves it.
            let mut forged = whole.clone();
            forged[at]["target"] = Value::Null;
            for entries in [&whole, &forged] {
                let refused = set.begin(entries).await;
                assert!(refused.status.is_client_error(), "{how}: {}", refused.body);
            }

            // What the script sends for a card that cannot be approved.
            let mut entries = whole;
            entries[at] = json!({"id": set.ids[at], "target": null, "choice": leave_out()});
            let begin = set.begin(&entries).await;
            let signed = set.signed(&begin);
            let done = set.post("finish", &signed).await;
            assert_eq!(done.status, StatusCode::OK, "{how}: {}", done.body);
            let mut expected = ["approved"; 3];
            expected[at] = "denied";
            set.assert_stored(expected, how).await;
        }
    }
}

/// The page asks for one agent, so what another one has in the set cannot be approved on it.
#[tokio::test]
async fn a_request_of_another_agent_cannot_be_approved() {
    let set = Set::waiting().await;
    let entries = set
        .entries(&[approve("15m"), approve("15m"), approve("15m")])
        .await;
    set.broker.add_agent("other").await;
    let moved = "UPDATE requests SET agent = 'other' WHERE id = $1";
    set.damage(moved, 2).await;
    let page = set.page().await;
    assert_eq!(page.body.matches("cannot read what is stored").count(), 1);
    let refused = set.begin(&entries).await;
    assert!(refused.status.is_client_error(), "{}", refused.body);
    set.assert_stored(["pending"; 3], moved).await;
}

/// Damage while the passkey prompt is open changes what the owner signed for.
#[tokio::test]
async fn damage_during_the_ceremony_refuses_the_whole_set() {
    for how in DAMAGES {
        let mut set = Set::waiting().await;
        let entries = set
            .entries(&[approve("15m"), leave_out(), leave_out()])
            .await;
        let begin = set.begin(&entries).await;
        let signed = set.signed(&begin);
        set.damage(how, 1).await;
        let refused = set.post("finish", &signed).await;
        assert!(refused.status.is_client_error(), "{how}: {}", refused.body);
        set.assert_stored(["pending"; 3], how).await;
    }
}

/// The link still leads to all of the set, and denying all of it reaches the damaged one.
#[tokio::test]
async fn a_set_with_a_damaged_request_can_be_denied() {
    for how in [DAMAGES[0], DAMAGES[1], DAMAGED_SET] {
        let set = Set::waiting().await;
        set.damage(how, 0).await;
        assert_eq!(set.page().await.status, StatusCode::OK, "{how}");
        let denied = set.post("deny", &json!({})).await;
        assert_eq!(denied.status, StatusCode::OK, "{how}: {}", denied.body);
        set.assert_stored(["denied"; 3], how).await;
    }
}
