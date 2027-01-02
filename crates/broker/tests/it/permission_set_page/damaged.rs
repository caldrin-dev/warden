//! A set of which one request is damaged in the database.

use crate::common::quiet;
use axum::http::StatusCode;
use serde_json::{Value, json};
use warden_broker_proto::Window;

use super::{Set, approve, ask, leave_out, needs};

/// What makes a request unreadable while its ID still says which one it is.
const DAMAGES: [&str; 2] = [
    "UPDATE requests SET body = 'not json' WHERE id = $1",
    "UPDATE requests SET fingerprint = 'not one' WHERE id = $1",
];

/// Leaves a request that can be read whole.
const DAMAGED_SET: &str = "UPDATE requests SET set_id = 'not an id' WHERE id = $1";

impl Set {
    pub(super) async fn damage(&self, how: &'static str, at: usize) {
        let damaged = sqlx::query(how)
            .bind(&self.ids[at])
            .execute(&self.broker.state().pool)
            .await
            .unwrap();
        assert_eq!(damaged.rows_affected(), 1, "{how}");
    }

    pub(super) async fn assert_stored(&self, expected: [&str; 3], how: &str) {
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
    let mut set = quiet(Set::waiting()).await;
    for (n, how) in DAMAGES.into_iter().enumerate() {
        for at in [0, 2] {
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
            set = set.by_another(&format!("bot-{n}-{at}")).await;
        }
    }
}

/// The page asks for one agent. Nothing of a set that names two is approved, whichever request
/// names the other one, and every grant is for the agent on the page.
#[tokio::test]
async fn a_set_that_names_two_agents_cannot_be_approved() {
    let mut set = quiet(Set::waiting()).await;
    set.broker.add_agent("other").await;
    for (at, granted_before) in [(0, 0), (1, 3), (2, 6)] {
        if at > 0 {
            set = set.by_another(&format!("bot-{at}")).await;
        }
        let all = [approve("15m"), approve("15m"), approve("15m")];
        let entries = set.entries(&all).await;
        let begin = set.begin(&entries).await;
        let signed = set.signed(&begin);
        let moved = "UPDATE requests SET agent = 'other' WHERE id = $1";
        set.damage(moved, at).await;

        let refused = set.post("finish", &signed).await;
        assert!(refused.status.is_client_error(), "{at}: {}", refused.body);
        let refused = set.begin(&entries).await;
        assert!(refused.status.is_client_error(), "{at}: {}", refused.body);
        let page = set.page().await;
        assert_eq!(page.body.matches("names more than one agent").count(), 3);
        assert!(!page.body.contains("value=\"approve\""), "{}", page.body);
        // Nor what the page would send for the one that names the agent it asks for.
        for alone in 0..3 {
            let mut forged = entries.clone();
            for (n, entry) in forged.iter_mut().enumerate() {
                if n != alone {
                    entry["target"] = Value::Null;
                    entry["choice"] = leave_out();
                }
            }
            let refused = set.begin(&forged).await;
            assert!(refused.status.is_client_error(), "{at}: {}", refused.body);
        }
        set.assert_stored(["pending"; 3], moved).await;
        let granted = "SELECT count(*) FROM grants";
        assert_eq!(set.count(granted).await, granted_before);

        let back = "UPDATE requests SET agent = (SELECT r.agent FROM requests r
                        WHERE r.set_id = requests.set_id AND r.agent <> 'other' LIMIT 1)
                    WHERE id = $1";
        set.damage(back, at).await;
        let entries = set.entries(&all).await;
        let begin = set.begin(&entries).await;
        let signed = set.signed(&begin);
        let done = set.post("finish", &signed).await;
        assert_eq!(done.status, StatusCode::OK, "{at}: {}", done.body);
        assert_eq!(set.count(granted).await, granted_before + 3);
        let of_other = "SELECT count(*) FROM grants WHERE agent = 'other'";
        assert_eq!(set.count(of_other).await, 0);
    }
}

/// Damage while the passkey prompt is open changes what the owner signed for.
#[tokio::test]
async fn damage_during_the_ceremony_refuses_the_whole_set() {
    let mut set = Set::waiting().await;
    for (n, how) in DAMAGES.into_iter().enumerate() {
        if n > 0 {
            set = set.by_another("bot-2").await;
        }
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
    let mut set = Set::waiting().await;
    for (n, how) in [DAMAGES[0], DAMAGES[1], DAMAGED_SET]
        .into_iter()
        .enumerate()
    {
        if n > 0 {
            (set.ids, set.token) = ask(&set.broker, &set.key, needs(1)).await;
        }
        set.damage(how, 0).await;
        assert_eq!(set.page().await.status, StatusCode::OK, "{how}");
        let denied = set.post("deny", &json!({})).await;
        assert_eq!(denied.status, StatusCode::OK, "{how}: {}", denied.body);
        set.assert_stored(["denied"; 3], how).await;
    }
}

/// Nothing can be done to a request whose ID is damaged, and the page of its set does not open.
/// So Pending shows the others each alone, where the owner decides them.
#[tokio::test]
async fn beside_a_damaged_id_the_others_are_decided_from_pending() {
    let mut set = quiet(Set::waiting()).await;
    for at in [0, 2] {
        if at > 0 {
            // Pending shows all that waits, so nothing of the first set may.
            let back = "UPDATE requests SET id = $1 WHERE id = 'not an id'";
            set.damage(back, 0).await;
            let denied = set.on_pending(&set.ids[0], "deny").await;
            assert_eq!(denied.status, StatusCode::OK, "{}", denied.body);
            set = set.by_another("bot-2").await;
        }
        set.damage("UPDATE requests SET id = 'not an id' WHERE id = $1", at)
            .await;
        assert_eq!(set.page().await.status, StatusCode::INTERNAL_SERVER_ERROR);

        let left: Vec<&String> = set.ids.iter().filter(|id| **id != set.ids[at]).collect();
        let page = set.broker.get("/pending").await;
        assert_eq!(page.body.matches("data-request=").count(), 2, "{at}");
        let live = set.live("").await;
        assert_eq!(live["requests"].as_array().unwrap().len(), 2, "{live}");
        for (id, live) in left.iter().zip(live["requests"].as_array().unwrap()) {
            let card = format!("data-request=\"{id}\"");
            assert!(page.body.contains(&card), "{}", page.body);
            assert_eq!(live["id"], json!(id));
        }

        let opened = set.on_pending(left[0], "open").await;
        assert_eq!(opened.status, StatusCode::OK, "{}", opened.body);
        let link = opened.json()["link"].as_str().unwrap().to_owned();
        let (_, token) = link.rsplit_once("/approve/").unwrap();
        let approved = set.broker.approve(token, Window::M15).await;
        assert_eq!(approved.status, StatusCode::OK, "{}", approved.body);
        let denied = set.on_pending(left[1], "deny").await;
        assert_eq!(denied.status, StatusCode::OK, "{}", denied.body);
        for (id, expected) in left.iter().zip(["approved", "denied"]) {
            let status = set
                .broker
                .api_get(&set.key, &format!("/v1/requests/{id}"))
                .await;
            assert_eq!(status.json()["status"], expected, "{}", status.body);
        }
    }
}
