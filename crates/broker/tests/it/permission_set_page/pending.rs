//! A set on Pending: one card, one new link, and one denial for all that still waits.

use axum::http::StatusCode;
use serde_json::{Value, json};
use warden_broker::audit::AuditEvent;
use warden_broker::testkit::TestResponse;
use warden_broker_proto::Id;

use super::{Set, approve, leave_out};

impl Set {
    /// The id of the set.
    async fn id(&self) -> String {
        let pool = &self.broker.state().pool;
        let query = "SELECT DISTINCT set_id FROM requests WHERE set_id IS NOT NULL";
        sqlx::query_scalar(query).fetch_one(pool).await.unwrap()
    }

    pub(super) async fn live(&self, shown: &str) -> Value {
        let live = self
            .broker
            .get(&format!("/pending/live?shown={shown}"))
            .await;
        assert_eq!(live.status, StatusCode::OK, "{}", live.body);
        live.json()
    }

    pub(super) async fn on_pending(&self, id: &str, action: &str) -> TestResponse {
        let path = format!("/pending/{id}/{action}");
        self.broker.post_json(&path, &json!({})).await
    }
}

#[tokio::test]
async fn a_set_is_one_card_that_follows_its_permissions() {
    let set = Set::waiting().await;
    let id = set.id().await;
    let page = set.broker.get("/pending").await;
    assert_eq!(
        page.body.matches("data-request=").count(),
        1,
        "{}",
        page.body
    );
    assert!(
        page.body.contains(&format!("data-request=\"{id}\"")),
        "{}",
        page.body
    );
    assert!(page.body.contains("3 permissions"), "{}", page.body);
    for member in &set.ids {
        assert!(page.body.contains(&format!("data-member=\"{member}\"")));
    }
    assert_eq!(
        set.live("").await,
        json!({"requests": [{"id": id, "members": set.ids, "remaining": 1800}]})
    );

    // One ends without the others: the set still waits, also for the page that shows each.
    let denied = set.on_pending(&set.ids[1], "deny").await;
    assert_eq!(denied.status, StatusCode::OK, "{}", denied.body);
    assert_eq!(set.statuses().await, ["pending", "denied", "pending"]);
    let live = set.live(&format!("{id},{}", set.ids.join(","))).await;
    assert_eq!(
        live["requests"][0]["members"],
        json!([set.ids[0], set.ids[2]])
    );
    assert_eq!(live["ended"].as_array().unwrap().len(), 1, "{live}");
    assert_eq!(live["ended"][0]["id"], json!(set.ids[1]));

    set.broker.clock.advance(1800);
    let live = set.live(&id).await;
    assert_eq!(live["requests"], json!([]));
    assert_eq!(live["ended"][0]["id"], json!(id));
}

/// Opening a set from Pending gives all of it a new link, with an entry for each request that
/// waits. A passkey prompt on the old one decides nothing any more.
#[tokio::test]
async fn opening_a_set_replaces_the_link_of_all_of_it() {
    let mut set = Set::waiting().await;
    let id = set.id().await;
    let denied = set.on_pending(&set.ids[2], "deny").await;
    assert_eq!(denied.status, StatusCode::OK, "{}", denied.body);
    let entries = set.entries(&[approve("15m"), leave_out()]).await;
    let begin = set.begin(&entries).await;
    let signed = set.signed(&begin);

    let opened = set.on_pending(&id, "open").await;
    assert_eq!(opened.status, StatusCode::OK, "{}", opened.body);
    let link = opened.json()["link"].as_str().unwrap().to_owned();
    let (_, token) = link.rsplit_once("/sets/").unwrap();
    let replaced = set.broker.audit_events("approval_link_replaced").await;
    let replaced: Vec<&Value> = replaced.iter().map(|entry| &entry["id"]).collect();
    assert_eq!(replaced, [&json!(set.ids[0]), &json!(set.ids[1])]);

    assert_eq!(set.page().await.status, StatusCode::NOT_FOUND);
    let refused = set.post("finish", &signed).await;
    assert!(refused.status.is_client_error(), "{}", refused.body);
    set.assert_nothing_approved(&["pending", "pending", "denied"])
        .await;

    token.clone_into(&mut set.token);
    let entries = set.entries(&[approve("15m"), leave_out()]).await;
    let begin = set.begin(&entries).await;
    let signed = set.signed(&begin);
    let done = set.post("finish", &signed).await;
    assert_eq!(done.status, StatusCode::OK, "{}", done.body);
}

/// The link of a set is replaced for exactly the requests that have an entry of it. If one
/// ends meanwhile nothing is replaced, and the link that the owner has still works.
#[tokio::test]
async fn a_set_that_changes_while_it_is_opened_keeps_its_link() {
    let set = Set::waiting().await;
    let id = set.id().await;
    let stall = set
        .broker
        .state()
        .audit
        .stall_appends(|event| matches!(event, AuditEvent::ApprovalLinkReplaced { .. }));
    let ending = async {
        stall.until_holding(1).await;
        let end = "UPDATE requests SET status = 'cancelled', ended_by = 'agent' WHERE id = $1";
        sqlx::query(end)
            .bind(&set.ids[1])
            .execute(&set.broker.state().pool)
            .await
            .unwrap();
        drop(stall);
    };
    let (opened, ()) = tokio::join!(set.on_pending(&id, "open"), ending);
    assert_eq!(opened.status, StatusCode::NOT_FOUND, "{}", opened.body);
    let replaced = set.broker.audit_events("approval_link_replaced").await;
    assert_eq!(replaced, [] as [Value; 0]);
    assert_eq!(set.page().await.status, StatusCode::OK);
}

#[tokio::test]
async fn denying_a_set_on_pending_denies_all_that_waits() {
    let set = Set::waiting().await;
    let id = set.id().await;
    let denied = set.on_pending(&id, "deny").await;
    assert_eq!(denied.status, StatusCode::OK, "{}", denied.body);
    assert_eq!(set.broker.audit_events("denied").await.len(), 3);
    set.assert_nothing_approved(&["denied"; 3]).await;
    for id in [id, Id::random().to_string()] {
        for action in ["open", "deny"] {
            let again = set.on_pending(&id, action).await;
            assert_eq!(again.status, StatusCode::NOT_FOUND, "{}", again.body);
        }
    }
}
