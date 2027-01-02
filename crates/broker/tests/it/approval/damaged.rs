//! The owner's pages with a damaged row in the database: it is shown as unreadable and can
//! be ended, and the others are shown as ever.

use axum::http::StatusCode;
use serde_json::{Value, json};
use ssh_key::Algorithm;
use warden_broker::testkit::{FakeBackend, TestBroker};
use warden_broker_proto::{Access, Id, Window};

use super::{bot, grant_count, pending};
use crate::common::automatic::{AGENT, change_agent_key, enable, submit};

/// Run `sql` with `id` as its parameter, as whatever damages a database keeps to no
/// foreign key.
pub(super) async fn damage(broker: &TestBroker, sql: &'static str, id: &str) {
    let mut conn = broker.state().pool.acquire().await.unwrap();
    sqlx::query("SET session_replication_role = replica")
        .execute(&mut *conn)
        .await
        .unwrap();
    let changed = sqlx::query(sql).bind(id).execute(&mut *conn).await.unwrap();
    assert_eq!(changed.rows_affected(), 1, "{sql}");
    sqlx::query("SET session_replication_role = origin")
        .execute(&mut *conn)
        .await
        .unwrap();
}

/// The page at `path`, which must come up without any planted text.
async fn page(broker: &TestBroker, path: &str) -> String {
    let page = broker.get(path).await;
    assert_eq!(page.status, StatusCode::OK, "{path}: {}", page.body);
    assert!(!page.body.contains("planted"), "{path}: {}", page.body);
    page.body
}

/// The answer to `POST path`, which must succeed.
async fn done(broker: &TestBroker, path: &str) {
    let answer = broker.post_json(path, &json!({})).await;
    assert_eq!(answer.status, StatusCode::OK, "{path}: {}", answer.body);
}

/// The ids listed under `key` in the answer of `path`.
async fn live(broker: &TestBroker, path: &str, key: &str, id: &str) -> Vec<Value> {
    let answer = broker.get(path).await;
    assert_eq!(answer.status, StatusCode::OK, "{path}: {}", answer.body);
    let listed = answer.json();
    let listed = listed[key].as_array().unwrap();
    listed.iter().map(|entry| entry[id].clone()).collect()
}

pub(super) fn api_request() -> warden_broker_proto::CreateRequest {
    TestBroker::api_request("github", "list issues", Window::M30)
}

/// A broker with a request of `bot` and one of `helper`, and their ids and tokens.
pub(super) async fn two_pending() -> (TestBroker, [(Id, String); 2]) {
    let (broker, created, token) = pending().await;
    broker
        .backend
        .set_api_secret(FakeBackend::example_api_secret(), "not-a-real-secret");
    broker.add_agent("helper").await;
    let (other, other_token) = broker.create_request("helper", api_request()).await;
    (broker, [(created.id, token), (other.id, other_token)])
}

/// A broker with a live grant of `bot` and one of `helper`, and the grants' ids.
async fn two_grants() -> (TestBroker, [String; 2]) {
    let (broker, requests) = two_pending().await;
    let grants = granted(&broker, requests).await;
    (broker, grants)
}

/// Approve both of `requests`, and return their grants.
async fn granted(broker: &TestBroker, requests: [(Id, String); 2]) -> [String; 2] {
    let mut grants = Vec::new();
    for (id, token) in requests {
        let approved = broker.approve(&token, Window::M15).await;
        assert_eq!(approved.status, StatusCode::OK, "{}", approved.body);
        let grant: String = sqlx::query_scalar("SELECT id FROM grants WHERE request_id = $1")
            .bind(id.as_str())
            .fetch_one(&broker.state().pool)
            .await
            .unwrap();
        grants.push(grant);
    }
    grants.try_into().unwrap()
}

fn revoke_button(grant: &str) -> String {
    format!(r#"class="revoke" type="button" data-grant="{grant}""#)
}

#[tokio::test]
async fn access_lists_a_damaged_grant_and_can_end_it() {
    let broker = TestBroker::new().await;
    broker.add_agent("bot").await;
    broker.add_agent("helper").await;
    let secret = FakeBackend::example_api_secret();
    broker.backend.set_api_secret(secret, "not-a-real-secret");
    for (sql, names_agent) in [
        ("UPDATE grants SET view = 'planted' WHERE id = $1", true),
        (
            "UPDATE grants SET view = json_set(view, '$.access.kind', 'planted') WHERE id = $1",
            true,
        ),
        (
            "UPDATE requests SET body = 'planted'
                         WHERE id = (SELECT request_id FROM grants WHERE id = $1)",
            true,
        ),
        (
            "UPDATE grants SET request_id = 'planted' WHERE id = $1",
            true,
        ),
        (
            "UPDATE grants SET not_after = 9223372036854775807 WHERE id = $1",
            true,
        ),
        (
            "UPDATE grants SET agent = 'planted <b>' WHERE id = $1",
            false,
        ),
    ] {
        let mut requests = Vec::new();
        for (agent, request) in [
            (
                "bot",
                TestBroker::pi_request("restart the backup job", Window::M30),
            ),
            ("helper", api_request()),
        ] {
            let (created, token) = broker.create_request(agent, request).await;
            requests.push((created.id, token));
        }
        let [damaged, good] = granted(&broker, requests.try_into().unwrap()).await;
        let revoked_before = broker.audit_events("grant_revoked").await.len();
        damage(&broker, sql, &damaged).await;

        let access = page(&broker, "/grants").await;
        assert_eq!(access.matches("Unreadable").count(), 1, "{sql}: {access}");
        assert_eq!(access.contains("<bdi>bot</bdi>"), names_agent, "{sql}");
        assert!(access.contains("list issues"), "{sql}: {access}");
        for grant in [&damaged, &good] {
            assert!(access.contains(&revoke_button(grant)), "{sql}: {access}");
        }
        let mut listed = live(&broker, "/grants/live", "grants", "grant_id").await;
        listed.sort_by_key(ToString::to_string);
        let mut both = [json!(damaged), json!(good)];
        both.sort_by_key(ToString::to_string);
        assert_eq!(listed, both, "{sql}");

        done(&broker, &format!("/grants/{damaged}/revoke")).await;
        let revoked = broker.audit_events("grant_revoked").await;
        let [revoked] = &revoked[revoked_before..] else {
            panic!("{sql}: {revoked:?}");
        };
        assert_eq!(revoked["grant_id"], json!(damaged), "{sql}");
        assert_eq!(revoked["by"], "owner", "{sql}");
        let access = page(&broker, "/grants").await;
        assert!(!access.contains(&damaged), "{sql}: {access}");
        assert!(access.contains(&revoke_button(&good)), "{sql}: {access}");
        done(&broker, &format!("/grants/{good}/revoke")).await;
    }
}

/// Without its id a grant cannot be revoked by itself: the page says what ends it, and
/// that works and is on record.
#[tokio::test]
async fn a_grant_with_a_damaged_id_ends_with_its_agent() {
    for sql in [
        "UPDATE grants SET id = 'planted' WHERE id = $1",
        "UPDATE grants SET id = '' WHERE id = $1",
    ] {
        let (broker, [damaged, good]) = Box::pin(two_grants()).await;
        damage(&broker, sql, &damaged).await;
        let access = page(&broker, "/grants").await;
        assert_eq!(access.matches("Unreadable").count(), 1, "{sql}: {access}");
        assert!(
            access.contains("warden-server agent revoke bot"),
            "{sql}: {access}"
        );
        assert_eq!(access.matches("Revoke grant</button>").count(), 1, "{sql}");
        let listed = live(&broker, "/grants/live", "grants", "grant_id").await;
        assert_eq!(listed, [json!(good)], "{sql}");

        let requests = &broker.state().requests;
        requests.revoke_agent(&bot()).await.unwrap();
        let access = page(&broker, "/grants").await;
        assert!(!access.contains("Unreadable"), "{sql}: {access}");
        assert!(access.contains(&revoke_button(&good)), "{sql}: {access}");
        let noted = broker.audit_events("error").await;
        assert_eq!(noted.len(), 1, "{sql}: {noted:?}");
        let noted = noted[0]["message"].as_str().unwrap();
        assert!(noted.contains("a grant of bot"), "{sql}: {noted}");
        assert!(!noted.contains("planted"), "{sql}: {noted}");
    }
}

/// A device's enrolled read that cannot be read matches no request, and hides neither the
/// other one nor the grants.
#[tokio::test]
async fn access_lists_a_damaged_device_read() {
    for sql in [
        "UPDATE device_reads SET url = 'planted <b>' WHERE url = $1",
        "UPDATE device_reads SET secret = 'planted <b>' WHERE url = $1",
    ] {
        let (broker, [grant, _]) = Box::pin(two_grants()).await;
        let state = broker.state();
        let damaged = "https://api.example.com/v1/one";
        let good = "https://api.example.com/v1/two";
        warden_broker::agents::add_device_with_reads(
            &state.pool,
            &state.audit,
            &"build-agent".parse().unwrap(),
            &[damaged, good].map(|url| format!("svc={url}").parse().unwrap()),
        )
        .await
        .unwrap();
        damage(&broker, sql, damaged).await;
        let access = page(&broker, "/grants").await;
        assert_eq!(access.matches("Unreadable").count(), 1, "{sql}: {access}");
        assert_eq!(access.matches("build-agent").count(), 2, "{sql}: {access}");
        assert!(access.contains(good), "{sql}: {access}");
        assert!(!access.contains(damaged), "{sql}: {access}");
        assert!(access.contains(&revoke_button(&grant)), "{sql}: {access}");
    }
}

#[tokio::test]
async fn pending_lists_a_damaged_request_and_can_deny_it() {
    for sql in [
        "UPDATE requests SET body = 'planted' WHERE id = $1",
        "UPDATE requests SET fingerprint = 'planted' WHERE id = $1",
        "UPDATE requests SET agent = 'planted <b>' WHERE id = $1",
    ] {
        let (broker, [(damaged, _), (good, _)]) = two_pending().await;
        damage(&broker, sql, damaged.as_str()).await;

        let list = page(&broker, "/pending").await;
        assert_eq!(list.matches("Unreadable").count(), 1, "{sql}: {list}");
        for id in [&damaged, &good] {
            let card = format!(r#"data-request="{id}""#);
            assert!(list.contains(&card), "{sql}: {list}");
        }
        assert_eq!(list.matches(">Deny</button>").count(), 2, "{sql}: {list}");
        assert_eq!(list.matches("Review</button>").count(), 1, "{sql}: {list}");
        let mut listed = live(&broker, "/pending/live", "requests", "id").await;
        listed.sort_by_key(ToString::to_string);
        let mut both = [json!(damaged), json!(good)];
        both.sort_by_key(ToString::to_string);
        assert_eq!(listed, both, "{sql}");

        done(&broker, &format!("/pending/{damaged}/deny")).await;
        assert_eq!(
            broker.audit_events("denied").await[0]["id"],
            json!(damaged),
            "{sql}"
        );
        let list = page(&broker, "/pending").await;
        assert!(!list.contains(damaged.as_str()), "{sql}: {list}");
        assert!(list.contains(good.as_str()), "{sql}: {list}");
    }
}

/// What cannot be read cannot be approved either, by its own link.
#[tokio::test]
async fn a_damaged_request_is_not_approved_by_its_link() {
    let (broker, [(damaged, token), _]) = two_pending().await;
    let sql = "UPDATE requests SET body = 'planted' WHERE id = $1";
    damage(&broker, sql, damaged.as_str()).await;
    let link = broker.get(&format!("/approve/{token}")).await;
    assert_eq!(link.status, StatusCode::INTERNAL_SERVER_ERROR);
    assert!(!link.body.contains("planted"), "{}", link.body);
    assert_eq!(grant_count(&broker).await, 0);
}

#[tokio::test]
async fn a_request_with_a_damaged_id_is_shown_and_ends_with_its_agent() {
    // Also once its time is over, which the log then says.
    for is_overdue in [false, true] {
        let (broker, [(damaged, _), (good, _)]) = two_pending().await;
        let sql = "UPDATE requests SET id = 'planted' WHERE id = $1";
        damage(&broker, sql, damaged.as_str()).await;
        let list = page(&broker, "/pending").await;
        assert_eq!(list.matches("Unreadable").count(), 1, "{list}");
        assert_eq!(list.matches(">Deny</button>").count(), 1, "{list}");
        assert!(list.contains("warden-server agent revoke bot"), "{list}");
        let listed = live(&broker, "/pending/live", "requests", "id").await;
        assert_eq!(listed, [json!(good)]);

        if is_overdue {
            broker.clock.advance(1800);
        }
        let requests = &broker.state().requests;
        requests.revoke_agent(&bot()).await.unwrap();
        let list = page(&broker, "/pending").await;
        assert!(!list.contains("Unreadable"), "{list}");
        requests.flush_waiting_entries().await;
        let errors = broker.audit_events("error").await;
        let expired = errors.iter().filter(|event| event["context"] == "expiry");
        assert_eq!(expired.count(), usize::from(is_overdue), "{errors:?}");
        assert_eq!(broker.audit_events("agent_revoked").await.len(), 1);
    }
}

/// Store a limited request for each of `times`, the first with id 1.
async fn store_limited(broker: &TestBroker, times: &[i64]) {
    for time in times {
        sqlx::query(
            "INSERT INTO request_limit_history (agent, created_at, pending, rate)
                         VALUES ('bot', $1, 3, 4)",
        )
        .bind(time)
        .execute(&broker.state().pool)
        .await
        .unwrap();
    }
}

#[tokio::test]
async fn history_shows_the_other_limited_requests_when_one_is_damaged() {
    for sql in [
        "UPDATE request_limit_history SET agent = 'planted <b>' WHERE id = $1::text::bigint",
        "UPDATE request_limit_history SET rate = -1 WHERE id = $1::text::bigint",
    ] {
        let (broker, _, _) = pending().await;
        store_limited(&broker, &[100, 200, 300]).await;
        damage(&broker, sql, "2").await;
        let history = page(&broker, "/history").await;
        assert_eq!(history.matches("Unreadable").count(), 1, "{sql}: {history}");
        let read = history.matches("4 over rate limit, 3 over pending limit");
        assert_eq!(read.count(), 2, "{sql}: {history}");
        // Going on from the damaged one.
        page(&broker, "/history?before_limit=2").await;
    }
}

/// A page ends on a request whose time is damaged: the next one goes on from there, with
/// each of the others on one of the two.
#[tokio::test]
async fn history_goes_on_from_a_damaged_request_at_the_latest_time() {
    let (broker, [(damaged, _), (other, _)]) = two_pending().await;
    let sql =
        "UPDATE requests SET created_at = 9223372036854775807, body = 'planted' WHERE id = $1";
    damage(&broker, sql, damaged.as_str()).await;

    let first = page(&broker, "/history").await;
    assert!(first.contains(damaged.as_str()), "{first}");
    assert!(first.contains("Unreadable"), "{first}");
    // The largest timestamp comes first and the other after it.
    let next = page(&broker, &format!("/history?before={damaged}")).await;
    assert!(!next.contains("Unreadable"), "{next}");
    assert!(next.contains("list issues"), "{next}");
    let last = page(&broker, &format!("/history?before={other}")).await;
    assert!(last.contains("No requests match."), "{last}");

    let unknown = broker
        .get(&format!("/history?before={}", "f".repeat(32)))
        .await;
    assert_eq!(unknown.status, StatusCode::NOT_FOUND);
}

/// The id of the only grant that was not revoked.
async fn live_grant(broker: &TestBroker) -> String {
    let live = sqlx::query_scalar("SELECT id FROM grants WHERE revoked_at IS NULL")
        .fetch_all(&broker.state().pool)
        .await
        .unwrap();
    let [grant] = <[String; 1]>::try_from(live).unwrap();
    grant
}

/// Removing a rule ends its grant and is on record, whichever of the two is damaged.
#[tokio::test]
async fn removing_a_damaged_rule_ends_its_grant() {
    let broker = TestBroker::new().await;
    let key = broker.add_signing_agent(AGENT, Algorithm::Ed25519).await;
    for (round, (sql, revision)) in [
        (
            "UPDATE automatic_rules SET revision = 9223372036854775807 WHERE id = $1",
            i64::MAX,
        ),
        (
            "UPDATE automatic_rule_versions SET scope = 'planted' WHERE rule_id = $1",
            1,
        ),
        (
            "UPDATE grants SET request_id = 'planted' WHERE id =
                         (SELECT grant_id FROM automatic_decisions WHERE rule_id = $1)",
            1,
        ),
    ]
    .into_iter()
    .enumerate()
    {
        let request = TestBroker::pi_request("Check backups", Window::M15);
        let (_, rule) = enable(&broker, &key, &request).await;
        let grant = live_grant(&broker).await;
        damage(&broker, sql, rule.as_str()).await;
        let access = page(&broker, "/grants").await;
        assert_eq!(access.matches("Unreadable").count(), 1, "{sql}: {access}");
        assert!(access.contains(&revoke_button(&grant)), "{sql}: {access}");

        done(&broker, &format!("/automatic/{rule}/delete")).await;
        let access = page(&broker, "/grants").await;
        assert!(!access.contains("Unreadable"), "{sql}: {access}");
        assert!(!access.contains(&grant), "{sql}: {access}");
        let stopped = broker.audit_events("automatic_rule_stopped").await;
        assert_eq!(stopped.len(), round + 1, "{sql}: {stopped:?}");
        assert_eq!(stopped[round]["revision"], revision, "{sql}");
        let revoked = broker.audit_events("grant_revoked").await;
        assert_eq!(revoked.len(), round + 1, "{sql}: {revoked:?}");
        assert_eq!(revoked[round]["grant_id"], json!(grant), "{sql}");
    }
}

/// The grant is found by its request, and the audit log says which rule ended it.
#[tokio::test]
async fn removing_a_rule_ends_its_grant_with_a_damaged_id() {
    let broker = TestBroker::new().await;
    let key = broker.add_signing_agent(AGENT, Algorithm::Ed25519).await;
    for (round, sql) in [
        "UPDATE grants SET id = 'planted' WHERE id =
                 (SELECT grant_id FROM automatic_decisions WHERE rule_id = $1)",
        "UPDATE grants SET id = '' WHERE id =
                 (SELECT grant_id FROM automatic_decisions WHERE rule_id = $1)",
    ]
    .into_iter()
    .enumerate()
    {
        let request = TestBroker::pi_request("Check backups", Window::M15);
        let (_, rule) = enable(&broker, &key, &request).await;
        damage(&broker, sql, rule.as_str()).await;
        let access = page(&broker, "/grants").await;
        assert_eq!(access.matches("Unreadable").count(), 1, "{sql}: {access}");

        done(&broker, &format!("/automatic/{rule}/delete")).await;
        let access = page(&broker, "/grants").await;
        assert!(!access.contains("Unreadable"), "{sql}: {access}");
        let stopped = broker.audit_events("automatic_rule_stopped").await;
        assert_eq!(stopped.len(), round + 1, "{sql}: {stopped:?}");
        let noted = broker.audit_events("error").await;
        assert_eq!(noted.len(), round + 1, "{sql}: {noted:?}");
        let noted = noted[round]["message"].as_str().unwrap();
        assert!(noted.contains(rule.as_str()), "{sql}: {noted}");
        assert!(!noted.contains("planted"), "{sql}: {noted}");
    }
}

/// The relay admits by the grant alone, so a new key has to end it.
#[tokio::test]
async fn a_new_key_ends_the_grant_that_a_damaged_decision_lost() {
    let broker = TestBroker::new().await;
    broker.backend.set_target(FakeBackend::relay_target());
    let key = broker.add_signing_agent(AGENT, Algorithm::Ed25519).await;
    let request = TestBroker::relay_request("Check backups", Window::M15);
    let Access::Ssh {
        target, public_key, ..
    } = &request.access
    else {
        panic!("not an SSH request")
    };
    let offered = ssh_key::PublicKey::from_openssh(public_key).unwrap();
    let (_, rule) = enable(&broker, &key, &request).await;
    let grant = live_grant(&broker).await;
    let sql = "UPDATE automatic_decisions SET grant_id = NULL WHERE rule_id = $1";
    damage(&broker, sql, rule.as_str()).await;
    let requests = &broker.state().requests;
    let admitted = requests.active_relay_grant(target, &offered).await;
    assert!(admitted.unwrap().is_some());

    change_agent_key(&broker, AGENT).await;
    let admitted = requests.active_relay_grant(target, &offered).await;
    assert!(admitted.unwrap().is_none());
    requests.flush_waiting_entries().await;
    let revoked = broker.audit_events("grant_revoked").await;
    assert_eq!(revoked.len(), 1, "{revoked:?}");
    assert_eq!(revoked[0]["grant_id"], json!(grant));
    assert_eq!(revoked[0]["by"], "agent key changed");
}

/// Without the list of agents no rule can be added, but the saved ones can be removed.
#[tokio::test]
async fn a_damaged_agent_does_not_keep_the_rules_from_being_removed() {
    let broker = TestBroker::new().await;
    let key = broker.add_signing_agent(AGENT, Algorithm::Ed25519).await;
    let request = TestBroker::pi_request("Check backups", Window::M15);
    let (_, rule) = enable(&broker, &key, &request).await;
    broker.add_agent("helper").await;
    let sql = "UPDATE agents SET name = 'planted <b>' WHERE name = $1";
    damage(&broker, sql, "helper").await;

    let shown = page(&broker, "/automatic").await;
    assert!(shown.contains("Not everything here can be read"), "{shown}");
    assert!(!shown.contains("rule-form"), "{shown}");
    let remove = format!("/automatic/{rule}/delete");
    assert!(shown.contains(&remove), "{shown}");
    done(&broker, &remove).await;
}

/// A damaged rule approves nothing, and hides neither the grants nor the other rules.
#[tokio::test]
async fn a_damaged_rule_is_listed_approves_nothing_and_can_be_removed() {
    let broker = TestBroker::new().await;
    let key = broker.add_signing_agent(AGENT, Algorithm::Ed25519).await;
    let request = TestBroker::pi_request("Check backups", Window::M15);
    let (_, rule) = enable(&broker, &key, &request).await;
    let grant = live_grant(&broker).await;
    let sql = "UPDATE automatic_rule_versions SET scope = 'planted' WHERE rule_id = $1";
    damage(&broker, sql, rule.as_str()).await;

    let remove = format!(r#"data-stop-rule="/automatic/{rule}/delete""#);
    let access = page(&broker, "/grants").await;
    assert!(access.contains(&revoke_button(&grant)), "{access}");
    for shown in [access, page(&broker, "/automatic").await] {
        assert_eq!(shown.matches("Unreadable").count(), 1, "{shown}");
        assert!(shown.contains(&remove), "{shown}");
        for wrong in ["No saved rules", "Edit rule", "Review and enable"] {
            assert!(!shown.contains(wrong), "{wrong}: {shown}");
        }
    }

    done(&broker, &format!("/grants/{grant}/revoke")).await;
    let again = submit(&broker, &key, &request).await;
    assert_ne!(again.status, StatusCode::CREATED, "{}", again.body);
    assert_eq!(grant_count(&broker).await, 1);

    done(&broker, &format!("/automatic/{rule}/delete")).await;
    for path in ["/grants", "/automatic"] {
        let shown = page(&broker, path).await;
        assert!(!shown.contains("Unreadable"), "{shown}");
    }
}
