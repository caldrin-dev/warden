//! What agents and the server's own checks do with a damaged row in the database: it gives
//! no access, and takes nothing down but itself.

use crate::common::quiet;
use axum::http::StatusCode;
use serde_json::{Value, json};
use ssh_key::{Algorithm, PublicKey};
use warden_broker::policy::RelayCredential;
use warden_broker::testkit::{FakeBackend, TestBroker};
use warden_broker_proto::{Access, AutomaticApproval, Id, TargetName, Window};
use zeroize::Zeroizing;

use super::damaged::{api_request, damage, two_pending};
use crate::common::automatic::{AGENT, create, enable, submit};

/// A broker, the key of its agent `bot`, and `bot`'s two requests with their tokens.
async fn two_of_one_agent() -> (TestBroker, String, [(Id, String); 2]) {
    let broker = TestBroker::new().await;
    let key = broker.add_agent("bot").await;
    broker
        .backend
        .set_api_secret(FakeBackend::example_api_secret(), "not-a-real-secret");
    let ssh = TestBroker::pi_request("restart the backup job", Window::M30);
    let (first, first_token) = broker.create_request("bot", ssh).await;
    let (second, second_token) = broker.create_request("bot", api_request()).await;
    let both = [(first.id, first_token), (second.id, second_token)];
    (broker, key, both)
}

/// Approve the request of `token` and return its grant's id.
async fn grant(broker: &TestBroker, (id, token): &(Id, String)) -> String {
    let approved = broker.approve(token, Window::M15).await;
    assert_eq!(approved.status, StatusCode::OK, "{}", approved.body);
    sqlx::query_scalar("SELECT id FROM grants WHERE request_id = $1")
        .bind(id.as_str())
        .fetch_one(&broker.state().pool)
        .await
        .unwrap()
}

/// The ids in the list at `path`, which must come without any planted text.
async fn listed(broker: &TestBroker, key: &str, path: &str, id: &str) -> Vec<Value> {
    let answer = broker.api_get(key, path).await;
    assert_eq!(answer.status, StatusCode::OK, "{path}: {}", answer.body);
    assert!(!answer.body.contains("planted"), "{path}: {}", answer.body);
    let entries = answer.json();
    let entries = entries.as_array().unwrap();
    entries.iter().map(|entry| entry[id].clone()).collect()
}

/// An agent with only damaged entries must not read that it has none.
async fn assert_list_fails(broker: &TestBroker, key: &str, path: &str) {
    let answer = broker.api_get(key, path).await;
    assert_eq!(answer.status, StatusCode::INTERNAL_SERVER_ERROR, "{path}");
    assert!(!answer.body.contains("planted"), "{path}: {}", answer.body);
}

#[tokio::test]
async fn an_agent_gets_its_other_grants_when_one_is_damaged() {
    for sql in [
        "UPDATE grants SET view = 'planted' WHERE id = $1",
        "UPDATE grants SET view = json_set(view, '$.access.kind', 'planted') WHERE id = $1",
    ] {
        let (broker, key, [first, second]) = quiet(two_of_one_agent()).await;
        let damaged = grant(&broker, &first).await;
        let good = grant(&broker, &second).await;
        damage(&broker, sql, &damaged).await;
        let grants = listed(&broker, &key, "/v1/grants", "grant_id").await;
        assert_eq!(grants, [json!(good)], "{sql}");

        damage(&broker, sql, &good).await;
        assert_list_fails(&broker, &key, "/v1/grants").await;
    }
}

/// The grant itself can be read, so it is listed, without a goal.
#[tokio::test]
async fn an_agent_sees_a_grant_whose_request_cannot_be_found() {
    let (broker, key, [first, _]) = two_of_one_agent().await;
    let damaged = grant(&broker, &first).await;
    let sql = "UPDATE grants SET request_id = 'planted' WHERE id = $1";
    damage(&broker, sql, &damaged).await;
    let grants = listed(&broker, &key, "/v1/grants", "grant_id").await;
    assert_eq!(grants, [json!(damaged)]);
}

#[tokio::test]
async fn an_agent_gets_its_other_pending_requests_when_one_is_damaged() {
    for sql in [
        "UPDATE requests SET body = 'planted' WHERE id = $1",
        "UPDATE requests SET fingerprint = 'planted' WHERE id = $1",
        "UPDATE requests SET expires_at = 9223372036854775807 WHERE id = $1",
    ] {
        let (broker, key, [(damaged, _), (good, _)]) = quiet(two_of_one_agent()).await;
        damage(&broker, sql, damaged.as_str()).await;
        let requests = listed(&broker, &key, "/v1/requests", "id").await;
        assert_eq!(requests, [json!(good)], "{sql}");

        damage(&broker, sql, good.as_str()).await;
        assert_list_fails(&broker, &key, "/v1/requests").await;
    }
}

/// Another grant that is damaged, whatever its kind, refuses no relay login. The damaged
/// one admits nobody.
#[tokio::test]
async fn a_damaged_grant_refuses_no_other_relay_login() {
    let broker = TestBroker::new().await;
    broker.backend.set_relay_target(
        FakeBackend::relay_target(),
        RelayCredential::Password(Zeroizing::new("onward-password".to_owned())),
    );
    let mut grants = Vec::new();
    for agent in ["bot", "helper"] {
        broker.add_agent(agent).await;
        let request = TestBroker::relay_request("copy the backups", Window::M30);
        let Access::Ssh { public_key, .. } = &request.access else {
            panic!("expected an ssh request");
        };
        let key = PublicKey::from_openssh(public_key).unwrap();
        let (created, token) = broker.create_request(agent, request).await;
        grants.push((grant(&broker, &(created.id, token)).await, key));
    }
    let [(damaged, damaged_key), (good, good_key)] = grants.try_into().unwrap();
    let requests = &broker.state().requests;
    let nas: TargetName = "nas".parse().unwrap();

    for sql in [
        // First in the list, so that it is met before the other one.
        "UPDATE grants SET not_after = not_after + 1 WHERE id = $1",
        "UPDATE requests SET body = '{}'
                 WHERE id = (SELECT request_id FROM grants WHERE id = $1)",
        "UPDATE grants SET view = 'planted' WHERE id = $1",
    ] {
        damage(&broker, sql, &damaged).await;
        let admitted = requests.active_relay_grant(&nas, &good_key).await.unwrap();
        assert_eq!(admitted.unwrap().grant_id.as_str(), good, "{sql}");
        if !sql.contains("not_after") {
            let refused = requests.active_relay_grant(&nas, &damaged_key).await;
            assert!(!matches!(refused, Ok(Some(_))), "{sql}: {refused:?}");
        }
    }
}

#[tokio::test]
async fn the_sweep_expires_a_request_with_a_damaged_id_and_the_others() {
    let (broker, [(damaged, _), (good, _)]) = two_pending().await;
    let sql = "UPDATE requests SET id = 'planted' WHERE id = $1";
    damage(&broker, sql, damaged.as_str()).await;
    broker.clock.advance(1800);
    let requests = &broker.state().requests;
    assert_eq!(requests.sweep_expired().await.unwrap(), 2);
    let left: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM requests WHERE status != 'expired'")
        .fetch_one(&broker.state().pool)
        .await
        .unwrap();
    assert_eq!(left, 0);
    let expired = broker.audit_events("expired").await;
    assert_eq!(expired.len(), 1, "{expired:?}");
    assert_eq!(expired[0]["id"], json!(good));
    let noted = broker.audit_events("error").await;
    assert_eq!(noted.len(), 1, "{noted:?}");
    let noted = noted[0]["message"].as_str().unwrap();
    assert!(noted.contains("its id is damaged"), "{noted}");
    assert!(!noted.contains("planted"), "{noted}");
    assert_eq!(requests.sweep_expired().await.unwrap(), 0);
}

/// A damaged rule stops the start, with or without a permission file. The error names it
/// and says what to do, which is enough for the next start.
#[tokio::test]
async fn the_start_names_a_damaged_rule_and_the_way_out() {
    let dir = tempfile::tempdir().unwrap();
    let files = [None, Some(dir.path().join("github.toml"))];
    let mut broker = quiet(TestBroker::new()).await;
    let key = broker.add_signing_agent(AGENT, Algorithm::Ed25519).await;
    let request = TestBroker::pi_request("Check backups", Window::M15);
    let (_, rule) = enable(&broker, &key, &request).await;
    let sql = "UPDATE automatic_rule_versions SET scope = 'planted' WHERE rule_id = $1";
    damage(&broker, sql, rule.as_str()).await;
    for file in files.clone() {
        let requests = &broker.state().requests;
        let refused = requests.configure_github_file(file).await;
        let refused = refused.unwrap_err();
        let refused = format!("{:#}", anyhow::Error::from(refused));
        for said in [
            format!("rule {rule}").as_str(),
            "from a backup",
            "`warden-server agent revoke bot`",
        ] {
            assert!(refused.contains(said), "{said}: {refused}");
        }
        assert!(!refused.contains("planted"), "{refused}");
    }

    let requests = &broker.state().requests;
    requests.revoke_agent(&super::bot()).await.unwrap();
    for file in files {
        broker = broker.restart().await;
        let requests = &broker.state().requests;
        requests.configure_github_file(file).await.unwrap();
    }
}

/// A rule adds no signing grant beside a live grant of its agent that cannot be read,
/// until the owner has revoked that one.
#[tokio::test]
async fn a_rule_gives_no_signing_beside_a_damaged_live_grant() {
    let broker = TestBroker::new().await;
    let key = broker.add_signing_agent(AGENT, Algorithm::Ed25519).await;
    let request = TestBroker::commit_signing_request("Sign commits", Window::M15);
    enable(&broker, &key, &request).await;
    for (sql, grants) in [
        ("UPDATE grants SET view = 'planted' WHERE id = $1", 1),
        (
            "UPDATE grants SET view = json_set(view, '$.access.kind', 'planted') WHERE id = $1",
            2,
        ),
    ] {
        // The one of the approval, and then the one that the rule gave once that was revoked.
        let live = "SELECT id FROM grants WHERE revoked_at IS NULL";
        let live = sqlx::query_scalar(live).fetch_all(&broker.state().pool);
        let [damaged] = <[String; 1]>::try_from(live.await.unwrap()).unwrap();
        damage(&broker, sql, &damaged).await;

        let refused = submit(&broker, &key, &request).await;
        assert_eq!(refused.status, StatusCode::INTERNAL_SERVER_ERROR, "{sql}");
        assert!(!refused.body.contains("planted"), "{}", refused.body);
        assert_eq!(super::grant_count(&broker).await, grants, "{sql}");

        let revoked = broker
            .post_json(&format!("/grants/{damaged}/revoke"), &json!({}))
            .await;
        assert_eq!(revoked.status, StatusCode::OK, "{sql}: {}", revoked.body);
        let next = create(&broker, &key, &request).await;
        assert_eq!(next.automatic, Some(AutomaticApproval::Granted), "{sql}");
    }
}

/// While a rule cannot be read, the approval page of a request still adds one. The
/// damaged one gives nothing, also when its agent's name was changed to that of a revoked
/// agent, after which it no longer stops the start.
#[tokio::test]
async fn a_damaged_rule_gives_nothing_and_keeps_no_other_from_being_added() {
    let broker = TestBroker::new().await;
    let key = broker.add_signing_agent(AGENT, Algorithm::Ed25519).await;
    let ssh = || TestBroker::pi_request("Check backups", Window::M15);
    let (_, rule) = enable(&broker, &key, &ssh()).await;
    let sql = "UPDATE automatic_rule_versions SET scope = 'planted' WHERE rule_id = $1";
    damage(&broker, sql, rule.as_str()).await;

    let signing = TestBroker::commit_signing_request("Sign commits", Window::M15);
    enable(&broker, &key, &signing).await;
    let signed = create(&broker, &key, &signing).await;
    assert_eq!(signed.automatic, Some(AutomaticApproval::Reused));
    let refused = submit(&broker, &key, &ssh()).await;
    assert_eq!(refused.status, StatusCode::INTERNAL_SERVER_ERROR);

    broker.add_agent("gone").await;
    let requests = &broker.state().requests;
    requests
        .revoke_agent(&"gone".parse().unwrap())
        .await
        .unwrap();
    let sql = "UPDATE automatic_rules SET agent = 'gone' WHERE id = $1";
    damage(&broker, sql, rule.as_str()).await;
    requests.configure_github_file(None).await.unwrap();
    assert_eq!(create(&broker, &key, &ssh()).await.automatic, None);
}

/// An agent name that is damaged too is not repeated, and only a backup helps.
#[tokio::test]
async fn the_start_repeats_no_damaged_agent_name_of_a_rule() {
    let broker = TestBroker::new().await;
    let key = broker.add_signing_agent(AGENT, Algorithm::Ed25519).await;
    let request = TestBroker::pi_request("Check backups", Window::M15);
    let (_, rule) = enable(&broker, &key, &request).await;
    for sql in [
        "UPDATE automatic_rule_versions SET scope = 'planted' WHERE rule_id = $1",
        "UPDATE automatic_rules SET agent = 'planted text' WHERE id = $1",
    ] {
        damage(&broker, sql, rule.as_str()).await;
    }
    let requests = &broker.state().requests;
    let refused = requests.configure_github_file(None).await.unwrap_err();
    let refused = refused.to_string();
    assert!(refused.contains(&format!("rule {rule}")), "{refused}");
    assert!(refused.contains("from a backup"), "{refused}");
    for absent in ["planted", "agent revoke"] {
        assert!(!refused.contains(absent), "{absent}: {refused}");
    }
}
