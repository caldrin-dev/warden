//! A rule for the next releases that changed, stopped or cannot be read gives nothing.

use crate::common::quiet;
use axum::http::StatusCode;
use serde_json::json;
use warden_broker::policy::ReleaseSigningKey;
use warden_broker::testkit::TestBroker;
use warden_broker_proto::Window;

use super::super::{HEAD, MANIFEST, NOW, REPO, TAG};
use super::{
    DAY, GRANTS, HAD_ONE, IN_REVIEW, NONE_LEFT, allowed_until, ask, assert_waits, check, count,
    deny_next, granted, pre_approve, ready, release_app,
};
use crate::common::ahead::put_rules_in;
use crate::common::automatic::{Credential, create, revoke, submit};

const UNTIL: i64 = NOW + 7 * DAY;

/// Each is part of the policy that the owner saw, as the signing key is.
#[tokio::test]
async fn a_changed_app_or_tagger_stops_the_rule() {
    let (h, key) = quiet(ready()).await;
    pre_approve(&h, 2, UNTIL).await;
    for (stops, changes_app) in [(1, true), (2, false)] {
        h.broker
            .backend
            .set_release_app(Some(release_app("987654")));
        put_rules_in(&h.broker, "enabled").await;
        let before = check(&h, &key, TAG, HEAD, DAY).await;
        assert_eq!(before, allowed_until(UNTIL), "app {changes_app}");
        if changes_app {
            h.broker
                .backend
                .set_release_app(Some(release_app("987655")));
        } else {
            let same = ReleaseSigningKey::for_tests(REPO, h.key.clone(), Some(MANIFEST), true);
            let tagger = same.with_tagger_email("other@example.com");
            h.broker.backend.replace_release_keys(tagger);
        }
        let created = create(&h.broker, &key, &ask(TAG, HEAD)).await;
        assert_waits(&h, &created, IN_REVIEW).await;
        let stopped = h.broker.audit_events("automatic_rule_stopped").await;
        assert_eq!(stopped.len(), stops, "app {changes_app}: {stopped:?}");
        assert_eq!(stopped[stops - 1]["needs_review"], true);
        assert_eq!(count(&h, GRANTS).await, 0, "app {changes_app}");
        deny_next(&h).await;
    }
}

#[tokio::test]
async fn the_case_of_the_repository_changes_nothing() {
    let (h, key) = quiet(ready()).await;
    let rule = pre_approve(&h, 2, UNTIL).await;
    let other_case = |tag| {
        TestBroker::release_request(
            "Release",
            "Example-Owner/Example-Repo",
            tag,
            HEAD,
            Window::D1,
        )
    };
    let first = granted(&h, &key, TAG, HEAD).await;
    revoke(&h.broker, &key, &first.grant_id).await;
    let again = create(&h.broker, &key, &other_case(TAG)).await;
    assert_waits(&h, &again, HAD_ONE).await;
    deny_next(&h).await;
    let second = create(&h.broker, &key, &other_case("v1.2.4")).await;
    assert!(second.automatic.is_some(), "{second:?}");
    let third = create(&h.broker, &key, &ask("v1.2.5", HEAD)).await;
    assert_waits(&h, &third, NONE_LEFT).await;
    let used = h.broker.audit_events("automatically_approved").await;
    assert_eq!(used.len(), 2, "{used:?}");
    assert!(used.iter().all(|entry| entry["rule_id"] == rule.as_str()));
}

#[tokio::test]
async fn an_unreadable_rule_refuses_the_release() {
    const SCOPE: &str = "UPDATE automatic_rule_versions SET scope = $1";
    let (h, key) = ready().await;
    pre_approve(&h, 2, UNTIL).await;
    for (refusals, state) in [(1, "enabled"), (2, "paused")] {
        let requests = "SELECT count(*) FROM requests";
        let before = count(&h, requests).await;
        put_rules_in(&h.broker, state).await;
        let damaged = sqlx::query(SCOPE).bind("{}");
        let damaged = damaged.execute(&h.broker.state().pool).await.unwrap();
        assert_eq!(damaged.rows_affected(), 1, "{state}");
        let refused = submit(&h.broker, &key, &ask(TAG, HEAD)).await;
        assert!(
            refused.status.is_server_error(),
            "{state}: {}",
            refused.body
        );
        let errors = h.broker.wait_for_audit_kind("error", refusals).await;
        assert_eq!(errors.len(), refusals, "{state}: {errors:?}");
        assert_eq!(
            errors[refusals - 1]["context"],
            "automatic approval",
            "{state}"
        );
        assert_eq!(count(&h, GRANTS).await, 0, "{state}");
        assert_eq!(count(&h, requests).await, before, "{state}");
    }
}

#[tokio::test]
async fn pausing_the_rule_ends_the_release_in_progress() {
    let (h, key) = ready().await;
    let rule = pre_approve(&h, 2, UNTIL).await;
    let grant = granted(&h, &key, TAG, HEAD).await;
    let path = format!("/automatic/{rule}/pause");
    let paused = h.broker.post_json(&path, &json!({})).await;
    assert!(paused.status.is_success(), "{}", paused.body);
    let revoked = h.broker.audit_events("grant_revoked").await;
    assert_eq!(revoked.len(), 1, "{revoked:?}");
    assert_eq!(revoked[0]["grant_id"], grant.grant_id.as_str());
    let target = json!({"repository": REPO, "tag": TAG});
    let tagged = key.post(&h.broker, "/v1/release/tag", &target).await;
    assert!(tagged.status.is_client_error(), "{}", tagged.body);
}

/// The count is read once more as the grant is stored, and says then that none is left.
#[tokio::test]
async fn a_release_that_the_rule_no_longer_has_is_not_given() {
    let (h, key) = quiet(ready()).await;
    pre_approve(&h, 1, UNTIL).await;
    granted(&h, &key, TAG, HEAD).await;
    // The release is not counted until the broker gives up the place of the next request, which
    // it does in the transaction that approves it.
    for sql in [
        "UPDATE automatic_decisions SET reused = 1",
        "CREATE FUNCTION count_again() RETURNS trigger LANGUAGE plpgsql AS $$
         BEGIN UPDATE automatic_decisions SET reused = 0; RETURN OLD; END $$",
        "CREATE TRIGGER count_again BEFORE DELETE ON automatic_checks
         FOR EACH ROW EXECUTE FUNCTION count_again()",
    ] {
        sqlx::query(sql)
            .execute(&h.broker.state().pool)
            .await
            .unwrap();
    }
    let refused = submit(&h.broker, &key, &ask("v1.2.4", HEAD)).await;
    assert_eq!(
        refused.status,
        StatusCode::INTERNAL_SERVER_ERROR,
        "{}",
        refused.body
    );
    assert_eq!(count(&h, GRANTS).await, 1);
    let errors = h.broker.wait_for_audit_kind("error", 1).await;
    assert_eq!(errors[0]["context"], "automatic approval");
}
