//! What an approval in part does when something changes around it: the owner's settings
//! or the agent's grants before the passkey, and the stored rows after it.

use super::*;
use crate::common::quiet;

/// Where a client that accepts a part sends its request.
const PARTIAL: &str = "/v1/requests?partial=1";

/// Every permission but the extra.
const DEFAULT: &[&str] = &["contents:write", "issues:write", "pull_requests:write"];

/// Ask for `REPO_A` alone with the default permissions, approve it whole, and return
/// the grant.
async fn plain_grant(asked: &mut Asked) -> String {
    let request = TestBroker::github_token_request("push the fix", Window::H1, &[REPO_A]);
    let (id, token) = ask(&asked.broker, &asked.key, "/v1/requests", &request).await;
    asked
        .upstream
        .script_github_token(resolved(&asked.broker, &[(1, REPO_A)]));
    let done = asked
        .broker
        .approve_with(&mut asked.passkey, &token, Window::H1)
        .await;
    assert_eq!(done.status, StatusCode::OK, "{}", done.body);
    super::super::approved_grant(&asked.broker, &asked.agent, &id).await
}

async fn is_revoked(broker: &TestBroker, grant: &str) -> bool {
    sqlx::query_scalar("SELECT revoked_at IS NOT NULL FROM grants WHERE id = $1")
        .bind(grant)
        .fetch_one(&broker.state().pool)
        .await
        .unwrap()
}

/// The set was fixed when the request was made, so a new default changes nothing.
#[tokio::test]
async fn a_default_changed_before_the_passkey_changes_nothing() {
    let mut asked = Asked::new().await;
    let begun = asked.begin(&choice(&[1], &["contents:write"])).await;
    allow(&asked.broker, "contents:read,issues:write", "checks:read");
    let done = asked.finish(&begun).await;
    assert_eq!(done.status, StatusCode::OK, "{}", done.body);
    assert_eq!(
        asked.status().await["access"]["permissions"],
        "contents:write,metadata:read"
    );
}

#[tokio::test]
async fn an_extra_disallowed_before_the_passkey_is_refused_only_if_kept() {
    let mut kept = quiet(Asked::new()).await;
    let begun = kept
        .begin(&choice(&[1], &["contents:write", "checks:read"]))
        .await;
    allow(&kept.broker, LEGACY, "actions:read");
    let done = kept.finish(&begun).await;
    assert_eq!(done.status, StatusCode::CONFLICT, "{}", done.body);
    kept.assert_nothing_granted().await;

    let mut left_out = kept.by_another("bot-2", PARTIAL).await;
    let begun = left_out.begin(&choice(&[1], &["contents:write"])).await;
    allow(&left_out.broker, LEGACY, "actions:read");
    let done = left_out.finish(&begun).await;
    assert_eq!(done.status, StatusCode::OK, "{}", done.body);
}

/// A request that cannot be approved because of one extra can be without it, whether
/// the owner no longer allows the extra or the installation does not hold it.
#[tokio::test]
async fn leaving_out_a_blocked_extra_makes_a_request_approvable() {
    let mut asked = Asked::new().await;
    for allowed in [true, false] {
        if !allowed {
            asked = asked.by_another("bot-2", PARTIAL).await;
        }
        if allowed {
            asked
                .upstream
                .answer_github_installation(Some(installation_with(&[])));
        } else {
            allow(&asked.broker, LEGACY, "actions:read");
        }
        let whole = asked.target(None).await;
        let begun = asked.begin_for(&whole, Value::Null).await;
        assert_eq!(begun.status, StatusCode::BAD_REQUEST, "{}", begun.body);
        let grant = asked.approve(&choice(&[1, 2], DEFAULT)).await;
        assert_eq!(grant["withheld"], json!({"permissions": "checks:read"}));
    }
}

/// Which grants an approval ends depends on the extras that are left.
#[tokio::test]
async fn the_grants_ended_are_those_of_what_is_left() {
    let mut asked = quiet(Asked::new()).await;
    for (permissions, ends, next) in [
        (&["contents:write", "checks:read"][..], false, "bot-2"),
        (DEFAULT, true, "bot-3"),
    ] {
        let plain = plain_grant(&mut asked).await;
        asked.approve(&choice(&[1], permissions)).await;
        assert_eq!(is_revoked(&asked.broker, &plain).await, ends);
        asked = asked.by_another(next, PARTIAL).await;
    }
    // Not a grant for a repository that is left out.
    let plain = plain_grant(&mut asked).await;
    asked.approve(&choice(&[2], DEFAULT)).await;
    assert!(!is_revoked(&asked.broker, &plain).await);
}

/// The owner saw which grants end, so one that appears or ends before the passkey
/// refuses the approval.
#[tokio::test]
async fn a_grant_that_appears_or_ends_before_the_passkey_refuses() {
    let mut asked = Asked::new().await;
    let part = choice(&[1], DEFAULT);
    let begun = asked.begin(&part).await;
    let plain = plain_grant(&mut asked).await;
    let done = asked.finish(&begun).await;
    assert_eq!(done.status, StatusCode::CONFLICT, "{}", done.body);
    assert_eq!(asked.status().await["status"], "pending");
    assert!(!is_revoked(&asked.broker, &plain).await);

    let begun = asked.begin(&part).await;
    let path = format!("/grants/{plain}/revoke");
    let ended = asked.broker.post_json(&path, &json!({})).await;
    assert_eq!(ended.status, StatusCode::OK, "{}", ended.body);
    let done = asked.finish(&begun).await;
    assert_eq!(done.status, StatusCode::CONFLICT, "{}", done.body);
    assert_eq!(rows(&asked.broker, "trimmed_approvals").await, 0);
}

/// What the approval binds is read again at `finish`, so a request whose stored rows
/// changed is not approved as the owner saw it.
#[tokio::test]
async fn stored_rows_changed_before_the_passkey_refuse() {
    let mut asked = Asked::new().await;
    for (next, what, change) in [
        (
            "bot-2",
            "permissions",
            "UPDATE github_permissions SET permissions = 'contents:write,metadata:read'",
        ),
        (
            "bot-3",
            "the other repository",
            "UPDATE github_repositories SET resolution = replace(resolution, '\"id\":2', '\"id\":3')",
        ),
        (
            "bot-4",
            "what the client accepts",
            "UPDATE requests SET accepts_partial = 0",
        ),
    ] {
        let begun = asked.begin(&choice(&[1], &["contents:write"])).await;
        change_rows(&asked.broker, change).await;
        let done = asked.finish(&begun).await;
        assert!(!done.status.is_success(), "{what}: {}", done.body);
        assert_eq!(rows(&asked.broker, "grants").await, 0, "{what}");
        asked = asked.by_another(next, PARTIAL).await;
    }
}

async fn change_rows(broker: &TestBroker, sql: &'static str) {
    let changed = sqlx::raw_sql(sql)
        .execute(&broker.state().pool)
        .await
        .unwrap();
    assert!(changed.rows_affected() > 0, "{sql}");
}

/// A grant that is not what its record says, or whose record is gone, allows nothing:
/// no token is asked of GitHub, and the owner cannot renew it.
#[tokio::test]
async fn a_changed_or_missing_record_refuses_the_grant() {
    const MISSING: &str = "DELETE FROM trimmed_approvals";
    let part = &["contents:write", "checks:read"][..];
    // Each approval shape is that of another agent. Reuse the same approved
    // grant for independent changes to its record, never across tests. `check_changes` holds a
    // connection, so the broker needs more than two.
    let asked = Asked::new().await;
    let asked = check_changes(asked, &choice(&[1, 2], part), &[MISSING]).await;
    let asked = asked.by_another("bot-2", PARTIAL).await;
    let asked = check_changes(
        asked,
        &choice(&[1], ALL),
        &[
            MISSING,
            "DELETE FROM trimmed_approvals; DELETE FROM github_repositories",
        ],
    )
    .await;
    let asked = asked.by_another("bot-3", PARTIAL).await;
    check_changes(
        asked,
        &choice(&[1], part),
        &[
            MISSING,
            "DELETE FROM github_repositories",
            "DELETE FROM github_permissions",
            "UPDATE trimmed_approvals SET permissions = 'checks:read,contents:write,issues:write,metadata:read'",
            "UPDATE trimmed_approvals SET permissions = NULL",
            "UPDATE trimmed_approvals SET extras = NULL",
            "UPDATE trimmed_approvals SET repository_ids = '[1,2]'",
            "UPDATE trimmed_approvals SET repository_ids = NULL",
            "UPDATE trimmed_approvals SET withheld = '{\"permissions\":\"issues:write\"}'",
            "UPDATE trimmed_approvals SET withheld = 'planted'",
            "UPDATE grants SET view = json_set(view, '$.access.permissions', \
             'checks:read,contents:write,issues:write,metadata:read')",
            "UPDATE grants SET view = json_set(view, '$.access.repositories[0].id', 2)",
            "UPDATE grants SET view = json_set(view, '$.access.permissions', \
             'actions:write,checks:read,contents:write,metadata:read'); \
             UPDATE trimmed_approvals SET permissions = \
             'actions:write,checks:read,contents:write,metadata:read'",
            "UPDATE grants SET view = json_set(view, '$.access.repositories[0].id', 3); \
             UPDATE trimmed_approvals SET repository_ids = '[3]'",
        ],
    ).await;
}

/// Returns the broker with no row of the grant left.
async fn check_changes(mut asked: Asked, kept: &Choice, changes: &[&'static str]) -> Asked {
    let approved = asked.approve(kept).await;
    let grant = approved["grant_id"].as_str().unwrap();
    let mut conn = asked.broker.state().pool.acquire().await.unwrap();
    sqlx::raw_sql(
        "CREATE TEMP TABLE original_record AS TABLE trimmed_approvals;
         CREATE TEMP TABLE original_repos AS TABLE github_repositories;
         CREATE TEMP TABLE original_permissions AS TABLE github_permissions;
         CREATE TEMP TABLE original_view AS SELECT view FROM grants",
    )
    .execute(&mut *conn)
    .await
    .unwrap();
    for &change in changes {
        change_rows(&asked.broker, change).await;
        let calls = asked.upstream.received().len();
        let minted = asked.mint(REPO_A, Some("contents:write")).await;
        assert_eq!(
            minted.status,
            StatusCode::INTERNAL_SERVER_ERROR,
            "{change}: {}",
            minted.body
        );
        let renewed = asked
            .broker
            .post_json(&format!("/grants/{grant}/renew"), &json!({}))
            .await;
        assert_eq!(
            renewed.status,
            StatusCode::INTERNAL_SERVER_ERROR,
            "{change}: {}",
            renewed.body
        );
        assert_eq!(asked.upstream.received().len(), calls, "{change}");
        // Both API calls use their own connections, so a transaction around
        // this loop would hide the changes. Restore all affected rows together.
        sqlx::raw_sql(
            "DELETE FROM trimmed_approvals;
             INSERT INTO trimmed_approvals SELECT * FROM original_record;
             DELETE FROM github_repositories;
             INSERT INTO github_repositories SELECT * FROM original_repos;
             DELETE FROM github_permissions;
             INSERT INTO github_permissions SELECT * FROM original_permissions;
             UPDATE grants SET view = (SELECT view FROM original_view)",
        )
        .execute(&mut *conn)
        .await
        .unwrap();
        assert_eq!(asked.status().await, approved, "{change}");
    }
    sqlx::raw_sql(
        "DROP TABLE original_record, original_repos, original_permissions, original_view;
         BEGIN;
         SET LOCAL session_replication_role = replica;
         DELETE FROM trimmed_approvals;
         DELETE FROM github_repositories;
         DELETE FROM github_permissions;
         DELETE FROM grants;
         COMMIT",
    )
    .execute(&mut *conn)
    .await
    .unwrap();
    drop(conn);
    asked
}

/// The owner is told which grant it is, wherever the agent's grants are read for them,
/// and can go on once it is revoked.
#[tokio::test]
async fn a_grant_without_its_record_is_named_to_the_owner() {
    is_named_after("DELETE FROM trimmed_approvals").await;
}

/// The same when what was left out before cannot be read, though the grant is what its
/// record says.
#[tokio::test]
async fn a_grant_with_an_unreadable_left_out_is_named_to_the_owner() {
    is_named_after(
        "UPDATE github_permissions SET left_out = 'planted' \
         WHERE request_id IN (SELECT request_id FROM grants)",
    )
    .await;
}

/// `change` damages the only grant while a request for another repository waits.
async fn is_named_after(change: &'static str) {
    let mut asked = Asked::new().await;
    let grant = asked.approve(&choice(&[1], &["contents:write"])).await;
    let grant = grant["grant_id"].as_str().unwrap();
    let other = TestBroker::github_token_request("push the fix", Window::H1, &[REPO_B]);
    let (_, token) = ask(&asked.broker, &asked.key, "/v1/requests", &other).await;
    asked
        .upstream
        .script_github_token(resolved(&asked.broker, &[(2, REPO_B)]));
    let path = format!("/approve/{token}");
    let page = asked.broker.get(&path).await;
    assert_eq!(page.status, StatusCode::OK, "{}", page.body);
    let target = asked.broker.page_target_digest(&token).await;

    change_rows(&asked.broker, change).await;
    let page = asked.broker.get(&path).await;
    let begun = asked
        .broker
        .begin_approval_for(&token, Window::H1, &target)
        .await;
    for answer in [page, begun] {
        assert_eq!(answer.status, StatusCode::CONFLICT, "{}", answer.body);
        assert!(answer.body.contains(grant), "{}", answer.body);
        assert!(answer.body.contains("Revoke it"), "{}", answer.body);
    }

    let revoked = asked
        .broker
        .post_json(&format!("/grants/{grant}/revoke"), &json!({}))
        .await;
    assert_eq!(revoked.status, StatusCode::OK, "{}", revoked.body);
    let done = asked
        .broker
        .approve_with(&mut asked.passkey, &token, Window::H1)
        .await;
    assert_eq!(done.status, StatusCode::OK, "{}", done.body);
}

/// A record beside a grant that was approved whole is no record this broker writes.
#[tokio::test]
async fn a_record_for_a_whole_approval_refuses_the_grant() {
    let mut asked = Asked::new().await;
    asked.approve(&choice(&[1, 2], ALL)).await;
    change_rows(
        &asked.broker,
        "INSERT INTO trimmed_approvals (request_id, permissions, extras, repository_ids, withheld) \
         SELECT id, 'checks:read,contents:write,issues:write,metadata:read,pull_requests:write', \
         'checks:read,metadata:read', '[1,2]', '{}' FROM requests",
    )
    .await;
    let minted = asked.mint(REPO_A, Some("contents:write")).await;
    assert_eq!(minted.status, StatusCode::INTERNAL_SERVER_ERROR);
}
