//! GitHub token grants and requests stored before grants were scoped: they name no
//! repository, so the broker ends them when it starts and never mints under one.

use crate::common::quiet;
use axum::http::StatusCode;
use serde_json::json;
use warden_broker::github_app::GithubApi;
use warden_broker::requests::{Clock as _, FAR_FUTURE};
use warden_broker::testkit::TestBroker;
use warden_broker::testkit::upstream::HttpsUpstream;
use warden_broker_proto::github_token::NO_ACTIVE_GRANT;

use super::{active_for, configured, entries};

/// A broker with a legacy grant and a legacy pending request from `bot`, as an
/// upgrade finds them. The startup step has already run, before the rows are added.
async fn upgraded() -> (TestBroker, String, String, String) {
    let (broker, key) = configured(TestBroker::new().await).await;
    let grant = broker.insert_legacy_github_grant("bot").await;
    let request = broker.insert_legacy_github_request("bot").await;
    (broker, key, grant.to_string(), request.to_string())
}

#[tokio::test]
async fn startup_ends_unscoped_grants() {
    let (broker, _key, grant, pending) = upgraded().await;
    let requests = broker.state().requests.clone();
    assert_eq!(requests.end_unscoped_github().await.unwrap(), 2);

    assert!(
        active_for(&broker, "bot", "example-owner/example-repo")
            .await
            .is_none()
    );
    let status = |id: &str| {
        let pool = broker.state().pool.clone();
        let id = id.to_owned();
        async move {
            sqlx::query_scalar::<_, String>("SELECT status FROM requests WHERE id = $1")
                .bind(id)
                .fetch_one(&pool)
                .await
                .unwrap()
        }
    };
    assert_eq!(status(&pending).await, "expired");
    let granted: String = sqlx::query_scalar("SELECT request_id FROM grants WHERE id = $1")
        .bind(&grant)
        .fetch_one(&broker.state().pool)
        .await
        .unwrap();
    assert_eq!(status(&granted).await, "revoked");

    let ended = entries(&broker, "github_unscoped_ended").await;
    assert_eq!(ended.len(), 2, "{ended:?}");
    assert!(
        ended
            .iter()
            .any(|e| e["grant_id"] == grant.as_str() && e["request_id"] == granted.as_str())
    );
    assert!(
        ended
            .iter()
            .any(|e| e["grant_id"].is_null() && e["request_id"] == pending.as_str())
    );
}

#[tokio::test]
async fn startup_on_an_unusable_clock_ends_unscoped_grants_too() {
    let (broker, _key, _grant, _pending) = upgraded().await;
    let requests = broker.state().requests.clone();
    let now = broker.clock.now();
    broker.clock.set(FAR_FUTURE);
    assert_eq!(requests.end_unscoped_github().await.unwrap(), 2);
    broker.clock.set(now);
    assert_eq!(requests.end_unscoped_github().await.unwrap(), 0);
}

/// The owner had their time and did not answer.
#[tokio::test]
async fn startup_leaves_an_unscoped_request_whose_time_was_over_to_expire() {
    let broker = TestBroker::new().await;
    broker.add_agent("bot").await;
    let id = broker.insert_legacy_github_request("bot").await;
    broker.clock.advance(86_400);
    let requests = &broker.state().requests;
    assert_eq!(requests.end_unscoped_github().await.unwrap(), 0);
    assert_eq!(requests.sweep_expired().await.unwrap(), 1);
    let by: String = sqlx::query_scalar("SELECT ended_by FROM requests WHERE id = $1")
        .bind(id.as_str())
        .fetch_one(&broker.state().pool)
        .await
        .unwrap();
    assert_eq!(by, "no answer");
}

/// The database is damaged: the step changes nothing and says which grant or request
/// it is and what to do, without what is stored there.
#[tokio::test]
async fn startup_names_a_grant_or_request_that_is_not_json_and_ends_nothing() {
    for (damage, what) in [
        ("UPDATE grants SET view = 'planted' WHERE id = $1", "grant"),
        (
            "UPDATE requests SET body = 'planted' WHERE id = $1",
            "request",
        ),
    ] {
        let (broker, _key, grant, pending) = quiet(upgraded()).await;
        let id = if what == "grant" { &grant } else { &pending };
        let pool = &broker.state().pool;
        sqlx::query(damage).bind(id).execute(pool).await.unwrap();
        let requests = broker.state().requests.clone();

        let refused = requests.end_unscoped_github().await.unwrap_err();
        let refused = format!("{:#}", anyhow::Error::from(refused));
        assert!(refused.contains(&format!("{what} {id}")), "{refused}");
        assert!(refused.contains("restore"), "{refused}");
        assert!(
            refused.contains("`warden-server agent revoke bot`"),
            "{refused}"
        );
        assert!(!refused.contains("planted"), "{refused}");
        assert_eq!(
            entries(&broker, "github_unscoped_ended").await,
            Vec::<serde_json::Value>::new()
        );

        // What the error says to do is enough for the next start, also once the time of the
        // request is over.
        broker.clock.advance(86_400);
        assert!(requests.end_unscoped_github().await.is_err(), "{what}");
        let now = broker.clock.now();
        warden_broker::requests::revoke_agent(pool, &"bot".parse().unwrap(), now)
            .await
            .unwrap();
        assert_eq!(requests.end_unscoped_github().await.unwrap(), 0);
    }
}

/// An agent name that is damaged too is not repeated, and a grant that has ended does not
/// stop the start.
#[tokio::test]
async fn startup_repeats_no_damaged_agent_name_and_passes_over_ended_grants() {
    let (broker, _key, grant, _pending) = upgraded().await;
    let pool = &broker.state().pool;
    let mut conn = pool.acquire().await.unwrap();
    for damage in [
        "SET session_replication_role = replica",
        "UPDATE grants SET view = 'planted', agent = 'planted text'",
        "SET session_replication_role = origin",
    ] {
        sqlx::query(damage).execute(&mut *conn).await.unwrap();
    }
    drop(conn);
    let requests = broker.state().requests.clone();
    let refused = requests.end_unscoped_github().await.unwrap_err();
    let refused = refused.to_string();
    assert!(refused.contains(&format!("grant {grant}")), "{refused}");
    assert!(!refused.contains("planted"), "{refused}");
    assert!(!refused.contains("agent revoke"), "{refused}");

    sqlx::query("UPDATE grants SET revoked_at = not_before")
        .execute(pool)
        .await
        .unwrap();
    assert_eq!(requests.end_unscoped_github().await.unwrap(), 1);
}

// warden-kblr: freeze the broker as soon as startup returns. A queued
// rollback cannot run while the independent writer checks the lock.
#[test]
fn an_empty_startup_cleanup_releases_the_writer_lock_before_returning() {
    use sqlx::Connection as _;

    let runtime = || {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
    };
    let startup = runtime();
    let broker = startup.block_on(TestBroker::new());
    let pool = &broker.state().pool;
    let key: i64 = startup
        .block_on(
            sqlx::query_scalar("SELECT hashtextextended(current_schema(), 0)").fetch_one(pool),
        )
        .unwrap();
    assert_eq!(
        startup
            .block_on(broker.state().requests.end_unscoped_github())
            .unwrap(),
        0
    );

    let available: bool = runtime().block_on(async {
        let mut writer = sqlx::PgConnection::connect_with(&pool.connect_options())
            .await
            .unwrap();
        sqlx::query_scalar("SELECT pg_try_advisory_xact_lock($1)")
            .bind(key)
            .fetch_one(&mut writer)
            .await
            .unwrap()
    });
    assert!(
        available,
        "startup returned with the writer lock still held"
    );
}

#[tokio::test]
async fn ending_unscoped_is_idempotent() {
    let (broker, _key, _grant, _pending) = upgraded().await;
    let requests = broker.state().requests.clone();
    assert_eq!(requests.end_unscoped_github().await.unwrap(), 2);
    let written = warden_broker::testkit::audit_text(&broker.state().pool).await;
    assert_eq!(requests.end_unscoped_github().await.unwrap(), 0);
    assert_eq!(
        warden_broker::testkit::audit_text(&broker.state().pool).await,
        written,
        "nothing more is written"
    );
}

#[tokio::test]
async fn a_scoped_grant_survives_the_startup_step() {
    let (broker, _key) = configured(TestBroker::new().await).await;
    let grant = broker
        .insert_scoped_github_grant("bot", &[("example-owner/example-repo", 1001)])
        .await;
    let broker = broker.restart().await;
    let active = active_for(&broker, "bot", "example-owner/example-repo")
        .await
        .expect("still active");
    assert_eq!(active.grant_id, grant);
    assert_eq!(
        entries(&broker, "github_unscoped_ended").await,
        Vec::<serde_json::Value>::new()
    );
}

#[tokio::test]
async fn legacy_grant_still_renders() {
    let (broker, _key, grant, _pending) = upgraded().await;
    let page = broker.get("/grants").await;
    assert_eq!(page.status, StatusCode::OK, "{}", page.body);
    assert!(page.body.contains(&grant), "{}", page.body);
    assert!(page.body.to_lowercase().contains("github"), "{}", page.body);
}

#[tokio::test]
async fn legacy_grant_is_never_minted() {
    let upstream = HttpsUpstream::start().await;
    let api = GithubApi::pinned(
        upstream.origin().parse().unwrap(),
        upstream.origin().parse().unwrap(),
        upstream.ca_pem().as_bytes().to_vec(),
    );
    let (broker, key) = configured(TestBroker::with_github_api(api).await).await;
    broker.insert_legacy_github_grant("bot").await;
    let resp = broker
        .api_post_json(
            &key,
            "/v1/github-token",
            &json!({"repository": "example-owner/example-repo"}),
        )
        .await;
    assert_eq!(resp.status, StatusCode::FORBIDDEN, "{}", resp.body);
    assert!(resp.body.contains(NO_ACTIVE_GRANT), "{}", resp.body);
    assert!(upstream.received().is_empty(), "GitHub was not asked");
}

#[tokio::test]
async fn legacy_grant_not_offered_for_renewal() {
    let (broker, _key, grant, _pending) = upgraded().await;
    let requests = broker.state().requests.clone();
    // A scoped grant from the same time is the control: the step does notice it, so
    // the legacy grant is skipped on purpose and not because nothing is noticed.
    broker
        .insert_scoped_github_grant("bot", &[("example-owner/example-repo", 1001)])
        .await;
    broker.clock.advance(28 * 86_400);
    let ends_soon = || {
        broker
            .capture
            .rung()
            .into_iter()
            .filter(|bell| bell.title.contains("ends soon"))
            .count()
    };
    requests.notify_ending_grants().await;
    assert_eq!(ends_soon(), 1, "only the scoped grant is noticed");
    let notified = entries(&broker, "github_token_renewal_notified").await;
    assert_eq!(notified.len(), 1, "{notified:?}");
    assert!(
        notified.iter().all(|e| e["grant_id"] != grant.as_str()),
        "{notified:?}"
    );
    let resp = broker
        .post_json(&format!("/grants/{grant}/renew"), &json!({}))
        .await;
    assert_eq!(resp.status, StatusCode::NOT_FOUND, "{}", resp.body);
}
