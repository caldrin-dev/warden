//! A grant its agent leaves unused ends by itself, and the agent is told why. Run time is
//! passed to the check, so days go by without waiting.

use std::time::{Duration, Instant};

use axum::http::StatusCode;
use serde_json::{Value, json};
use ssh_key::Algorithm;
use warden_broker::requests::{AuditOutcome, Clock as _, sweep_loop};
use warden_broker::testkit::github_app::minted_answer;
use warden_broker::testkit::upstream::Scripted;
use warden_broker::testkit::wait::{HANG, within_hang};
use warden_broker::testkit::{TestBroker, TestResponse};
use warden_broker_proto::github_token::{
    NO_ACTIVE_GRANT, PERMISSIONS_NOT_IN_GRANT, UNUSED_GRANT_ENDED,
};
use warden_broker_proto::{Id, Window};

use super::device::{self, AGENT, REUSE};
use super::extras::{LEGACY, REPO, allow, approve_with_extras};
use super::{approve, configured, configured_on_fake, entries, resolved};

const OTHER_REPO: &str = "example-owner/homebrew-tap";
const DAY_SECS: i64 = 86_400;

pub(super) fn days(count: u64) -> Duration {
    Duration::from_secs(count * 86_400)
}

/// Make the check that `elapsed` more run time brings, and return how many grants ended.
pub(super) async fn check(broker: &TestBroker, elapsed: Duration) -> usize {
    let requests = broker.state().requests.clone();
    let requests = requests.with_github_unused_days(14);
    requests.end_unused_after(elapsed).await.unwrap()
}

/// Make the first check, which starts the count of every grant there is.
pub(super) async fn start_counting(broker: &TestBroker) {
    assert_eq!(check(broker, Duration::from_secs(300)).await, 0);
}

/// Who ended `grant`, if anyone.
async fn ended_by(broker: &TestBroker, grant: &str) -> Option<String> {
    sqlx::query_scalar("SELECT revoked_by FROM grants WHERE id = $1")
        .bind(grant)
        .fetch_one(&broker.state().pool)
        .await
        .unwrap()
}

async fn ask(broker: &TestBroker, key: &str, body: Value) -> TestResponse {
    broker.api_post_json(key, "/v1/github-token", &body).await
}

/// Ask as `key`, be refused, and return what the agent is told.
async fn refusal(broker: &TestBroker, key: &str, body: Value) -> String {
    let refused = ask(broker, key, body).await;
    assert_eq!(refused.status, StatusCode::FORBIDDEN, "{}", refused.body);
    refused.json()["error"].as_str().unwrap().to_owned()
}

fn token(broker: &TestBroker) -> Scripted {
    minted_answer(
        "ghs_test_0123456789",
        broker.clock.now() + 3600,
        &[(1001, REPO)],
    )
}

/// A broker without GitHub whose agent `bot` holds a counted grant; the agent's key and
/// the grant.
async fn counted() -> (TestBroker, String, Id) {
    let (broker, key) = configured(TestBroker::new().await).await;
    let grant = broker
        .insert_scoped_github_grant("bot", &[(REPO, 1001)])
        .await;
    start_counting(&broker).await;
    (broker, key, grant)
}

#[tokio::test]
async fn a_token_and_a_mint_that_github_fails_each_start_the_count_again() {
    let (broker, key, upstream) = configured_on_fake().await;
    let grant = approve(&broker, &upstream, "bot", Window::D30).await;
    start_counting(&broker).await;
    for (answer, status) in [
        (token(&broker), StatusCode::OK),
        (Scripted::status(503), StatusCode::SERVICE_UNAVAILABLE),
    ] {
        assert_eq!(check(&broker, days(13)).await, 0);
        upstream.script_github_token(answer);
        let answered = ask(&broker, &key, json!({"repository": REPO})).await;
        assert_eq!(answered.status, status, "{}", answered.body);
        assert_eq!(check(&broker, days(1)).await, 0);
    }
    assert_eq!(check(&broker, days(13)).await, 0);
    assert_eq!(check(&broker, days(1)).await, 1);
    assert_eq!(ended_by(&broker, &grant).await.as_deref(), Some("unused"));
}

#[tokio::test]
async fn a_token_from_the_brokers_cache_starts_the_count_again() {
    let (broker, _, upstream) = configured_on_fake().await;
    let state = broker.state();
    warden_broker::agents::add_device(&state.pool, &state.audit, &AGENT.parse().unwrap())
        .await
        .unwrap();
    approve(&broker, &upstream, AGENT, Window::D30).await;
    upstream.script_github_token(token(&broker));
    let get = || device::ask(&broker, REUSE, json!({"repository": REPO}));
    assert_eq!(get().await.status, StatusCode::OK);
    start_counting(&broker).await;
    assert_eq!(check(&broker, days(13)).await, 0);
    assert_eq!(get().await.status, StatusCode::OK);
    assert_eq!(entries(&broker, "github_token_minted").len(), 1);
    assert_eq!(check(&broker, days(1)).await, 0);
    assert_eq!(check(&broker, days(14)).await, 1);
}

#[tokio::test]
async fn a_call_for_permissions_the_grant_lacks_is_no_use_of_it() {
    let (broker, key, _) = counted().await;
    assert_eq!(check(&broker, days(13)).await, 0);
    let body = json!({"repository": REPO, "permissions": "checks:read"});
    let said = refusal(&broker, &key, body).await;
    assert!(said.starts_with(PERMISSIONS_NOT_IN_GRANT), "{said}");
    assert_eq!(check(&broker, days(1)).await, 1);
}

/// The agent's plain grant outlives the sensitive one, and a call for what only the
/// sensitive one held says why it is gone.
#[tokio::test]
async fn a_sensitive_grant_ends_after_three_days_and_a_plain_one_does_not() {
    let (broker, key, upstream) = configured_on_fake().await;
    allow(&broker, LEGACY, "checks:read,workflows:write");
    let plain = approve(&broker, &upstream, "bot", Window::D30).await;
    let sensitive = approve_with_extras(
        &broker,
        &upstream,
        Window::H1,
        "workflows:write",
        &[("workflows", "write")],
    )
    .await;
    start_counting(&broker).await;
    assert_eq!(check(&broker, days(2)).await, 0);
    assert_eq!(check(&broker, days(1)).await, 1);
    assert_eq!(
        ended_by(&broker, &sensitive).await.as_deref(),
        Some("unused")
    );
    assert_eq!(ended_by(&broker, &plain).await, None);
    let ended = entries(&broker, "github_grant_unused_ended");
    assert_eq!(ended[0]["limit_secs"], 3 * DAY_SECS);

    for (permissions, why) in [("workflows:write", UNUSED_GRANT_ENDED), ("checks:read", "")] {
        let body = json!({"repository": REPO, "permissions": permissions});
        assert_eq!(
            refusal(&broker, &key, body).await,
            format!("{PERMISSIONS_NOT_IN_GRANT}unapproved name{why}")
        );
    }
}

/// The approval page names the grant that the new one replaces, so that grant must still
/// be there when the owner's passkey answers.
#[tokio::test]
async fn a_grant_does_not_end_while_the_owner_approves_its_replacement() {
    let (broker, _, upstream) = configured_on_fake().await;
    let old = approve(&broker, &upstream, "bot", Window::D30).await;
    start_counting(&broker).await;
    let request = TestBroker::github_token_request("push the fix", Window::D30, &[REPO]);
    let (_, link) = broker.create_request("bot", request).await;
    let mut passkey = broker.enroll_soft_passkey().await;
    upstream.script_github_token(resolved(&broker, &[(1001, REPO)]));
    let begun = broker.begin_approval(&link, Window::D30).await;
    let (ceremony, credential) = TestBroker::sign(&mut passkey, &begun);

    assert_eq!(check(&broker, days(14)).await, 0);
    assert_eq!(ended_by(&broker, &old).await, None);

    let approved = broker.finish_approval(&link, &ceremony, &credential).await;
    assert_eq!(approved.status, StatusCode::OK, "{}", approved.body);
    let replaced = ended_by(&broker, &old).await;
    assert!(replaced.is_some_and(|by| by != "unused"));
    // The new grant's own count starts with this check.
    assert_eq!(check(&broker, days(14)).await, 0);
}

#[tokio::test]
async fn a_stalled_audit_log_does_not_put_the_end_off() {
    let (broker, _, grant) = counted().await;
    let requests = &broker.state().requests;
    // The append is held throughout, so how long the check waits for it changes nothing.
    requests
        .set_audit_write_wait(Duration::from_millis(50))
        .await;
    let stall = broker.state().audit.stall_appends(|_| true);
    let ended = within_hang("the check", check(&broker, days(14))).await;
    assert_eq!(ended, 1);
    assert_eq!(
        ended_by(&broker, grant.as_str()).await.as_deref(),
        Some("unused")
    );
    let again = within_hang("revoking it", requests.revoke_grant(&grant, "owner")).await;
    assert_eq!(again.unwrap(), AuditOutcome::Missing);
    assert_eq!(
        entries(&broker, "github_grant_unused_ended"),
        [] as [Value; 0]
    );

    drop(stall);
    let written = broker
        .wait_for_audit_kind("github_grant_unused_ended", 1)
        .await;
    assert_eq!(written[0]["grant_id"], grant.as_str());
}

/// Whichever comes first, the agent never gets a token of a grant that ended, and is never
/// refused one that goes on.
#[tokio::test(flavor = "multi_thread")]
async fn a_call_and_the_end_at_once_agree_on_what_happened() {
    let (broker, key, upstream) = configured_on_fake().await;
    let mut is_scripted = false;
    for _ in 0..20 {
        let grant = broker
            .insert_scoped_github_grant("bot", &[(REPO, 1001)])
            .await;
        start_counting(&broker).await;
        if !is_scripted {
            upstream.script_github_token(token(&broker));
        }
        let (answer, ended) = tokio::join!(
            ask(&broker, &key, json!({"repository": REPO})),
            check(&broker, days(14))
        );
        let by = ended_by(&broker, grant.as_str()).await;
        is_scripted = answer.status != StatusCode::OK;
        if is_scripted {
            assert_eq!(answer.status, StatusCode::FORBIDDEN, "{}", answer.body);
            assert_eq!((ended, by.as_deref()), (1, Some("unused")));
        } else {
            assert_eq!((ended, by), (0, None));
            let requests = &broker.state().requests;
            requests.revoke_grant(&grant, "owner").await.unwrap();
        }
    }
}

#[tokio::test]
async fn only_the_agent_whose_grant_went_unused_is_told_so() {
    let (broker, key, _) = counted().await;
    let other = broker.add_agent("other").await;
    assert_eq!(check(&broker, days(14)).await, 1);
    let unused = format!("{NO_ACTIVE_GRANT}{UNUSED_GRANT_ENDED}");
    let body = json!({"repository": REPO});
    assert_eq!(refusal(&broker, &key, body.clone()).await, unused);
    assert_eq!(
        refusal(&broker, &other, body.clone()).await,
        NO_ACTIVE_GRANT
    );
    let elsewhere = json!({"repository": OTHER_REPO});
    assert_eq!(refusal(&broker, &key, elsewhere).await, NO_ACTIVE_GRANT);

    // The owner ended the next one: that is the last word, and no reason to ask again.
    let next = broker
        .insert_scoped_github_grant("bot", &[(REPO, 1001)])
        .await;
    broker.clock.advance(1);
    let requests = &broker.state().requests;
    requests.revoke_grant(&next, "owner").await.unwrap();
    assert_eq!(refusal(&broker, &key, body).await, NO_ACTIVE_GRANT);
}

#[tokio::test]
async fn history_says_that_the_grant_was_unused() {
    let (broker, ..) = counted().await;
    assert_eq!(check(&broker, days(14)).await, 1);
    let page = broker.get("/history").await;
    assert_eq!(page.status, StatusCode::OK);
    assert!(page.body.contains("unused for 14 days"), "{}", page.body);
}

#[tokio::test]
async fn a_grant_from_before_the_count_existed_gets_the_whole_limit() {
    let (broker, _, grant) = counted().await;
    // The database as the version before left it.
    sqlx::raw_sql(
        "DROP TABLE trimmed_approvals; \
         ALTER TABLE requests DROP COLUMN accepts_partial; \
         ALTER TABLE github_permissions DROP COLUMN left_out; \
         ALTER TABLE grants DROP COLUMN unused_from; \
         ALTER TABLE grants DROP COLUMN unused_secs; \
         DROP TABLE broker_run_time; \
         DELETE FROM _sqlx_migrations WHERE version >= 21",
    )
    .execute(&broker.state().pool)
    .await
    .unwrap();
    let broker = broker.restart().await;
    assert_eq!(check(&broker, days(14)).await, 0);
    assert_eq!(check(&broker, days(13)).await, 0);
    assert_eq!(ended_by(&broker, grant.as_str()).await, None);
    assert_eq!(check(&broker, days(1)).await, 1);
}

#[tokio::test]
async fn the_sweep_ends_unused_grants() {
    let (broker, _, grant) = counted().await;
    let short = days(14).checked_sub(Duration::from_secs(1)).unwrap();
    assert_eq!(check(&broker, short).await, 0);
    let (stop, stopped) = tokio::sync::watch::channel(false);
    let requests = broker.state().requests.clone();
    let sweeper = tokio::spawn(sweep_loop(requests, Duration::from_millis(10), stopped));
    let began = Instant::now();
    while ended_by(&broker, grant.as_str()).await.is_none() {
        assert!(began.elapsed() < HANG, "the sweep never ended the grant");
        // A minute more between two steps of the sweep, the most that one counts.
        tokio::time::pause();
        tokio::time::advance(Duration::from_secs(60)).await;
        tokio::time::resume();
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    stop.send(true).unwrap();
    within_hang("the sweep stopping", sweeper).await.unwrap();
    assert_eq!(
        ended_by(&broker, grant.as_str()).await.as_deref(),
        Some("unused")
    );
}

/// A scheduled read goes by its rule and never asks the owner, so it is not told to.
#[tokio::test]
async fn a_scheduled_read_is_not_told_to_ask_for_a_new_grant() {
    let (broker, _) = configured(TestBroker::new().await).await;
    let key = broker.add_signing_agent("signer", Algorithm::Ed25519).await;
    broker
        .insert_scoped_github_grant("signer", &[(REPO, 1001)])
        .await;
    start_counting(&broker).await;
    assert_eq!(check(&broker, days(14)).await, 1);

    let unused = format!("{NO_ACTIVE_GRANT}{UNUSED_GRANT_ENDED}");
    for (target, body, said) in [
        ("/v1/github-token", json!({"repository": REPO}), &*unused),
        (
            "/v1/github-read-token",
            json!({"repository": REPO, "repository_id": 1001, "profile": "reviews"}),
            NO_ACTIVE_GRANT,
        ),
    ] {
        let body = body.to_string();
        let refused = broker
            .api_signed(&key, "signer", "POST", target, body.as_bytes())
            .await;
        assert_eq!(refused.status, StatusCode::FORBIDDEN, "{}", refused.body);
        assert_eq!(refused.json()["error"], said, "{target}");
    }
}

/// Access says when an unused grant ends, and the notice that it ends soon says that
/// nobody used it, since it asks the owner to renew.
#[tokio::test]
async fn the_owner_sees_that_a_grant_goes_unused() {
    for (count, on_access, in_notice) in [
        (
            9,
            "Not used for 9 days. Ends in 5 days if it stays unused.",
            " ends in 2 days. Not used for 9 days. Renewing takes ",
        ),
        // Unused, it ends before the time that the notice is about.
        (
            13,
            "Not used for 13 days. Ends in 1 day if it stays unused.",
            " ends in 2 days. Not used for 13 days. Ends in 1 day if it stays unused. Renewing ",
        ),
    ] {
        let (broker, _, _) = counted().await;
        assert_eq!(check(&broker, days(count)).await, 0);
        let page = broker.get("/grants").await.body;
        assert!(page.contains(on_access), "{page}");

        broker.clock.advance(28 * DAY_SECS);
        broker.state().requests.notify_ending_grants().await;
        let rung = broker.capture.rung();
        let bell = rung.iter().find(|bell| bell.title.contains("ends soon"));
        let message = &bell.expect("a notice").message;
        assert!(message.contains(in_notice), "{message}");
    }
}
