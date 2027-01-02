//! Run time is passed to the check, so days go by without waiting.

use std::time::Duration;

use warden_broker_proto::{Id, Window};

use super::{CHECK_EVERY, DAY_SECS, RunTime, Unused, begin, end_due, limit_secs, stored_run_time};
use crate::requests::{Clock as _, FAR_FUTURE, GithubLookup, Requests};
use crate::testkit::{TestBroker, github_app_key};

const REPO: (&str, u64) = ("example-owner/example-repo", 1001);

fn days(count: u64) -> Duration {
    Duration::from_secs(count * 86_400)
}

/// A broker with an agent `bot` that holds a GitHub grant whose count has started.
async fn counted() -> (TestBroker, Requests, Id) {
    let (broker, requests) = broker_of(&["bot"]).await;
    let grant = only_grant(&broker).await;
    (broker, requests, grant)
}

/// A broker with `agents`, which hold nothing yet.
async fn broker_of(agents: &[&str]) -> (TestBroker, Requests) {
    let broker = TestBroker::new().await;
    broker.backend.set_github_app(Some(github_app_key().0));
    for agent in agents {
        broker.add_agent(agent).await;
    }
    let requests = broker.state().requests.clone();
    (broker, requests)
}

/// Give `bot` a GitHub grant, the only one that there is then, and start its count.
async fn only_grant(broker: &TestBroker) -> Id {
    let requests = &broker.state().requests;
    clear(requests).await;
    let grant = broker.insert_scoped_github_grant("bot", &[REPO]).await;
    assert_eq!(requests.end_unused_after(CHECK_EVERY).await.unwrap(), 0);
    grant
}

/// Remove every grant, with what an earlier case damaged.
async fn clear(requests: &Requests) {
    sqlx::query("DELETE FROM grants")
        .execute(&requests.pool)
        .await
        .unwrap();
}

async fn stored(requests: &Requests) -> Option<i64> {
    let mut conn = requests.pool.acquire().await.unwrap();
    stored_run_time(&mut conn).await.unwrap()
}

/// Who ended `grant`, if anyone.
async fn ended_by(requests: &Requests, grant: &Id) -> Option<String> {
    sqlx::query_scalar("SELECT revoked_by FROM grants WHERE id = $1")
        .bind(grant.as_str())
        .fetch_one(&requests.pool)
        .await
        .unwrap()
}

#[test]
fn a_sensitive_grant_has_three_days_at_most() {
    for (setting, is_sensitive, limit) in [
        (14, false, 14),
        (14, true, 3),
        (2, false, 2),
        (2, true, 2),
        (365, true, 3),
    ] {
        assert_eq!(limit_secs(setting, is_sensitive), limit * DAY_SECS);
    }
}

#[test]
fn a_long_step_counts_a_minute_and_a_check_put_off_saves_up_little() {
    let mut run = RunTime::default();
    assert!(!run.add(days(30)));
    assert_eq!(run.unsaved, Duration::from_secs(60));
    for _ in 0..1000 {
        run.add(days(1));
    }
    assert!(run.add(Duration::ZERO));
    assert!(run.unsaved <= Duration::from_secs(360), "{run:?}");
}

#[tokio::test]
async fn a_grant_ends_when_its_unused_time_reaches_the_limit() {
    let (broker, requests, grant) = counted().await;
    let short = days(13) + Duration::from_secs(86_399);
    assert_eq!(requests.end_unused_after(short).await.unwrap(), 0);
    assert_eq!(ended_by(&requests, &grant).await, None);

    let last = Duration::from_secs(1);
    assert_eq!(requests.end_unused_after(last).await.unwrap(), 1);
    assert_eq!(ended_by(&requests, &grant).await.as_deref(), Some("unused"));
    let entries = broker.audit_events("github_grant_unused_ended").await;
    assert_eq!(entries.len(), 1, "{entries:?}");
    assert_eq!(entries[0]["grant_id"], grant.as_str());
    assert_eq!(entries[0]["agent"], "bot");
    assert_eq!(entries[0]["unused_secs"], 14 * DAY_SECS);
    assert_eq!(entries[0]["limit_secs"], 14 * DAY_SECS);
    assert_eq!(requests.end_unused_after(days(14)).await.unwrap(), 0);
}

#[tokio::test]
async fn nothing_is_counted_or_ended_when_the_setting_is_off() {
    let (_broker, requests, grant) = counted().await;
    let before = stored(&requests).await;
    let off = requests.clone().with_github_unused_days(0);
    assert_eq!(off.end_unused_after(days(400)).await.unwrap(), 0);
    assert_eq!(ended_by(&requests, &grant).await, None);
    assert_eq!(stored(&requests).await, before);
}

/// The wall clock ends nothing here. While it runs ahead, no agent can use the grant, so
/// its count starts again after the repair.
#[tokio::test]
async fn a_wrong_clock_ends_nothing() {
    let (broker, requests, grant) = counted().await;
    let now = broker.clock.now();
    for wrong in [now + 60 * DAY_SECS, now - 60 * DAY_SECS, FAR_FUTURE] {
        broker.clock.set(wrong);
        assert_eq!(requests.end_unused_after(days(13)).await.unwrap(), 0);
        broker.clock.set(now + 60 * DAY_SECS);
        assert_eq!(requests.end_unused_after(CHECK_EVERY).await.unwrap(), 0);
        broker.clock.set(now);
        assert_eq!(requests.end_unused_after(CHECK_EVERY).await.unwrap(), 0);
        assert_eq!(ended_by(&requests, &grant).await, None);
    }
    assert_eq!(requests.end_unused_after(days(14)).await.unwrap(), 1);
}

/// Either the use or the end wins, in the database: a call that looked the grant up just
/// before the end is told that there is none, and cannot bring it back.
#[tokio::test]
async fn a_call_that_the_end_overtakes_is_refused() {
    let (_broker, requests, grant) = counted().await;
    let look_up = async || {
        let agent = "bot".parse().unwrap();
        let repository = REPO.0.to_owned().try_into().unwrap();
        let found = requests.active_github_token_for(&agent, &repository, None);
        let GithubLookup::One(active) = found.await.unwrap() else {
            panic!("no grant");
        };
        active
    };
    let overtaking = look_up().await;
    assert!(requests.mark_used(&overtaking).await.unwrap());
    assert_eq!(requests.end_unused_after(days(14)).await.unwrap(), 0);

    let overtaken = look_up().await;
    assert_eq!(requests.end_unused_after(days(14)).await.unwrap(), 1);
    assert!(!requests.mark_used(&overtaken).await.unwrap());
    assert_eq!(ended_by(&requests, &grant).await.as_deref(), Some("unused"));
}

#[tokio::test]
async fn a_second_broker_on_the_database_does_not_count_the_same_time() {
    let (_broker, requests, _grant) = counted().await;
    let start = stored(&requests).await;
    let hours = |seen| RunTime {
        unsaved: Duration::from_secs(7200),
        seen,
    };
    let (mut first, mut second) = (hours(start), hours(start));
    requests.end_unused(&mut first).await.unwrap();
    requests.end_unused(&mut second).await.unwrap();
    assert_eq!(stored(&requests).await, start.map(|secs| secs + 7200));
    assert_eq!(second.seen, first.seen);
}

#[tokio::test]
async fn a_restart_keeps_the_count() {
    let (broker, requests, grant) = counted().await;
    assert_eq!(requests.end_unused_after(days(13)).await.unwrap(), 0);
    drop(requests);
    let broker = broker.restart().await;
    let requests = broker.state().requests.clone();
    assert_eq!(requests.end_unused_after(days(1)).await.unwrap(), 1);
    assert_eq!(ended_by(&requests, &grant).await.as_deref(), Some("unused"));
}

#[tokio::test]
async fn a_damaged_or_missing_count_starts_again() {
    let (broker, requests) = broker_of(&["bot"]).await;
    for damage in [
        "DELETE FROM broker_run_time",
        "UPDATE broker_run_time SET secs = 9223372036854775807",
        "UPDATE grants SET unused_from = -1",
        "UPDATE grants SET unused_from = 9000000000",
    ] {
        only_grant(&broker).await;
        assert_eq!(requests.end_unused_after(days(13)).await.unwrap(), 0);
        sqlx::query(damage).execute(&requests.pool).await.unwrap();
        for (more, ended) in [(CHECK_EVERY, 0), (days(13), 0), (days(1), 1)] {
            let got = requests.end_unused_after(more).await.unwrap();
            assert_eq!(got, ended, "{damage}");
        }
    }
}

/// The damaged grant makes every token call of `bot` fail, so its other grant is not
/// unused by choice. Another agent's ends all the same.
#[tokio::test]
async fn a_damaged_grant_starts_its_agents_counts_again() {
    let (broker, requests) = broker_of(&["bot", "other"]).await;
    for damage in [
        "UPDATE grants SET view = 'planted' WHERE id = $1",
        "UPDATE grants SET not_before = not_after WHERE id = $1",
        "UPDATE grants SET not_after = 9223372036854775807 WHERE id = $1",
        "UPDATE grants SET window_secs = -1 WHERE id = $1",
        "UPDATE grants SET view = '{}' WHERE id = $1",
        "UPDATE grants SET id = 'planted' WHERE id = $1",
    ] {
        let grant = only_grant(&broker).await;
        let others = broker.insert_scoped_github_grant("other", &[REPO]).await;
        let damaged = broker
            .insert_scoped_github_grant("bot", &[("example-owner/homebrew-tap", 1002)])
            .await;
        assert_eq!(requests.end_unused_after(CHECK_EVERY).await.unwrap(), 0);
        let changed = sqlx::query(damage)
            .bind(damaged.as_str())
            .execute(&requests.pool)
            .await
            .unwrap();
        assert_eq!(changed.rows_affected(), 1, "{damage}");
        let agent = "bot".parse().unwrap();
        let repository = REPO.0.to_owned().try_into().unwrap();
        let call = requests.active_github_token_for(&agent, &repository, None);
        assert!(call.await.is_err(), "{damage}");

        let ended = requests.end_unused_after(days(14)).await;
        assert!(matches!(ended, Ok(1)), "{damage}: {ended:?}");
        assert_eq!(
            ended_by(&requests, &others).await.as_deref(),
            Some("unused"),
            "{damage}"
        );
        assert_eq!(ended_by(&requests, &grant).await, None, "{damage}");
        let live_and_uncounted: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM grants \
             WHERE agent = 'bot' AND revoked_at IS NULL AND unused_from IS NULL",
        )
        .fetch_one(&requests.pool)
        .await
        .unwrap();
        assert_eq!(live_and_uncounted, 2, "{damage}");
    }
}

/// What the check for grants that can be read does not see, such as damage done just after
/// it: the agent with the damaged row keeps every grant, and the others' still end.
#[tokio::test]
async fn an_unreadable_grant_puts_off_the_end_for_its_agent_only() {
    let (broker, requests) = broker_of(&["bot", "other"]).await;
    for column in ["id", "view"] {
        let grant = only_grant(&broker).await;
        let others = broker.insert_scoped_github_grant("other", &[REPO]).await;
        broker.insert_scoped_github_grant("bot", &[REPO]).await;
        assert_eq!(requests.end_unused_after(CHECK_EVERY).await.unwrap(), 0);
        let mut damage = sqlx::QueryBuilder::new("UPDATE grants SET ");
        damage.push(column).push(" = 'planted' WHERE id NOT IN (");
        damage.push_bind(grant.as_str()).push(", ");
        damage.push_bind(others.as_str()).push(")");
        let changed = damage.build().execute(&requests.pool).await.unwrap();
        assert_eq!(changed.rows_affected(), 1, "{column}");

        let secs = stored(&requests).await.unwrap() + 14 * DAY_SECS;
        let mut tx = begin(&requests.pool).await.unwrap();
        let ended = end_due(&mut tx, 14, secs, broker.clock.now())
            .await
            .unwrap();
        tx.commit().await.unwrap();
        assert_eq!(ended.events.len(), 1, "{column}");
        let by = ended_by(&requests, &others).await;
        assert_eq!(by.as_deref(), Some("unused"), "{column}");
        assert_eq!(ended_by(&requests, &grant).await, None, "{column}");
    }
}

#[tokio::test]
async fn a_pending_request_or_a_change_under_way_puts_the_end_off() {
    let (broker, requests, grant) = counted().await;
    let change = requests.recorded_change.lock().await;
    assert_eq!(requests.end_unused_after(days(14)).await.unwrap(), 0);
    drop(change);

    let (_, token) = broker
        .create_request("bot", TestBroker::pi_request("restart", Window::M15))
        .await;
    assert_eq!(requests.end_unused_after(days(14)).await.unwrap(), 0);
    assert_eq!(ended_by(&requests, &grant).await, None);

    let denied = broker.deny(&token).await;
    assert!(denied.status.is_success(), "{}", denied.body);
    assert_eq!(requests.end_unused_after(CHECK_EVERY).await.unwrap(), 1);
}

#[tokio::test]
async fn each_agent_that_was_checked_is_progress_of_the_sweep() {
    let (broker, requests, _) = counted().await;
    let _sweep = requests.sweeping.begin();
    let before = requests.sweeping.step();
    let now = broker.clock.now();
    requests.agents_able_to_mint(now).await.unwrap();
    assert_ne!(requests.sweeping.step(), before);
}

async fn shown(requests: &Requests, grant: &Id) -> Option<Unused> {
    requests.unused_grants().await.get(grant).copied()
}

#[expect(clippy::unnecessary_wraps, reason = "compared with what is shown")]
fn unused(days: i64, ends_in: Option<i64>) -> Option<Unused> {
    Some(Unused { days, ends_in })
}

#[tokio::test]
async fn the_owner_is_told_what_the_check_counts_from_one_day_on() {
    let (_broker, requests, grant) = counted().await;
    let almost = Duration::from_secs(86_399);
    assert_eq!(requests.end_unused_after(almost).await.unwrap(), 0);
    assert_eq!(shown(&requests, &grant).await, None);
    let last = Duration::from_secs(1);
    assert_eq!(requests.end_unused_after(last).await.unwrap(), 0);
    let told = shown(&requests, &grant).await;
    assert_eq!(told, unused(1, Some(13 * DAY_SECS)));

    let off = requests.clone().with_github_unused_days(0);
    assert_eq!(shown(&off, &grant).await, None);
    let shorter = requests.clone().with_github_unused_days(1);
    assert_eq!(shown(&shorter, &grant).await, unused(1, Some(0)));
}

#[tokio::test]
async fn the_figures_do_not_follow_a_wrong_clock() {
    let (broker, requests, grant) = counted().await;
    assert_eq!(requests.end_unused_after(days(9)).await.unwrap(), 0);
    let now = broker.clock.now();
    for wrong in [now - 60 * DAY_SECS, now + 2 * DAY_SECS] {
        broker.clock.set(wrong);
        let told = shown(&requests, &grant).await;
        assert_eq!(told, unused(9, Some(5 * DAY_SECS)));
    }
    broker.clock.set(FAR_FUTURE);
    assert_eq!(shown(&requests, &grant).await, None);
}

#[tokio::test]
async fn no_end_is_claimed_that_will_not_come() {
    let (broker, requests, grant) = counted().await;
    assert_eq!(requests.end_unused_after(days(9)).await.unwrap(), 0);
    let now = broker.clock.now();

    // The grant's own end comes first.
    broker.clock.set(now + 26 * DAY_SECS);
    assert_eq!(shown(&requests, &grant).await, unused(9, None));
    broker.clock.set(now);

    // A pending request holds it back.
    broker
        .create_request("bot", TestBroker::pi_request("restart", Window::M15))
        .await;
    assert_eq!(shown(&requests, &grant).await, unused(9, None));
}

#[tokio::test]
async fn what_cannot_be_read_tells_the_owner_nothing() {
    let (broker, requests) = broker_of(&["bot"]).await;
    for damage in [
        "UPDATE grants SET unused_from = -1",
        "UPDATE grants SET unused_from = 9000000000",
        "UPDATE grants SET view = 'planted'",
        "UPDATE grants SET id = 'planted'",
        "UPDATE broker_run_time SET secs = 0",
        "DELETE FROM broker_run_time",
    ] {
        let grant = only_grant(&broker).await;
        assert_eq!(requests.end_unused_after(days(9)).await.unwrap(), 0);
        assert!(shown(&requests, &grant).await.is_some());
        sqlx::query(damage).execute(&requests.pool).await.unwrap();
        assert_eq!(requests.unused_grants().await.len(), 0, "{damage}");
    }
}

/// The check starts such an agent's counts again, so an end told now would not come.
#[tokio::test]
async fn a_damaged_grant_hides_the_figures_of_its_agent_only() {
    let (broker, requests) = broker_of(&["bot", "other"]).await;
    for damage in [
        "UPDATE grants SET view = 'planted' WHERE id = $1",
        "UPDATE grants SET not_before = not_after WHERE id = $1",
        "UPDATE grants SET not_after = 9223372036854775807 WHERE id = $1",
        "UPDATE grants SET id = 'planted' WHERE id = $1",
    ] {
        let grant = only_grant(&broker).await;
        let others = broker.insert_scoped_github_grant("other", &[REPO]).await;
        let damaged = broker
            .insert_scoped_github_grant("bot", &[("example-owner/homebrew-tap", 1002)])
            .await;
        assert_eq!(requests.end_unused_after(CHECK_EVERY).await.unwrap(), 0);
        assert_eq!(requests.end_unused_after(days(9)).await.unwrap(), 0);
        assert_eq!(requests.unused_grants().await.len(), 3);
        sqlx::query(damage)
            .bind(damaged.as_str())
            .execute(&requests.pool)
            .await
            .unwrap();
        assert_eq!(shown(&requests, &grant).await, None, "{damage}");
        let told = requests.unused_grants().await;
        assert_eq!(told.len(), 1, "{damage}");
        assert_eq!(
            told.get(&others).map(|unused| unused.days),
            Some(9),
            "{damage}"
        );
    }
}
