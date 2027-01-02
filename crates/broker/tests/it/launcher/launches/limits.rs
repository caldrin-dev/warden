//! What a launcher, or whoever holds the credential of a launch, can make warden do and store.

use serde_json::json;
use warden_broker::requests::Clock as _;
use warden_broker::testkit::wait::within_hang;
use warden_broker::testkit::{TestBroker, TestLauncher, hold_write_lock};
use warden_broker_proto::Id;

use super::{
    LEASE, PROJECT, REGISTER, close, commits_in, refused, renew, renewed_until, stored,
    until_waiting,
};
use crate::launcher::{StatusCode, lock_when_idle};

/// Store `count` more launches as the one that is there, of its app and with its times.
pub(super) async fn copy(broker: &TestBroker, count: i64, is_open: bool) {
    let pool = &broker.state().pool;
    let copied = sqlx::query(
        "INSERT INTO proxy_launches (launcher_app, provider, project_label, session_label,
             credential_hash, generation, session_id, project, started, end_before,
             confirmed_before, is_open)
         SELECT launcher_app, provider, project_label, session_label,
             encode(sha256(convert_to(n::text, 'UTF8')), 'hex'), md5('generation' || n),
             md5('session' || n), project, started, end_before, confirmed_before, $2
         FROM proxy_launches, generate_series(1, $1) n",
    )
    .bind(count)
    .bind(is_open)
    .execute(pool)
    .await
    .unwrap();
    assert_eq!(copied.rows_affected(), count.unsigned_abs());
    sqlx::query(
        "INSERT INTO proxy_closed SELECT principal, generation FROM proxy_launches WHERE NOT is_open",
    )
    .execute(pool)
    .await
    .unwrap();
}

#[tokio::test]
async fn a_renewal_soon_after_the_last_changes_nothing() {
    let broker = TestBroker::new().await;
    let launcher = TestLauncher::stored(&broker, "desk-app", &commits_in(&[PROJECT])).await;
    let launch = launcher.register(&Id::random()).await;
    let entries = async || broker.audit_events("launch_renewed").await.len();
    renewed_until(&renew(&broker, &launch).await, launch.end_before);
    broker.clock.advance(59);
    renewed_until(&renew(&broker, &launch).await, launch.end_before);
    assert_eq!(entries().await, 0);

    broker.clock.advance(1);
    for _ in 0..2 {
        renewed_until(&renew(&broker, &launch).await, launch.end_before + 60);
        assert_eq!(entries().await, 1);
    }

    // Calls at once are one renewal too.
    broker.clock.advance(300);
    let answers = tokio::join!(
        renew(&broker, &launch),
        renew(&broker, &launch),
        renew(&broker, &launch)
    );
    for answer in [&answers.0, &answers.1, &answers.2] {
        renewed_until(answer, launch.end_before + 360);
    }
    assert_eq!(entries().await, 2);

    // A clock that ran ahead leaves no longer lease than the right one gives.
    broker.clock.advance(-60);
    renewed_until(&renew(&broker, &launch).await, launch.end_before + 300);
    assert_eq!(entries().await, 3);

    assert_eq!(close(&broker, &launch).await.status, StatusCode::NO_CONTENT);
    refused(
        &renew(&broker, &launch).await,
        StatusCode::GONE,
        "launch_over",
    );
}

/// Closed ones count too: each leaves its rows and its entries for good.
#[tokio::test]
async fn an_app_registers_1024_launches_in_a_lease() {
    let broker = TestBroker::new().await;
    let entries = commits_in(&[PROJECT]);
    let launcher = TestLauncher::stored(&broker, "desk-app", &entries).await;
    let other = TestLauncher::stored(&broker, "other-app", &entries).await;
    let first = launcher.register(&Id::random()).await;
    copy(&broker, 1022, false).await;
    broker.clock.advance(1);
    let last = launcher.register(&Id::random()).await;
    assert_eq!(close(&broker, &last).await.status, StatusCode::NO_CONTENT);

    let next = launcher.registration(&Id::random());
    for secs in [0, LEASE - 2] {
        broker.clock.advance(secs);
        let answer = launcher.post(REGISTER, &next).await;
        refused(&answer, StatusCode::TOO_MANY_REQUESTS, "busy");
    }
    // What is there goes on, and another app has its own limit.
    let now = broker.clock.now();
    renewed_until(&renew(&broker, &first).await, now + LEASE);
    other.register(&Id::random()).await;
    broker.clock.advance(1);
    launcher.register_as(&next).await;
}

/// Two calls at once cannot both have the last place.
#[tokio::test]
async fn the_last_place_is_given_once() {
    let broker = TestBroker::new().await;
    let launcher = TestLauncher::stored(&broker, "desk-app", &commits_in(&[PROJECT])).await;
    launcher.register(&Id::random()).await;
    copy(&broker, 254, true).await;
    let [one, two] = [(); 2].map(|()| launcher.registration(&Id::random()));
    // Both have to wait for the write lock, so that neither is done before the other starts.
    let mut lock = lock_when_idle(&broker).await;
    let (one, two, ()) = tokio::join!(
        launcher.post(REGISTER, &one),
        launcher.post(REGISTER, &two),
        async {
            until_waiting(&mut lock, 2).await;
            lock.commit().await.unwrap();
        }
    );
    let mut answers = [one.status, two.status];
    answers.sort();
    assert_eq!(answers, [StatusCode::OK, StatusCode::TOO_MANY_REQUESTS]);
    assert_eq!(stored(&broker).await.len(), 256);
}

/// A launch of a clock that ran ahead goes live by itself once the time reaches it.
#[tokio::test]
async fn a_launch_that_has_not_begun_takes_a_place() {
    let broker = TestBroker::new().await;
    let launcher = TestLauncher::stored(&broker, "desk-app", &commits_in(&[PROJECT])).await;
    broker.clock.advance(600);
    let early = launcher.register(&Id::random()).await;
    copy(&broker, 255, true).await;
    broker.clock.advance(-600);
    let next = launcher.registration(&Id::random());
    let answer = launcher.post(REGISTER, &next).await;
    refused(&answer, StatusCode::TOO_MANY_REQUESTS, "busy");
    assert_eq!(close(&broker, &early).await.status, StatusCode::NO_CONTENT);
    launcher.register_as(&next).await;
}

/// So that giving the role again never finds more than that to close.
#[tokio::test]
async fn launches_that_were_not_swept_yet_take_places_too() {
    let broker = TestBroker::new().await;
    let launcher = TestLauncher::stored(&broker, "desk-app", &commits_in(&[PROJECT])).await;
    launcher.register(&Id::random()).await;
    copy(&broker, 511, true).await;
    broker.clock.advance(LEASE);
    let next = launcher.registration(&Id::random());
    let answer = launcher.post(REGISTER, &next).await;
    refused(&answer, StatusCode::TOO_MANY_REQUESTS, "busy");
    let requests = &broker.state().requests;
    assert!(requests.sweep_launches().await.unwrap() > 0);
    launcher.register_as(&next).await;

    let body = json!({"generation": next["generation"]});
    let answer = launcher.post(super::CLOSE, &body).await;
    assert_eq!(answer.status, StatusCode::NO_CONTENT, "{}", answer.body);
}

/// Whoever holds a credential cannot make approvals and revocations wait with a launch that was
/// closed: that end is for good, so nothing is written for it.
#[tokio::test]
async fn closing_a_closed_launch_waits_for_nothing() {
    let broker = TestBroker::new().await;
    let launcher = TestLauncher::stored(&broker, "desk-app", &commits_in(&[PROJECT])).await;
    let launch = launcher.register(&Id::random()).await;
    assert_eq!(close(&broker, &launch).await.status, StatusCode::NO_CONTENT);

    let lock = hold_write_lock(&broker.state().pool).await;
    let again = close(&broker, &launch);
    let answer = within_hang("closing it again by its credential", again).await;
    assert_eq!(answer.status, StatusCode::NO_CONTENT, "{}", answer.body);
    let body = json!({"generation": launch.generation});
    let again = launcher.post(super::CLOSE, &body);
    let answer = within_hang("closing it again by the app", again).await;
    assert_eq!(answer.status, StatusCode::NO_CONTENT, "{}", answer.body);
    drop(lock);
    let entries = broker.audit_events("proxy_launch_closed").await;
    assert_eq!(entries.len(), 1);
}
