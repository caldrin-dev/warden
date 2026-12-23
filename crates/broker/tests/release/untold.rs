//! The notice of a release that is, or may be, public unlike it was checked is kept until a
//! channel takes it.

use std::time::Duration;

use axum::http::StatusCode;
use warden_broker::requests::sweep_loop;
use warden_broker::testkit::upstream::Scripted;
use warden_broker::testkit::wait::{HANG, within_hang};

use super::cut_publish::{NOTIFIED, report, restarted};
use super::publish_outcome::{UNCONFIRMED, execute, notice, ready, recorded, step};
use super::{Harness, PARENT, REPO, Shape, TAG, harness, repo};

const HOUR: i64 = 3600;

/// Wait for what runs in the background, the notices among it.
async fn finished(h: &Harness) {
    let deadline = tokio::time::Instant::now() + HANG;
    let requests = &h.broker.state().requests;
    within_hang("the background", requests.finish_at_shutdown(deadline)).await;
}

/// A publish that GitHub did not confirm, while no channel takes a notice.
async fn unconfirmed_and_untold() -> Harness {
    let h = harness(Shape::PublishOnly).await;
    let _draft = ready(&h).await;
    let github = h.upstream.github_release();
    github.answer_next_publish_with(&repo(REPO), Scripted::status(502));
    github.fail_release_reads(&repo(REPO), u32::MAX);
    h.broker.capture.set_outage(true);
    let response = step(&h, "publish").await;
    assert_eq!(response.status, StatusCode::CONFLICT, "{}", response.body);
    finished(&h).await;
    assert_eq!(recorded(&h, UNCONFIRMED), 1);
    assert_eq!(failures(&h), 1);
    assert_eq!(recorded(&h, NOTIFIED), 0);
    h
}

/// How many entries say that a release notice failed.
fn failures(h: &Harness) -> usize {
    h.broker
        .audit_events("error")
        .iter()
        .filter(|entry| entry["context"] == "unconfirmed publish notice")
        .count()
}

#[tokio::test]
async fn a_notice_no_channel_took_is_sent_at_the_next_start() {
    let h = restarted(unconfirmed_and_untold().await).await;
    report(&h).await;
    let _message = notice(&h, "may have been published").await;
    assert_eq!(recorded(&h, UNCONFIRMED), 1);
    assert_eq!(recorded(&h, NOTIFIED), 1);

    let h = restarted(h).await;
    report(&h).await;
    assert_eq!(h.broker.capture.rung().len(), 0);
}

#[tokio::test]
async fn a_notice_no_channel_took_is_sent_by_the_sweep_an_hour_later() {
    let h = unconfirmed_and_untold().await;
    h.broker.capture.set_outage(false);
    h.broker.clock.advance(HOUR);
    let (stop, stopped) = tokio::sync::watch::channel(false);
    // Only its first round, which comes at once.
    let sweeper = tokio::spawn(sweep_loop(
        h.broker.state().requests.clone(),
        Duration::from_secs(3600),
        stopped,
    ));
    let _message = notice(&h, "may have been published").await;
    stop.send(true).unwrap();
    within_hang("the sweep", sweeper).await.unwrap();
    finished(&h).await;
    assert_eq!(recorded(&h, UNCONFIRMED), 1);
    assert_eq!(recorded(&h, NOTIFIED), 1);
}

/// The channels stay out for hours: a try an hour, and one entry for all that fail.
#[tokio::test]
async fn a_notice_is_tried_once_an_hour_and_its_failure_recorded_once() {
    let h = unconfirmed_and_untold().await;
    let requests = &h.broker.state().requests;
    for _ in 0..3 {
        h.broker.clock.advance(HOUR);
        requests.retry_release_notices().await;
    }
    assert_eq!(failures(&h), 1);

    h.broker.capture.set_outage(false);
    let before = h.broker.capture.rung().len();
    h.broker.clock.advance(HOUR - 1);
    requests.retry_release_notices().await;
    assert_eq!(h.broker.capture.rung().len(), before);
    h.broker.clock.advance(1);
    requests.retry_release_notices().await;
    assert_eq!(h.broker.capture.rung().len(), before + 1);
    h.broker.clock.advance(HOUR);
    requests.retry_release_notices().await;
    assert_eq!(h.broker.capture.rung().len(), before + 1);
    assert_eq!(recorded(&h, NOTIFIED), 1);
}

/// What the database keeps of an outcome was damaged or changed: the owner is told to
/// check the releases, and nothing of what it says is repeated.
#[tokio::test]
async fn an_outcome_that_cannot_be_trusted_gives_a_notice_without_its_text() {
    for damage in [
        "UPDATE release_steps SET publish_untold = 'planted'",
        "UPDATE release_steps SET publish_untold = \
         json_set(publish_untold, '$.reason', 'planted')",
        "UPDATE release_steps SET publish_untold = \
         json_set(publish_untold, '$.grant_id', '00000000000000000000000000000000')",
        "UPDATE release_steps SET publish_untold = '{\"type\":\"error\",\
         \"context\":\"planted\",\"message\":\"planted\"}'",
    ] {
        let h = harness(Shape::PublishOnly).await;
        let _draft = ready(&h).await;
        let github = h.upstream.github_release();
        github.move_tag_before_publish(&repo(REPO), TAG, PARENT);
        h.broker.capture.set_outage(true);
        let response = step(&h, "publish").await;
        assert_eq!(response.status, StatusCode::CONFLICT, "{}", response.body);
        finished(&h).await;
        let outcome = h.broker.audit_events("release_published_changed");
        let grant = outcome[0]["grant_id"].as_str().unwrap();
        execute(&h, damage).await;

        let h = restarted(h).await;
        report(&h).await;
        let rung = h.broker.capture.rung();
        assert_eq!(rung.len(), 1, "{damage}");
        assert_eq!(rung[0].title, "warden: a release may need checking");
        assert!(rung[0].message.contains(grant), "{rung:?}");
        assert!(rung[0].message.contains("on GitHub"), "{rung:?}");
        assert!(!rung[0].message.contains("planted"), "{rung:?}");

        let h = restarted(h).await;
        report(&h).await;
        assert_eq!(h.broker.capture.rung().len(), 0, "{damage}");
    }
}
