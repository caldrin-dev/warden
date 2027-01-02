//! The notice of a release that is, or may be, public unlike it was checked is kept until a
//! channel takes it.

use std::time::Duration;

use crate::common::quiet;
use axum::http::StatusCode;
use serde_json::json;
use warden_broker::requests::{Clock as _, FAR_FUTURE, ReleaseStep, sweep_loop};
use warden_broker::testkit::github_release::signed_tag_object;
use warden_broker::testkit::upstream::Scripted;
use warden_broker::testkit::wait::{HANG, within_hang};

use super::cut_publish::{NOTIFIED, report, restarted};
use super::publish_outcome::{UNCONFIRMED, notice, ready, recorded, step};
use super::{HEAD, Harness, NOW, PARENT, REPO, Shape, TAG, approved_tag, harness, repo};

const HOUR: i64 = 3600;

/// The tags of several releases of one broker.
pub(super) const TAGS: [&str; 4] = [TAG, "v1.2.4", "v1.2.5", "v1.2.6"];

/// Wait for what runs in the background, the notices among it.
async fn finished(h: &Harness) {
    let deadline = tokio::time::Instant::now() + HANG;
    let requests = &h.broker.state().requests;
    within_hang("the background", requests.finish_at_shutdown(deadline)).await;
}

/// Send the notices that are due, as the sweep does, to the end.
async fn retried(h: &Harness) {
    let requests = h.broker.state().requests.clone();
    // On a task of its own, as in the sweep: a panic ends that task and no more.
    let sending = tokio::spawn(async move { requests.retry_release_notices().await });
    let _ended = within_hang("the retry", sending).await;
    finished(h).await;
}

/// A publish that GitHub did not confirm, while no channel takes a notice.
async fn unconfirmed_and_untold() -> Harness {
    let h = quiet(harness(Shape::PublishOnly)).await;
    let _draft = ready(&h).await;
    let github = h.upstream.github_release();
    github.answer_next_publish_with(&repo(REPO), Scripted::status(502));
    github.fail_release_reads(&repo(REPO), u32::MAX);
    h.broker.capture.set_outage(true);
    let response = step(&h, "publish").await;
    assert_eq!(response.status, StatusCode::CONFLICT, "{}", response.body);
    finished(&h).await;
    assert_eq!(recorded(&h, UNCONFIRMED).await, 1);
    assert_eq!(failures(&h).await, 1);
    assert_eq!(recorded(&h, NOTIFIED).await, 0);
    h
}

/// How many entries say that a release notice failed.
async fn failures(h: &Harness) -> usize {
    h.broker
        .audit_events("error")
        .await
        .iter()
        .filter(|entry| entry["context"] == "unconfirmed publish notice")
        .count()
}

#[tokio::test]
async fn a_notice_no_channel_took_is_sent_at_the_next_start() {
    let h = restarted(unconfirmed_and_untold().await).await;
    report(&h).await;
    let _message = notice(&h, "may have been published").await;
    assert_eq!(recorded(&h, UNCONFIRMED).await, 1);
    assert_eq!(recorded(&h, NOTIFIED).await, 1);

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
    assert_eq!(recorded(&h, UNCONFIRMED).await, 1);
    assert_eq!(recorded(&h, NOTIFIED).await, 1);
}

/// The channels stay out for hours: a try an hour, and one entry for all that fail.
#[tokio::test]
async fn a_notice_is_tried_once_an_hour_and_its_failure_recorded_once() {
    let h = unconfirmed_and_untold().await;
    for _ in 0..3 {
        h.broker.clock.advance(HOUR);
        retried(&h).await;
    }
    assert_eq!(failures(&h).await, 1);

    h.broker.capture.set_outage(false);
    let before = h.broker.capture.rung().len();
    h.broker.clock.advance(HOUR - 1);
    retried(&h).await;
    assert_eq!(h.broker.capture.rung().len(), before);
    h.broker.clock.advance(1);
    retried(&h).await;
    assert_eq!(h.broker.capture.rung().len(), before + 1);
    h.broker.clock.advance(HOUR);
    retried(&h).await;
    assert_eq!(h.broker.capture.rung().len(), before + 1);
    assert_eq!(recorded(&h, NOTIFIED).await, 1);
}

/// One notice that panics costs the others nothing, and stays to be sent.
#[tokio::test]
async fn a_notice_that_panics_does_not_hold_back_the_others() {
    let h = harness(Shape::PublishOnly).await;
    for tag in [TAG, "v1.2.4"] {
        let release = approved_tag(&h, tag).await;
        let requests = &h.broker.state().requests;
        let claimed = requests.claim_step(&release, ReleaseStep::Publish, NOW);
        assert!(claimed.await.unwrap());
    }
    let h = restarted(h).await;
    h.broker.capture.set_outage(true);
    report(&h).await;
    assert_eq!(failures(&h).await, 2);
    h.broker.capture.set_outage(false);

    h.broker.capture.panic_next();
    h.broker.clock.advance(HOUR);
    retried(&h).await;
    assert_eq!(h.broker.capture.rung().len(), 1);
    assert_eq!(recorded(&h, NOTIFIED).await, 1);

    h.broker.clock.advance(HOUR);
    retried(&h).await;
    let rung = h.broker.capture.rung();
    assert_eq!(rung.len(), 2);
    assert_ne!(rung[0].title, rung[1].title);
    assert_eq!(recorded(&h, NOTIFIED).await, 2);
}

/// While the clock is unusable a kept notice is tried once, not hourly. The repair of the
/// clock makes it due.
#[tokio::test]
async fn a_notice_is_tried_again_once_the_clock_is_repaired() {
    let h = unconfirmed_and_untold().await;
    let now = h.broker.clock.now();
    let before = h.broker.capture.rung().len();
    h.broker.clock.set(FAR_FUTURE);
    retried(&h).await;
    h.broker.capture.set_outage(false);
    retried(&h).await;
    assert_eq!(h.broker.capture.rung().len(), before);

    h.broker.clock.set(now);
    retried(&h).await;
    assert_eq!(h.broker.capture.rung().len(), before + 1);
}

/// The clock is set back while the first try is under way: the sweep leaves that notice alone.
#[tokio::test]
async fn a_notice_that_is_being_sent_is_not_sent_again_by_a_clock_set_back() {
    let h = harness(Shape::PublishOnly).await;
    let _draft = ready(&h).await;
    let github = h.upstream.github_release();
    github.answer_next_publish_with(&repo(REPO), Scripted::status(502));
    github.fail_release_reads(&repo(REPO), u32::MAX);
    h.broker.capture.set_held(true);
    let response = step(&h, "publish").await;
    assert_eq!(response.status, StatusCode::CONFLICT, "{}", response.body);
    let _message = notice(&h, "may have been published").await;
    let before = h.broker.capture.rung().len();

    let now = h.broker.clock.now();
    h.broker.clock.set(now - 1);
    h.broker.state().requests.retry_release_notices().await;
    h.broker.capture.set_held(false);
    finished(&h).await;
    assert_eq!(h.broker.capture.rung().len(), before);
    assert_eq!(recorded(&h, NOTIFIED).await, 1);
}

/// The release of each of [`TAGS`] whose publish gives `outcome` once GitHub was prepared for it
/// with `prepare`, while no channel takes a notice. Returns their grants, in the same order.
async fn each_untold(outcome: &str, prepare: impl Fn(&Harness, &str)) -> (Harness, Vec<String>) {
    let h = quiet(harness(Shape::PublishOnly)).await;
    let mut grants = Vec::new();
    for (earlier, tag) in TAGS.into_iter().enumerate() {
        h.annotate(tag, &signed_tag_object(&h.key, "git", tag, HEAD, NOW));
        approved_tag(&h, tag).await;
        let github = h.upstream.github_release();
        let _draft = github.add_release(&repo(REPO), tag, true);
        prepare(&h, tag);
        let body = json!({"repository": REPO, "tag": tag});
        let path = "/v1/release/publish";
        h.broker.capture.set_outage(true);
        let response = h.broker.api_post_json(&h.agent_key, path, &body).await;
        finished(&h).await;
        h.broker.capture.set_outage(false);
        assert_eq!(response.status, StatusCode::CONFLICT, "{}", response.body);
        let outcomes = h.broker.audit_events(outcome).await;
        assert_eq!(outcomes.len(), earlier + 1);
        assert_eq!(outcomes[earlier]["tag"], tag);
        grants.push(outcomes[earlier]["grant_id"].as_str().unwrap().to_owned());
    }
    assert_eq!(recorded(&h, NOTIFIED).await, 0);
    (h, grants)
}

/// Do `damage` to what the database keeps of `grant`.
pub(super) async fn damage_one(h: &Harness, damage: &'static str, grant: &str) {
    let damaged = sqlx::query(damage).bind(grant);
    let damaged = damaged.execute(&h.broker.state().pool).await.unwrap();
    assert_eq!(damaged.rows_affected(), 1, "{damage}");
}

/// The one notice among those that the owner got that names `grant`. Each asks for a check.
pub(super) fn told_of(h: &Harness, grant: &str) -> String {
    let mut rung = h.broker.capture.rung();
    rung.retain(|bell| bell.message.contains(grant));
    assert_eq!(rung.len(), 1, "{grant}: {rung:?}");
    assert_eq!(rung[0].title, "warden: a release may need checking");
    assert!(rung[0].message.contains("on GitHub"), "{rung:?}");
    rung.remove(0).message
}

/// The outcome that was kept and the grant name different releases, or the grant cannot be
/// read: the owner is told of the doubt, and of neither release as if it were the right one.
#[tokio::test]
async fn an_outcome_of_another_release_than_the_grant_is_not_told_as_right() {
    const DIFFERS: &str = "names another release than the grant";
    const DAMAGES: [(&str, &str); 4] = [
        (
            "UPDATE release_steps SET publish_untold = \
             json_set(publish_untold, '$.tag', 'v9.9.9') WHERE grant_id = $1",
            DIFFERS,
        ),
        (
            "UPDATE release_steps SET publish_untold = \
             json_set(publish_untold, '$.repository', 'example-owner/planted') WHERE grant_id = $1",
            DIFFERS,
        ),
        (
            "UPDATE grants SET view = json_set(view, '$.access.tag', 'v9.9.9') WHERE id = $1",
            DIFFERS,
        ),
        (
            // The broker does not start while a grant that has not ended has no JSON here.
            "UPDATE grants SET view = 'planted', revoked_at = not_before WHERE id = $1",
            "cannot read",
        ),
    ];
    let (h, grants) = each_untold(UNCONFIRMED, |h, _| {
        let github = h.upstream.github_release();
        github.answer_next_publish_with(&repo(REPO), Scripted::status(502));
        github.fail_release_reads(&repo(REPO), u32::MAX);
    })
    .await;
    for (grant, (damage, _)) in grants.iter().zip(DAMAGES) {
        damage_one(&h, damage, grant).await;
    }

    let h = restarted(h).await;
    report(&h).await;
    assert_eq!(h.broker.capture.rung().len(), DAMAGES.len());
    for (grant, (damage, says)) in grants.iter().zip(DAMAGES) {
        let message = told_of(&h, grant);
        assert!(message.contains(says), "{damage}: {message}");
        for named in ["planted", "v9.9.9", REPO].into_iter().chain(TAGS) {
            assert!(!message.contains(named), "{damage}: {message}");
        }
    }
    assert_eq!(recorded(&h, NOTIFIED).await, DAMAGES.len());
}

/// What the database keeps of an outcome was damaged or changed: the owner is told to
/// check the releases, and nothing of what it says is repeated.
#[tokio::test]
async fn an_outcome_that_cannot_be_trusted_gives_a_notice_without_its_text() {
    const DAMAGES: [&str; 4] = [
        "UPDATE release_steps SET publish_untold = 'planted' WHERE grant_id = $1",
        "UPDATE release_steps SET publish_untold = \
         json_set(publish_untold, '$.reason', 'planted') WHERE grant_id = $1",
        "UPDATE release_steps SET publish_untold = json_set(publish_untold, '$.grant_id', \
         '00000000000000000000000000000000') WHERE grant_id = $1",
        "UPDATE release_steps SET publish_untold = '{\"type\":\"error\",\
         \"context\":\"planted\",\"message\":\"planted\"}' WHERE grant_id = $1",
    ];
    let (h, grants) = each_untold("release_published_changed", |h, tag| {
        let github = h.upstream.github_release();
        github.move_tag_before_publish(&repo(REPO), tag, PARENT);
    })
    .await;
    for (grant, damage) in grants.iter().zip(DAMAGES) {
        damage_one(&h, damage, grant).await;
    }

    let h = restarted(h).await;
    report(&h).await;
    assert_eq!(h.broker.capture.rung().len(), DAMAGES.len());
    for (grant, damage) in grants.iter().zip(DAMAGES) {
        let message = told_of(&h, grant);
        assert!(!message.contains("planted"), "{damage}: {message}");
    }

    let h = restarted(h).await;
    report(&h).await;
    assert_eq!(h.broker.capture.rung().len(), 0);
}
