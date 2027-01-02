//! A publish that was under way when the broker stopped has no outcome. The next start
//! records one and tells the owner, once.

use std::pin::Pin;

use crate::common::quiet;
use axum::http::StatusCode;
use serde_json::json;
use warden_broker::audit::AuditEvent;
use warden_broker::requests::ReleaseStep;
use warden_broker::testkit::upstream::Scripted;
use warden_broker::testkit::wait::{HANG, within_hang};

use super::publish_outcome::{KEEP_NO_ENTRY, UNCONFIRMED, execute, notice, ready, recorded, step};
use super::untold::{TAGS, damage_one, told_of};
use super::{Harness, NOW, PARENT, REPO, Shape, TAG, approved, approved_tag, harness, repo};

pub(super) const NOTIFIED: &str = "release_publish_unconfirmed_notified";

/// A broker that stopped right after it claimed the publish of its one grant.
async fn cut_after_the_claim() -> Harness {
    let h = quiet(harness(Shape::PublishOnly)).await;
    let release = approved(&h).await;
    let requests = &h.broker.state().requests;
    let claimed = requests.claim_step(&release, ReleaseStep::Publish, NOW);
    assert!(claimed.await.unwrap());
    h
}

/// Stop the broker and start it again. Boxed, as the future holds a whole broker.
pub(super) fn restarted(h: Harness) -> Pin<Box<dyn Future<Output = Harness>>> {
    Box::pin(async move {
        let broker = h.broker.restart().await;
        Harness { broker, ..h }
    })
}

/// Do what a start does about publishes that were cut, to its end.
pub(super) async fn report(h: &Harness) {
    let requests = &h.broker.state().requests;
    requests.report_cut_publishes().await;
    let deadline = tokio::time::Instant::now() + HANG;
    within_hang("the report", requests.finish_at_shutdown(deadline)).await;
}

#[tokio::test]
async fn a_cut_publish_is_recorded_and_the_owner_told_once() {
    let h = restarted(cut_after_the_claim().await).await;
    report(&h).await;
    let message = notice(&h, "may have been published").await;
    assert!(
        message.contains("stopped while it was publishing")
            && message.contains("Check the release on GitHub"),
        "{message}"
    );
    let outcome = h.broker.audit_events(UNCONFIRMED).await;
    assert_eq!(outcome.len(), 1);
    assert_eq!(outcome[0]["agent"], "build-agent");
    assert_eq!(outcome[0]["repository"], REPO);
    assert_eq!(outcome[0]["tag"], TAG);
    assert_eq!(recorded(&h, NOTIFIED).await, 1);

    let h = restarted(h).await;
    report(&h).await;
    assert_eq!(recorded(&h, UNCONFIRMED).await, 1);
    assert_eq!(recorded(&h, NOTIFIED).await, 1);
}

/// Which release was cut cannot be read, or is in doubt: the owner is told to check the one
/// of that grant, and nothing of what is stored is repeated. As for any other notice, it is
/// kept until a channel takes it, and not sent again after that.
#[tokio::test]
async fn a_cut_publish_whose_grant_cannot_be_read_is_reported_without_its_text() {
    const DAMAGES: [&str; 4] = [
        // The broker does not start while a grant that has not ended has no JSON here.
        "UPDATE grants SET view = 'planted', revoked_at = not_before WHERE id = $1",
        "UPDATE grants SET view = json_set(view, '$.access.kind', 'planted') WHERE id = $1",
        "UPDATE grants SET view = json_set(view, '$.access.repository', 'planted') WHERE id = $1",
        "UPDATE grants SET view = \
         json_set(view, '$.grant_id', '00000000000000000000000000000000') WHERE id = $1",
    ];
    let h = quiet(harness(Shape::PublishOnly)).await;
    let mut grants = Vec::new();
    for tag in TAGS {
        let release = approved_tag(&h, tag).await;
        let requests = &h.broker.state().requests;
        let claimed = requests.claim_step(&release, ReleaseStep::Publish, NOW);
        assert!(claimed.await.unwrap());
        grants.push(release.grant_id().as_str().to_owned());
    }
    for (grant, damage) in grants.iter().zip(DAMAGES) {
        damage_one(&h, damage, grant).await;
    }

    let h = restarted(h).await;
    h.broker.capture.set_outage(true);
    report(&h).await;
    assert_eq!(recorded(&h, NOTIFIED).await, 0);
    let errors = h.broker.audit_events("error").await;
    let cut: Vec<_> = errors
        .iter()
        .filter(|entry| entry["context"] == "cut release publish")
        .map(|entry| entry["message"].as_str().unwrap())
        .collect();
    assert_eq!(cut.len(), DAMAGES.len(), "{errors:?}");
    for (grant, damage) in grants.iter().zip(DAMAGES) {
        let said = cut.iter().filter(|said| said.contains(&**grant)).count();
        assert_eq!(said, 1, "{damage}: {cut:?}");
    }
    assert!(!cut.iter().any(|said| said.contains("planted")), "{cut:?}");

    let h = restarted(h).await;
    report(&h).await;
    assert_eq!(h.broker.capture.rung().len(), DAMAGES.len());
    for (grant, damage) in grants.iter().zip(DAMAGES) {
        let message = told_of(&h, grant);
        assert!(!message.contains("planted"), "{damage}: {message}");
    }
    assert_eq!(recorded(&h, NOTIFIED).await, DAMAGES.len());

    let h = restarted(h).await;
    report(&h).await;
    assert_eq!(h.broker.capture.rung().len(), 0);
    assert_eq!(recorded(&h, UNCONFIRMED).await, 0);
}

/// The outcome matters after the grant was revoked too.
#[tokio::test]
async fn a_cut_publish_of_a_revoked_grant_is_reported() {
    let h = quiet(harness(Shape::PublishOnly)).await;
    let release = approved(&h).await;
    let requests = &h.broker.state().requests;
    let claimed = requests.claim_step(&release, ReleaseStep::Publish, NOW);
    assert!(claimed.await.unwrap());
    requests
        .revoke_grant(release.grant_id(), "owner")
        .await
        .unwrap();
    let h = restarted(h).await;
    report(&h).await;
    assert_eq!(recorded(&h, UNCONFIRMED).await, 1);
}

/// The log takes no entry: the owner is told all the same, once, and the entry waits in
/// the database for a later start.
#[tokio::test]
async fn a_cut_publish_is_reported_once_with_a_log_that_takes_nothing() {
    let h = restarted(cut_after_the_claim().await).await;
    warden_broker::testkit::break_audit_log(&h.broker.state().pool).await;

    report(&h).await;
    let _message = notice(&h, "may have been published").await;
    warden_broker::testkit::repair_audit_log(&h.broker.state().pool).await;

    let h = restarted(h).await;
    let requests = &h.broker.state().requests;
    assert_eq!(requests.unwritten_entry_count().await.unwrap(), 2);
    requests.flush_waiting_entries().await;
    report(&h).await;
    assert_eq!(recorded(&h, UNCONFIRMED).await, 1);
    assert_eq!(recorded(&h, NOTIFIED).await, 1);
}

/// Neither the database nor the log takes the outcome: the owner is told, and the next
/// start, which can store it, does it all again.
#[tokio::test]
async fn a_report_that_cannot_be_stored_is_made_again() {
    let h = restarted(cut_after_the_claim().await).await;
    execute(&h, KEEP_NO_ENTRY).await;
    warden_broker::testkit::break_audit_log(&h.broker.state().pool).await;

    report(&h).await;
    let _message = notice(&h, "may have been published").await;
    warden_broker::testkit::repair_audit_log(&h.broker.state().pool).await;
    assert_eq!(recorded(&h, UNCONFIRMED).await, 0);
    execute(&h, "DROP TRIGGER refuse ON unwritten_audit").await;
    let h = restarted(h).await;
    report(&h).await;
    let _message = notice(&h, "may have been published").await;
    assert_eq!(recorded(&h, UNCONFIRMED).await, 1);
}

/// A stop after the outcome was stored and before the owner was told: the next start tells
/// them, without a second outcome, and the one after that does not.
#[tokio::test]
async fn a_notice_that_was_cut_is_sent_at_the_next_start() {
    let is_sent_later = async |is_public: bool| {
        let h = quiet(harness(Shape::PublishOnly)).await;
        let _draft = ready(&h).await;
        let github = h.upstream.github_release();
        let (event, title, says) = if is_public {
            github.move_tag_before_publish(&repo(REPO), TAG, PARENT);
            (
                "release_published_changed",
                "published unlike it was checked",
                "its tag is not the one checked",
            )
        } else {
            github.answer_next_publish_with(&repo(REPO), Scripted::status(502));
            github.fail_release_reads(&repo(REPO), u32::MAX);
            (
                UNCONFIRMED,
                "may have been published",
                "Check the release on GitHub",
            )
        };
        // As if the broker had stopped before it could store that the owner was told.
        execute(
            &h,
            "CREATE TRIGGER cut BEFORE UPDATE OF publish_untold ON release_steps \
             FOR EACH ROW WHEN (NEW.publish_untold IS NULL AND OLD.publish_untold IS NOT NULL) \
             EXECUTE FUNCTION test_refuse()",
        )
        .await;
        let response = step(&h, "publish").await;
        assert_eq!(response.status, StatusCode::CONFLICT, "{}", response.body);
        let _message = notice(&h, title).await;
        let h = restarted(h).await;
        execute(&h, "DROP TRIGGER cut ON release_steps").await;
        report(&h).await;
        let message = notice(&h, title).await;
        assert!(message.contains(says), "{message}");
        assert_eq!(recorded(&h, event).await, 1);

        let h = restarted(h).await;
        report(&h).await;
        assert_eq!(h.broker.capture.rung().len(), 0);
        assert_eq!(recorded(&h, event).await, 1);
    };
    // Each at a broker of its own, so both go on at once.
    tokio::join!(
        Box::pin(is_sent_later(false)),
        Box::pin(is_sent_later(true))
    );
}

/// The release was recorded as published, and the broker stopped before it compared it:
/// the report does not say that it may be a draft.
#[tokio::test]
async fn a_publish_cut_before_the_comparison_is_reported_as_not_compared() {
    let h = harness(Shape::PublishOnly).await;
    let _draft = ready(&h).await;
    let github = h.upstream.github_release();
    github.move_tag_before_publish(&repo(REPO), TAG, PARENT);
    // The step is held between the publish and the comparison until the broker is gone.
    let stall = h
        .broker
        .state()
        .audit
        .stall_appends(|event| matches!(event, AuditEvent::ReleasePublished { .. }));
    h.broker
        .state()
        .requests
        .set_audit_write_wait(HANG.saturating_mul(2))
        .await;
    within_hang("the comparison", async {
        tokio::select! {
            () = stall.until_holding(1) => (),
            response = step(&h, "publish") => panic!("answered early: {}", response.body),
        }
    })
    .await;
    let h = restarted(h).await;
    report(&h).await;
    let message = notice(&h, "published unlike it was checked").await;
    assert!(message.contains("could not be compared"), "{message}");

    h.broker.state().requests.flush_waiting_entries().await;
    assert_eq!(recorded(&h, "release_published").await, 1);
    assert_eq!(recorded(&h, "release_published_changed").await, 1);
    assert_eq!(recorded(&h, UNCONFIRMED).await, 0);
}

/// A publish with an outcome of any kind is not reported again.
#[tokio::test]
async fn a_publish_with_an_outcome_is_not_reported() {
    for (answer, status) in [
        (None, StatusCode::OK),
        (Some(Scripted::status(422)), StatusCode::CONFLICT),
    ] {
        let h = quiet(harness(Shape::PublishOnly)).await;
        let _draft = ready(&h).await;
        if let Some(answer) = answer {
            h.upstream
                .github_release()
                .refuse_next_publish_with(&repo(REPO), answer);
        }
        let response = step(&h, "publish").await;
        assert_eq!(response.status, status, "{}", response.body);
        let h = restarted(h).await;
        let before = h.broker.audit_entries().await.len();
        report(&h).await;
        assert_eq!(
            h.broker.audit_entries().await.len(),
            before,
            "{}",
            response.body
        );
    }
}

/// The start of a publish could not be recorded, so it was not sent, and neither could
/// that: the next start does not make of it a release that may be public.
#[tokio::test]
async fn a_publish_that_was_not_started_is_not_reported_as_cut() {
    let h = harness(Shape::PublishOnly).await;
    let _draft = ready(&h).await;
    warden_broker::testkit::break_audit_log(&h.broker.state().pool).await;

    let target = json!({"repository": REPO, "tag": TAG});
    let response = h
        .broker
        .api_post_json(&h.agent_key, "/v1/release/publish", &target)
        .await;
    assert!(
        response.body.contains("GitHub was not changed"),
        "{}",
        response.body
    );
    warden_broker::testkit::repair_audit_log(&h.broker.state().pool).await;
    let h = restarted(h).await;
    h.broker.state().requests.flush_waiting_entries().await;
    report(&h).await;
    assert_eq!(recorded(&h, "release_step_failed").await, 1);
    assert_eq!(recorded(&h, UNCONFIRMED).await, 0);
}
