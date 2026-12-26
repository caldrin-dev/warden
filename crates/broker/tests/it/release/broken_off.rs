//! A step whose task panics. Once the step was claimed, it still ends in one outcome in
//! the audit log and in an answer that does not invite a repeat.

use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use axum::http::StatusCode;
use warden_broker::audit::AuditEvent;
use warden_broker::testkit::upstream::{Gate, Scripted};
use warden_broker::testkit::wait::{HANG, within_hang};
use warden_broker_proto::release::STEP_USED;

use super::publish_outcome::{
    KEEP_NO_ENTRY, UNCONFIRMED, error, execute, notice, ready, recorded, step,
};
use super::{Harness, PARENT, REPO, Shape, TAG, approved, harness, repo};

/// Make the broker panic when it is about to write an entry that `when` picks. Only with
/// [`KEEP_NO_ENTRY`] is it the step's own task that writes how the step ended.
fn panic_at(h: &Harness, when: fn(&AuditEvent) -> bool) {
    let stall = h.broker.state().audit.stall_appends(when);
    // Nothing is held, and the filter stays for as long as the broker does.
    std::mem::forget(stall);
}

fn panic_if(picked: bool) -> bool {
    assert!(!picked, "the test breaks the step off here");
    false
}

/// The start of a step that finds the draft and the tag in place.
async fn draft(h: &Harness) -> u64 {
    let _release = approved(h).await;
    h.upstream
        .github_release()
        .add_release(&repo(REPO), TAG, true)
}

#[tokio::test]
async fn a_publish_that_breaks_off_is_recorded_and_the_owner_told() {
    let h = harness(Shape::PublishOnly).await;
    let _draft = ready(&h).await;
    execute(&h, KEEP_NO_ENTRY).await;
    panic_at(&h, |event| {
        panic_if(matches!(event, AuditEvent::ReleasePublished { .. }))
    });
    let response = step(&h, "publish").await;
    assert_eq!(response.status, StatusCode::CONFLICT, "{}", response.body);
    let said = error(&response);
    for part in [
        "may have taken effect",
        "do not call again",
        "check the release on GitHub",
        "tell the owner",
    ] {
        assert!(said.contains(part), "{said}");
    }
    assert_eq!(recorded(&h, UNCONFIRMED).await, 1);
    assert_eq!(recorded(&h, "release_step_failed").await, 0);
    let message = notice(&h, "may have been published").await;
    assert!(message.contains("Check the release on GitHub"), "{message}");
    // Not "another call is still running": the place of the step is free again.
    assert_eq!(error(&step(&h, "publish").await), STEP_USED);
}

#[tokio::test]
async fn a_tag_or_manifest_that_breaks_off_is_recorded() {
    let h = harness(Shape::TagAndManifest).await;
    let _draft = draft(&h).await;
    execute(&h, KEEP_NO_ENTRY).await;
    panic_at(&h, |event| {
        panic_if(matches!(
            event,
            AuditEvent::ReleaseTagCreated { .. } | AuditEvent::ReleaseManifestSigned { .. }
        ))
    });
    for (done, name) in ["tag", "manifest"].into_iter().enumerate() {
        let response = step(&h, name).await;
        assert_eq!(response.status, StatusCode::CONFLICT, "{}", response.body);
        let said = error(&response);
        assert!(
            said.contains("may have taken effect") && said.contains("do not call again"),
            "{said}"
        );
        let failed = h.broker.audit_events("release_step_failed").await;
        assert_eq!(failed.len(), done + 1, "{failed:?}");
        assert_eq!(failed[done]["step"], name);
        assert_eq!(failed[done]["reason"], said.as_str());
    }
}

/// A release that is recorded as published is not then recorded as one that may have
/// been: what is missing is only the comparison.
#[tokio::test]
async fn a_break_after_the_publish_was_recorded_does_not_contradict_it() {
    static BROKE: AtomicBool = AtomicBool::new(false);
    let h = harness(Shape::PublishOnly).await;
    let _draft = ready(&h).await;
    h.upstream
        .github_release()
        .move_tag_before_publish(&repo(REPO), TAG, PARENT);
    execute(&h, KEEP_NO_ENTRY).await;
    panic_at(&h, |event| {
        panic_if(
            matches!(event, AuditEvent::ReleasePublishedChanged { .. })
                && !BROKE.swap(true, Ordering::SeqCst),
        )
    });
    let response = step(&h, "publish").await;
    assert_eq!(response.status, StatusCode::CONFLICT, "{}", response.body);
    let said = error(&response);
    assert!(
        said.contains("the release was published") && said.contains("could not be compared"),
        "{said}"
    );
    assert_eq!(recorded(&h, "release_published").await, 1);
    assert_eq!(recorded(&h, UNCONFIRMED).await, 0);
    let changed = h.broker.audit_events("release_published_changed").await;
    assert_eq!(changed.len(), 1, "{changed:?}");
    assert_eq!(
        changed[0]["reason"],
        "it could not be compared with what was checked"
    );
}

/// Nor when the log has not taken that entry yet and the database keeps it.
#[tokio::test]
async fn a_break_while_the_publish_waits_for_the_log_does_not_contradict_it() {
    static BROKE: AtomicBool = AtomicBool::new(false);
    let h = harness(Shape::PublishOnly).await;
    let _draft = ready(&h).await;
    h.upstream
        .github_release()
        .move_tag_before_publish(&repo(REPO), TAG, PARENT);
    // The step writes this one to the log itself, and so breaks off there.
    execute(
        &h,
        "CREATE TRIGGER refuse BEFORE INSERT ON unwritten_audit \
         FOR EACH ROW WHEN (NEW.event LIKE '%\"release_published_changed\"%') \
         EXECUTE FUNCTION test_refuse()",
    )
    .await;
    let stall = h.broker.state().audit.stall_appends(|event| {
        panic_if(
            matches!(event, AuditEvent::ReleasePublishedChanged { .. })
                && !BROKE.swap(true, Ordering::SeqCst),
        ) || matches!(event, AuditEvent::ReleasePublished { .. })
    });
    let response = within_hang("the answer", step(&h, "publish")).await;
    let said = error(&response);
    assert!(said.contains("the release was published"), "{said}");
    drop(stall);
    let deadline = tokio::time::Instant::now() + HANG;
    let finished = h.broker.state().requests.finish_at_shutdown(deadline);
    within_hang("the entries", finished).await;
    assert_eq!(recorded(&h, "release_published").await, 1);
    assert_eq!(recorded(&h, "release_published_changed").await, 1);
    assert_eq!(recorded(&h, UNCONFIRMED).await, 0);
}

/// With a working database, it is not the step's task that writes the entry to the log. So
/// a break there does not break the step off: it was done, and its entry is written later.
#[tokio::test]
async fn a_break_while_the_log_takes_a_stored_entry_does_not_fail_the_step() {
    static TRIED: AtomicUsize = AtomicUsize::new(0);
    let h = harness(Shape::PublishOnly).await;
    let _draft = ready(&h).await;
    // The log does not answer the step, and the task that then moves the entry breaks.
    let _stall = h.broker.state().audit.stall_appends(|event| {
        matches!(event, AuditEvent::ReleasePublished { .. })
            && match TRIED.fetch_add(1, Ordering::SeqCst) {
                0 => true,
                tried => panic_if(tried == 1),
            }
    });
    let response = step(&h, "publish").await;
    assert_eq!(response.status, StatusCode::OK, "{}", response.body);
    assert_eq!(recorded(&h, "release_published").await, 0);
    h.broker.state().requests.flush_waiting_entries().await;
    assert_eq!(recorded(&h, "release_published").await, 1);
    assert_eq!(recorded(&h, UNCONFIRMED).await, 0);
    assert_eq!(recorded(&h, "release_step_failed").await, 0);
}

/// The answer does not depend on the outcome being recorded.
#[tokio::test]
async fn a_break_that_cannot_be_recorded_still_says_that_the_step_may_have_taken_effect() {
    let h = harness(Shape::TagOnly).await;
    let _release = approved(&h).await;
    execute(&h, KEEP_NO_ENTRY).await;
    panic_at(&h, |event| {
        panic_if(matches!(
            event,
            AuditEvent::ReleaseTagCreated { .. } | AuditEvent::ReleaseStepFailed { .. }
        ))
    });
    let response = step(&h, "tag").await;
    assert_eq!(response.status, StatusCode::CONFLICT, "{}", response.body);
    assert!(
        error(&response).contains("may have taken effect"),
        "{}",
        response.body
    );
}

/// The outcome is recorded although nobody waits for the answer any more.
#[tokio::test]
async fn a_publish_that_breaks_off_after_the_agent_left_is_recorded() {
    let h = harness(Shape::PublishOnly).await;
    let _draft = ready(&h).await;
    execute(&h, KEEP_NO_ENTRY).await;
    panic_at(&h, |event| {
        panic_if(matches!(event, AuditEvent::ReleasePublished { .. }))
    });
    let github = h.upstream.github_release();
    let gate = Gate::new();
    github.answer_next_publish_with(&repo(REPO), Scripted::status(502).held_by(&gate));
    let sent = async {
        while !github.record().iter().any(|call| call.method == "PATCH") {
            tokio::task::yield_now().await;
        }
    };
    within_hang("the publish reaching GitHub", async {
        tokio::select! {
            () = sent => (),
            response = step(&h, "publish") => panic!("answered early: {}", response.body),
        }
    })
    .await;
    gate.open();
    let _message = notice(&h, "may have been published").await;
    assert_eq!(recorded(&h, UNCONFIRMED).await, 1);
}

/// A call that breaks off before its claim used nothing: it is an internal error, and
/// the step can still be done.
#[tokio::test]
async fn a_call_that_breaks_off_before_its_claim_uses_nothing() {
    let h = harness(Shape::TagAndManifest).await;
    let _release = approved(&h).await;
    execute(&h, KEEP_NO_ENTRY).await;
    panic_at(&h, |event| {
        panic_if(matches!(event, AuditEvent::ReleaseRefused { .. }))
    });
    // Refused, as there is no draft yet.
    let response = step(&h, "manifest").await;
    assert_eq!(
        response.status,
        StatusCode::INTERNAL_SERVER_ERROR,
        "{}",
        response.body
    );
    assert_eq!(recorded(&h, "release_step_failed").await, 0);
    let _draft = h
        .upstream
        .github_release()
        .add_release(&repo(REPO), TAG, true);
    let signed = step(&h, "manifest").await;
    assert_eq!(signed.status, StatusCode::OK, "{}", signed.body);
}
