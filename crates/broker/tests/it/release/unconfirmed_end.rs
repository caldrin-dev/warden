//! The end of a release step whose commit the database made and did not confirm.

use std::time::Duration;

use axum::http::StatusCode;
use warden_broker::audit::AuditEvent;
use warden_broker::testkit::{HungCommits, wait};
use warden_broker_proto::Id;

use super::publish_outcome::{ready, recorded, step};
use super::{Shape, harness};

#[tokio::test]
async fn an_end_that_was_committed_after_all_is_in_the_log_once() {
    let h = harness(Shape::PublishOnly).await;
    let _draft = ready(&h).await;
    let state = h.broker.state();
    // Only the first commit of this entry takes longer than the broker waits for it, which is
    // 4 s here. It is made once the broker tries again, and waits for the write lock.
    let when = "WHEN (NEW.line LIKE '%\"release_published\"%')";
    let hung = HungCommits::only(&state.pool, "audit_entries", when).await;
    state.audit.set_statement_wait(Duration::from_secs(2));
    let (response, ()) = tokio::join!(step(&h, "publish"), async {
        hung.until_hung(1).await;
        wait::pass(Duration::from_secs(4)).await;
        wait::within_hang("the broker trying again", async {
            while !sqlx::query_scalar::<_, bool>(
                "SELECT EXISTS (SELECT 1 FROM pg_locks, \
                     (SELECT hashtextextended(current_schema(), 0) AS key) AS k \
                 WHERE locktype = 'advisory' AND NOT granted AND objsubid = 1 \
                 AND ((classid::bigint << 32) | objid::bigint) = k.key)",
            )
            .fetch_one(&state.pool)
            .await
            .unwrap()
            {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await;
        hung.end().await;
    });
    assert_eq!(response.status, StatusCode::OK, "{}", response.body);

    // This has the write lock after whatever was waiting for it.
    let marker = AuditEvent::Denied {
        id: Id::random(),
        app: None,
    };
    state.audit.append(marker).await.unwrap();
    state.requests.flush_refusals(false).await;
    assert_eq!(state.audit.queued_entries(), 0);
    assert_eq!(recorded(&h, "release_published").await, 1);
}
