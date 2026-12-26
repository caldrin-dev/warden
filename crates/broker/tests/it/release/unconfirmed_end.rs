//! The end of a release step whose commit the database made and did not confirm.

use std::time::Duration;

use axum::http::StatusCode;
use warden_broker::audit::AuditEvent;
use warden_broker_proto::Id;

use super::publish_outcome::{ready, recorded, step};
use super::{Shape, harness};

#[tokio::test]
async fn an_end_that_was_committed_after_all_is_in_the_log_once() {
    let h = harness(Shape::PublishOnly).await;
    let _draft = ready(&h).await;
    let state = h.broker.state();
    // Only the first commit of this entry takes longer than the broker waits for it.
    sqlx::raw_sql(
        "CREATE FUNCTION hang() RETURNS trigger LANGUAGE plpgsql AS $$
             BEGIN
                 IF (SELECT count(*) FROM audit_entries
                         WHERE line LIKE '%\"release_published\"%') = 1 THEN
                     PERFORM pg_sleep(4);
                 END IF;
                 RETURN NULL;
             END $$;
         CREATE CONSTRAINT TRIGGER hang AFTER INSERT ON audit_entries
             DEFERRABLE INITIALLY DEFERRED FOR EACH ROW
             WHEN (NEW.line LIKE '%\"release_published\"%') EXECUTE FUNCTION hang()",
    )
    .execute(&state.pool)
    .await
    .unwrap();
    state.audit.set_statement_wait(Duration::from_millis(500));
    let response = step(&h, "publish").await;
    assert_eq!(response.status, StatusCode::OK, "{}", response.body);

    // This has the write lock after whatever was waiting for it.
    let marker = AuditEvent::Denied { id: Id::random() };
    state.audit.append(marker).await.unwrap();
    state.requests.flush_refusals(false).await;
    assert_eq!(state.audit.queued_entries(), 0);
    assert_eq!(recorded(&h, "release_published").await, 1);
}
