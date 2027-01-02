//! The limits on what one agent asks for, lowered so that a test reaches them soon.

use warden_broker::requests::RequestLimits;
use warden_broker::testkit::TestBroker;

/// Let each agent of `broker` ask for only `max_new` new things in a minute, as the owner of the
/// database can, and not for as many as a new one allows.
pub(crate) async fn lower_new_requests(broker: &TestBroker, max_new: u32) {
    let shipped = RequestLimits::default();
    let lowered = sqlx::query(
        "UPDATE request_limits SET max_new = $1 WHERE max_new = $2 AND window_secs = $3",
    )
    .bind(i32::try_from(max_new).unwrap())
    .bind(i32::try_from(shipped.max_new).unwrap())
    .bind(i32::try_from(shipped.window_secs).unwrap())
    .execute(broker.operator())
    .await
    .unwrap();
    assert_eq!(lowered.rows_affected(), 1);
}
