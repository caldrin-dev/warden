//! An approval is spent together with its audit entry, or not at all.

use warden_broker::testkit::{break_audit_log, repair_audit_log};

use super::super::overtaken;
use super::*;

/// The app is not told that the approval is as it was, as the broker does not say which failure left
/// it so. Its status does.
#[tokio::test]
async fn nothing_is_sent_if_the_use_is_not_on_record() {
    let (broker, upstream) = at_github(10).await;
    let (_, launch) = launcher(&broker, "desk-app", &["issues:write"]).await;
    let payload = issue("a new one");
    let operation = approved(&broker, &launch, &payload).await;
    let pool = &broker.state().pool;
    let using = use_call(&broker, &launch, &operation, &payload);
    let answer = overtaken(&broker, using, async |_| break_audit_log(pool).await).await;
    refused(&answer, StatusCode::SERVICE_UNAVAILABLE, "unconfirmed");
    kept("in the commit", &broker, &upstream, &launch, &operation).await;
    // Nor by one that finds the log broken.
    let answer = use_call(&broker, &launch, &operation, &payload).await;
    refused(&answer, StatusCode::SERVICE_UNAVAILABLE, "unconfirmed");
    kept("before it", &broker, &upstream, &launch, &operation).await;

    repair_audit_log(pool).await;
    mints(&broker, &upstream, &[("issues", "write")]);
    upstream.script_route(ISSUES, Scripted::with_body(201, "{}"));
    let answer = use_call(&broker, &launch, &operation, &payload).await;
    assert_eq!(answer.status, StatusCode::OK, "{}", answer.body);
    assert_eq!(calls(&upstream).len(), 1);
}
