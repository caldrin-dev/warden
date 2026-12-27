use http_body_util::BodyExt as _;
use hyper::StatusCode;

use super::{Gone, Refused, denial};

/// A stock client prints the status and the body of what it takes for the provider's answer.
#[tokio::test]
async fn a_tool_reads_why_the_broker_refused_its_call_and_nothing_of_other_failures() {
    let refused = |status, retry_after| {
        let reason = Some("too many".to_owned());
        anyhow::Error::from(Refused::new(status, reason, retry_after))
    };
    let limit = StatusCode::TOO_MANY_REQUESTS;
    let denied = StatusCode::FORBIDDEN;
    let unsent = || Gone::Unsent { told: true }.into();
    let after_send = Refused::after_send(refused(limit, Some(412)));
    assert!(!after_send.to_string().contains("refused"), "{after_send}");
    for (why, is_sent, status, wait) in [
        (refused(limit, Some(412)), false, limit, Some("412")),
        // The limit is on new calls, whatever became of the others.
        (refused(limit, None), true, limit, None),
        (refused(denied, Some(5)), false, denied, None),
        (refused(denied, None), true, StatusCode::BAD_GATEWAY, None),
        // One that may have been sent must not be tried again, whatever the broker answers.
        (after_send, true, StatusCode::BAD_GATEWAY, None),
        (anyhow::anyhow!("internal"), false, denied, None),
        (unsent(), true, denied, None),
    ] {
        let has_reason = why.is::<Refused>();
        let answer = denial(&why, is_sent);
        assert_eq!(answer.status(), status, "{why}");
        let told = answer.headers().get("retry-after").cloned();
        assert_eq!(told.as_ref().and_then(|v| v.to_str().ok()), wait, "{why}");
        let body = answer.into_body().collect().await.unwrap().to_bytes();
        let body = String::from_utf8(body.to_vec()).unwrap();
        assert_eq!(body.contains("too many"), has_reason, "{why}: {body}");
        assert_eq!(body.is_empty(), !has_reason, "{why}: {body}");
    }
}
