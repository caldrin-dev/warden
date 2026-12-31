//! An approver device answers a call that its command left: the text says so before the owner signs.

use super::*;
use crate::approver_decisions::{Phone, assert_refused_with, begin, decide, receipt};
use crate::approver_display::{challenge, display_line, line, show, shown, text};

/// The text that a device shows of `request`, and its hash.
async fn display(broker: &TestBroker, app: &TestLauncher<'_>, request: &Id) -> (String, String) {
    let answer = shown(&show(broker, &app.app, request).await);
    (text(&answer, "display").to_owned(), display_line(&answer))
}

#[tokio::test]
async fn a_device_says_that_the_command_stopped_waiting_before_the_owner_signs() {
    let upstream = HttpsUpstream::start().await;
    let broker = TestBroker::new().await;
    let (app, launch) = reader(&broker, &upstream).await;
    let phone = Phone::enrol(&broker, &app.app).await;
    let (asked, _) = reading(&launch);
    let call = waits(&broker, &launch, &asked).await;
    let (before, hash) = display(&broker, &app, &call.request).await;
    let begun = begin(&broker, &app.app, &phone, (&call.request, "none")).await;
    abandon(&broker, &launch, &call.operation).await;

    let (after, _) = display(&broker, &app, &call.request).await;
    let added: Vec<&str> = after
        .lines()
        .filter(|line| !before.lines().any(|earlier| earlier == *line))
        .collect();
    assert_eq!(added.len(), 1, "{after}");
    assert!(added[0].contains("stopped waiting"), "{after}");
    assert_eq!(after.lines().count(), before.lines().count() + 1);

    // Neither what was signed for the earlier text nor that text itself decides anything.
    let answer = decide(&broker, &app.app, &phone, &begun).await;
    assert_refused_with(&phone, &begun, &answer, "reads differently now");
    let old = json!({"device": phone.id, "request": call.request, "window": "none",
                     "scope": "once", "display": hash});
    let answer = challenge(&broker, &app.app, &old).await;
    refused(&answer, StatusCode::CONFLICT, "display_changed");
    let pending = ("pending".to_owned(), true);
    assert_eq!(row(&broker, &call.request).await, pending);
    assert_eq!(passes_of(&broker).await, []);
}

/// Give a pass with `phone`.
async fn give(
    broker: &TestBroker,
    app: &TestLauncher<'_>,
    phone: &Phone,
    (launch, asked): (&TestLaunch, &CreateCall),
) -> Asked {
    let call = left(broker, launch, asked).await;
    let begun = begin(broker, &app.app, phone, (&call.request, "none")).await;
    let answer = decide(broker, &app.app, phone, &begun).await;
    let (outcome, _) = receipt(phone, &begun, &answer);
    assert_eq!(line(&outcome, "outcome"), "approved", "{outcome}");
    call
}

#[tokio::test]
async fn a_pass_of_a_device_names_it_and_ends_with_it() {
    let upstream = HttpsUpstream::start().await;
    let broker = TestBroker::new().await;
    let (app, launch) = reader(&broker, &upstream).await;
    let phone = Phone::enrol(&broker, &app.app).await;
    let (asked, _) = reading(&launch);
    give(&broker, &app, &phone, (&launch, &asked)).await;
    let retry = by_pass(&broker, &launch, &again(&launch, &asked)).await;
    let (_, request) = retry.unwrap();
    let approver: (Option<String>, Option<String>) = sqlx::query_as(
        "SELECT o.approver_device_id, r.approver_device_id FROM proxy_operations o
         JOIN requests r ON r.id = o.request_id WHERE r.id = $1",
    )
    .bind(request.as_str())
    .fetch_one(&broker.state().pool)
    .await
    .unwrap();
    let id = Some(phone.id.to_string());
    assert_eq!(approver, (id.clone(), id));

    let call = give(&broker, &app, &phone, (&launch, &again(&launch, &asked))).await;
    let path = format!("/devices/{}/remove", phone.id);
    let removed = broker.post_json(&path, &json!({})).await;
    assert_eq!(removed.status, StatusCode::OK, "{}", removed.body);
    let open = passes_of(&broker).await;
    let ended = (call.request.to_string(), None, true);
    assert!(open.contains(&ended), "{open:?}");
    let retry = by_pass(&broker, &launch, &again(&launch, &asked)).await;
    assert_eq!(retry, None);
}
