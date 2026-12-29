//! The owner decides a call on an approver device: only one that it showed whole, once, and for as
//! long as what it showed still holds.

use warden_broker_proto::launch::call::Shown;

use super::*;
use crate::approver_decisions::{Phone, begin, refused_by_device};
use crate::approver_display::{line, screen, show, shown, text};

/// A broker with an approval screen, a phone that the owner enrolled through it, and the launcher
/// `launch-app` with one launch.
async fn with_phone(broker: &TestBroker) -> (TrustedAppKey, Phone, TestLauncher<'_>, TestLaunch) {
    broker.add_agent(AGENT).await;
    let screen = screen(broker, AGENT).await;
    let phone = Phone::enrol(broker, &screen).await;
    let (launcher, launch) = with_calls(broker, "launch-app").await;
    (screen, phone, launcher, launch)
}

/// The text is the one of the page, and nothing is offered but this one call.
#[tokio::test]
async fn a_device_is_shown_a_call_as_the_page_shows_it() {
    let broker = TestBroker::new().await;
    let (screen, phone, _, launch) = with_phone(&broker).await;
    let (_, request, link) = rung(&broker, &launch).await;
    let answer = shown(&show(&broker, &screen, &request).await);
    let statement = text(&answer, "statement");
    let operation = broker.page_target_digest(&link).await;
    for (name, value) in [
        ("windows", "none"),
        ("scopes", "once"),
        ("destination", &operation),
    ] {
        assert_eq!(line(statement, name), value, "{statement}");
    }
    let display = text(&answer, "display");
    let page = broker.get(&format!("/approve/{link}")).await.body;
    for (label, value) in [
        ("access", "GitHub call · repo example/service"),
        ("can", "Can modify: issues"),
        ("permissions", "issues:write"),
        ("call (from the launcher)", &format!("POST {ISSUES}")),
        ("body (from the launcher)", r#"{"title":"a new one"}"#),
    ] {
        assert_eq!(line(display, label), value, "{display}");
        let value = value.replace('"', "&quot;");
        assert!(page.contains(&value), "{value}: {page}");
    }
    assert_eq!(line(display, "for"), "One call");
    assert!(!display.contains("(from the agent)"), "{display}");
    // The challenge is for the same.
    begin(&broker, &screen, &phone, (&request, "none")).await;
}

/// The page says how much it does not show, so the owner can still approve the call there.
#[tokio::test]
async fn a_device_is_not_offered_what_it_cannot_show() {
    let long = vec![b'x'; Shown::MAX + 1];
    let mut left_out = Shown::of(br#"{"title":"a new one"}"#);
    left_out.text = None;
    for (what, sent) in [
        ("over 8 KiB", Shown::of(&long)),
        ("not UTF-8", Shown::of(b"{\"title\":\"\xff\"}")),
        ("not given", left_out),
    ] {
        assert!(sent.text.is_none(), "{what}");
        let broker = TestBroker::new().await;
        let (screen, _, _, launch) = with_phone(&broker).await;
        let mut asked = launch.asking(&broker, &issue("a new one")).await;
        let Call::Github { body, .. } = &mut asked.call;
        *body = sent.clone();
        let before = broker.capture.rung().len();
        let (_, request, _) = waiting(&create(&broker, &launch, &asked).await);
        until_rung(&broker, before + 1).await;
        let link = CapturingNotifier::token(broker.capture.rung().last().unwrap());

        let answer = show(&broker, &screen, &request).await;
        refused(&answer, StatusCode::CONFLICT, "needs_passkey");
        let why = "this call has bytes that an approver device cannot show: open the request on \
                   the approval page";
        assert_eq!(answer.json()["error"], why, "{what}");
        // The notices of the launcher and of its call.
        while broker.capture.next().await.url.path() != format!("/approve/{link}") {}
        // Nor does it count if a device signs for it all the same.
        refused_by_device(&broker, &screen, &request, "only with your passkey").await;
        assert_eq!(stored(&broker).await, 0, "{what}");

        let page = broker.get(&format!("/approve/{link}")).await.body;
        let unshown = format!(
            "{} bytes that this page cannot show, with the SHA-256 {}",
            sent.bytes, sent.sha256
        );
        assert!(page.contains(&unshown), "{what}: {page}");
        approve(&broker, &link).await;
        assert_eq!(stored(&broker).await, 1, "{what}");
    }
}
