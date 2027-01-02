//! The owner decides a call on an approver device: only one that it showed whole, once, and for as
//! long as what it showed still holds.

use warden_broker_proto::launch::call::Shown;

use super::*;
use crate::approver_decisions::{
    Phone, assert_refused_with, begin, decide, receipt, refused_by_device,
};
use crate::approver_display::{line, screen, show, shown, text};

mod refused;

/// A broker with an approval screen, a phone that the owner enrolled through it, and the launcher
/// `launch-app` with one launch.
async fn with_phone(broker: &TestBroker) -> (TrustedAppKey, Phone, TestLauncher<'_>, TestLaunch) {
    broker.add_agent(AGENT).await;
    let screen = screen(broker, AGENT).await;
    let phone = Phone::enrol(broker, &screen).await;
    let (launcher, launch) = with_calls(broker, "launch-app").await;
    (screen, phone, launcher, launch)
}

/// As [`rung`], for a call with `sent` as its body.
async fn rung_with(
    broker: &TestBroker,
    launch: &TestLaunch,
    sent: Shown,
) -> (Id, RequestId, String) {
    let mut asked = launch.asking(broker, &issue("a new one")).await;
    let Call::Github { body, .. } = &mut asked.call else {
        panic!("not a call of GitHub")
    };
    *body = sent;
    let before = broker.capture.rung().len();
    let (operation, request, _) = waiting(&create(broker, launch, &asked).await);
    until_rung(broker, before + 1).await;
    let link = CapturingNotifier::token(broker.capture.rung().last().unwrap());
    (operation, request, link)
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
        ("scopes", "once,session,repository,project"),
        ("destination", &operation),
    ] {
        assert_eq!(line(statement, name), value, "{statement}");
    }
    let display = text(&answer, "display");
    let page = broker.get(&format!("/approve/{link}")).await.body;
    for (label, value) in [
        ("can", "Can modify: issues"),
        ("permissions", "issues:write"),
        ("project (from the launcher)", "service"),
        ("session (from the launcher)", "fix the build"),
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

/// It is the approval of the page but for who gave it: the operation that was signed over, one row
/// that names the phone and no passkey, and an outcome without a rule and an end.
#[tokio::test]
async fn a_device_approves_a_call_once() {
    let broker = TestBroker::new().await;
    let (screen, phone, launcher, launch) = with_phone(&broker).await;
    let (operation, request, link) = rung(&broker, &launch).await;
    let digest = broker.page_target_digest(&link).await;
    let begun = begin(&broker, &screen, &phone, (&request, "none")).await;
    let second = begin(&broker, &screen, &phone, (&request, "none")).await;
    let now = broker.clock.now();
    let answer = decide(&broker, &screen, &phone, &begun).await;
    let (outcome, message) = receipt(&phone, &begun, &answer);
    assert_eq!(message, "Approved for one call.");
    let at = now.to_string();
    for (name, value) in [
        ("outcome", "approved"),
        ("scope", "once"),
        ("rule", "none"),
        ("until", "none"),
        ("at", &at),
    ] {
        assert_eq!(line(&outcome, name), value, "{outcome}");
    }

    let expected = json!({"status": "approved", "request": request,
                          "use_before": now + LIVE_SECS});
    assert_eq!(told(&broker, &launch, &operation).await, expected);
    assert!(!broker.holds_calls());
    let pool = &broker.state().pool;
    let id = launcher.id().await;
    let (revision, nonce): (i64, String) = sqlx::query_as(
        "SELECT p.revision, r.call_nonce FROM proxy_launcher_policy p, requests r
         WHERE p.launcher_app = $1 AND r.id = $2",
    )
    .bind(id.as_str())
    .bind(request.as_str())
    .fetch_one(pool)
    .await
    .unwrap();
    let row: Value = sqlx::query_scalar("SELECT to_jsonb(o) FROM proxy_operations o")
        .fetch_one(pool)
        .await
        .unwrap();
    for (column, value) in [
        ("operation", json!(operation)),
        ("principal", json!(format!("launcher:{id}"))),
        ("generation", json!(launch.generation)),
        ("revision", json!(revision)),
        ("nonce", json!(nonce)),
        ("request_id", json!(request)),
        // What the page has, and the device signed over.
        ("digest", json!(digest)),
        ("phase", json!("approved")),
        ("passkey_id", Value::Null),
        ("approver_device_id", json!(phone.id)),
        ("parent", Value::Null),
        ("live_until", json!(now + LIVE_SECS)),
        ("deployment", json!(false)),
    ] {
        assert_eq!(row[column], value, "{column}");
    }

    let signed = broker.audit_events("device_decision").await;
    assert_eq!(signed.len(), 1, "{signed:?}");
    assert_eq!(signed[0]["id"], json!(request));
    assert_eq!(signed[0]["device_id"], json!(phone.id));
    assert_eq!(signed[0]["app"], "desk-app");
    let said = text(&signed[0], "message");
    assert_eq!(said, begun.message(now));
    for (name, value) in [("destination", digest.as_str()), ("window", "none")] {
        assert_eq!(line(said, name), value, "{said}");
    }
    let entries = approvals(&broker).await;
    assert_eq!(entries.len(), 1, "{entries:?}");
    assert_eq!(entries[0]["request_id"], json!(request));
    assert_eq!(entries[0]["digest"], json!(digest));
    assert_eq!(entries[0]["approver_device_id"], json!(phone.id));
    assert_eq!(entries[0]["passkey_id"], Value::Null);
    let history = broker.get("/history").await.body;
    let by = "Approved by the phone <bdi>Test phone</bdi>, through the app <bdi>desk-app</bdi>.";
    assert_eq!(history.matches(by).count(), 1, "{history}");

    // Neither the same decision nor another one is worth a second call.
    let again = decide(&broker, &screen, &phone, &begun).await;
    refused(&again, StatusCode::NOT_FOUND, "not_found");
    let late = decide(&broker, &screen, &phone, &second).await;
    assert_refused_with(&phone, &second, &late, "already decided");
    assert_eq!(stored(&broker).await, 1);
    assert_eq!(approvals(&broker).await, entries);
    assert_eq!(broker.audit_events("device_decision").await, signed);
    for table in ["grants", "automatic_rules"] {
        let count = format!("SELECT count(*) FROM {table}");
        let count: i64 = sqlx::query_scalar(sqlx::AssertSqlSafe(count))
            .fetch_one(pool)
            .await
            .unwrap();
        assert_eq!(count, 0, "{table}");
    }
}

/// The page says how much it does not show, so the owner can still approve the call there.
#[tokio::test]
async fn a_device_is_not_offered_what_it_cannot_show() {
    let _few = warden_broker::testkit::few_sessions();
    let long = vec![b'x'; Shown::MAX + 1];
    let left_out = Shown::unshown(br#"{"title":"a new one"}"#);
    let broker = TestBroker::new().await;
    let (screen, _, _, launch) = with_phone(&broker).await;
    let mut scenes = broker.into_scenes().await;
    for (what, sent) in [
        ("over 8 KiB", Shown::of(&long)),
        ("not UTF-8", Shown::of(b"{\"title\":\"\xff\"}")),
        ("not given", left_out),
    ] {
        assert!(sent.text.is_none(), "{what}");
        let broker = scenes.next().await;
        let (_, request, link) = rung_with(&broker, &launch, sent.clone()).await;
        let answer = show(&broker, &screen, &request).await;
        refused(&answer, StatusCode::CONFLICT, "needs_passkey");
        let why = "this call has bytes that an approver device cannot show: open the request on \
                   the approval page";
        assert_eq!(answer.json()["error"], why, "{what}");
        // Until the notice of its call.
        while broker.capture.next().await.url.path() != format!("/approve/{link}") {}
        // Nor does it count if a device signs for it all the same.
        refused_by_device(&broker, &screen, &request, "only with your passkey").await;
        assert_eq!(stored(&broker).await, 0, "{what}");

        let page = broker.get(&format!("/approve/{link}")).await.body;
        let size = match sent.bytes {
            8193 => "8 KiB (8193 bytes)".to_owned(),
            bytes => format!("{bytes} bytes"),
        };
        let unshown = format!(
            "<code>{size}</code>, not shown here, with the <span \
                         class=\"nowrap\">SHA-256</span> <code>{}</code>",
            sent.sha256
        );
        assert!(page.contains(&unshown), "{what}: {page}");
        approve(&broker, &link).await;
        assert_eq!(stored(&broker).await, 1, "{what}");
    }
}
