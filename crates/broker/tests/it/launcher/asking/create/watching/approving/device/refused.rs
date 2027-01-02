//! What a device cannot do with a call: approve one that changed since it was shown, or that is
//! decided, or for longer than once. And what it can always do, which is to deny.

use warden_broker::policy::GithubPermissionPolicy;
use warden_broker::testkit::github_app::other_app_with_permissions;
use warden_broker_proto::approver::DecidedWindow;

use super::super::super::super::super::super::overtaken;
use super::super::changed::{LAUNCH_OVER, NOT_ENROLLED, OTHER_APP, nothing_approved};
use super::*;
use crate::approver_decisions::{forced_with, send, some_hex};
use crate::approver_display::{challenge, display_line};

/// Nothing was approved, and nothing that a device signed is on record.
async fn nothing_decided(broker: &TestBroker, what: &str) {
    nothing_approved(broker, what).await;
    let signed = broker.audit_events("device_decision").await;
    assert_eq!(signed, Vec::<Value>::new(), "{what}");
}

/// Between what the device showed and its decision, by what the operator, the owner and the app can
/// do.
#[tokio::test]
async fn a_device_does_not_approve_a_call_that_changed_since_it_was_shown() {
    let _few = warden_broker::testkit::few_sessions();
    let broker = TestBroker::new().await;
    let (screen, phone, launcher, _) = with_phone(&broker).await;
    for (what, why) in [
        ("withdrawn", NOT_ENROLLED),
        ("given again", NOT_ENROLLED),
        ("another App", OTHER_APP),
        ("closed", "Its launch ended before you answered."),
        ("cancelled", "Cancelled by the launcher."),
    ] {
        // What changed for the last call is not why this one is refused.
        let same = json!([may_ask(PROJECT, "example/service", "issues:write")]);
        launcher.enrol(&same).await;
        let github = warden_broker::testkit::github_app_key().0;
        broker.backend.set_github_app(Some(github));
        let launch = launcher.register(&Id::random()).await;
        let (operation, request, _) = rung(&broker, &launch).await;
        let display = display_line(&shown(&show(&broker, &screen, &request).await));
        let begun = begin(&broker, &screen, &phone, (&request, "none")).await;
        let other = json!([may_ask(PROJECT, "example/other", "issues:write")]);
        match what {
            "withdrawn" => launcher.enrol(&other).await,
            "given again" => {
                launcher.enrol(&other).await;
                launcher.enrol(&same).await;
            }
            "another App" => {
                let another = GithubPermissionPolicy::legacy();
                let another = other_app_with_permissions(another);
                broker.backend.set_github_app(Some(another));
            }
            "closed" => close(&broker, &launch).await,
            _ => {
                let answer = name_call(&broker, &launch, CANCEL, &operation).await;
                assert_eq!(answer.json()["status"], "cancelled", "{}", answer.body);
            }
        }
        let answer = decide(&broker, &screen, &phone, &begun).await;
        assert_refused_with(&phone, &begun, &answer, why);
        // Nor is it given anything to sign for what it showed.
        let asked = json!({"device": phone.id, "request": request, "window": "none",
                           "scope": "once", "display": display});
        let answer = challenge(&broker, &screen, &asked).await;
        assert!(answer.status.is_client_error(), "{what}: {}", answer.body);
        nothing_decided(&broker, what).await;
    }
}

/// What changed is final, so its answer has a code that says so. While the backend is out the
/// answer has none, as for any other request, and the call can still be approved after that.
#[tokio::test]
async fn an_outage_is_no_final_answer_to_a_device() {
    let broker = TestBroker::new().await;
    let (screen, phone, _, launch) = with_phone(&broker).await;
    let (_, request, _) = rung(&broker, &launch).await;
    let display = display_line(&shown(&show(&broker, &screen, &request).await));
    let asked = json!({"device": phone.id, "request": request, "window": "none",
                       "scope": "once", "display": display});
    let answers = async || {
        [
            ("display", show(&broker, &screen, &request).await),
            ("challenge", challenge(&broker, &screen, &asked).await),
        ]
    };
    broker.backend.set_github_app_outage(Some("out of reach"));
    for (route, answer) in answers().await {
        let status = answer.status;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{route}");
        assert_eq!(answer.json().get("code"), None, "{route}: {}", answer.body);
        assert!(!answer.body.contains("out of reach"), "{}", answer.body);
    }
    broker.backend.set_github_app_outage(None);
    broker.backend.set_github_app(None);
    for (_, answer) in answers().await {
        refused(&answer, StatusCode::CONFLICT, "not_approvable");
        assert_eq!(answer.json()["error"], OTHER_APP);
    }
    let github = warden_broker::testkit::github_app_key().0;
    broker.backend.set_github_app(Some(github));
    let begun = begin(&broker, &screen, &phone, (&request, "none")).await;
    let answer = decide(&broker, &screen, &phone, &begun).await;
    let (outcome, _) = receipt(&phone, &begun, &answer);
    assert_eq!(line(&outcome, "outcome"), "approved", "{outcome}");
}

/// That a device's approval is refused with `why` if `change` is made after everything was checked,
/// while the approval waits to be stored.
async fn is_found_before_it_is_stored(what: &str, change: &'static str, why: &str) {
    let broker = TestBroker::new().await;
    let (screen, phone, _, launch) = with_phone(&broker).await;
    is_found_by(&broker, (&screen, &phone, &launch), (what, change, why)).await;
}

/// As [`is_found_before_it_is_stored`], on `broker` with a phone and a launch.
async fn is_found_by(
    broker: &TestBroker,
    (screen, phone, launch): (&TrustedAppKey, &Phone, &TestLaunch),
    (what, change, why): (&str, &'static str, &str),
) {
    let (_, request, _) = rung(broker, launch).await;
    let begun = begin(broker, screen, phone, (&request, "none")).await;
    let decision = decide(broker, screen, phone, &begun);
    let answer = overtaken(broker, decision, async |lock| {
        let changed = sqlx::query(change).execute(lock).await.unwrap();
        assert_ne!(changed.rows_affected(), 0, "{what}");
    });
    assert_refused_with(phone, &begun, &answer.await, why);
    nothing_decided(broker, what).await;
}

#[tokio::test]
async fn a_launch_that_closes_right_before_a_devices_approval_is_stored_is_found() {
    let close = "INSERT INTO proxy_closed (principal, generation)
                 SELECT principal, generation FROM proxy_launches";
    is_found_before_it_is_stored("closed", close, LAUNCH_OVER).await;
}

#[tokio::test]
async fn a_role_that_ends_right_before_a_devices_approval_is_stored_is_found() {
    let end = "UPDATE trusted_app_roles SET removed_at = 1 WHERE role = 'launcher'";
    is_found_before_it_is_stored("no launcher", end, LAUNCH_OVER).await;
}

#[tokio::test]
async fn what_changes_right_before_a_devices_approval_is_stored_is_found() {
    let _few = warden_broker::testkit::few_sessions();
    let broker = TestBroker::new().await;
    let (screen, phone, _, launch) = with_phone(&broker).await;
    let mut scenes = broker.into_scenes().await;
    for (what, change, why) in [
        (
            "withdrawn",
            "DELETE FROM proxy_launcher_policy",
            NOT_ENROLLED,
        ),
        (
            "no approval screen",
            "UPDATE trusted_app_roles SET removed_at = 1 WHERE role = 'approval_screen'",
            "approval screen",
        ),
        (
            "device removed",
            "UPDATE approver_devices SET removed_at = 1",
            "approver device was removed",
        ),
        (
            "decided",
            "UPDATE requests SET status = 'denied', ended_by = 'owner', decided_at = 1
             WHERE launcher_app IS NOT NULL",
            "already decided",
        ),
    ] {
        let broker = scenes.next().await;
        is_found_by(&broker, (&screen, &phone, &launch), (what, change, why)).await;
    }
}

/// A call has no window, and its decision has no other scope than those on offer.
#[tokio::test]
async fn a_device_cannot_choose_a_window_or_another_scope_for_a_call() {
    let broker = TestBroker::new().await;
    let (screen, phone, _, launch) = with_phone(&broker).await;
    let (_, request, _) = rung(&broker, &launch).await;
    let display = display_line(&shown(&show(&broker, &screen, &request).await));
    let asked = async |window: &str, scope: &str| {
        let asked = json!({"device": phone.id, "request": request, "window": window,
                           "scope": scope, "display": display});
        challenge(&broker, &screen, &asked).await
    };
    // The request has a window of 15 minutes, which nobody is shown.
    for window in ["15m", "1h", "365d", ""] {
        let answer = asked(window, "once").await;
        assert_eq!(answer.status, StatusCode::BAD_REQUEST, "{window}");
        let why = "window must be one that the statement offers";
        assert_eq!(answer.json(), json!({ "error": why }), "{window}");
    }
    for scope in ["all_sessions", "always", ""] {
        let answer = asked("none", scope).await;
        refused(&answer, StatusCode::BAD_REQUEST, "unsupported_scope");
    }
    // Nor does the device get more by what it signs.
    let now = broker.clock.now();
    for (name, value) in [("window", "15m"), ("scope", "project")] {
        let begun = begin(&broker, &screen, &phone, (&request, "none")).await;
        let message = begun.with(name, value).message(now);
        let answer = send(&broker, &screen, &begun, now, (&phone, &message)).await;
        refused(&answer, StatusCode::FORBIDDEN, "bad_signature");
    }
    // Nor if it was given a challenge for a window, and signed that well over the right text.
    let mut hash = [0; 32];
    hex::decode_to_slice(&display, &mut hash).unwrap();
    for window in [Window::M15, Window::H1] {
        let forced = (&request, DecidedWindow::For(window), hash);
        let (begun, answer) = forced_with(&broker, &screen, &phone, forced, || ()).await;
        assert_refused_with(&phone, &begun, &answer, "does not offer what was chosen");
    }
    nothing_decided(&broker, "a window or a rule").await;
    // The same without a window is the approval.
    let forced = (&request, DecidedWindow::None, hash);
    let (begun, answer) = forced_with(&broker, &screen, &phone, forced, || ()).await;
    let (outcome, _) = receipt(&phone, &begun, &answer);
    assert_eq!(line(&outcome, "outcome"), "approved", "{outcome}");
}

#[tokio::test]
async fn an_unknown_or_removed_device_approves_no_call() {
    let broker = TestBroker::new().await;
    let (screen, phone, _, launch) = with_phone(&broker).await;
    let (_, request, _) = rung(&broker, &launch).await;
    let display = display_line(&shown(&show(&broker, &screen, &request).await));
    let unknown = async |device: &str| {
        let asked = json!({"device": device, "request": request, "window": "none",
                           "scope": "once", "display": display});
        let answer = challenge(&broker, &screen, &asked).await;
        refused(&answer, StatusCode::FORBIDDEN, "unknown_device");
    };
    unknown(&some_hex(16)).await;
    let begun = begin(&broker, &screen, &phone, (&request, "none")).await;
    let path = format!("/v1/approver/devices/{}/remove", phone.id);
    let removed = screen.call(&broker, "POST", &path, Some(&json!({}))).await;
    assert_eq!(removed.status, StatusCode::OK, "{}", removed.body);
    unknown(phone.id.as_str()).await;
    let answer = decide(&broker, &screen, &phone, &begun).await;
    refused(&answer, StatusCode::FORBIDDEN, "unknown_device");
    assert_eq!(answer.json().get("receipt"), None, "{}", answer.body);
    nothing_decided(&broker, "a removed device").await;
}

#[tokio::test]
async fn a_device_does_not_approve_what_the_passkey_approved() {
    let broker = TestBroker::new().await;
    let (screen, phone, _, launch) = with_phone(&broker).await;
    let (_, request, link) = rung(&broker, &launch).await;
    let begun = begin(&broker, &screen, &phone, (&request, "none")).await;
    approve(&broker, &link).await;
    let entries = approvals(&broker).await;
    let answer = decide(&broker, &screen, &phone, &begun).await;
    assert_refused_with(&phone, &begun, &answer, "already decided");
    assert_eq!(stored(&broker).await, 1);
    assert_eq!(approvals(&broker).await, entries);
    let signed = broker.audit_events("device_decision").await;
    assert_eq!(signed, Vec::<Value>::new());
    let by: Option<String> = sqlx::query_scalar("SELECT approver_device_id FROM proxy_operations")
        .fetch_one(&broker.state().pool)
        .await
        .unwrap();
    assert_eq!(by, None);
}

/// Denying gives nothing, so the owner can do it to a call that the device cannot show, as to any
/// request that only the passkey approves.
#[tokio::test]
async fn a_call_is_denied_on_a_device_whether_it_is_shown_or_not() {
    let broker = TestBroker::new().await;
    let (screen, _, _, launch) = with_phone(&broker).await;
    let unshown = Shown::of(&vec![b'x'; Shown::MAX + 1]);
    for (count, call) in [
        rung(&broker, &launch).await,
        rung_with(&broker, &launch, unshown).await,
    ]
    .into_iter()
    .enumerate()
    {
        let (operation, request, _) = call;
        let path = format!("/v1/approver/requests/{request}/deny");
        let answer = screen.call(&broker, "POST", &path, Some(&json!({}))).await;
        assert_eq!(answer.status, StatusCode::OK, "{}", answer.body);
        assert_eq!(answer.json(), json!({"message": "Denied."}));
        let expected = json!({"status": "denied", "request": request,
                              "ended": {"by": "owner", "reason": "the owner denied it"}});
        assert_eq!(told(&broker, &launch, &operation).await, expected);
        let denied = broker.audit_events("denied").await;
        let expected = json!({"type": "denied", "id": request, "app": "desk-app"});
        assert_eq!(denied[count..], [expected]);
    }
    assert!(!broker.holds_calls());
    nothing_decided(&broker, "denied").await;
}
