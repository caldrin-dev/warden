//! Decisions that were signed well and approve nothing, as something else stands against it.

use std::time::Duration;

use crate::common::quiet;
use warden_broker::testkit::wait::within_hang;
use warden_broker::testkit::{FakeBackend, hold_write_lock};
use warden_broker_proto::AppRole;
use warden_broker_proto::approver::{DecidedWindow, DecisionScope};

use super::{
    AGENT, Begun, Clock as _, Id, Phone, RequestStatus, SETUP, StatusCode, TestBroker,
    TestResponse, TrustedAppKey, Value, Window, app_id, assert_refused, assert_refused_with, begin,
    decide, entries, given, json, line, ready, receipt, screen, show, shown, some_hex, status,
    text, waiting,
};
use crate::approver_display::{ask_github, challenge_after, resolve_github};
use crate::native::nomad::exchange::launch::Fixture;
use crate::native::nomad::exchange::launch::by_device::ask_to_deploy;
use crate::{github_token, release};

/// What happened since the challenge: `change` is given the request and its token.
async fn after(
    broker: &TestBroker,
    app: &TrustedAppKey,
    phone: &Phone,
    goal: &str,
    change: impl AsyncFnOnce(&Id, &str),
) -> (Id, Begun, TestResponse) {
    let (id, token) = waiting(broker, goal, Window::H1).await;
    let begun = begin(broker, app, phone, (&id, "15m")).await;
    change(&id, &token).await;
    let before = (given(broker).await, entries(broker).await);
    let answer = decide(broker, app, phone, &begun).await;
    assert_eq!((given(broker).await, entries(broker).await), before);
    (id, begun, answer)
}

#[tokio::test]
async fn what_changed_since_the_challenge_refuses_with_a_receipt() {
    let (broker, app, phone) = quiet(ready()).await;
    let requests = &broker.state().requests;

    let target = broker.backend.target("pi");
    let (id, begun, answer) = after(&broker, &app, &phone, "policy", async |_, _| {
        let mut target = target.clone();
        target.users.retain(|user| user.as_str() != "alice");
        broker.backend.set_target(target);
    })
    .await;
    assert_refused_with(&phone, &begun, &answer, "policy changed since");
    assert_eq!(status(&broker, &id).await, RequestStatus::Pending);
    broker.backend.set_target(target.clone());
    requests.deny_pending(&id).await.unwrap();

    // The text on the approver device says nothing of a host key, so it is the same as before.
    // The destination that was signed is not.
    let (id, begun, answer) = after(&broker, &app, &phone, "host key", async |id, _| {
        let before = shown(&show(&broker, &app, id).await);
        broker.backend.set_target(FakeBackend::pi_target());
        let now = shown(&show(&broker, &app, id).await);
        assert_eq!(text(&now, "display"), text(&before, "display"));
        assert_ne!(text(&now, "statement"), text(&before, "statement"));
    })
    .await;
    assert_refused_with(&phone, &begun, &answer, "changed");
    assert_eq!(status(&broker, &id).await, RequestStatus::Pending);
    broker.backend.set_target(target);
    requests.deny_pending(&id).await.unwrap();

    let (_, begun, answer) = after(&broker, &app, &phone, "denied", async |id, _| {
        requests.deny_pending(id).await.unwrap();
    })
    .await;
    assert_refused_with(&phone, &begun, &answer, "already decided");

    let (_, begun, answer) = after(&broker, &app, &phone, "approved", async |_, token| {
        let done = broker.approve(token, Window::M15).await;
        assert_eq!(done.status, StatusCode::OK, "{}", done.body);
    })
    .await;
    assert_refused_with(&phone, &begun, &answer, "already decided");

    let (_, begun, answer) = after(&broker, &app, &phone, "withdrawn", async |id, _| {
        requests.cancel(&AGENT.parse().unwrap(), id).await.unwrap();
    })
    .await;
    assert_refused_with(&phone, &begun, &answer, "Cancelled by the agent");

    let (id, begun, answer) = after(&broker, &app, &phone, "revoked", async |_, _| {
        requests
            .revoke_agent(&AGENT.parse().unwrap())
            .await
            .unwrap();
    })
    .await;
    assert_refused_with(
        &phone,
        &begun,
        &answer,
        "agent that made this request was revoked",
    );
    assert_ne!(status(&broker, &id).await, RequestStatus::Pending);
}

/// From the second in which it expires on.
#[tokio::test]
async fn a_request_that_expired_since_the_challenge_is_refused() {
    let (broker, app, phone) = ready().await;
    for (left, is_over) in [(1, false), (0, true)] {
        let request = TestBroker::pi_request(&format!("{left} s left"), Window::H1);
        let (created, _) = broker.create_request(AGENT, request).await;
        let (id, end) = (created.id, created.expires_at.unwrap());
        broker.clock.advance(end - broker.clock.now() - 60);
        let begun = begin(&broker, &app, &phone, (&id, "15m")).await;
        broker.clock.advance(60 - left);
        let before = given(&broker).await;
        let answer = decide(&broker, &app, &phone, &begun).await;
        if is_over {
            let why = "expired before it was approved";
            assert_refused_with(&phone, &begun, &answer, why);
            assert_eq!(status(&broker, &id).await, RequestStatus::Expired);
        }
        assert_eq!(given(&broker).await, before + i64::from(!is_over));
    }
}

/// It is removed while its decision waits for the write lock, in the transaction that holds it.
#[tokio::test]
async fn a_device_removed_before_the_commit_approves_nothing() {
    let (broker, app, phone) = ready().await;
    let (id, _) = waiting(&broker, "Check disks", Window::M15).await;
    let begun = begin(&broker, &app, &phone, (&id, "15m")).await;
    // The entry for the ring would wait for the lock too, and look like the decision.
    broker.finish_background().await;
    let before = (given(&broker).await, entries(&broker).await);
    let mut lock = hold_write_lock(&broker.state().pool).await;
    let removal = async {
        within_hang("the decision waiting for the write lock", async {
            let waiting = "SELECT EXISTS (SELECT 1 FROM pg_locks held JOIN pg_locks waits
                               USING (locktype, database, classid, objid, objsubid)
                           WHERE held.pid = pg_backend_pid() AND held.granted
                               AND NOT waits.granted)";
            while !sqlx::query_scalar::<_, bool>(waiting)
                .fetch_one(&mut *lock)
                .await
                .unwrap()
            {
                tokio::task::yield_now().await;
            }
        })
        .await;
        let removed = sqlx::query("UPDATE approver_devices SET removed_at = 5 WHERE id = $1")
            .bind(phone.id.as_str())
            .execute(&mut *lock)
            .await
            .unwrap();
        assert_eq!(removed.rows_affected(), 1);
        lock.commit().await.unwrap();
    };
    let (answer, ()) = tokio::join!(decide(&broker, &app, &phone, &begun), removal);
    assert_refused_with(&phone, &begun, &answer, "approver device was removed");
    assert_eq!((given(&broker).await, entries(&broker).await), before);
    assert_eq!(status(&broker, &id).await, RequestStatus::Pending);
}

/// Between the challenge and the decision. Nothing is signed for an approver device that the
/// broker does not trust.
#[tokio::test]
async fn a_device_that_is_not_the_apps_any_more_is_unknown() {
    let (broker, app, phone) = ready().await;
    let other = TrustedAppKey::new(&broker, "other-app");
    other.into_screen(&broker, SETUP, Window::D30).await;
    let (own, other) = (
        app_id(&broker, "desk-app").await,
        app_id(&broker, "other-app").await,
    );
    let (id, _) = waiting(&broker, "Check disks", Window::M15).await;
    let set = async |sql: &'static str, value: &str| {
        let changed = sqlx::query(sql)
            .bind(phone.id.as_str())
            .bind(value)
            .execute(&broker.state().pool)
            .await
            .unwrap();
        assert_eq!(changed.rows_affected(), 1);
    };
    let of_app = "UPDATE approver_devices SET app_id = $2 WHERE id = $1";
    let learned = "UPDATE approver_devices SET receipt_key = $2 WHERE id = $1";
    let receipt_key: String = sqlx::query_scalar("SELECT receipt_key FROM approver_devices")
        .fetch_one(&broker.state().pool)
        .await
        .unwrap();
    let removed = "UPDATE approver_devices SET removed_at = $2::bigint WHERE id = $1";
    for (sql, value, back) in [
        (of_app, other.as_str(), own.as_str()),
        (learned, "SHA256:another", &receipt_key),
        (removed, "5", "5"),
    ] {
        let begun = begin(&broker, &app, &phone, (&id, "15m")).await;
        let before = (given(&broker).await, entries(&broker).await);
        set(sql, value).await;
        let answer = decide(&broker, &app, &phone, &begun).await;
        assert_refused(&answer, StatusCode::FORBIDDEN, "unknown_device");
        assert_eq!(answer.json().get("receipt"), None, "{}", answer.body);
        assert_eq!((given(&broker).await, entries(&broker).await), before);
        assert_eq!(status(&broker, &id).await, RequestStatus::Pending);
        set(sql, back).await;
        let spent = decide(&broker, &app, &phone, &begun).await;
        assert_refused(&spent, StatusCode::NOT_FOUND, "not_found");
    }
}

/// The answer to a good signature under a challenge for `request` that the broker would not have
/// given. `look` comes before each look of the broker at the request.
async fn forced(
    broker: &TestBroker,
    app: &TrustedAppKey,
    phone: &Phone,
    (request, window): (&Id, Window),
    look: impl Fn(),
) -> (Begun, TestResponse) {
    let window = DecidedWindow::For(window);
    forced_with(broker, app, phone, (request, window, phone.key.nonce), look).await
}

/// As [`forced`], for a `window` that can be none and the SHA-256 `display` of what `phone` showed.
pub(crate) async fn forced_with(
    broker: &TestBroker,
    app: &TrustedAppKey,
    phone: &Phone,
    (request, window, display): (&Id, DecidedWindow, [u8; 32]),
    look: impl Fn(),
) -> (Begun, TestResponse) {
    let chosen = (window, DecisionScope::Once);
    forced_for(broker, app, phone, (request, chosen, display), look).await
}

/// As [`forced_with`], for a scope that may not be on offer.
pub(crate) async fn forced_for(
    broker: &TestBroker,
    app: &TrustedAppKey,
    phone: &Phone,
    (request, (window, scope), display): (&Id, (DecidedWindow, DecisionScope), [u8; 32]),
    look: impl Fn(),
) -> (Begun, TestResponse) {
    look();
    let given = broker
        .force_challenge(&phone.id, request, (window, scope), display)
        .await;
    let of = |name: &str| text(&given, name).to_owned();
    let begun = Begun {
        id: of("id"),
        lines: vec![
            ("audience", broker.state().audience.to_string()),
            ("device", phone.id.to_string()),
            ("decision", "approve".to_owned()),
            ("request", request.to_string()),
            ("fingerprint", of("fingerprint")),
            ("destination", of("destination")),
            ("window", window.to_string()),
            ("scope", scope.to_string()),
            ("display", hex::encode(display)),
            ("challenge", of("challenge")),
        ],
    };
    look();
    let answer = decide(broker, app, phone, &begun).await;
    (begun, answer)
}

/// That a new device of `app` cannot approve `request`, also when it was given a challenge for it,
/// because of `why`.
pub(crate) async fn refused_by_device(
    broker: &TestBroker,
    app: &TrustedAppKey,
    request: &Id,
    why: &str,
) {
    let phone = Phone::enrol(broker, app).await;
    let before = (given(broker).await, entries(broker).await);
    let request = (request, Window::M15);
    let (begun, answer) = forced(broker, app, &phone, request, || ()).await;
    assert_refused_with(&phone, &begun, &answer, why);
    assert_eq!((given(broker).await, entries(broker).await), before);
}

const ONLY_PASSKEY: &str = "only with your passkey";

#[tokio::test]
async fn a_device_cannot_approve_what_keeps_the_passkey() {
    let (broker, app, phone) = quiet(ready()).await;
    let other = TrustedAppKey::new(&broker, "other-app");
    let asks = other.ask(AppRole::ApprovalScreen, Window::D30);
    let (created, _) = broker.create_request(AGENT, asks).await;
    let before = (given(&broker).await, entries(&broker).await);
    let request = (&created.id, Window::D30);
    let (begun, answer) = forced(&broker, &app, &phone, request, || ()).await;
    assert_refused_with(&phone, &begun, &answer, ONLY_PASSKEY);
    assert_eq!((given(&broker).await, entries(&broker).await), before);
    let left = status(&broker, &created.id).await;
    assert_eq!(left, RequestStatus::Pending);
    let apps = "SELECT count(*) FROM trusted_apps";
    let apps: i64 = sqlx::query_scalar(apps)
        .fetch_one(&broker.state().pool)
        .await
        .unwrap();
    assert_eq!(apps, 1);

    let (broker, _key, upstream) = quiet(release::ready()).await;
    let upstream = upstream.unwrap();
    github_token::also_on(&broker, &upstream);
    let app = screen(&broker, SETUP).await;
    let phone = Phone::enrol(&broker, &app).await;
    let (created, _) = broker
        .create_request(SETUP, release::asked("Release"))
        .await;
    let before = (given(&broker).await, entries(&broker).await);
    let request = (&created.id, Window::D1);
    let (begun, answer) = forced(&broker, &app, &phone, request, || ()).await;
    assert_refused_with(&phone, &begun, &answer, ONLY_PASSKEY);
    assert_eq!((given(&broker).await, entries(&broker).await), before);
    let (requests, agent) = (&broker.state().requests, SETUP.parse().unwrap());
    let left = requests.status(&agent, &created.id, Duration::ZERO).await;
    assert_eq!(left.unwrap(), RequestStatus::Pending);

    for extra in ["administration:write", "secrets:read"] {
        let (id, token) = ask_github(&broker, &upstream, SETUP, extra).await;
        let (given_before, mut expected) = (given(&broker).await, entries(&broker).await);
        let look = || resolve_github(&broker, &upstream);
        let (begun, answer) = forced(&broker, &app, &phone, (&id, Window::M30), look).await;
        assert_refused_with(&phone, &begun, &answer, ONLY_PASSKEY);
        // The checks look the repositories up at GitHub, as those of the approval page do.
        expected.push("github_repositories_resolved".to_owned());
        assert_eq!(entries(&broker).await, expected);
        assert_eq!(given(&broker).await, given_before);
        let left = requests.status(&agent, &id, Duration::ZERO).await;
        assert_eq!(left.unwrap(), RequestStatus::Pending);
        // An agent can only have a few requests that wait.
        assert_eq!(broker.deny(&token).await.status, StatusCode::OK);
    }
}

/// An approver device gets no text and no challenge for the next releases of a repository, and what
/// it signs under a challenge that it should not have saves no rule.
#[tokio::test]
async fn a_device_cannot_approve_releases_ahead() {
    let (broker, _key, _upstream) = release::ready().await;
    let app = screen(&broker, SETUP).await;
    let phone = Phone::enrol(&broker, &app).await;
    let request = release::asked_for_two("Release this week");
    let (created, _) = broker.create_request(SETUP, request).await;
    for answer in [
        show(&broker, &app, &created.id).await,
        challenge_after(&broker, &app, &created.id).await,
    ] {
        assert_refused(&answer, StatusCode::CONFLICT, "needs_passkey");
        let why = "releases are approved ahead only with the passkey";
        assert!(answer.body.contains(why), "{}", answer.body);
    }
    // The last one enrolled a phone of its own.
    let before = (given(&broker).await, entries(&broker).await);
    let request = (&created.id, Window::D7);
    let (begun, answer) = forced(&broker, &app, &phone, request, || ()).await;
    assert_refused_with(&phone, &begun, &answer, ONLY_PASSKEY);
    assert_eq!((given(&broker).await, entries(&broker).await), before);
    let (requests, agent) = (&broker.state().requests, SETUP.parse().unwrap());
    let left = requests.status(&agent, &created.id, Duration::ZERO).await;
    assert_eq!(left.unwrap(), RequestStatus::Pending);
    let rules: i64 = sqlx::query_scalar("SELECT count(*) FROM automatic_rules")
        .fetch_one(&broker.state().pool)
        .await
        .unwrap();
    assert_eq!(rules, 0);
}

/// The owner paused the rule, or warden stopped it for a review. Approving a permission for the
/// same calls would enable it again.
#[tokio::test]
async fn a_rule_that_was_stopped_is_enabled_only_with_the_passkey() {
    let f = Box::pin(Fixture::new()).await;
    let broker = &f.broker;
    let app = screen(broker, "launcher").await;
    let phone = Phone::enrol(broker, &app).await;
    let first = ask_to_deploy(&f).await;
    let begun = begin(broker, &app, &phone, (&first, "15m")).await;
    let answer = decide(broker, &app, &phone, &begun).await;
    let (receipt, _) = receipt(&phone, &begun, &answer);
    assert_eq!(line(&receipt, "outcome"), "approved", "{receipt}");
    let told = broker.capture.next().await;
    assert_eq!(told.title, "warden: a phone saved a rule");

    let id = ask_to_deploy(&f).await;
    let rule = async || -> (String, i64, String) {
        let rule = "SELECT a.state, a.revision, r.status FROM automatic_rules a, requests r
                    WHERE r.id = $1";
        let rule = sqlx::query_as(rule).bind(id.as_str());
        rule.fetch_one(&broker.state().pool).await.unwrap()
    };
    let set = async |state: &str| {
        sqlx::query("UPDATE automatic_rules SET state = $1, generation = generation + 1")
            .bind(state)
            .execute(&broker.state().pool)
            .await
            .unwrap();
    };
    for state in ["paused", "needs_review"] {
        // One that is stopped once its challenge was given.
        set("enabled").await;
        let begun = begin(broker, &app, &phone, (&id, "1h")).await;
        set(state).await;
        let before = (given(broker).await, entries(broker).await);
        let answer = decide(broker, &app, &phone, &begun).await;
        assert_refused_with(&phone, &begun, &answer, "changed");
        assert_eq!((given(broker).await, entries(broker).await), before);

        for answer in [
            show(broker, &app, &id).await,
            challenge_after(broker, &app, &id).await,
        ] {
            assert_refused(&answer, StatusCode::CONFLICT, "needs_passkey");
            assert!(answer.body.contains("stopped"), "{}", answer.body);
        }
        // The last one enrolled a phone of its own.
        let before = (given(broker).await, entries(broker).await);
        let request = (&id, Window::H1);
        let (begun, answer) = forced(broker, &app, &phone, request, || ()).await;
        assert_refused_with(&phone, &begun, &answer, ONLY_PASSKEY);
        assert_eq!((given(broker).await, entries(broker).await), before);
        let kept = (state.to_owned(), 1, "pending".to_owned());
        assert_eq!(rule().await, kept);
    }

    // One that nothing stopped is replaced, and the approver device says so.
    set("enabled").await;
    let answer = shown(&show(broker, &app, &id).await);
    let display = text(&answer, "display");
    assert!(display.contains("replaces your rule"), "{display}");
    let begun = begin(broker, &app, &phone, (&id, "1h")).await;
    let answer = decide(broker, &app, &phone, &begun).await;
    let (receipt, _) = super::receipt(&phone, &begun, &answer);
    assert_eq!(line(&receipt, "outcome"), "approved", "{receipt}");
    let replaced = ("enabled".to_owned(), 2, "approved".to_owned());
    assert_eq!(rule().await, replaced);
}

/// The approver device signed over a text that the request does not have now, although the
/// destination is the same.
#[tokio::test]
async fn a_text_that_is_not_the_requests_is_refused() {
    let (broker, app, phone) = ready().await;
    let (id, _) = waiting(&broker, "Check disks", Window::M15).await;
    let before = (given(&broker).await, entries(&broker).await);
    let (begun, answer) = forced(&broker, &app, &phone, (&id, Window::M15), || ()).await;
    assert_refused_with(&phone, &begun, &answer, "reads differently now");
    assert_eq!((given(&broker).await, entries(&broker).await), before);
    assert_eq!(status(&broker, &id).await, RequestStatus::Pending);
    let other: Value = json!(some_hex(32));
    assert_ne!(other, json!(begun.value("display")));
}
