//! Rules for calls to a tailnet: which calls one covers, and that each has a child of its own.

use http::StatusCode;
use serde_json::{Value, json};
use warden_broker::policy::SecretBackend as _;
use warden_broker::testkit::CapturingNotifier;
use warden_broker::testkit::wait::within_hang;
use warden_broker_proto::Window;

use super::calls::{Calls, SCOPES, auth_key, bearer, devices, request, target};
use crate::common::saved_rule::save;

const KEYS: &str = "/api/v2/tailnet/-/keys";

/// Always approve what `raw` does. The call itself is approved with the rule.
async fn always(calls: &Calls, raw: &Value) -> Value {
    // The page offers a rule only once there is a passkey to sign it with.
    calls.broker.enroll_soft_passkey().await;
    let (operation, token) = calls.propose(raw).await;
    let input = json!({"approval":{"token":token,"window":"15m"},"rule":{"agent":"launcher",
        "repositories":[],"cap":"15m","extras":null,"expires_at":null,"replace":null}});
    let path = format!("/approve/{token}/automatic");
    let review = save(&calls.broker, &path, &input).await;
    assert!(review.body.contains("tailnet"), "{}", review.body);
    operation
}

/// What a proposal of `raw` comes to at once.
async fn asked(calls: &Calls, raw: &Value) -> Value {
    let created = calls.create(raw).await;
    assert_eq!(created.status, StatusCode::OK, "{}", created.body);
    created.json()
}

async fn state(calls: &Calls) -> String {
    sqlx::query_scalar("SELECT state FROM automatic_rules")
        .fetch_one(&calls.broker.state().pool)
        .await
        .unwrap()
}

#[tokio::test]
async fn a_rule_for_list_devices_covers_the_next_read_and_each_gets_its_own_child() {
    let calls = Box::pin(Calls::new(SCOPES)).await;
    let first = always(&calls, &devices()).await;
    let sent = calls.send(&first, &devices()).await;
    assert_eq!(sent.status, StatusCode::OK, "{}", sent.body);
    let next = asked(&calls, &devices()).await;
    assert_eq!(next["status"], "approved");
    let sent = calls.send(&next["operation_b64"], &devices()).await;
    assert_eq!(sent.status, StatusCode::OK, "{}", sent.body);

    let holders: Vec<String> = calls
        .sent("/api/v2/tailnet/-/devices")
        .iter()
        .map(|call| calls.fake.holder(&bearer(call)))
        .collect();
    assert_eq!(holders.len(), 2);
    assert_ne!(holders[0], holders[1]);
    let subjects: Vec<Value> = calls
        .created()
        .iter()
        .map(|child| child["subject"].clone())
        .collect();
    assert_eq!(subjects.len(), 2);
    assert_ne!(subjects[0], subjects[1]);
    calls.childless().await;
}

#[tokio::test]
async fn a_call_already_waiting_when_a_rule_is_saved_still_has_its_own_decision() {
    // warden-dq4y: two requests arrive before the owner saves a rule on one.
    let calls = Box::pin(Calls::new(SCOPES)).await;
    let (operation, token) = calls.propose(&devices()).await;
    let path = format!("/approve/{token}");
    always(&calls, &devices()).await;
    assert_eq!(asked(&calls, &devices()).await["status"], "approved");

    // A tap on a stale Always approve button returns to the pending call.
    let stale = calls.broker.get(&format!("{path}/automatic")).await;
    assert_eq!(stale.status, StatusCode::SEE_OTHER, "{}", stale.body);
    assert_eq!(stale.headers["location"], path);
    let page = calls.broker.get(&path).await;
    assert!(page.body.contains("id=\"no-rule\""), "{}", page.body);
    assert!(!page.body.contains("id=\"set-up-rule\""));
    let done = calls.broker.approve(&token, Window::M15).await;
    assert_eq!(done.status, StatusCode::OK, "{}", done.body);
    let sent = calls.send(&operation, &devices()).await;
    assert_eq!(sent.status, StatusCode::OK, "{}", sent.body);
}

#[tokio::test]
async fn a_call_expiring_as_the_rule_review_opens_still_returns_an_html_page() {
    // warden-dq4y: the call is pending when the browser asks but ends before review.
    let calls = Box::pin(Calls::new(SCOPES)).await;
    calls.broker.enroll_soft_passkey().await;
    let (_, token) = calls.propose(&devices()).await;
    let path = format!("/approve/{token}/automatic");
    let mut lock = calls.broker.operator().begin().await.unwrap();
    sqlx::query("LOCK TABLE requests IN ACCESS EXCLUSIVE MODE")
        .execute(&mut *lock)
        .await
        .unwrap();
    let expire = async {
        // Hold the first read, which already has the time the page was opened.
        within_hang("reading the waiting call", async {
            while !sqlx::query_scalar::<_, bool>(
                "SELECT EXISTS (SELECT 1 FROM pg_locks WHERE NOT granted
                 AND mode = 'AccessShareLock' AND pg_backend_pid() = ANY(pg_blocking_pids(pid)))",
            )
            .fetch_one(&mut *lock)
            .await
            .unwrap()
            {
                tokio::task::yield_now().await;
            }
        })
        .await;
        calls.broker.clock.advance(3600);
        lock.rollback().await.unwrap();
    };
    let (page, ()) = tokio::join!(calls.broker.get(&path), expire);
    assert_eq!(page.status, StatusCode::NOT_FOUND, "{}", page.body);
    assert!(page.header("content-type").starts_with("text/html"));
}

#[tokio::test]
async fn a_rule_for_one_device_does_not_cover_another() {
    let calls = Box::pin(Calls::new(SCOPES)).await;
    let delete = |device: &str| request("DELETE", &format!("/api/v2/device/{device}"), "");
    always(&calls, &delete("n1CNTRL")).await;
    let same = asked(&calls, &delete("n1CNTRL")).await;
    assert_eq!(same["status"], "approved");
    let other = asked(&calls, &delete("n2CNTRL")).await;
    assert_eq!(other["status"], "pending");
}

#[tokio::test]
async fn a_changed_parent_puts_the_rule_in_review() {
    let calls = Box::pin(Calls::new(SCOPES)).await;
    always(&calls, &devices()).await;
    let before = calls.broker.backend.tailscale(&target()).await.unwrap();
    let other = calls.fake.add_parent(SCOPES, &["tag:ci"]);
    let changed = calls.fake.target(&other);
    assert_ne!(changed.destination, before.destination);
    calls
        .broker
        .backend
        .set_tailscale("tailnet-01", Some(changed));
    let next = asked(&calls, &devices()).await;
    assert_eq!(next["status"], "pending");
    assert_eq!(state(&calls).await, "needs_review");
    let token = CapturingNotifier::token(&calls.broker.capture.next().await);
    let offer = calls
        .broker
        .get(&format!("/approve/{token}/automatic"))
        .await;
    assert_eq!(offer.status, StatusCode::OK, "{}", offer.body);
    assert!(offer.body.contains("id=\"enable-rule\""), "{}", offer.body);

    // Signed again, it holds for the identity that there is now.
    let rule: String = sqlx::query_scalar("SELECT id FROM automatic_rules")
        .fetch_one(&calls.broker.state().pool)
        .await
        .unwrap();
    let path =
        format!("/automatic/review?agent=launcher&repositories=&extras=&cap=15m&replace={rule}");
    let input = json!({"approval":null,"rule":{"agent":"launcher","repositories":[],
        "cap":"15m","extras":null,"expires_at":null,"replace":rule}});
    let review = save(&calls.broker, &path, &input).await.body;
    let said = "The target's login or TLS settings changed.";
    assert!(review.contains(said), "{review}");
    let next = asked(&calls, &devices()).await;
    assert_eq!(next["status"], "approved");
}

#[tokio::test]
async fn a_rule_for_an_auth_key_does_not_cover_another_lifetime() {
    let calls = Box::pin(Calls::new(SCOPES)).await;
    let key = |seconds| request("POST", KEYS, &auth_key("tag:ci", seconds));
    always(&calls, &key(3600)).await;
    assert_eq!(asked(&calls, &key(3600)).await["status"], "approved");
    assert_eq!(asked(&calls, &key(7200)).await["status"], "pending");
}

/// Asked for before there is a call, and used by the first one.
#[tokio::test]
async fn a_permission_asked_ahead_covers_a_call_to_the_tailnet() {
    let calls = Box::pin(Calls::new(SCOPES)).await;
    let access = json!({"kind":"permission","target":"tailnet-01","project":calls.project,
        "repository":"example/service","action":{"tailscale":"list_devices"},
        "provider":{"tailscale":{"tailnet":"example.ts.net"}}});
    let body = json!({"goal":"look at the devices","window":"1h","access":access});
    let ask = async |body: &Value| {
        let body = body.to_string();
        let path = "/v1/requests";
        let signed = calls
            .broker
            .api_signed(&calls.key, "launcher", "POST", path, body.as_bytes());
        signed.await
    };
    let created = ask(&body).await;
    assert_eq!(created.status, StatusCode::CREATED, "{}", created.body);
    let token = CapturingNotifier::token(&calls.broker.capture.next().await);
    let done = calls.broker.approve(&token, Window::H1).await;
    assert_eq!(done.status, StatusCode::OK, "{}", done.body);
    assert_eq!(asked(&calls, &devices()).await["status"], "approved");

    // Of another tailnet, no call of this target could use it.
    let mut other = body;
    other["access"]["provider"]["tailscale"]["tailnet"] = json!("other.example.ts.net");
    let refused = ask(&other).await;
    assert!(refused.status.is_client_error(), "{}", refused.body);
    assert!(refused.body.contains("not enrolled"), "{}", refused.body);
}
