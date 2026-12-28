//! What the broker tells an approver device of a waiting request, signed, through an approval
//! screen.

use axum::http::StatusCode;
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use ed25519_dalek::{Signature, VerifyingKey};
use serde_json::Value;
use sha2::{Digest as _, Sha256};
use warden_broker::policy::GithubPermissionPolicy;
use warden_broker::requests::Clock as _;
use warden_broker::testkit::{
    FakeBackend, SoftDevice, TestBroker, TestResponse, TrustedAppKey, bytes_in,
};
use warden_broker_proto::github_permissions::PermissionSet;
use warden_broker_proto::{AppRole, Id, Window};

use crate::github_token::{configured_on_fake, installation, resolved};
use crate::release;
use crate::tailscale::calls::{Calls, SCOPES, request};

const AGENT: &str = "build-agent";

/// The app `desk-app`, which the owner of `broker` trusts as an approval screen because `agent`
/// asked.
async fn screen(broker: &TestBroker, agent: &str) -> TrustedAppKey {
    let app = TrustedAppKey::new(broker, "desk-app");
    app.into_screen(broker, agent, Window::D30).await
}

async fn with_screen() -> (TestBroker, TrustedAppKey) {
    let broker = TestBroker::new().await;
    broker.add_agent(AGENT).await;
    let app = screen(&broker, AGENT).await;
    (broker, app)
}

/// A request for `window` on `pi` that waits.
async fn waiting(broker: &TestBroker, window: Window) -> (Id, i64) {
    let request = TestBroker::pi_request("Check disks", window);
    let (created, _) = broker.create_request(AGENT, request).await;
    (created.id, created.expires_at.unwrap())
}

async fn show(broker: &TestBroker, app: &TrustedAppKey, id: &Id) -> TestResponse {
    let path = format!("/v1/approver/requests/{id}/display");
    app.call(broker, "GET", &path, None).await
}

#[track_caller]
fn shown(answer: &TestResponse) -> Value {
    assert_eq!(answer.status, StatusCode::OK, "{}", answer.body);
    answer.json()
}

#[track_caller]
fn assert_refused(answer: &TestResponse, status: StatusCode, code: &str) {
    assert_eq!(answer.status, status, "{}", answer.body);
    assert_eq!(answer.json()["code"], code, "{}", answer.body);
}

fn text<'a>(answer: &'a Value, name: &str) -> &'a str {
    answer[name].as_str().unwrap()
}

/// The value of the one line `name` of a statement or a text.
#[track_caller]
fn line<'a>(message: &'a str, name: &str) -> &'a str {
    let start = format!("{name}: ");
    let values: Vec<&str> = message
        .lines()
        .filter_map(|line| line.strip_prefix(&start))
        .collect();
    let [value] = values[..] else {
        panic!("not one line {name}: {message}")
    };
    value
}

/// Whether the receipt key that a new approver device would learn signed the statement.
async fn is_signed(broker: &TestBroker, app: &TrustedAppKey, answer: &Value) -> bool {
    let started = SoftDevice::new().start(broker, app).await.json();
    let receipt = VerifyingKey::from_bytes(&bytes_in(&started["receipt_key"])).unwrap();
    let signature = STANDARD.decode(text(answer, "signature")).unwrap();
    let signature = Signature::from_slice(&signature).unwrap();
    let statement = text(answer, "statement").as_bytes();
    receipt.verify_strict(statement, &signature).is_ok()
}

#[tokio::test]
async fn the_display_is_signed_and_does_not_change_until_the_request_does() {
    let (broker, app) = with_screen().await;
    let (id, expires_at) = waiting(&broker, Window::H1).await;
    let first = shown(&show(&broker, &app, &id).await);
    broker.clock.advance(300);
    let again = shown(&show(&broker, &app, &id).await);
    assert_eq!(first, again);

    assert!(is_signed(&broker, &app, &first).await, "{first}");
    let (display, statement) = (text(&first, "display"), text(&first, "statement"));
    assert!(statement.starts_with("warden-device-display-v1\n"));
    let digest = hex::encode(Sha256::digest(display));
    assert_eq!(line(statement, "display"), digest);
    assert_eq!(line(statement, "request"), id.as_str());
    let audience = broker.state().audience.to_string();
    assert_eq!(line(statement, "audience"), audience);
    assert_eq!(line(statement, "windows"), "15m,1h");
    assert_eq!(line(statement, "scopes"), "once");
    assert_eq!(line(statement, "expires-at"), expires_at.to_string());
    assert!(display.starts_with("warden-display-v1\n"), "{display}");
    let access = "ssh alice@pi (192.0.2.10:22)";
    assert_eq!(line(display, "access"), access, "{display}");
    let fingerprint = line(statement, "fingerprint");
    let ends = format!(" ({fingerprint})");
    assert!(line(display, "fingerprint").ends_with(&ends), "{display}");

    // A new link for the owner is not another request.
    let requests = &broker.state().requests;
    requests.replace_link(&id).await.unwrap();
    assert_eq!(shown(&show(&broker, &app, &id).await), first);

    let mut target = broker.backend.target("pi");
    target.port = 2222;
    broker.backend.set_target(target);
    let changed = shown(&show(&broker, &app, &id).await);
    let now = text(&changed, "statement");
    assert_ne!(line(now, "destination"), line(statement, "destination"));
    assert_ne!(line(now, "display"), line(statement, "display"));
    let access = "ssh alice@pi (192.0.2.10:2222)";
    assert_eq!(line(text(&changed, "display"), "access"), access);
}

#[tokio::test]
async fn agent_text_cannot_forge_a_line() {
    let calls = Box::pin(Calls::new(SCOPES)).await;
    let app = screen(&calls.broker, "launcher").await;
    let path = "/api/v2/tailnet/-/other%0Aaccess:%20x?q=%0Aaccess:%20x";
    let forged = "a\naccess: x\r\u{202e}\u{200b}\u{2028}access: x";
    calls.propose(&request("POST", path, forged)).await;
    let pool = &calls.broker.state().pool;
    // An earlier version took these characters in a goal and in a session.
    let id: String = sqlx::query_scalar(
        "UPDATE requests SET body = (body::jsonb || jsonb_build_object(
             'goal', 'why' || chr(8232) || 'access: x', 'session', 'me' || chr(12644) || 'access: x'
         ))::text WHERE status = 'pending' RETURNING id",
    )
    .fetch_one(pool)
    .await
    .unwrap();
    let answer = show(&calls.broker, &app, &id.parse().unwrap()).await;
    let answer = shown(&answer);
    let display = text(&answer, "display");
    let access = line(display, "access");
    assert!(
        access.starts_with("Tailscale call on tailnet-01"),
        "{display}"
    );
    let quoted = |name: &str| line(display, &format!("{name} (from the agent)"));
    assert_eq!(quoted("reason"), r"why\u{2028}access: x");
    assert_eq!(quoted("session"), r"me\u{3164}access: x");
    assert_eq!(quoted("call"), format!("POST {path}"));
    let body = r"Body: a\naccess: x\r\xe2\x80\xae\xe2\x80\x8b\xe2\x80\xa8access: x";
    let sent = format!("sends (from the agent): {body}");
    assert!(display.lines().any(|line| line == sent), "{display}");
    let hidden = |c: char| c != '\n' && warden_broker_proto::is_hidden_char(c);
    assert!(!display.contains(hidden), "{display}");
}

/// A request for GitHub tokens with `extra`, which the App has and the owner allows.
async fn github_answer(extra: &str) -> TestResponse {
    let (broker, _key, upstream) = configured_on_fake().await;
    let legacy = "contents:write,issues:write,metadata:read,pull_requests:write";
    let set = |permissions: &str| PermissionSet::parse(permissions).unwrap();
    broker
        .backend
        .set_github_permissions(Some(GithubPermissionPolicy {
            default: set(legacy),
            allowed_extras: Some(set(extra)),
        }));
    let app = screen(&broker, "bot").await;
    let held = set(legacy).union(&set(extra));
    let held: Vec<(String, &str)> = held
        .iter()
        .map(|held| (held.name().to_owned(), held.level().as_str()))
        .collect();
    let held: Vec<(&str, &str)> = held.iter().map(|(name, level)| (&**name, *level)).collect();
    upstream.answer_github_installation(Some(installation(&held)));
    let repository = "example-owner/example-repo";
    let request = TestBroker::github_token_request_with_extras(
        "push the fix",
        Window::M30,
        &[repository],
        extra,
    );
    let (created, _) = broker.create_request("bot", request).await;
    upstream.script_github_token(resolved(&broker, &[(1001, repository)]));
    show(&broker, &app, &created.id).await
}

#[tokio::test]
async fn what_keeps_the_passkey_is_refused_before_a_challenge() {
    let needs_passkey = |answer: &TestResponse| {
        assert_refused(answer, StatusCode::CONFLICT, "needs_passkey");
    };
    let (broker, app) = with_screen().await;
    let other = TrustedAppKey::new(&broker, "other-app");
    let asked = other.ask(AppRole::ApprovalScreen, Window::D30);
    let (created, _) = broker.create_request(AGENT, asked).await;
    needs_passkey(&show(&broker, &app, &created.id).await);

    let (broker, _key, _upstream) = release::ready().await;
    let app = screen(&broker, AGENT).await;
    let (created, _) = broker
        .create_request(AGENT, release::asked("Release"))
        .await;
    needs_passkey(&show(&broker, &app, &created.id).await);

    for extra in ["administration:write", "secrets:read", "issues:admin"] {
        needs_passkey(&github_answer(extra).await);
    }
    let ordinary = shown(&github_answer("checks:read").await);
    let access = line(text(&ordinary, "display"), "access");
    assert_eq!(access, "GitHub tokens for example-owner/example-repo");

    let calls = Box::pin(Calls::new(SCOPES)).await;
    let app = screen(&calls.broker, "launcher").await;
    // Each byte of the body takes four in the text.
    let long = "\u{1}".repeat(4 * 1024);
    let path = "/api/v2/tailnet/-/other";
    calls.propose(&request("POST", path, &long)).await;
    let pool = &calls.broker.state().pool;
    let id: String = sqlx::query_scalar("SELECT id FROM requests WHERE status = 'pending'")
        .fetch_one(pool)
        .await
        .unwrap();
    needs_passkey(&show(&calls.broker, &app, &id.parse().unwrap()).await);
}

#[tokio::test]
async fn what_the_page_would_not_approve_has_no_display() {
    let (broker, app) = with_screen().await;
    let (id, _) = waiting(&broker, Window::H1).await;
    let mut target = FakeBackend::pi_target();
    target.users.retain(|user| user.as_str() != "alice");
    broker.backend.set_target(target);
    let refused = show(&broker, &app, &id).await;
    assert_refused(&refused, StatusCode::CONFLICT, "not_approvable");
    broker.backend.set_target_outage(Some("vault down"));
    let failed = show(&broker, &app, &id).await;
    assert_eq!(failed.status, StatusCode::SERVICE_UNAVAILABLE);
    assert!(!failed.body.contains("vault down"), "{}", failed.body);
}

#[tokio::test]
async fn a_display_ends_with_its_request() {
    let (broker, app) = with_screen().await;
    let (denied, _) = waiting(&broker, Window::H1).await;
    broker.state().requests.deny_pending(&denied).await.unwrap();
    let (id, expires_at) = waiting(&broker, Window::H4).await;
    for id in [&denied, &Id::random()] {
        let refused = show(&broker, &app, id).await;
        assert_refused(&refused, StatusCode::NOT_FOUND, "not_found");
    }
    let malformed = app.call(&broker, "GET", "/v1/approver/requests/x/display", None);
    assert_refused(&malformed.await, StatusCode::NOT_FOUND, "not_found");
    let left = expires_at - broker.clock.now();
    broker.clock.advance(left - 1);
    shown(&show(&broker, &app, &id).await);
    broker.clock.advance(1);
    let refused = show(&broker, &app, &id).await;
    assert_refused(&refused, StatusCode::NOT_FOUND, "not_found");
}

#[tokio::test]
async fn only_an_approval_screen_gets_a_display() {
    let (broker, _) = with_screen().await;
    let (id, _) = waiting(&broker, Window::H1).await;
    let path = format!("/v1/approver/requests/{id}/display");
    let key = broker.add_agent("bot").await;
    let agent = broker.api_get(&key, &path).await;
    assert_eq!(agent.status, StatusCode::UNAUTHORIZED, "{}", agent.body);
    let launcher = TrustedAppKey::new(&broker, "launch-app");
    let asked = launcher.ask(AppRole::Launcher, Window::D30);
    let (_, token) = broker.create_request(AGENT, asked).await;
    let approved = broker.approve(&token, Window::D30).await;
    assert_eq!(approved.status, StatusCode::OK, "{}", approved.body);
    let refused = show(&broker, &launcher, &id).await;
    assert_eq!(refused.status, StatusCode::FORBIDDEN, "{}", refused.body);

    let broker = TestBroker::without_approver_devices().await;
    broker.add_agent(AGENT).await;
    let app = screen(&broker, AGENT).await;
    let (id, _) = waiting(&broker, Window::H1).await;
    let off = show(&broker, &app, &id).await;
    assert_refused(&off, StatusCode::SERVICE_UNAVAILABLE, "unavailable");
}
