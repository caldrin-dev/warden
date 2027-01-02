//! What the broker tells an approver device of a waiting request, signed, through an approval
//! screen.

use crate::common::quiet;
use axum::http::StatusCode;
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use ed25519_dalek::{Signature, VerifyingKey};
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};
use warden_broker::policy::GithubPermissionPolicy;
use warden_broker::requests::Clock as _;
use warden_broker::testkit::upstream::Scripted;
use warden_broker::testkit::{
    FakeBackend, HttpsUpstream, SoftDevice, TestBroker, TestResponse, TrustedAppKey, bytes_in,
};
use warden_broker_proto::github_permissions::PermissionSet;
use warden_broker_proto::{AppRole, Id, Window};

use crate::github_token::{configured_on_fake, installation, resolved};
use crate::tailscale::calls::{Calls, SCOPES, request};
use crate::{github_token, release};

const AGENT: &str = "build-agent";
const CHALLENGES: &str = "/v1/approver/challenges";

/// The app `desk-app`, which the owner of `broker` trusts as an approval screen because `agent`
/// asked.
pub(crate) async fn screen(broker: &TestBroker, agent: &str) -> TrustedAppKey {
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

pub(crate) async fn show(broker: &TestBroker, app: &TrustedAppKey, id: &Id) -> TestResponse {
    let path = format!("/v1/approver/requests/{id}/display");
    app.call(broker, "GET", &path, None).await
}

pub(crate) async fn challenge(
    broker: &TestBroker,
    app: &TrustedAppKey,
    asked: &Value,
) -> TestResponse {
    app.call(broker, "POST", CHALLENGES, Some(asked)).await
}

/// The hash of a text that no request has.
fn some_hash() -> String {
    hex::encode(SoftDevice::new().nonce)
}

/// The answer to a new device that asks for a challenge on `id`, without having seen its display.
pub(crate) async fn challenge_after(
    broker: &TestBroker,
    app: &TrustedAppKey,
    id: &Id,
) -> TestResponse {
    let (_, device) = SoftDevice::enrol(broker, app).await;
    challenge_unseen(broker, app, &device, id).await
}

/// The answer to `device` that asks for a challenge on `id`, without having seen its display.
async fn challenge_unseen(
    broker: &TestBroker,
    app: &TrustedAppKey,
    device: &Id,
    id: &Id,
) -> TestResponse {
    let asked = json!({
        "device": device, "request": id, "window": "1h", "scope": "once", "display": some_hash(),
    });
    challenge(broker, app, &asked).await
}

#[track_caller]
pub(crate) fn begun(answer: &TestResponse) -> Value {
    assert_eq!(answer.status, StatusCode::CREATED, "{}", answer.body);
    answer.json()
}

/// The hash that the statement in `answer` gives of its text.
pub(crate) fn display_line(answer: &Value) -> String {
    line(text(answer, "statement"), "display").to_owned()
}

#[track_caller]
pub(crate) fn shown(answer: &TestResponse) -> Value {
    assert_eq!(answer.status, StatusCode::OK, "{}", answer.body);
    answer.json()
}

#[track_caller]
pub(crate) fn assert_refused(answer: &TestResponse, status: StatusCode, code: &str) {
    assert_eq!(answer.status, status, "{}", answer.body);
    assert_eq!(answer.json()["code"], code, "{}", answer.body);
}

pub(crate) fn text<'a>(answer: &'a Value, name: &str) -> &'a str {
    answer[name].as_str().unwrap()
}

/// The value of the one line `name` of a statement or a text.
#[track_caller]
pub(crate) fn line<'a>(message: &'a str, name: &str) -> &'a str {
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
pub(crate) async fn is_signed(broker: &TestBroker, app: &TrustedAppKey, answer: &Value) -> bool {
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

    // A path takes no such character as it is, only its escape.
    for hidden in ["\n", "\u{7f}", "\u{202e}", " ", "\u{a0}"] {
        for path in [
            format!("/api/v2/tailnet/-/a{hidden}"),
            format!("/api/v2/tailnet/-/a?q={hidden}"),
        ] {
            let raw = request("POST", &path, "");
            let answer = calls.create(&raw).await;
            assert_eq!(answer.status, StatusCode::FORBIDDEN, "{path:?}");
        }
    }
}

/// A gap that fills the rest of a line on a screen would put what follows where a line begins.
#[tokio::test]
async fn agent_text_cannot_lay_out_a_line_with_spaces() {
    let calls = Box::pin(Calls::new(SCOPES)).await;
    let app = screen(&calls.broker, "launcher").await;
    let forged = format!("Fix disks{}can: Read-only", " ".repeat(200));
    let written = format!("Fix disks {}can: Read-only", r"\u{20}".repeat(199));

    let path = "/api/v2/tailnet/-/other";
    calls.propose(&request("POST", path, &forged)).await;
    let pool = &calls.broker.state().pool;
    let id: String = sqlx::query_scalar("SELECT id FROM requests WHERE status = 'pending'")
        .fetch_one(pool)
        .await
        .unwrap();
    let answer = shown(&show(&calls.broker, &app, &id.parse().unwrap()).await);
    let display = text(&answer, "display");
    let sent = format!("sends (from the agent): Body: {written}");
    assert!(display.lines().any(|line| line == sent), "{display}");
    assert!(!display.contains("  "), "{display}");

    let asked = TestBroker::pi_request(&forged, Window::H1);
    let (created, _) = calls.broker.create_request("launcher", asked).await;
    let answer = shown(&show(&calls.broker, &app, &created.id).await);
    let display = text(&answer, "display");
    assert_eq!(line(display, "reason (from the agent)"), written);
    assert!(!display.contains("  "), "{display}");
}

/// A waiting request of `bot` for GitHub tokens with `extra`, which the App has and the owner
/// allows. GitHub answers one look at it after each call of [`resolve_github`].
pub(crate) async fn github_waiting(extra: &str) -> (TestBroker, TrustedAppKey, HttpsUpstream, Id) {
    let (broker, _key, upstream) = configured_on_fake().await;
    let app = screen(&broker, "bot").await;
    let (id, _) = ask_github(&broker, &upstream, "bot", extra).await;
    (broker, app, upstream, id)
}

/// Let `agent` ask for GitHub tokens with `extra`, which the App has and the owner allows from now
/// on. Returns the id of the request and the token of its link.
pub(crate) async fn ask_github(
    broker: &TestBroker,
    upstream: &HttpsUpstream,
    agent: &str,
    extra: &str,
) -> (Id, String) {
    let legacy = "contents:write,issues:write,metadata:read,pull_requests:write";
    let set = |permissions: &str| PermissionSet::parse(permissions).unwrap();
    broker
        .backend
        .set_github_permissions(Some(GithubPermissionPolicy {
            default: set(legacy),
            allowed_extras: Some(set(extra)),
        }));
    let held = set(legacy).union(&set(extra));
    let held: Vec<(String, &str)> = held
        .iter()
        .map(|held| (held.name().to_owned(), held.level().as_str()))
        .collect();
    let held: Vec<(&str, &str)> = held.iter().map(|(name, level)| (&**name, *level)).collect();
    upstream.answer_github_installation(Some(installation(&held)));
    let request = TestBroker::github_token_request_with_extras(
        "push the fix",
        Window::M30,
        &[GITHUB_REPOSITORY],
        extra,
    );
    let (created, token) = broker.create_request(agent, request).await;
    (created.id, token)
}

const GITHUB_REPOSITORY: &str = "example-owner/example-repo";

/// Have GitHub say once what [`GITHUB_REPOSITORY`] is.
pub(crate) fn resolve_github(broker: &TestBroker, upstream: &HttpsUpstream) {
    upstream.script_github_token(resolved(broker, &[(1001, GITHUB_REPOSITORY)]));
}

#[tokio::test]
async fn what_keeps_the_passkey_is_refused_before_a_challenge() {
    let needs_passkey = |answer: &TestResponse| {
        assert_refused(answer, StatusCode::CONFLICT, "needs_passkey");
    };
    let (broker, _key, upstream) = quiet(release::ready()).await;
    let upstream = upstream.unwrap();
    github_token::also_on(&broker, &upstream);
    let app = screen(&broker, AGENT).await;
    let (_, device) = SoftDevice::enrol(&broker, &app).await;
    let other = TrustedAppKey::new(&broker, "other-app");
    let asked = other.ask(AppRole::ApprovalScreen, Window::D30);
    for asked in [asked, release::asked("Release")] {
        let (created, _) = broker.create_request(AGENT, asked).await;
        needs_passkey(&show(&broker, &app, &created.id).await);
        needs_passkey(&challenge_unseen(&broker, &app, &device, &created.id).await);
    }

    let github_answers = async |extra: &str| {
        let (id, token) = ask_github(&broker, &upstream, AGENT, extra).await;
        resolve_github(&broker, &upstream);
        let display = show(&broker, &app, &id).await;
        resolve_github(&broker, &upstream);
        let challenge = challenge_unseen(&broker, &app, &device, &id).await;
        // An agent can only have a few requests that wait.
        assert_eq!(broker.deny(&token).await.status, StatusCode::OK);
        (display, challenge)
    };
    for extra in ["administration:write", "secrets:read", "issues:admin"] {
        let (display, challenge) = github_answers(extra).await;
        needs_passkey(&display);
        needs_passkey(&challenge);
    }
    let (display, challenge) = github_answers("checks:read").await;
    let ordinary = shown(&display);
    let access = line(text(&ordinary, "display"), "access");
    assert_eq!(access, "GitHub tokens for example-owner/example-repo");
    // It is described, so what is refused is only the display that nobody was shown.
    assert_refused(&challenge, StatusCode::CONFLICT, "display_changed");

    let calls = Box::pin(Calls::unread_on(broker, SCOPES)).await;
    calls.read_ceiling().await;
    // Each byte of the body takes four in the text.
    let long = "\u{1}".repeat(4 * 1024);
    let path = "/api/v2/tailnet/-/other";
    calls.propose(&request("POST", path, &long)).await;
    let pool = &calls.broker.state().pool;
    let waiting = "SELECT id FROM requests WHERE status = 'pending' AND agent = 'launcher'";
    let id: String = sqlx::query_scalar(waiting).fetch_one(pool).await.unwrap();
    let id = id.parse().unwrap();
    needs_passkey(&show(&calls.broker, &app, &id).await);
    needs_passkey(&challenge_unseen(&calls.broker, &app, &device, &id).await);
}

#[tokio::test]
async fn a_challenge_needs_the_display_as_it_is_now() {
    let (broker, app) = with_screen().await;
    let (_, device) = SoftDevice::enrol(&broker, &app).await;
    let (id, _) = waiting(&broker, Window::H1).await;
    let display = display_line(&shown(&show(&broker, &app, &id).await));
    let good = json!({
        "device": device, "request": id, "window": "15m", "scope": "once", "display": display,
    });
    let with = |field: &str, value: &Value| {
        let mut asked = good.clone();
        asked[field] = value.clone();
        asked
    };
    for (field, value, status, code) in [
        ("display", json!(some_hash()), 409, "display_changed"),
        ("scope", json!("project"), 400, "unsupported_scope"),
        ("device", json!(Id::random()), 403, "unknown_device"),
        ("device", json!("x"), 403, "unknown_device"),
        ("request", json!(Id::random()), 404, "not_found"),
        ("request", json!("x"), 404, "not_found"),
    ] {
        let refused = challenge(&broker, &app, &with(field, &value)).await;
        assert_refused(&refused, StatusCode::from_u16(status).unwrap(), code);
    }
    let upper = display.to_ascii_uppercase();
    for (field, value) in [
        ("window", "4h"),
        ("window", "none"),
        ("window", "60m"),
        ("window", ""),
        ("display", upper.as_str()),
        ("display", "ab"),
    ] {
        let refused = challenge(&broker, &app, &with(field, &json!(value))).await;
        assert_eq!(refused.status, StatusCode::BAD_REQUEST, "{}", refused.body);
    }

    let begun = begun(&challenge(&broker, &app, &good).await);
    assert_eq!(begun["expires_at"], broker.clock.now() + 120);
    let value = text(&begun, "challenge");
    assert!(value.len() == 64 && value == value.to_ascii_lowercase());
    assert!(hex::decode(value).is_ok(), "{value}");
    text(&begun, "id").parse::<Id>().unwrap();
    let again = challenge(&broker, &app, &with("window", &json!("1h"))).await;
    let again = self::begun(&again);
    assert_ne!(again["id"], begun["id"]);
    assert_ne!(again["challenge"], begun["challenge"]);

    let mut target = broker.backend.target("pi");
    target.port = 2222;
    broker.backend.set_target(target);
    let stale = challenge(&broker, &app, &good).await;
    assert_refused(&stale, StatusCode::CONFLICT, "display_changed");
    let now = display_line(&shown(&show(&broker, &app, &id).await));
    let good = with("display", &json!(now));
    self::begun(&challenge(&broker, &app, &good).await);

    let path = format!("/v1/approver/devices/{device}/remove");
    let removed = app.call(&broker, "POST", &path, Some(&json!({}))).await;
    assert_eq!(removed.status, StatusCode::OK, "{}", removed.body);
    let refused = challenge(&broker, &app, &good).await;
    assert_refused(&refused, StatusCode::FORBIDDEN, "unknown_device");
}

#[tokio::test]
async fn a_challenge_for_a_call_has_no_window() {
    let calls = Box::pin(Calls::new(SCOPES)).await;
    let broker = &calls.broker;
    let app = screen(broker, "launcher").await;
    let (_, device) = SoftDevice::enrol(broker, &app).await;
    let path = "/api/v2/tailnet/-/other";
    calls.propose(&request("POST", path, "x")).await;
    let pool = &broker.state().pool;
    let id: String = sqlx::query_scalar("SELECT id FROM requests WHERE status = 'pending'")
        .fetch_one(pool)
        .await
        .unwrap();
    let id = id.parse().unwrap();
    let display = display_line(&shown(&show(broker, &app, &id).await));
    let mut asked = json!({
        "device": device, "request": id, "window": "15m", "scope": "once", "display": display,
    });
    let refused = challenge(broker, &app, &asked).await;
    assert_eq!(refused.status, StatusCode::BAD_REQUEST, "{}", refused.body);
    asked["window"] = json!("none");
    begun(&challenge(broker, &app, &asked).await);
}

/// Which of a device's challenges is dropped is in the unit tests of `approver::challenge`, as no
/// answer says it.
#[tokio::test]
async fn a_device_keeps_its_four_newest_challenges() {
    let (broker, app) = quiet(with_screen()).await;
    let mut devices = Vec::new();
    for _ in 0..17 {
        devices.push(SoftDevice::enrol(&broker, &app).await.1);
    }
    let (id, _) = waiting(&broker, Window::H1).await;
    let display = display_line(&shown(&show(&broker, &app, &id).await));
    let ask = async |device: &Id| {
        let asked = json!({
            "device": device, "request": id, "window": "1h", "scope": "once", "display": display,
        });
        challenge(&broker, &app, &asked).await
    };
    let last = devices.pop().unwrap();
    for device in &devices {
        for _ in 0..4 {
            begun(&ask(device).await);
        }
    }
    // All 64 places are taken. A device's fifth takes the place of one of its own.
    assert_refused(&ask(&last).await, StatusCode::TOO_MANY_REQUESTS, "busy");
    begun(&ask(&devices[0]).await);
    broker.clock.advance(119);
    assert_refused(&ask(&last).await, StatusCode::TOO_MANY_REQUESTS, "busy");
    broker.clock.advance(1);
    begun(&ask(&last).await);
}

#[tokio::test]
async fn a_challenge_is_only_for_the_screen_that_enrolled_the_device() {
    let (broker, app) = quiet(with_screen()).await;
    let other = TrustedAppKey::new(&broker, "other-app");
    let other = other.into_screen(&broker, AGENT, Window::D30).await;
    let launcher = TrustedAppKey::new(&broker, "launch-app");
    let role = launcher.ask(AppRole::Launcher, Window::D30);
    let (_, token) = broker.create_request(AGENT, role).await;
    let approved = broker.approve(&token, Window::D30).await;
    assert_eq!(approved.status, StatusCode::OK, "{}", approved.body);

    let (_, device) = SoftDevice::enrol(&broker, &app).await;
    let (id, _) = waiting(&broker, Window::H1).await;
    let display = display_line(&shown(&show(&broker, &app, &id).await));
    let asked = json!({
        "device": device, "request": id, "window": "1h", "scope": "once", "display": display,
    });
    let refused = challenge(&broker, &other, &asked).await;
    assert_refused(&refused, StatusCode::FORBIDDEN, "unknown_device");
    let key = broker.add_agent("bot").await;
    let agent = broker.api_post_json(&key, CHALLENGES, &asked).await;
    assert_eq!(agent.status, StatusCode::UNAUTHORIZED, "{}", agent.body);
    let refused = challenge(&broker, &launcher, &asked).await;
    assert_eq!(refused.status, StatusCode::FORBIDDEN, "{}", refused.body);

    let broker = TestBroker::without_approver_devices().await;
    broker.add_agent(AGENT).await;
    let app = screen(&broker, AGENT).await;
    let off = challenge(&broker, &app, &asked).await;
    assert_refused(&off, StatusCode::SERVICE_UNAVAILABLE, "unavailable");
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

/// The page refuses such a request too, so its passkey would not help.
#[tokio::test]
async fn a_repository_that_github_did_not_confirm_is_not_approvable() {
    let (broker, _key, upstream) = configured_on_fake().await;
    let app = screen(&broker, "bot").await;
    let repository = "example-owner/example-repo";
    let request = TestBroker::github_token_request("push the fix", Window::M30, &[repository]);
    let (created, _) = broker.create_request("bot", request).await;
    let unconfirmed = || upstream.script_github_token(Scripted::with_body(422, "{}"));
    unconfirmed();
    let refused = show(&broker, &app, &created.id).await;
    assert_refused(&refused, StatusCode::CONFLICT, "not_approvable");
    unconfirmed();
    let refused = challenge_after(&broker, &app, &created.id).await;
    assert_refused(&refused, StatusCode::CONFLICT, "not_approvable");
}

#[tokio::test]
async fn a_call_whose_launch_ran_out_is_not_approvable() {
    let calls = Box::pin(Calls::new(SCOPES)).await;
    let broker = &calls.broker;
    let app = screen(broker, "launcher").await;
    calls
        .propose(&request("POST", "/api/v2/tailnet/-/other", "x"))
        .await;
    let pool = &broker.state().pool;
    let id: String = sqlx::query_scalar("SELECT id FROM requests WHERE status = 'pending'")
        .fetch_one(pool)
        .await
        .unwrap();
    let id = id.parse().unwrap();
    shown(&show(broker, &app, &id).await);
    broker.clock.advance(15 * 60);
    let refused = show(broker, &app, &id).await;
    assert_refused(&refused, StatusCode::CONFLICT, "not_approvable");
    let refused = challenge_after(broker, &app, &id).await;
    assert_refused(&refused, StatusCode::CONFLICT, "not_approvable");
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
    let (broker, _) = quiet(with_screen()).await;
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
    let malformed = app.call(&broker, "GET", "/v1/approver/requests/x/display", None);
    assert_refused(
        &malformed.await,
        StatusCode::SERVICE_UNAVAILABLE,
        "unavailable",
    );
}
