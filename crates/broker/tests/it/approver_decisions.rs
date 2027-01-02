//! What an approver device decides, signed with its own key and carried by an approval screen,
//! which can never approve by itself.

use std::fmt::Write as _;

use axum::http::StatusCode;
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use ed25519_dalek::VerifyingKey;
use serde_json::{Value, json};
use warden_broker::requests::Clock;
use warden_broker::testkit::{SoftDevice, TestBroker, TestResponse, TrustedAppKey, bytes_in};
use warden_broker_proto::{Id, RequestStatus, Window};

use crate::approver_display::{
    assert_refused, begun, challenge, display_line, line, screen, show, shown, text,
};

mod approves;
mod denies;
mod refuses;
mod spent;

pub(crate) use self::refuses::{forced_for, forced_with, refused_by_device};

/// Who asks for the app and the approver device.
const SETUP: &str = "build-agent";
/// Who asks for access.
const AGENT: &str = "bot";
pub(crate) const DECISIONS: &str = "/v1/approver/decisions";

/// An approver device that the owner enrolled, and what it knows of the broker.
pub(crate) struct Phone {
    pub(crate) key: SoftDevice,
    pub(crate) id: Id,
    receipt: VerifyingKey,
}

impl Phone {
    /// A new one, enrolled through `app`. The notification about it is taken.
    pub(crate) async fn enrol(broker: &TestBroker, app: &TrustedAppKey) -> Self {
        let key = SoftDevice::new();
        let started = key.wait_for_owner(broker, app).await;
        let confirmed = broker.confirm_device(&key.code(&started)).await;
        assert_eq!(confirmed.status, StatusCode::OK, "{}", confirmed.body);
        let rung = broker.capture.next().await;
        assert_eq!(rung.title, "warden: a new approver device");
        Self {
            id: text(&started, "id").parse().unwrap(),
            receipt: VerifyingKey::from_bytes(&bytes_in(&started["receipt_key"])).unwrap(),
            key,
        }
    }
}

/// A broker with an approval screen and an approver device.
async fn ready() -> (TestBroker, TrustedAppKey, Phone) {
    let broker = TestBroker::new().await;
    broker.add_agent(SETUP).await;
    broker.add_agent(AGENT).await;
    let app = screen(&broker, SETUP).await;
    let phone = Phone::enrol(&broker, &app).await;
    (broker, app, phone)
}

/// A request of [`AGENT`] for `window` on `pi` that waits, and the token of its link.
async fn waiting(broker: &TestBroker, goal: &str, window: Window) -> (Id, String) {
    let request = TestBroker::pi_request(goal, window);
    let (created, token) = broker.create_request(AGENT, request).await;
    (created.id, token)
}

/// A challenge that the broker gave, and the lines that the approver device signs under it, but
/// for the time.
#[derive(Clone)]
pub(crate) struct Begun {
    pub(crate) id: String,
    lines: Vec<(&'static str, String)>,
}

impl Begun {
    /// The same with `value` in the line `name`.
    pub(crate) fn with(&self, name: &str, value: &str) -> Self {
        let mut changed = self.clone();
        let found = changed.lines.iter_mut().find(|(line, _)| *line == name);
        let (_, old) = found.unwrap();
        assert_ne!(old, value, "{name}");
        value.clone_into(old);
        changed
    }

    pub(crate) fn value(&self, name: &str) -> &str {
        let found = self.lines.iter().find(|(line, _)| *line == name);
        &found.unwrap().1
    }

    /// The message that an approver device signs at `signed_at`.
    pub(crate) fn message(&self, signed_at: i64) -> String {
        let mut message = "warden-device-decision-v1\n".to_owned();
        for (name, value) in &self.lines {
            writeln!(message, "{name}: {value}").unwrap();
        }
        writeln!(message, "signed-at: {signed_at}").unwrap();
        message
    }
}

/// What `phone` signs to approve `request` for `window`, once it showed the request.
pub(crate) async fn begin(
    broker: &TestBroker,
    app: &TrustedAppKey,
    phone: &Phone,
    (request, window): (&Id, &str),
) -> Begun {
    begin_for(broker, app, phone, (request, window, "once")).await
}

/// As [`begin`], for `scope`.
pub(crate) async fn begin_for(
    broker: &TestBroker,
    app: &TrustedAppKey,
    phone: &Phone,
    (request, window, scope): (&Id, &str, &str),
) -> Begun {
    let answer = shown(&show(broker, app, request).await);
    begin_shown(broker, app, phone, &answer, (request, window, scope)).await
}

/// As [`begin_for`], for a request that `phone` has shown from `answer`.
pub(crate) async fn begin_shown(
    broker: &TestBroker,
    app: &TrustedAppKey,
    phone: &Phone,
    answer: &Value,
    (request, window, scope): (&Id, &str, &str),
) -> Begun {
    let display = display_line(answer);
    let asked = json!({
        "device": phone.id, "request": request, "window": window, "scope": scope,
        "display": display,
    });
    let given = begun(&challenge(broker, app, &asked).await);
    let of_statement = |name| line(text(answer, "statement"), name).to_owned();
    Begun {
        id: text(&given, "id").to_owned(),
        lines: vec![
            ("audience", of_statement("audience")),
            ("device", phone.id.to_string()),
            ("decision", "approve".to_owned()),
            ("request", of_statement("request")),
            ("fingerprint", of_statement("fingerprint")),
            ("destination", of_statement("destination")),
            ("window", window.to_owned()),
            ("scope", scope.to_owned()),
            ("display", display),
            ("challenge", text(&given, "challenge").to_owned()),
        ],
    }
}

/// Send the signature of `message`, by `signer`, under the challenge `begun`, signed at
/// `signed_at` by its own word.
pub(crate) async fn send(
    broker: &TestBroker,
    app: &TrustedAppKey,
    begun: &Begun,
    signed_at: i64,
    (signer, message): (&Phone, &str),
) -> TestResponse {
    let body = json!({
        "challenge": begun.id, "signed_at": signed_at, "signature": signer.key.sign(message),
    });
    app.call(broker, "POST", DECISIONS, Some(&body)).await
}

/// Approve what `begun` is about, now.
pub(crate) async fn decide(
    broker: &TestBroker,
    app: &TrustedAppKey,
    phone: &Phone,
    begun: &Begun,
) -> TestResponse {
    let now = broker.clock.now();
    send(broker, app, begun, now, (phone, &begun.message(now))).await
}

/// The receipt in `answer`, which has to be the broker's about the decision `begun` of `phone`,
/// and what the owner is told.
#[track_caller]
pub(crate) fn receipt(phone: &Phone, begun: &Begun, answer: &TestResponse) -> (String, String) {
    let answer = shown(answer);
    let receipt = text(&answer, "receipt").to_owned();
    let signature = STANDARD.decode(text(&answer, "signature")).unwrap();
    let signature = ed25519_dalek::Signature::from_slice(&signature).unwrap();
    let is_signed = phone.receipt.verify_strict(receipt.as_bytes(), &signature);
    assert!(is_signed.is_ok(), "{receipt}");
    let names: Vec<&str> = receipt
        .lines()
        .map(|line| line.split_once(": ").map_or(line, |(name, _)| name))
        .collect();
    let expected = "warden-device-outcome-v1 audience device request challenge outcome scope rule \
                    until at";
    assert_eq!(names.join(" "), expected);
    for name in ["audience", "device", "request", "challenge", "scope"] {
        assert_eq!(line(&receipt, name), begun.value(name), "{receipt}");
    }
    (receipt, text(&answer, "message").to_owned())
}

/// `answer` says, signed, that the decision approved nothing, and why.
#[track_caller]
pub(crate) fn assert_refused_with(phone: &Phone, begun: &Begun, answer: &TestResponse, why: &str) {
    let (receipt, told) = receipt(phone, begun, answer);
    for (name, value) in [("outcome", "refused"), ("rule", "none"), ("until", "none")] {
        assert_eq!(line(&receipt, name), value, "{receipt}");
    }
    assert!(told.contains(why), "{told}");
}

async fn status(broker: &TestBroker, id: &Id) -> RequestStatus {
    let (requests, agent) = (&broker.state().requests, AGENT.parse().unwrap());
    let status = requests.status(&agent, id, std::time::Duration::ZERO);
    status.await.unwrap()
}

/// How many grants, rules and roles of apps there are.
async fn given(broker: &TestBroker) -> i64 {
    sqlx::query_scalar(
        "SELECT (SELECT count(*) FROM grants) + (SELECT count(*) FROM automatic_rules)
              + (SELECT count(*) FROM trusted_app_roles)",
    )
    .fetch_one(&broker.state().pool)
    .await
    .unwrap()
}

/// The types of the audit entries, but for those about notifications, which come when they do.
async fn entries(broker: &TestBroker) -> Vec<String> {
    let mut types = broker.audit_types().await;
    types.retain(|kind| kind != "notified");
    types
}

/// The ID of the app `name`.
async fn app_id(broker: &TestBroker, name: &str) -> Id {
    let id: String = sqlx::query_scalar("SELECT id FROM trusted_apps WHERE name = $1")
        .bind(name)
        .fetch_one(&broker.state().pool)
        .await
        .unwrap();
    id.parse().unwrap()
}

/// `n` bytes of an ID, a digest or a challenge that nobody has, in hex.
pub(crate) fn some_hex(n: usize) -> String {
    hex::encode(&SoftDevice::new().nonce[..n])
}

/// An event of the audit log without the fields that `keep` does not name.
fn fields(event: &Value, keep: &[&str]) -> Value {
    let mut event = event.clone();
    event
        .as_object_mut()
        .unwrap()
        .retain(|name, _| keep.contains(&name.as_str()));
    event
}
