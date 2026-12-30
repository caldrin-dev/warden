//! A phone that becomes an approver device, in software. A [`TrustedAppKey`] with the role of an
//! approval screen carries what it says.

use axum::http::StatusCode;
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use p256::ecdsa::signature::Signer as _;
use p256::ecdsa::{Signature, SigningKey};
use serde_json::{Value, json};
use warden_broker_proto::approver::{
    CheckCode, DecidedWindow, DecisionScope, DeviceKey, commitment,
};
use warden_broker_proto::{AppRole, Id};

use super::{TestBroker, TestResponse, TrustedAppKey};
use crate::approver::challenge::Chosen;
use crate::approver::store;

/// Where an app starts an enrolment.
const ENROLMENTS: &str = "/v1/approver/enrolments";

/// The key of a phone, and its nonce for one enrolment.
#[derive(Debug, Clone)]
pub struct SoftDevice {
    signing: SigningKey,
    /// Its half of what the check code covers.
    pub nonce: [u8; 32],
}

impl Default for SoftDevice {
    fn default() -> Self {
        Self::new()
    }
}

/// The 32 bytes that `value` holds as base64.
///
/// # Panics
/// If it does not.
#[must_use]
pub fn bytes_in(value: &Value) -> [u8; 32] {
    let text = value.as_str().expect("base64 text");
    let bytes = STANDARD.decode(text).expect("base64");
    bytes.try_into().expect("32 bytes")
}

impl SoftDevice {
    /// A phone with a new key.
    ///
    /// # Panics
    /// If there is no randomness.
    #[must_use]
    pub fn new() -> Self {
        let mut nonce = [0; 32];
        getrandom::fill(&mut nonce).expect("randomness");
        let signing = loop {
            let mut scalar = [0; 32];
            getrandom::fill(&mut scalar).expect("randomness");
            if let Ok(signing) = SigningKey::from_slice(&scalar) {
                break signing;
            }
        };
        Self { signing, nonce }
    }

    /// The same phone with another nonce.
    #[must_use]
    pub fn with_nonce(self, nonce: [u8; 32]) -> Self {
        Self { nonce, ..self }
    }

    /// Its public half, as it is sent.
    ///
    /// # Panics
    /// If it cannot be encoded.
    #[must_use]
    pub fn public(&self) -> DeviceKey {
        let point = self.signing.verifying_key().to_sec1_point(false);
        DeviceKey::try_from(point.as_bytes()).expect("an uncompressed point")
    }

    /// Its signature of `message`, as it is sent.
    #[must_use]
    pub fn sign(&self, message: &str) -> String {
        let signature: Signature = self.signing.sign(message.as_bytes());
        STANDARD.encode(signature.to_bytes())
    }

    /// What starts its enrolment under `label`.
    #[must_use]
    pub fn first(&self, label: &str) -> Value {
        let commitment = hex::encode(commitment(&self.public(), &self.nonce));
        json!({"kind": "phone", "label": label, "commitment": commitment})
    }

    /// What shows the broker its public half.
    #[must_use]
    pub fn second(&self) -> Value {
        json!({
            "public_key": self.public().to_string(),
            "device_nonce": STANDARD.encode(self.nonce),
        })
    }

    /// The code that it shows after `started`, the broker's first answer as it got it.
    ///
    /// # Panics
    /// If the answer lacks a value.
    #[must_use]
    pub fn code(&self, started: &Value) -> String {
        let receipt = bytes_in(&started["receipt_key"]);
        let broker_nonce = bytes_in(&started["broker_nonce"]);
        CheckCode::compute(&self.public(), &receipt, &self.nonce, &broker_nonce).to_string()
    }

    /// Start its enrolment through `app`.
    pub async fn start(&self, broker: &TestBroker, app: &TrustedAppKey) -> TestResponse {
        let first = self.first("Test phone");
        app.call(broker, "POST", ENROLMENTS, Some(&first)).await
    }

    /// Reveal its public half for the enrolment `id` through `app`.
    pub async fn reveal(&self, broker: &TestBroker, app: &TrustedAppKey, id: &str) -> TestResponse {
        let path = format!("{ENROLMENTS}/{id}/reveal");
        app.call(broker, "POST", &path, Some(&self.second())).await
    }

    /// Start and reveal through `app`: the broker's first answer. The owner is next.
    ///
    /// # Panics
    /// If the broker refuses.
    pub async fn wait_for_owner(&self, broker: &TestBroker, app: &TrustedAppKey) -> Value {
        let started = self.start(broker, app).await;
        assert_eq!(started.status, StatusCode::CREATED, "{}", started.body);
        let started = started.json();
        let id = started["id"].as_str().expect("an ID");
        let revealed = self.reveal(broker, app, id).await;
        assert_eq!(revealed.status, StatusCode::OK, "{}", revealed.body);
        started
    }

    /// A new phone that the owner enrolled through `app`, with its ID.
    ///
    /// # Panics
    /// If the broker refuses.
    pub async fn enrol(broker: &TestBroker, app: &TrustedAppKey) -> (Self, Id) {
        let device = Self::new();
        let started = device.wait_for_owner(broker, app).await;
        let confirmed = broker.confirm_device(&device.code(&started)).await;
        assert_eq!(confirmed.status, StatusCode::OK, "{}", confirmed.body);
        let id = started["id"].as_str().expect("an ID");
        (device, id.parse().expect("an ID"))
    }
}

impl TrustedAppKey {
    /// The call `method path` with `body`, signed by this app.
    pub async fn call(
        &self,
        broker: &TestBroker,
        method: &str,
        path: &str,
        body: Option<&Value>,
    ) -> TestResponse {
        let body = body.map_or_default(Value::to_string);
        broker
            .api_signed(&self.key, self.app.as_str(), method, path, body.as_bytes())
            .await
    }

    /// This app, trusted by the owner as an approval screen for `window` because the agent
    /// `agent` asked.
    ///
    /// # Panics
    /// If the request is refused.
    pub async fn into_screen(
        self,
        broker: &TestBroker,
        agent: &str,
        window: warden_broker_proto::Window,
    ) -> Self {
        let request = self.ask(AppRole::ApprovalScreen, window);
        let (_, token) = broker.create_request(agent, request).await;
        let approved = broker.approve(&token, window).await;
        assert_eq!(approved.status, StatusCode::OK, "{}", approved.body);
        self
    }
}

impl TestBroker {
    /// Type `code` on the page of approver devices, and confirm with this broker's own passkey.
    ///
    /// # Panics
    /// If no enrolment has the code.
    pub async fn confirm_device(&self, code: &str) -> TestResponse {
        let signed = self.signed_device(code).await;
        self.post_json("/devices/enrol/finish", &signed).await
    }

    /// What finishes the enrolment with `code`, signed with this broker's own passkey.
    ///
    /// # Panics
    /// If no enrolment has the code.
    pub async fn signed_device(&self, code: &str) -> Value {
        let begin = self
            .post_json("/devices/enrol/begin", &json!({ "code": code }))
            .await;
        let (ceremony, credential) = self.sign_with_default(&begin).await;
        json!({"ceremony": ceremony, "credential": credential})
    }

    /// A challenge for the approver device `device` and all of the waiting `request` for `window`,
    /// also where the broker would give none, and what the decision then holds of the request. The
    /// approver device showed a text with the hash `display_sha256`.
    ///
    /// # Panics
    /// If the approver device is not enrolled, or no such request waits.
    pub async fn force_challenge(
        &self,
        device: &Id,
        request: &Id,
        (window, scope): (DecidedWindow, DecisionScope),
        display_sha256: [u8; 32],
    ) -> Value {
        let state = self.state();
        let receipt = state.approver.receipt().expect("a receipt key");
        let live = store::live(&state.pool, device, receipt).await;
        let device = live.expect("read a device").expect("an enrolled device");
        let view = state.requests.pending_by_id(request).await;
        let view = view.expect("a waiting request");
        let destination = view.destination_digest();
        let bytes = hex::decode(&destination).expect("hex");
        let chosen = Chosen {
            app: device.app_id.clone(),
            device,
            destination: bytes.try_into().expect("32 bytes"),
            asked: view.request.window,
            request: view.id,
            request_expires_at: view.expires_at,
            window,
            scope,
            display_sha256,
            fingerprint: view.fingerprint.clone(),
        };
        let challenges = state.approver.challenges();
        let begun = challenges.begin(chosen, state.clock.now());
        let begun = begun.expect("a place for a challenge");
        json!({
            "id": begun.id, "challenge": hex::encode(begun.value),
            "destination": destination, "fingerprint": view.fingerprint,
        })
    }

    /// Give `nonce` to every enrolment from now on, in place of a random one.
    pub fn repeat_broker_nonce(&self, nonce: [u8; 32]) {
        self.state().approver.enrolments().fix_nonce(nonce);
    }
}
