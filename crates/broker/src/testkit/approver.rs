//! Keys of apps that ask to be trusted, for tests.

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use ssh_encoding::Encode as _;
use ssh_key::{Algorithm, HashAlg, PrivateKey};
use warden_broker_proto::signing::Audience;
use warden_broker_proto::{
    Access, AgentName, AppName, AppRole, CreateRequest, ENROLMENT_NAMESPACE, Id, TrustedAppAccess,
    Window, enrolment_message, fingerprint,
};

use super::TestBroker;
use crate::requests::{Clock as _, begin};

/// The key of an app, for the broker it was made for.
#[derive(Debug, Clone)]
pub struct TrustedAppKey {
    /// The key.
    pub key: PrivateKey,
    pub(super) app: AppName,
    audience: Audience,
}

/// The value of a proof: `message` signed by `key` in `namespace`.
///
/// # Panics
/// If it cannot be signed.
#[must_use]
pub fn proof_by(key: &PrivateKey, namespace: &str, message: &str) -> String {
    let signature = crate::test_keys::sign(key, namespace, HashAlg::Sha512, message.as_bytes());
    let mut blob = Vec::new();
    signature.encode(&mut blob).expect("encode SSHSIG");
    STANDARD.encode(blob)
}

impl TrustedAppKey {
    /// A new Ed25519 key for the app `name`.
    ///
    /// # Panics
    /// If `name` is not a name.
    #[must_use]
    pub fn new(broker: &TestBroker, name: &str) -> Self {
        Self::with(
            broker,
            name,
            crate::test_keys::random_key(Algorithm::Ed25519),
        )
    }

    /// `key` for the app `name`.
    ///
    /// # Panics
    /// If `name` is not a name.
    #[must_use]
    pub fn with(broker: &TestBroker, name: &str, key: PrivateKey) -> Self {
        Self {
            key,
            app: name.parse().expect("valid app name"),
            audience: broker.state().audience.clone(),
        }
    }

    /// The key's `SHA256:…` fingerprint.
    #[must_use]
    pub fn fingerprint(&self) -> String {
        self.key.fingerprint(HashAlg::Sha256).to_string()
    }

    /// The key as an OpenSSH line.
    ///
    /// # Panics
    /// If it cannot be encoded.
    #[must_use]
    pub fn public_key(&self) -> String {
        self.key.public_key().to_openssh().expect("encode key")
    }

    /// What the app signs to ask for `role`.
    #[must_use]
    pub fn message(&self, role: AppRole) -> String {
        enrolment_message(&self.audience, &self.app, role, &self.fingerprint())
    }

    /// Trust the app as each of `roles` for `window`, which `agent` asked for: stored as an approval
    /// by the broker's own passkey stores it, without the notifications and the audit entries. For a
    /// test that is not about how an app gets a role.
    ///
    /// # Panics
    /// If the app has one of the roles, or `broker` has no such agent.
    pub async fn store_trust(
        &self,
        broker: &TestBroker,
        agent: &str,
        (roles, window): (&[AppRole], Window),
    ) {
        broker.enroll_default().await;
        let passkey = broker.enrolled_passkey().await;
        let agent: AgentName = agent.parse().expect("valid agent name");
        let now = broker.clock.now();
        let lasts = i64::try_from(window.secs()).expect("the length of a window");
        let mut tx = begin(&broker.state().pool).await.expect("a transaction");
        sqlx::query(
            "INSERT INTO trusted_apps (id, name, public_key, key_fingerprint, created_at)
             VALUES ($1, $2, $3, $4, $5) ON CONFLICT (key_fingerprint) DO NOTHING",
        )
        .bind(Id::random().as_str())
        .bind(self.app.as_str())
        .bind(self.public_key())
        .bind(self.fingerprint())
        .bind(now)
        .execute(&mut *tx)
        .await
        .expect("store the app");
        for role in roles {
            let (id, ask) = (Id::random(), self.ask(*role, window));
            sqlx::query(
                "WITH asked AS (
                     INSERT INTO requests (id, agent, fingerprint, dedupe_key, body,
                         approval_token_hash, status, created_at, expires_at, decided_at)
                     VALUES ($1, $2, $3, $1, $4, $1, 'approved', $5, $6, $5) RETURNING id)
                 INSERT INTO trusted_app_roles
                     (request_id, app_id, role, passkey_id, approved_at, ends_at)
                 SELECT asked.id, app.id, $7, $8, $5, $6 FROM asked, trusted_apps app
                 WHERE app.key_fingerprint = $9",
            )
            .bind(id.as_str())
            .bind(agent.as_str())
            .bind(fingerprint(&agent, &ask).as_str())
            .bind(serde_json::to_string(&ask).expect("the request"))
            .bind(now)
            .bind(now + lasts)
            .bind(role.as_str())
            .bind(passkey.passkey_id())
            .bind(self.fingerprint())
            .execute(&mut *tx)
            .await
            .expect("store the role");
        }
        tx.commit().await.expect("trust the app");
    }

    /// The request to trust the app as `role` for `window`.
    ///
    /// # Panics
    /// If it cannot be signed.
    #[must_use]
    pub fn ask(&self, role: AppRole, window: Window) -> CreateRequest {
        CreateRequest {
            goal: "Show waiting requests at my desk".parse().expect("goal"),
            access: Access::TrustedApp(Box::new(TrustedAppAccess {
                app: self.app.clone(),
                role,
                public_key: self.public_key(),
                proof: proof_by(&self.key, ENROLMENT_NAMESPACE, &self.message(role)),
            })),
            window,
            session: None,
            link: None,
        }
    }
}
