//! Keys of apps that ask to be trusted, for tests.

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use ssh_encoding::Encode as _;
use ssh_key::{Algorithm, HashAlg, PrivateKey};
use warden_broker_proto::signing::Audience;
use warden_broker_proto::{
    Access, AppName, AppRole, CreateRequest, ENROLMENT_NAMESPACE, TrustedAppAccess, Window,
    enrolment_message,
};

use super::TestBroker;

/// The key of an app, for the broker it was made for.
#[derive(Debug)]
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
