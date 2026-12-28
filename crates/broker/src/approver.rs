//! What the broker holds for approver devices (`docs/approver-devices.md`): its receipt key,
//! for signing what it tells an approver device. An unencrypted OpenSSH Ed25519 key in the
//! secret file that `WARDEN_RECEIPT_KEY_FILE` names, which warden only reads, under the rules of
//! the [relay's host key](crate::relay::host_key). Without the setting, approver devices are
//! off. Nothing is signed with it yet.

use std::fmt;
use std::path::Path;

use ssh_key::{HashAlg, PrivateKey};
use zeroize::Zeroizing;

use crate::relay::host_key::{self, HostKeyError};

// Nothing takes the key of an approver device yet, so only tests build this.
#[cfg(test)]
mod device_key;

/// The setting that names the receipt key file.
pub(crate) const SETTING: &str = "WARDEN_RECEIPT_KEY_FILE";

/// The broker's receipt key. The private half is wiped from memory when this is dropped
/// (ssh-key zeroizes Ed25519 private keys on drop) and `Debug` shows only the public key's
/// fingerprint.
pub(crate) struct ReceiptKey {
    key: PrivateKey,
    fingerprint: String,
}

impl fmt::Debug for ReceiptKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ReceiptKey")
            .field("fingerprint", &self.fingerprint)
            .finish_non_exhaustive()
    }
}

impl ReceiptKey {
    fn new(key: PrivateKey) -> Self {
        let fingerprint = key.public_key().fingerprint(HashAlg::Sha256).to_string();
        Self { key, fingerprint }
    }

    /// Make a new one.
    pub(crate) fn generate() -> Result<Self, HostKeyError> {
        host_key::new_ed25519(SETTING).map(Self::new)
    }

    /// Load the one at `path`. This blocks.
    pub(crate) fn load(path: &Path) -> Result<Self, HostKeyError> {
        let euid = rustix::process::geteuid().as_raw();
        host_key::read_ed25519(path, SETTING, euid).map(Self::new)
    }

    /// The private key as the content of a file that [`ReceiptKey::load`] reads.
    pub(crate) fn file_content(&self) -> Result<Zeroizing<String>, HostKeyError> {
        host_key::openssh_file(&self.key, SETTING)
    }

    /// The public key's SHA-256 fingerprint (`SHA256:…`), for people.
    pub(crate) fn fingerprint(&self) -> &str {
        &self.fingerprint
    }
}

/// What the broker holds for approver devices.
#[derive(Debug, Default)]
pub struct ApproverState {
    receipt: Option<ReceiptKey>,
}

impl ApproverState {
    /// Load the receipt key from `path`, or none: then approver devices are off. This blocks.
    ///
    /// # Errors
    /// The file that `path` names cannot be read, or is not a key that warden takes.
    pub fn load(path: Option<&Path>) -> Result<Self, HostKeyError> {
        let receipt = path.map(ReceiptKey::load).transpose()?;
        Ok(Self { receipt })
    }

    /// The fingerprint of the receipt key, if approver devices are on.
    #[must_use]
    pub fn receipt_fingerprint(&self) -> Option<&str> {
        self.receipt.as_ref().map(ReceiptKey::fingerprint)
    }
}

#[cfg(test)]
mod tests {
    use base64::Engine as _;
    use base64::engine::general_purpose::STANDARD;
    use ed25519_dalek::{Signer as _, SigningKey};
    use p256::ecdsa::signature::Verifier as _;
    use p256::ecdsa::{Signature, VerifyingKey};
    use ssh_key::PrivateKey;
    use ssh_key::private::Ed25519Keypair;
    use zeroize::Zeroizing;

    use super::ReceiptKey;

    /// `docs/approver-devices.md` shows every value that is checked here.
    const DOC: &str = include_str!("../../../docs/approver-devices.md");

    /// The public key of the approver device that signed the documented decision.
    pub(super) const SIGNER: &str =
        "BFfpd/bbfjPD/nrPKELtmHAJyvVtRYaC/KRHt9PXYqs0xas3cLpXO9/1QUBlZA/7WzRt+oTexNtNaOX1nMRxwuw=";
    pub(super) const DECISION_SIGNATURE: &str =
        "gcX+5xHWnhWHqduUsGH03pi4pyt80kBWGsMoxs74BQ9lJzXX8Zkpc9BAqzwpDEDMkHFhRCFUlpVdvsQr9hWaYw==";

    /// The first message that the document shows with the first line `first`.
    pub(super) fn documented(first: &str) -> &'static str {
        let start = DOC.find(&format!("```text\n{first}\n")).unwrap() + "```text\n".len();
        let block = &DOC[start..];
        &block[..block.find("```").unwrap()]
    }

    /// A test receipt key, from a seed that everybody knows.
    fn test_receipt() -> ReceiptKey {
        let pair = Ed25519Keypair::from_seed(&[0x44; 32]);
        ReceiptKey::new(PrivateKey::new(pair.into(), "").unwrap())
    }

    /// The public half of `receipt`: the `R` of a check code.
    fn public_half(receipt: &ReceiptKey) -> Option<[u8; 32]> {
        Some(receipt.key.public_key().key_data().ed25519()?.0)
    }

    /// The Ed25519 signature of `message` by `receipt`, base64.
    fn signed(receipt: &ReceiptKey, message: &str) -> Option<String> {
        let pair = receipt.key.key_data().ed25519()?;
        let seed = Zeroizing::new(pair.private.to_bytes());
        let signature = SigningKey::from_bytes(&seed).sign(message.as_bytes());
        Some(STANDARD.encode(signature.to_bytes()))
    }

    #[test]
    fn receipt_signature_vectors() {
        let receipt = test_receipt();
        let half = public_half(&receipt).unwrap();
        let public = STANDARD.encode(half);
        assert_eq!(public, "11l5O7wTooGagnx2rbb7qKSa7gB/SfLQmS2ZuCWtLEg=");
        assert!(DOC.contains(&public));
        assert!(DOC.contains(&hex::encode(half)));
        for (first, expected) in [
            (
                "warden-device-display-v1",
                "3ad1ILpueDN7zMGStQ+Y3jewEfXE0WLoBO706eNEWck8XJASqulpmrxOpxfwmhpz7pUxBFiCVqNZKa0DVTMzAg==",
            ),
            (
                "warden-device-outcome-v1",
                "v0xbNW6QR5RvOxLiQCTVn8e5pRaW7c9pWqDr0SEFpRcZ/zgUJu/hGpkCuD6ecf0SiGAcUnwvhNh8oSna0JacCg==",
            ),
            (
                "warden-device-enrolled-v1",
                "FFto2rffqLZ1Ox4fyvWExUtNCFx4eNzlO+ilod8Z72DIB3WkCcda7BKdKL87ZajdHuMPzyrM3WLyLuX7gBd6Aw==",
            ),
        ] {
            let signature = signed(&receipt, documented(first));
            assert_eq!(signature.as_deref(), Some(expected), "{first}");
            assert!(DOC.contains(expected), "{first}");
        }
        let shown = format!("{receipt:?}");
        assert!(shown.contains(receipt.fingerprint()), "{shown}");
        assert!(!shown.contains("PrivateKey"), "{shown}");
    }

    /// ECDSA signatures differ from one library to the next, so one is pinned and verified.
    #[test]
    fn decision_signature_vector() {
        let public = SIGNER;
        let signature = DECISION_SIGNATURE;
        assert!(DOC.contains(public));
        assert!(DOC.contains(signature));
        let point = STANDARD.decode(public).unwrap();
        let verifying = VerifyingKey::from_sec1_bytes(&point).unwrap();
        let bytes = STANDARD.decode(signature).unwrap();
        let signature = Signature::from_slice(&bytes).unwrap();
        let message = documented("warden-device-decision-v1");
        verifying.verify(message.as_bytes(), &signature).unwrap();
        let changed = message.replace("window: 15m", "window: 1h");
        assert!(verifying.verify(changed.as_bytes(), &signature).is_err());
    }
}
