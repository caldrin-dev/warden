//! What an approver device and the broker sign, byte for byte: `docs/approver-devices.md`,
//! which holds the test vectors. An approver device is a device with a P-256 key that does not
//! leave it. The broker signs with its receipt key, which is Ed25519.
//!
//! Every message is UTF-8 lines `name: value`, one line feed after every line, also the last,
//! under a first line of its own, so that no signature serves for another message.

use std::fmt::{self, Display, Formatter};
use std::str::FromStr;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use sha2::{Digest as _, Sha256};

use crate::signing::Audience;
use crate::{Fingerprint, Id, ParseError, Window};

/// The public key of an approver device: a P-256 point, SEC1 uncompressed, base64 on the wire.
/// Only its length and first byte are checked here: whoever takes one checks that the point is
/// on the curve.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DeviceKey([u8; 65]);

fn not_a_point() -> ParseError {
    ParseError::new(
        "device key",
        "must be 65 bytes: 0x04, then X and Y of a P-256 point",
    )
}

impl TryFrom<&[u8]> for DeviceKey {
    type Error = ParseError;

    fn try_from(bytes: &[u8]) -> Result<Self, Self::Error> {
        match <[u8; 65]>::try_from(bytes) {
            Ok(point) if point[0] == 0x04 => Ok(Self(point)),
            _ => Err(not_a_point()),
        }
    }
}

impl FromStr for DeviceKey {
    type Err = ParseError;

    fn from_str(wire: &str) -> Result<Self, Self::Err> {
        let bytes = STANDARD.decode(wire).map_err(|_| not_a_point())?;
        Self::try_from(bytes.as_slice())
    }
}

impl Display for DeviceKey {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.write_str(&STANDARD.encode(self.0))
    }
}

/// What a device sends before it has seen the broker's nonce, so that neither side can choose
/// its nonce to make a check code come out as it wants.
#[must_use]
pub fn commitment(key: &DeviceKey, device_nonce: &[u8; 32]) -> [u8; 32] {
    Sha256::new()
        .chain_update(b"warden-device-commitment-v1\n")
        .chain_update(key.0)
        .chain_update(device_nonce)
        .finalize()
        .into()
}

/// The RFC 4648 base32 alphabet.
const BASE32: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
/// Characters of a check code: 40 bits.
const CODE_CHARS: usize = 8;

/// The code that the owner compares between the device and the broker when it is enrolled:
/// eight base32 characters, shown as `ABCD-EFGH`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CheckCode(String);

impl CheckCode {
    /// The code for this device key, this receipt key and the two nonces.
    #[must_use]
    pub fn compute(
        key: &DeviceKey,
        receipt_key: &[u8; 32],
        device_nonce: &[u8; 32],
        broker_nonce: &[u8; 32],
    ) -> Self {
        let digest: [u8; 32] = Sha256::new()
            .chain_update(b"warden-device-check-code-v1\n")
            .chain_update(key.0)
            .chain_update(receipt_key)
            .chain_update(device_nonce)
            .chain_update(broker_nonce)
            .finalize()
            .into();
        let [b0, b1, b2, b3, b4, ..] = digest;
        let bits = u64::from_be_bytes([0, 0, 0, b0, b1, b2, b3, b4]);
        let code = (0..CODE_CHARS)
            .rev()
            // Five bits, so below 32: every group has a character.
            .filter_map(|group| usize::try_from((bits >> (group * 5)) & 0x1f).ok())
            .filter_map(|index| BASE32.get(index).copied().map(char::from))
            .collect();
        Self(code)
    }
}

impl FromStr for CheckCode {
    type Err = ParseError;

    /// Case, spaces and hyphens do not matter, as a person types it.
    fn from_str(typed: &str) -> Result<Self, Self::Err> {
        let code: String = typed
            .chars()
            .filter(|c| !matches!(c, ' ' | '-'))
            .map(|c| c.to_ascii_uppercase())
            .collect();
        if code.len() == CODE_CHARS && code.bytes().all(|b| BASE32.contains(&b)) {
            Ok(Self(code))
        } else {
            Err(ParseError::new(
                "check code",
                "must be 8 characters from A to Z and 2 to 7",
            ))
        }
    }
}

impl Display for CheckCode {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        let (first, second) = self.0.split_at(CODE_CHARS / 2);
        write!(f, "{first}-{second}")
    }
}

/// How often a decision can be used.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DecisionScope {
    /// This request only.
    Once,
}

impl Display for DecisionScope {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Once => "once",
        })
    }
}

/// The window of a decision.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DecidedWindow {
    /// The grant lasts this long.
    For(Window),
    /// The request has no window to choose.
    None,
}

impl Display for DecidedWindow {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::For(window) => window.fmt(f),
            Self::None => f.write_str("none"),
        }
    }
}

/// What became of a decision.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OutcomeKind {
    /// The request was approved.
    Approved,
    /// The request was not approved.
    Refused,
}

impl Display for OutcomeKind {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Approved => "approved",
            Self::Refused => "refused",
        })
    }
}

/// `items` with a comma between them, and no space.
fn comma_separated(items: &[impl Display]) -> String {
    let items: Vec<String> = items.iter().map(ToString::to_string).collect();
    items.join(",")
}

/// A line's value, or `none`.
fn or_none(value: Option<impl Display>) -> String {
    value.map_or_else(|| "none".to_owned(), |value| value.to_string())
}

/// What the broker says of a waiting request: what may be chosen, and the digest of the text
/// that a device shows. Signed by the broker.
#[derive(Debug, Clone, Copy)]
pub struct Statement<'a> {
    /// The broker's audience, not its URL.
    pub audience: &'a Audience,
    /// The request.
    pub request: &'a Id,
    /// Its fingerprint.
    pub fingerprint: &'a Fingerprint,
    /// The digest of the destination: 64 lowercase hex characters.
    pub destination: &'a str,
    /// The windows that may be chosen.
    pub windows: &'a [DecidedWindow],
    /// The scopes that may be chosen.
    pub scopes: &'a [DecisionScope],
    /// SHA-256 of the text that the device shows.
    pub display_sha256: [u8; 32],
    /// When the request expires, Unix seconds.
    pub expires_at: i64,
}

impl Statement<'_> {
    /// The bytes that are signed.
    #[must_use]
    pub fn message(&self) -> String {
        let Self {
            audience,
            request,
            fingerprint,
            destination,
            windows,
            scopes,
            display_sha256,
            expires_at,
        } = self;
        let windows = comma_separated(windows);
        let scopes = comma_separated(scopes);
        let display = hex::encode(display_sha256);
        format!(
            "warden-device-display-v1\naudience: {audience}\nrequest: {request}\n\
             fingerprint: {fingerprint}\ndestination: {destination}\nwindows: {windows}\n\
             scopes: {scopes}\ndisplay: {display}\nexpires-at: {expires_at}\n"
        )
    }
}

/// An approval by a device. Signed by the device.
#[derive(Debug, Clone, Copy)]
pub struct Decision<'a> {
    /// The broker's audience, not its URL.
    pub audience: &'a Audience,
    /// The device that decides.
    pub device: &'a Id,
    /// The request.
    pub request: &'a Id,
    /// Its fingerprint.
    pub fingerprint: &'a Fingerprint,
    /// The digest of the destination: 64 lowercase hex characters.
    pub destination: &'a str,
    /// The window chosen.
    pub window: DecidedWindow,
    /// The scope chosen.
    pub scope: DecisionScope,
    /// SHA-256 of the text that the device showed.
    pub display_sha256: [u8; 32],
    /// The broker's challenge, which serves once.
    pub challenge: [u8; 32],
    /// When the device signed, Unix seconds.
    pub signed_at: i64,
}

impl Decision<'_> {
    /// The bytes that are signed.
    #[must_use]
    pub fn message(&self) -> String {
        let Self {
            audience,
            device,
            request,
            fingerprint,
            destination,
            window,
            scope,
            display_sha256,
            challenge,
            signed_at,
        } = self;
        let display = hex::encode(display_sha256);
        let challenge = hex::encode(challenge);
        format!(
            "warden-device-decision-v1\naudience: {audience}\ndevice: {device}\n\
             decision: approve\nrequest: {request}\nfingerprint: {fingerprint}\n\
             destination: {destination}\nwindow: {window}\nscope: {scope}\n\
             display: {display}\nchallenge: {challenge}\nsigned-at: {signed_at}\n"
        )
    }
}

/// What the broker did with a decision. Signed by the broker.
#[derive(Debug, Clone, Copy)]
pub struct Outcome<'a> {
    /// The broker's audience, not its URL.
    pub audience: &'a Audience,
    /// The device that decided.
    pub device: &'a Id,
    /// The request.
    pub request: &'a Id,
    /// The challenge of the decision that this answers.
    pub challenge: [u8; 32],
    /// What happened.
    pub outcome: OutcomeKind,
    /// The scope of the decision.
    pub scope: DecisionScope,
    /// The rule that the decision made, if any.
    pub rule: Option<&'a Id>,
    /// When the grant ends, Unix seconds, if it has an end.
    pub until: Option<i64>,
    /// When the broker decided, Unix seconds.
    pub at: i64,
}

impl Outcome<'_> {
    /// The bytes that are signed.
    #[must_use]
    pub fn message(&self) -> String {
        let Self {
            audience,
            device,
            request,
            challenge,
            outcome,
            scope,
            rule,
            until,
            at,
        } = self;
        let challenge = hex::encode(challenge);
        let rule = or_none(*rule);
        let until = or_none(*until);
        format!(
            "warden-device-outcome-v1\naudience: {audience}\ndevice: {device}\n\
             request: {request}\nchallenge: {challenge}\noutcome: {outcome}\nscope: {scope}\n\
             rule: {rule}\nuntil: {until}\nat: {at}\n"
        )
    }
}

/// That the broker enrolled a device. Signed by the broker.
#[derive(Debug, Clone, Copy)]
pub struct Enrolled<'a> {
    /// The broker's audience, not its URL.
    pub audience: &'a Audience,
    /// The new device.
    pub device: &'a Id,
    /// SHA-256 of the device's public key, the 65 bytes.
    pub key_sha256: [u8; 32],
    /// When it was enrolled, Unix seconds.
    pub at: i64,
}

impl Enrolled<'_> {
    /// The bytes that are signed.
    #[must_use]
    pub fn message(&self) -> String {
        let Self {
            audience,
            device,
            key_sha256,
            at,
        } = self;
        let key = hex::encode(key_sha256);
        format!(
            "warden-device-enrolled-v1\naudience: {audience}\ndevice: {device}\n\
             key: {key}\nat: {at}\n"
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `docs/approver-devices.md` shows every vector that is checked here.
    const DOC: &str = include_str!("../../../docs/approver-devices.md");

    const DISPLAY: &str = "warden-display-v1\ntitle: build-agent asks to run commands on pi\naccess: ssh alice@pi (192.0.2.10:22)\n";

    /// The P-256 generator point, uncompressed.
    const POINT: &str = "046b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c2964fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5";

    fn k() -> DeviceKey {
        DeviceKey::try_from(hex::decode(POINT).unwrap().as_slice()).unwrap()
    }

    fn sha256(data: impl AsRef<[u8]>) -> String {
        hex::encode(Sha256::digest(data.as_ref()))
    }

    /// `message` hashes to `digest`, and the document shows both.
    fn shown(message: &str, digest: &str) {
        assert_eq!(sha256(message), digest);
        assert!(DOC.contains(&format!("```text\n{message}```")), "{message}");
        assert!(DOC.contains(digest), "{digest}");
    }

    #[test]
    fn commitment_and_check_code_vectors() {
        let committed = hex::encode(commitment(&k(), &[0x22; 32]));
        assert_eq!(
            committed,
            "d01fbe3f7d7a424c4f4ddb40c4d596bad111fd919d16196fde4ff935f9791baf"
        );
        let code = CheckCode::compute(&k(), &[0x11; 32], &[0x22; 32], &[0x33; 32]);
        assert_eq!(code.to_string(), "PBLK-4HCC");
        assert_eq!("pblk 4hcc".parse::<CheckCode>().unwrap(), code);
        assert_eq!(" PBLK4hcc".parse::<CheckCode>().unwrap(), code);
        for shown in [committed.as_str(), "PBLK-4HCC", POINT] {
            assert!(DOC.contains(shown), "{shown}");
        }
    }

    #[test]
    fn what_is_not_eight_base32_characters_is_no_check_code() {
        for text in [
            "",
            "PBLK-4HC",
            "PBLK-4HCCC",
            "PBLK-4HC1",
            "PBLK_4HCC",
            "PBLK-4HCÄ",
        ] {
            assert!(text.parse::<CheckCode>().is_err(), "{text:?}");
        }
    }

    #[test]
    fn message_vectors() {
        let audience = Audience::try_from("0123456789abcdef0123456789abcdef".to_owned()).unwrap();
        let device = Id::try_from("00112233445566778899aabbccddeeff".to_owned()).unwrap();
        let request = Id::try_from("ffeeddccbbaa99887766554433221100".to_owned()).unwrap();
        let fingerprint = Fingerprint::try_from("0123-4567-89ab".to_owned()).unwrap();
        let destination = "ab".repeat(32);
        let display_sha256: [u8; 32] = Sha256::digest(DISPLAY).into();
        assert!(DOC.contains(&format!("```text\n{DISPLAY}```")));
        assert!(DOC.contains(&sha256(DISPLAY)));
        assert_eq!(
            sha256(DISPLAY),
            "58be73fe2631927f3885756fc29b156d9625d68a7f8b27b281b9e9c73280feda"
        );

        let statement = Statement {
            audience: &audience,
            request: &request,
            fingerprint: &fingerprint,
            destination: &destination,
            windows: &[
                DecidedWindow::For(Window::M15),
                DecidedWindow::For(Window::H1),
            ],
            scopes: &[DecisionScope::Once],
            display_sha256,
            expires_at: 1_800_000_600,
        };
        shown(
            &statement.message(),
            "7e47281e4fc786cf4117b8f80ea886da4b56531632fafb6273017b7373d8e00e",
        );
        let decision = Decision {
            audience: &audience,
            device: &device,
            request: &request,
            fingerprint: &fingerprint,
            destination: &destination,
            window: DecidedWindow::For(Window::M15),
            scope: DecisionScope::Once,
            display_sha256,
            challenge: [0xef; 32],
            signed_at: 1_800_000_000,
        };
        shown(
            &decision.message(),
            "29ec7d9cae99211f3f633330e5b847c4cdda68d822ea5dc856ba9a82700fe897",
        );
        let outcome = Outcome {
            audience: &audience,
            device: &device,
            request: &request,
            challenge: [0xef; 32],
            outcome: OutcomeKind::Approved,
            scope: DecisionScope::Once,
            rule: None,
            until: Some(1_800_000_900),
            at: 1_800_000_001,
        };
        shown(
            &outcome.message(),
            "0c594f49068807ebd38a178325c8c39efa14d59e2fc2dd7d86913dc7689a2e32",
        );
        let enrolled = Enrolled {
            audience: &audience,
            device: &device,
            key_sha256: Sha256::digest(hex::decode(POINT).unwrap()).into(),
            at: 1_800_000_000,
        };
        shown(
            &enrolled.message(),
            "5ff2e893993205d3483ac23e65c2e84bc1a44232bd2c11f51b44d00cc4872545",
        );

        // The other words that a line can hold.
        let none = Decision {
            window: DecidedWindow::None,
            ..decision
        };
        assert!(none.message().contains("\nwindow: none\n"));
        let refused = Outcome {
            outcome: OutcomeKind::Refused,
            rule: Some(&request),
            until: None,
            ..outcome
        };
        assert!(refused.message().contains(
            "\noutcome: refused\nscope: once\nrule: ffeeddccbbaa99887766554433221100\nuntil: none\n"
        ));
    }

    #[test]
    fn a_key_off_the_curve_or_compressed_is_refused() {
        // This crate checks the length and the first byte. Whoever takes a key checks the curve.
        let point = hex::decode(POINT).unwrap();
        let tail: Vec<u8> = point.iter().skip(1).copied().collect();
        let x: Vec<u8> = tail.iter().take(32).copied().collect();
        let compressed = [&[0x03], x.as_slice()].concat();
        let hybrid = [&[0x07], tail.as_slice()].concat();
        let shorter: Vec<u8> = point.iter().take(64).copied().collect();
        let longer = [point.as_slice(), &[0]].concat();
        for refused in [compressed, hybrid, shorter, longer, Vec::new()] {
            let parsed = DeviceKey::try_from(refused.as_slice());
            assert!(parsed.is_err(), "{}", refused.len());
        }
    }

    #[test]
    fn a_device_key_is_base64_on_the_wire() {
        let wire = k().to_string();
        assert_eq!(
            wire,
            "BGsX0fLhLEJH+Lzm5WOkQPJ3A32BLeszoPShOUXYmMKWT+NC4v4af5uO5+tKfA+eFivOM1drMV7Oy7ZAaDe/UfU="
        );
        assert!(DOC.contains(&wire));
        assert_eq!(wire.parse::<DeviceKey>().unwrap(), k());
        assert!("not base64".parse::<DeviceKey>().is_err());
        assert!("BGsX".parse::<DeviceKey>().is_err());
    }
}
