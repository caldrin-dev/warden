//! What an approver device and the broker sign, byte for byte: `docs/approver-devices.md`,
//! which holds the test vectors. An approver device is a phone or the like with a P-256 key
//! that does not leave it. The broker signs with its receipt key, which is Ed25519.
//!
//! Every message is UTF-8 lines `name: value`, one line feed after every line, also the last,
//! under a first line of its own, so that no signature serves for another message.
//!
//! No value can end its line or start another, by its type: [`Audience`], [`Id`] and
//! [`Fingerprint`] are made only from hex, digests and challenges are bytes that a message
//! writes as hex, a time is a number, and windows, scopes and outcomes are words of this
//! crate.

use std::fmt::{self, Display, Formatter};
use std::str::FromStr;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use sha2::{Digest as _, Sha256};

use crate::signing::Audience;
use crate::{Fingerprint, Id, ParseError, Window};

/// The public key of an approver device: a P-256 point, SEC1 uncompressed, base64 on the wire.
/// Only its length and first byte are checked here, so it may be no point of the curve. The
/// broker's `CheckedDeviceKey` is made from one by checking that: store only that type, and
/// verify signatures only with it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DeviceKey([u8; 65]);

impl DeviceKey {
    /// The 65 bytes: `0x04`, X and Y.
    #[must_use]
    pub const fn sec1(&self) -> &[u8; 65] {
        &self.0
    }
}

fn not_a_point() -> ParseError {
    ParseError::new(
        "approver device key",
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

/// What an approver device sends before it has seen the broker's nonce, so that neither side can
/// choose its nonce to make a check code come out as it wants.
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

/// The code that the owner compares between the approver device and the broker when it is
/// enrolled: eight base32 characters, shown as `ABCD-EFGH`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CheckCode(String);

impl CheckCode {
    /// The code for this approver device's key, this receipt key and the two nonces.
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

/// What a decision is for, in the order in which a statement lists them. Each but the first also
/// saves a rule for later calls like the one that it approves.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum DecisionScope {
    /// This request only.
    Once,
    /// Such calls of the same session too.
    Session,
    /// Such calls of every session of the same project on the same repository too.
    Repository,
    /// Such calls of every session of the same project too.
    Project,
}

impl Display for DecisionScope {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Once => "once",
            Self::Session => "session",
            Self::Repository => "repository",
            Self::Project => "project",
        })
    }
}

impl FromStr for DecisionScope {
    type Err = ParseError;

    fn from_str(word: &str) -> Result<Self, Self::Err> {
        let all = [Self::Once, Self::Session, Self::Repository, Self::Project];
        all.into_iter()
            .find(|scope| scope.to_string() == word)
            .ok_or_else(|| ParseError::new("scope", "not one that warden has"))
    }
}

/// The window of a decision, in the order in which a statement lists them: the shortest first,
/// and `none` last.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum DecidedWindow {
    /// The access lasts this long.
    For(Window),
    /// The request is for one call, which has no window.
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

/// What a statement offers to choose from: at least one entry, none of them twice, in the order
/// of their type, however they were given. Displayed with a comma between them, and no space.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Choices<T>(Vec<T>);

impl<T: Ord> TryFrom<Vec<T>> for Choices<T> {
    type Error = ParseError;

    fn try_from(mut entries: Vec<T>) -> Result<Self, Self::Error> {
        let given = entries.len();
        entries.sort_unstable();
        entries.dedup();
        if entries.is_empty() || entries.len() != given {
            return Err(ParseError::new(
                "choices",
                "must have at least one entry, and none twice",
            ));
        }
        Ok(Self(entries))
    }
}

impl<T: Display> Display for Choices<T> {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        for (place, entry) in self.0.iter().enumerate() {
            if place > 0 {
                f.write_str(",")?;
            }
            entry.fmt(f)?;
        }
        Ok(())
    }
}

/// A time in a message: Unix seconds, not negative, so that it is written in plain decimal
/// without a sign, as `Warden-Timestamp` is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UnixSeconds(i64);

impl TryFrom<i64> for UnixSeconds {
    type Error = ParseError;

    fn try_from(seconds: i64) -> Result<Self, Self::Error> {
        if seconds < 0 {
            return Err(ParseError::new(
                "time",
                "must be Unix seconds, and not negative",
            ));
        }
        Ok(Self(seconds))
    }
}

impl From<UnixSeconds> for i64 {
    fn from(time: UnixSeconds) -> Self {
        time.0
    }
}

impl Display for UnixSeconds {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

/// A line's value, or `none`.
fn or_none(value: Option<impl Display>) -> String {
    value.map_or_else(|| "none".to_owned(), |value| value.to_string())
}

/// What the broker says of a waiting request: what may be chosen, and the digest of the text
/// that an approver device shows. Signed by the broker.
#[derive(Debug, Clone, Copy)]
pub struct Statement<'a> {
    /// The broker's audience, not its URL.
    pub audience: &'a Audience,
    /// The request.
    pub request: &'a Id,
    /// Its fingerprint.
    pub fingerprint: &'a Fingerprint,
    /// The destination digest that an approval of the request is bound to, SHA-256.
    pub destination: [u8; 32],
    /// The windows that may be chosen.
    pub windows: &'a Choices<DecidedWindow>,
    /// The scopes that may be chosen.
    pub scopes: &'a Choices<DecisionScope>,
    /// SHA-256 of the text that the approver device shows.
    pub display_sha256: [u8; 32],
    /// When the request expires.
    pub expires_at: UnixSeconds,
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
        let destination = hex::encode(destination);
        let display = hex::encode(display_sha256);
        format!(
            "warden-device-display-v1\naudience: {audience}\nrequest: {request}\n\
             fingerprint: {fingerprint}\ndestination: {destination}\nwindows: {windows}\n\
             scopes: {scopes}\ndisplay: {display}\nexpires-at: {expires_at}\n"
        )
    }
}

/// An approval by an approver device, which signs it.
#[derive(Debug, Clone, Copy)]
pub struct Decision<'a> {
    /// The broker's audience, not its URL.
    pub audience: &'a Audience,
    /// The approver device that decides.
    pub device: &'a Id,
    /// The request.
    pub request: &'a Id,
    /// Its fingerprint.
    pub fingerprint: &'a Fingerprint,
    /// The destination digest of the statement.
    pub destination: [u8; 32],
    /// The window chosen, one of the statement's.
    pub window: DecidedWindow,
    /// The scope chosen, one of the statement's.
    pub scope: DecisionScope,
    /// SHA-256 of the text that the approver device showed.
    pub display_sha256: [u8; 32],
    /// The broker's challenge, which serves once.
    pub challenge: [u8; 32],
    /// When the approver device signed.
    pub signed_at: UnixSeconds,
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
        let destination = hex::encode(destination);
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

/// What the broker did with a decision. Signed by the broker. It is made only from the decision
/// that it answers, and one that was refused gave nothing: no rule, and no access that ends.
#[derive(Debug, Clone, Copy)]
pub struct Outcome<'a> {
    /// The broker's audience, not its URL.
    audience: &'a Audience,
    /// The approver device that decided.
    device: &'a Id,
    /// The request.
    request: &'a Id,
    /// The challenge of the decision that this answers.
    challenge: [u8; 32],
    /// What happened.
    kind: OutcomeKind,
    /// The scope of the decision.
    scope: DecisionScope,
    /// The rule that the decision made, if any.
    rule: Option<&'a Id>,
    /// When the access ends, if it has an end.
    until: Option<UnixSeconds>,
    /// When the broker decided.
    at: UnixSeconds,
}

impl<'a> Outcome<'a> {
    /// `decision` approved its request at `at`. It saved `rule`, if any, and the access that it
    /// gave ends at `until`, if ever.
    #[must_use]
    pub const fn approved(
        decision: &Decision<'a>,
        rule: Option<&'a Id>,
        until: Option<UnixSeconds>,
        at: UnixSeconds,
    ) -> Self {
        Self {
            kind: OutcomeKind::Approved,
            rule,
            until,
            ..Self::refused(decision, at)
        }
    }

    /// `decision` approved nothing, as the broker found at `at`.
    #[must_use]
    pub const fn refused(decision: &Decision<'a>, at: UnixSeconds) -> Self {
        Self {
            audience: decision.audience,
            device: decision.device,
            request: decision.request,
            challenge: decision.challenge,
            kind: OutcomeKind::Refused,
            scope: decision.scope,
            rule: None,
            until: None,
            at,
        }
    }

    /// The bytes that are signed.
    #[must_use]
    pub fn message(&self) -> String {
        let Self {
            audience,
            device,
            request,
            challenge,
            kind,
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
             request: {request}\nchallenge: {challenge}\noutcome: {kind}\nscope: {scope}\n\
             rule: {rule}\nuntil: {until}\nat: {at}\n"
        )
    }
}

/// That the broker enrolled an approver device. Signed by the broker.
#[derive(Debug, Clone, Copy)]
pub struct Enrolled<'a> {
    /// The broker's audience, not its URL.
    pub audience: &'a Audience,
    /// The new approver device.
    pub device: &'a Id,
    /// SHA-256 of its public key, the 65 bytes.
    pub key_sha256: [u8; 32],
    /// When it was enrolled.
    pub at: UnixSeconds,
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

    mod forms;
    mod scopes;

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

    const AUDIENCE: &str = "0123456789abcdef0123456789abcdef";
    const DEVICE: &str = "00112233445566778899aabbccddeeff";
    const REQUEST: &str = "ffeeddccbbaa99887766554433221100";
    const RULE: &str = "8899aabbccddeeff0011223344556677";
    const FINGERPRINT: &str = "0123-4567-89ab";

    fn audience() -> Audience {
        Audience::try_from(AUDIENCE.to_owned()).unwrap()
    }

    fn id(hex: &str) -> Id {
        Id::try_from(hex.to_owned()).unwrap()
    }

    fn fingerprint() -> Fingerprint {
        Fingerprint::try_from(FINGERPRINT.to_owned()).unwrap()
    }

    fn at(seconds: i64) -> UnixSeconds {
        UnixSeconds::try_from(seconds).unwrap()
    }

    fn windows(entries: &[DecidedWindow]) -> Choices<DecidedWindow> {
        Choices::try_from(entries.to_vec()).unwrap()
    }

    fn once() -> Choices<DecisionScope> {
        Choices::try_from(vec![DecisionScope::Once]).unwrap()
    }

    const M15: DecidedWindow = DecidedWindow::For(Window::M15);
    const H1: DecidedWindow = DecidedWindow::For(Window::H1);

    #[test]
    fn display_text_vector() {
        assert!(DOC.contains(&format!("```text\n{DISPLAY}```")));
        assert!(DOC.contains(&sha256(DISPLAY)));
        assert_eq!(
            sha256(DISPLAY),
            "58be73fe2631927f3885756fc29b156d9625d68a7f8b27b281b9e9c73280feda"
        );
    }

    #[test]
    fn enrolled_vector() {
        let enrolled = Enrolled {
            audience: &audience(),
            device: &id(DEVICE),
            key_sha256: Sha256::digest(hex::decode(POINT).unwrap()).into(),
            at: at(1_800_000_000),
        };
        shown(
            &enrolled.message(),
            "5ff2e893993205d3483ac23e65c2e84bc1a44232bd2c11f51b44d00cc4872545",
        );
    }

    #[test]
    fn message_vectors() {
        let audience = audience();
        let device = id(DEVICE);
        let request = id(REQUEST);
        let rule = id(RULE);
        let fingerprint = fingerprint();
        let destination = [0xab; 32];
        let display_sha256: [u8; 32] = Sha256::digest(DISPLAY).into();

        let statement = Statement {
            audience: &audience,
            request: &request,
            fingerprint: &fingerprint,
            destination,
            windows: &windows(&[M15, H1]),
            scopes: &once(),
            display_sha256,
            expires_at: at(1_800_000_600),
        };
        shown(
            &statement.message(),
            "7e47281e4fc786cf4117b8f80ea886da4b56531632fafb6273017b7373d8e00e",
        );
        let of_a_call = Statement {
            windows: &windows(&[DecidedWindow::None]),
            ..statement
        };
        shown(
            &of_a_call.message(),
            "00fed66655a24ee35be37af5d9647831912cd0b60260ab28d819f99a36b1540d",
        );
        let decision = Decision {
            audience: &audience,
            device: &device,
            request: &request,
            fingerprint: &fingerprint,
            destination,
            window: M15,
            scope: DecisionScope::Once,
            display_sha256,
            challenge: [0xef; 32],
            signed_at: at(1_800_000_000),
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
            kind: OutcomeKind::Approved,
            scope: DecisionScope::Once,
            rule: None,
            until: Some(at(1_800_000_900)),
            at: at(1_800_000_001),
        };
        shown(
            &outcome.message(),
            "0c594f49068807ebd38a178325c8c39efa14d59e2fc2dd7d86913dc7689a2e32",
        );

        // The other words that a line can hold.
        let none = Decision {
            window: DecidedWindow::None,
            ..decision
        };
        assert!(none.message().contains("\nwindow: none\n"));
        shown(
            &none.message(),
            "dcb1296e101413cc2ab4729ffac939c04092d1f3bfa01d4c698b575696c3f8e3",
        );
        let saved = Outcome {
            rule: Some(&rule),
            ..outcome
        };
        shown(
            &saved.message(),
            "7c63e6368a5512fc6bf201b94a26c2bbb7676277a84cc7d840cc9b33b3a3bf73",
        );
        let nothing = Outcome {
            kind: OutcomeKind::Refused,
            until: None,
            ..outcome
        };
        shown(
            &nothing.message(),
            "f8cc919a1d10e5c8179ef7c998fbe6ea5d89bb27bcff1549d55be3c93490e86d",
        );
        let refused = Outcome {
            kind: OutcomeKind::Refused,
            rule: Some(&request),
            until: None,
            ..outcome
        };
        assert!(refused.message().contains(
            "\noutcome: refused\nscope: once\nrule: ffeeddccbbaa99887766554433221100\nuntil: none\n"
        ));
    }

    /// The 32 bytes that the documentation writes as `pair` 32 times.
    fn repeated(pair: &str) -> [u8; 32] {
        let bytes = hex::decode(pair.repeat(32)).unwrap();
        bytes.try_into().unwrap()
    }

    /// The documented outcomes, each made from the documented decision.
    #[test]
    fn an_outcome_answers_its_decision_and_a_refused_one_gave_nothing() {
        let (audience, device, request) = (audience(), id(DEVICE), id(REQUEST));
        let (fingerprint, rule) = (fingerprint(), id(RULE));
        let decision = Decision {
            audience: &audience,
            device: &device,
            request: &request,
            fingerprint: &fingerprint,
            destination: repeated("ab"),
            window: M15,
            scope: DecisionScope::Once,
            display_sha256: Sha256::digest(DISPLAY).into(),
            challenge: repeated("ef"),
            signed_at: at(1_800_000_000),
        };
        let (until, now) = (Some(at(1_800_000_900)), at(1_800_000_001));
        for (outcome, digest) in [
            (
                Outcome::approved(&decision, None, until, now),
                "0c594f49068807ebd38a178325c8c39efa14d59e2fc2dd7d86913dc7689a2e32",
            ),
            (
                Outcome::approved(&decision, Some(&rule), until, now),
                "7c63e6368a5512fc6bf201b94a26c2bbb7676277a84cc7d840cc9b33b3a3bf73",
            ),
            (
                Outcome::refused(&decision, now),
                "f8cc919a1d10e5c8179ef7c998fbe6ea5d89bb27bcff1549d55be3c93490e86d",
            ),
        ] {
            shown(&outcome.message(), digest);
        }
    }

    #[test]
    fn a_key_of_another_length_or_form_is_refused() {
        // This crate checks the length and the first byte. The broker checks the curve.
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
