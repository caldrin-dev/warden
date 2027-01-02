//! Who may do what needs no phone: start over, and later link a first phone. The choice is stored
//! when the database is prepared, and never comes from who calls.

use std::fmt;
use std::str::FromStr;

use warden_broker_proto::Id;
use warden_broker_proto::approver::DeviceKey;

use crate::approver::device_key::{CheckedDeviceKey, signature_in};

/// Who may start over and link a first phone, as stored when the database was prepared.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Administrator {
    /// Whoever is root, or the user of the owner role.
    Root,
    /// The root helper that signs with this key, once the system asked for a password.
    Helper(HelperKey),
}

/// The public key of a root helper: a point on P-256.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HelperKey(CheckedDeviceKey);

impl FromStr for Administrator {
    type Err = &'static str;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        const NEITHER: &str = "an administrator is `root`, or the public key of the root helper: the \
            65 bytes of a point on P-256, uncompressed, in base64";
        if text == "root" {
            return Ok(Self::Root);
        }
        let key: DeviceKey = text.parse().map_err(|_| NEITHER)?;
        let key = CheckedDeviceKey::try_from(key).map_err(|_| NEITHER)?;
        Ok(Self::Helper(HelperKey(key)))
    }
}

impl fmt::Display for Administrator {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Root => f.write_str("root"),
            Self::Helper(HelperKey(key)) => key.wire().fmt(f),
        }
    }
}

/// What the helper signed, as the caller brings it.
#[derive(Debug, Clone)]
pub struct Word {
    /// When it was signed, Unix seconds.
    pub signed_at: i64,
    /// `r` and `s` of the ECDSA signature, in base64.
    pub signature: String,
}

/// An operation with what it is about, which it writes by itself: no text of a caller gets into the
/// signed lines, and no operation can be checked with what another is about.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Operation {
    /// About the deployment that is given up, or about the lost one that is forgotten with it.
    StartOver(Id),
}

/// Why an operation is not allowed. None of these has a signature or a key in its text.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub(crate) enum NotAllowed {
    /// There is a helper, and no word of it.
    #[error(
        "this needs the word of the Mac's administrator, and to be root or the owner of the \
         database is not enough: do it in the Warden app, where the system asks for a password or \
         Touch ID each time"
    )]
    NoWord,
    /// There is a word, and no helper that could have given it.
    #[error(
        "the database stores `--administrator root`, so there is no helper whose signature could \
         count. If it was prepared with the key of a helper, another role changed that since: do not \
         go on with it, and restore the database from a backup, or make a new database"
    )]
    NoHelper,
    /// It was signed more than [`GOOD_FOR_SECS`] ago.
    #[error(
        "the administrator's word is more than 2 minutes old: get a new one from the Warden app"
    )]
    TooOld,
    /// It was signed more than [`AHEAD_SECS`] from now.
    #[error(
        "the administrator's word is dated more than 30 seconds ahead of this computer's clock: \
         set the clock right, then get a new one from the Warden app"
    )]
    TooEarly,
    /// The signature has not the form of one.
    #[error(
        "the signature of the administrator's word is not 64 bytes in base64: get a new one from \
         the Warden app"
    )]
    NoSignature,
    /// The signature is not this helper's, or not of this text.
    #[error(
        "the administrator's word is not for this: it is signed with another key than the stored \
         one, or for another operation, deployment or time. Get a new one from the Warden app"
    )]
    NotSigned,
}

/// For how long a word is good.
const GOOD_FOR_SECS: i64 = 120;

/// How far ahead of this program's clock a word may be.
const AHEAD_SECS: i64 = 30;

impl Administrator {
    /// Whether `word` allows `operation` on `deployment` at `now`. For [`Self::Root`] no word may
    /// be there: the system decided who can call.
    ///
    /// A word can be used again while it is good, unless what it is about is gone by then. That
    /// is for the operation to see to.
    pub(crate) fn check(
        &self,
        word: Option<&Word>,
        operation: &Operation,
        deployment: &Id,
        now: i64,
    ) -> Result<(), NotAllowed> {
        let (HelperKey(key), word) = match (self, word) {
            (Self::Root, None) => return Ok(()),
            (Self::Root, Some(_)) => return Err(NotAllowed::NoHelper),
            (Self::Helper(_), None) => return Err(NotAllowed::NoWord),
            (Self::Helper(key), Some(word)) => (key, word),
        };
        // The caller chose the time, so the difference can be more than an `i64` holds.
        let age = now.saturating_sub(word.signed_at);
        if age > GOOD_FOR_SECS {
            return Err(NotAllowed::TooOld);
        }
        if age < -AHEAD_SECS {
            return Err(NotAllowed::TooEarly);
        }
        let signature = signature_in(&word.signature).ok_or(NotAllowed::NoSignature)?;
        if key.verifies(&text(operation, deployment, word.signed_at), &signature) {
            Ok(())
        } else {
            Err(NotAllowed::NotSigned)
        }
    }
}

/// The text that is signed: five lines, each with its line feed. A helper builds the same.
#[must_use]
pub fn text(operation: &Operation, deployment: &Id, signed_at: i64) -> String {
    let (name, about) = match operation {
        Operation::StartOver(given_up) => ("start_over", given_up),
    };
    format!("warden-administrator-v1\n{name}\n{deployment}\n{about}\n{signed_at}\n")
}

#[cfg(test)]
mod tests {
    use base64::{Engine as _, engine::general_purpose::STANDARD};
    use p256::ecdsa::signature::Signer as _;
    use p256::ecdsa::{Signature, SigningKey};
    use warden_broker_proto::Id;
    use warden_broker_proto::approver::DeviceKey;

    use super::{Administrator, NotAllowed, Operation, Word, text};

    /// A key and a signature of [`DOCUMENTED`] that OpenSSL made.
    const KEY: &str =
        "BLSVACID4KoqQef/UVI7m66RH4+2SxBg284fndTI/BsQJgg2d+hrmSTBLLVQkqk2/9dTz9BL9hVuvXgtcpJBsqA=";
    const SIGNATURE: &str =
        "6T/d/gIl5q/tm0rQv2rU8qaOOkE3NiQVpyx8oWuUI9yoRgzlVqfy7MVsaIqfbV5wVz/CFoywFFUHNEELHVxgOA==";
    const DOCUMENTED: &str = "warden-administrator-v1\n\
        start_over\n\
        0123456789abcdef0123456789abcdef\n\
        0123456789abcdef0123456789abcdef\n\
        1800000000\n";
    const NOW: i64 = 1_800_000_000;

    fn id(text: &str) -> Id {
        Id::try_from(text.to_owned()).unwrap()
    }

    fn documented_id() -> Id {
        id("0123456789abcdef0123456789abcdef")
    }

    fn signing(scalar: u8) -> SigningKey {
        SigningKey::from_slice(&[scalar; 32]).unwrap()
    }

    fn helper(key: &SigningKey) -> Administrator {
        let point = key.verifying_key().to_sec1_bytes();
        let key = DeviceKey::try_from(point.as_ref()).unwrap();
        key.to_string().parse().unwrap()
    }

    fn signed(key: &SigningKey, signed_at: i64, text: &str) -> Word {
        let signature: Signature = key.sign(text.as_bytes());
        Word {
            signed_at,
            signature: STANDARD.encode(signature.to_bytes()),
        }
    }

    #[test]
    fn the_text_is_the_documented_one() {
        let id = documented_id();
        let operation = Operation::StartOver(id.clone());
        assert_eq!(text(&operation, &id, NOW), DOCUMENTED);
        let word = Word {
            signed_at: NOW,
            signature: SIGNATURE.to_owned(),
        };
        let administrator: Administrator = KEY.parse().unwrap();
        assert_eq!(
            administrator.check(Some(&word), &operation, &id, NOW),
            Ok(())
        );
    }

    /// What the operation is about has a line of its own, apart from the deployment in use.
    #[test]
    fn the_text_tells_the_deployment_from_what_it_is_about() {
        let about = id("fedcba9876543210fedcba9876543210");
        let text = text(&Operation::StartOver(about), &documented_id(), NOW);
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines[2], "0123456789abcdef0123456789abcdef");
        assert_eq!(lines[3], "fedcba9876543210fedcba9876543210");
    }

    #[test]
    fn a_word_for_something_else_is_refused() {
        let (key, id) = (signing(7), documented_id());
        let administrator = helper(&key);
        let operation = Operation::StartOver(id.clone());
        let good = text(&operation, &id, NOW);
        let other = Id::random();
        let refusal = |word: &Word| {
            let refused = administrator
                .check(Some(word), &operation, &id, NOW)
                .unwrap_err();
            let said = refused.to_string();
            assert!(
                word.signature.is_empty() || !said.contains(&word.signature),
                "{said}"
            );
            assert!(!said.contains(&administrator.to_string()), "{said}");
            refused
        };

        for (what, word) in [
            ("another key", signed(&signing(8), NOW, &good)),
            (
                "another deployment",
                signed(&key, NOW, &text(&operation, &other, NOW)),
            ),
            (
                "about another",
                signed(&key, NOW, &text(&Operation::StartOver(other), &id, NOW)),
            ),
            ("a changed time", signed(&key, NOW - 1, &good)),
        ] {
            assert_eq!(refusal(&word), NotAllowed::NotSigned, "{what}");
        }
        for name in ["begin_first_phone", "confirm_first_phone", "begin_recovery"] {
            let text = good.replace("\nstart_over\n", &format!("\n{name}\n"));
            assert_ne!(text, good);
            assert_eq!(
                refusal(&signed(&key, NOW, &text)),
                NotAllowed::NotSigned,
                "{name}"
            );
        }
        for signature in [String::new(), STANDARD.encode([1; 63])] {
            let word = Word {
                signed_at: NOW,
                signature,
            };
            assert_eq!(refusal(&word), NotAllowed::NoSignature);
        }
    }

    #[test]
    fn a_word_is_good_for_two_minutes() {
        let (key, id) = (signing(7), documented_id());
        let administrator = helper(&key);
        let operation = Operation::StartOver(id.clone());
        for (signed_at, expected) in [
            (i64::MIN, Err(NotAllowed::TooOld)),
            (NOW - 121, Err(NotAllowed::TooOld)),
            (NOW - 120, Ok(())),
            (NOW, Ok(())),
            (NOW + 30, Ok(())),
            (NOW + 31, Err(NotAllowed::TooEarly)),
            (i64::MAX, Err(NotAllowed::TooEarly)),
        ] {
            let word = signed(&key, signed_at, &text(&operation, &id, signed_at));
            let checked = administrator.check(Some(&word), &operation, &id, NOW);
            assert_eq!(checked, expected, "{signed_at}");
        }
    }

    #[test]
    fn without_a_word_only_root_passes_and_with_one_only_a_helper() {
        let (key, id) = (signing(7), documented_id());
        let operation = Operation::StartOver(id.clone());
        let word = signed(&key, NOW, &text(&operation, &id, NOW));
        let helper = helper(&key);
        assert_eq!(helper.check(Some(&word), &operation, &id, NOW), Ok(()));
        let refused = helper.check(None, &operation, &id, NOW).unwrap_err();
        assert!(refused.to_string().contains("the Warden app"), "{refused}");
        assert_eq!(
            Administrator::Root.check(None, &operation, &id, NOW),
            Ok(())
        );
        assert_eq!(
            Administrator::Root.check(Some(&word), &operation, &id, NOW),
            Err(NotAllowed::NoHelper)
        );
    }

    #[test]
    fn a_word_that_does_not_count_says_where_to_get_one() {
        for refused in [
            NotAllowed::NoWord,
            NotAllowed::TooOld,
            NotAllowed::TooEarly,
            NotAllowed::NoSignature,
            NotAllowed::NotSigned,
        ] {
            assert!(refused.to_string().contains("the Warden app"), "{refused}");
        }
        // Another role may have put `root` there, so this names no way without a word.
        let refused = NotAllowed::NoHelper.to_string();
        assert!(!refused.contains("without"), "{refused}");
        assert!(refused.contains("make a new database"), "{refused}");
    }

    #[test]
    fn an_administrator_has_one_text() {
        for text in ["root", KEY] {
            assert_eq!(text.parse::<Administrator>().unwrap().to_string(), text);
        }
        let point = STANDARD.decode(KEY).unwrap();
        let mut off_the_curve = point.clone();
        off_the_curve[64] ^= 1;
        for text in [
            String::new(),
            "Root".to_owned(),
            " root".to_owned(),
            format!("{KEY}\n"),
            KEY.trim_end_matches('=').to_owned(),
            STANDARD.encode(&point[..64]),
            STANDARD.encode(off_the_curve),
        ] {
            assert!(text.parse::<Administrator>().is_err(), "{text:?}");
        }
    }
}
