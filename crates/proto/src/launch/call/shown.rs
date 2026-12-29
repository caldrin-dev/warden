//! What a person is shown of the bytes of a call.

use serde::{Deserialize, Serialize};

use super::invalid;
use crate::{ParseError, free_text::shows_exactly, operation::Digest};

/// Bytes as a person is shown them: their exact text, or only their size and hash.
///
/// They are text if they are at most [`Self::MAX`] bytes of UTF-8 and each character shows as
/// itself. Otherwise a body could show as one thing and be another. Beside line feeds and tabs,
/// a text holds no:
///
/// - control character, and nothing else that [`is_hidden_char`](crate::is_hidden_char) names:
///   invisible, blank and unassigned characters, and line and paragraph separators;
/// - combining mark (Mn, Mc, Me), and so no presentation selector (U+FE0E, U+FE0F), not even
///   after an emoji;
/// - space (general category Zs) but U+0020;
/// - private-use character (Co).
///
/// Text in a script that needs marks, and an accent written as a character of its own, are so
/// shown as size and hash.
///
/// `docs/proxy-operation.md` has the exact code points. Whoever shows the text still escapes it
/// for its screen, and keeps its line breaks and gaps from passing for the screen's own words.
/// It also forces left-to-right order: right-to-left letters are in the text as they are, and
/// can reorder the digits and punctuation beside them without any control character.
///
/// [`Self::of`] alone makes one with a text. One that is read has the text of its size and hash, or none.
/// Without a text nothing about it is checked. The size can be false, and an app can leave out a
/// text that could be shown. So the broker compares it with [`Self::of`] the real bytes before
/// anyone is asked.
///
/// It has no `Debug`, as it can hold secrets. So have the types that hold one.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "Claimed")]
#[non_exhaustive]
pub struct Shown {
    pub bytes: u64,
    pub sha256: Digest,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub text: Option<String>,
}

impl Shown {
    /// The longest text, in bytes.
    pub const MAX: usize = 8 * 1024;

    #[must_use]
    pub fn of(bytes: &[u8]) -> Self {
        let text = (bytes.len() <= Self::MAX)
            .then(|| std::str::from_utf8(bytes).ok())
            .flatten()
            .filter(|text| shows_exactly(text));
        Self {
            text: text.map(str::to_owned),
            ..Self::unshown(bytes)
        }
    }

    /// `bytes` by their size and hash alone, also if their text could be shown.
    #[must_use]
    pub fn unshown(bytes: &[u8]) -> Self {
        Self {
            // No platform has a longer slice than a u64 counts.
            bytes: u64::try_from(bytes.len()).unwrap_or(u64::MAX),
            sha256: Digest::of(bytes),
            text: None,
        }
    }

    /// Checks that a text, if there is one, is what [`Self::of`] gives for its bytes.
    pub(super) fn check(&self) -> Result<(), ParseError> {
        let text = self.text.as_ref();
        if text.is_none_or(|text| Self::of(text.as_bytes()) == *self) {
            Ok(())
        } else {
            Err(invalid(
                "the text is not that of the bytes, or not one to show",
            ))
        }
    }
}

/// A [`Shown`] as someone else wrote it.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Claimed {
    bytes: u64,
    sha256: Digest,
    #[serde(default)]
    text: Option<String>,
}

impl TryFrom<Claimed> for Shown {
    type Error = ParseError;

    fn try_from(claimed: Claimed) -> Result<Self, Self::Error> {
        let Claimed {
            bytes,
            sha256,
            text,
        } = claimed;
        let shown = Self {
            bytes,
            sha256,
            text,
        };
        shown.check()?;
        Ok(shown)
    }
}
