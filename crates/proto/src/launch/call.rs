//! The wire form of a call: one action that a trusted app asks the broker to make for a launch,
//! once a person approved it on a screen that shows what is sent. None of these types conveys
//! an approval.
//!
//! The app describes the call first and hands over its bytes when it is approved. So nothing
//! here is proof of what the bytes do: the broker derives [`Call`] from them again before it
//! sends them, and [`Operation::verify_bytes`](crate::operation::Operation::verify_bytes) holds
//! them to the digest that was approved. See `docs/proxy-operation.md`.

use serde::{Deserialize, Deserializer, Serialize, de};
use sha2::{Digest as _, Sha256};

use super::Status;
use crate::{
    Ended, Fingerprint, Id, ParseError, SessionLabel,
    github_permissions::Permission,
    is_hidden_char,
    operation::{Digest, frame},
    release::RepoName,
};

#[cfg(test)]
mod tests;

const fn invalid(reason: &'static str) -> ParseError {
    ParseError::new("call", reason)
}

/// Bytes as a person is shown them: their exact text, or only their size and hash.
///
/// They are text if they are at most [`Self::MAX`] bytes of UTF-8 and each character shows as
/// itself: a line feed, a tab, or one that [`is_hidden_char`] does not name. Otherwise a body
/// could show as one thing and be another. Whoever shows the text still escapes it for its
/// screen, and keeps its line breaks and gaps from passing for the screen's own words.
///
/// [`Self::of`] alone makes one. One that is read has the text of its size and hash, or none.
/// Without a text it says nothing of why: an app can leave out one that could be shown.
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
            .filter(|text| text.chars().all(shows));
        Self {
            // No platform has a longer slice than a u64 counts.
            bytes: u64::try_from(bytes.len()).unwrap_or(u64::MAX),
            sha256: Digest::of(bytes),
            text: text.map(str::to_owned),
        }
    }
}

/// Whether `c` shows as itself in a text of several lines.
fn shows(c: char) -> bool {
    matches!(c, '\n' | '\t') || !is_hidden_char(c)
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
        let of_text = text.as_ref().map(|text| Self::of(text.as_bytes()));
        let shown = Self {
            bytes,
            sha256,
            text,
        };
        match of_text {
            Some(of_text) if of_text != shown => Err(invalid(
                "the text is not that of the bytes, or not one to show",
            )),
            _ => Ok(shown),
        }
    }
}

/// Longest path, as the broker sends one.
const PATH_MAX: usize = 512;
/// Longest query, as the broker sends one.
const QUERY_MAX: usize = 4096;
/// Longest list of rights, as the broker takes one.
const RIGHT_MAX: usize = 1024;
/// Longest that an answer about a call is held back, in seconds.
const WAIT_MAX: u8 = 30;

/// Reads a string that `holds`. The error says `why` not, without the string.
fn read<'de, D: Deserializer<'de>>(
    input: D,
    holds: impl FnOnce(&str) -> bool,
    why: &'static str,
) -> Result<String, D::Error> {
    let text = String::deserialize(input)?;
    if holds(&text) {
        Ok(text)
    } else {
        Err(de::Error::custom(invalid(why)))
    }
}

fn method<'de, D: Deserializer<'de>>(input: D) -> Result<String, D::Error> {
    let known =
        |method: &str| matches!(method, "GET" | "HEAD" | "POST" | "PUT" | "PATCH" | "DELETE");
    read(
        input,
        known,
        "method must be GET, HEAD, POST, PUT, PATCH or DELETE",
    )
}

fn path<'de, D: Deserializer<'de>>(input: D) -> Result<String, D::Error> {
    let plain = |path: &str| {
        path.len() <= PATH_MAX
            && path.starts_with('/')
            && path
                .bytes()
                .all(|b| b.is_ascii_graphic() && !b"?#\\;%".contains(&b))
    };
    read(
        input,
        plain,
        "path must start with / and be at most 512 printable ASCII characters without ?, #, \\, \
         ; or %",
    )
}

fn query<'de, D: Deserializer<'de>>(input: D) -> Result<String, D::Error> {
    let plain = |query: &str| {
        query.len() <= QUERY_MAX
            && query
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"-._~=&%+,:/".contains(&b))
    };
    read(
        input,
        plain,
        "query must be at most 4096 ASCII letters, digits or -._~=&%+,:/",
    )
}

fn right<'de, D: Deserializer<'de>>(input: D) -> Result<String, D::Error> {
    let sorted = |rights: &str| {
        let mut last = "";
        rights.len() <= RIGHT_MAX
            && rights.split(',').all(|right| {
                let follows = last < right && right.parse::<Permission>().is_ok();
                last = right;
                follows
            })
    };
    read(
        input,
        sorted,
        "right must be GitHub permissions such as issues:write, sorted and each once, in at most \
         1024 bytes",
    )
}

fn wait<'de, D: Deserializer<'de>>(input: D) -> Result<u8, D::Error> {
    let seconds = u8::deserialize(input)?;
    if seconds <= WAIT_MAX {
        Ok(seconds)
    } else {
        Err(de::Error::custom(invalid("wait must be 0 to 30 seconds")))
    }
}

/// All that a person is shown of what a call does.
///
/// The form of each part is no wider than what the broker can send, and that is all that
/// reading one checks. Whether the call is one that warden knows, and needs this right, the
/// broker tells from its bytes.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum Call {
    /// One call of GitHub's API.
    Github {
        #[serde(deserialize_with = "method")]
        method: String,
        /// Without the query.
        #[serde(deserialize_with = "path")]
        path: String,
        /// Without the question mark. Empty if there is none.
        #[serde(deserialize_with = "query")]
        query: String,
        /// The permissions that it needs, such as `contents:read,issues:write`.
        #[serde(deserialize_with = "right")]
        right: String,
        body: Shown,
    },
}

impl Call {
    /// What is stored of it.
    #[must_use]
    pub fn action(&self) -> CallAction {
        match self {
            Self::Github {
                method,
                path,
                right,
                ..
            } => CallAction::Github {
                method: method.clone(),
                path: path.clone(),
                right: right.clone(),
            },
        }
    }
}

/// What a [`Call`] does, without what it sends: a query and a body can hold secrets.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum CallAction {
    Github {
        #[serde(deserialize_with = "method")]
        method: String,
        /// Without the query.
        #[serde(deserialize_with = "path")]
        path: String,
        #[serde(deserialize_with = "right")]
        right: String,
    },
}

/// Asks for one call.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreateCall {
    pub generation: Id,
    /// Names the call: asking again with the same one asks nobody twice.
    pub nonce: Id,
    pub repository: RepoName,
    pub call: Call,
    /// SHA-256 of the exact bytes that the app hands over once the call is approved.
    pub digest: Digest,
}

/// What became of a call that was asked for.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case", deny_unknown_fields)]
pub enum Decided {
    /// It may be sent, before `use_before` in Unix seconds.
    Approved {
        operation: Id,
        request: Id,
        /// The rule that approved it, if a person did not.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        rule: Option<Id>,
        use_before: i64,
    },
    /// A person is asked, until `expires_at` in Unix seconds.
    Waiting {
        operation: Id,
        request: Id,
        fingerprint: Fingerprint,
        expires_at: i64,
    },
    /// Nobody is asked.
    Refused { reason: RefusedCall },
}

/// Why nobody is asked about a call.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RefusedCall {
    /// The project may not ask for it.
    NotEnrolled,
}

/// Names a call that was asked for.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CallReference {
    pub generation: Id,
    pub operation: Id,
    /// How long the answer may be held back until something changes: 0 to 30 seconds.
    #[serde(default, deserialize_with = "wait")]
    pub wait: u8,
}

/// Where a call stands.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CallStatus {
    pub status: Status,
    pub request: Id,
    /// The rule that approved it, if one did.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rule: Option<Id>,
    /// What ended it before it was sent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ended: Option<Ended>,
    /// The end of the time in which an approved call may be sent, in Unix seconds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub use_before: Option<i64>,
}

/// One call that a trusted app asks for, as its request stores it. It holds no query, body,
/// command or credential.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CallAccess {
    pub app: Id,
    pub project: Id,
    /// What the app calls the project. Warden knows it by its ID.
    pub project_label: SessionLabel,
    pub repository: RepoName,
    /// GitHub's, for a call of GitHub.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub repository_id: Option<u64>,
    pub session: Id,
    /// The launch it belongs to.
    pub generation: Id,
    pub action: CallAction,
    /// That of [`CreateCall`]. It is not the digest of the [`Operation`], which commits to this
    /// through [`Self::commitment`].
    ///
    /// [`Operation`]: crate::operation::Operation
    pub digest: Digest,
}

impl CallAccess {
    /// Commits to this and to all of `shown`, the call as the person who decides sees it: also
    /// to the query and the body, which are not stored. It goes into
    /// [`Scope::call`](crate::operation::Scope::call), so that an approval is of what was shown.
    ///
    /// # Errors
    /// If `shown` does something else than what this stores.
    pub fn commitment(&self, shown: &Call) -> Result<Digest, ParseError> {
        if shown.action() != self.action {
            return Err(invalid("what is shown is not what is stored"));
        }
        let unwritable = |_| invalid("it has no JSON form");
        let mut hash = Sha256::new();
        hash.update(b"warden-launcher-call-v1\0");
        frame(&mut hash, &serde_json::to_vec(self).map_err(unwritable)?)?;
        frame(&mut hash, &serde_json::to_vec(shown).map_err(unwritable)?)?;
        hex::encode(hash.finalize()).parse()
    }
}
