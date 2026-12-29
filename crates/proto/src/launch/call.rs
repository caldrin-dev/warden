//! The wire form of a call: one action that a trusted app asks the broker to make for a launch,
//! once a person approved it on a screen that shows what is sent. None of these types conveys
//! an approval.
//!
//! The app describes the call first and hands over its bytes when it is approved. So nothing
//! here is proof of what the bytes do: before the broker sends them, it derives [`Call`] from
//! them, commits to that with [`CallAccess::live_commitment`], and holds both to what was
//! approved with [`Operation::verify_bytes`](crate::operation::Operation::verify_bytes). See
//! `docs/proxy-operation.md`.

use serde::{Deserialize, Deserializer, Serialize, de};
use sha2::{Digest as _, Sha256};

use super::Status;
use crate::{
    Ended, Fingerprint, Id, ParseError, SecretName, SessionLabel, TargetName, UnixUser,
    free_text::shows_exactly,
    github_permissions::Permission,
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
    fn check(&self) -> Result<(), ParseError> {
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

/// Longest path of a call, in bytes.
const PATH_MAX: usize = 512;
/// Longest query of a call, in bytes.
const QUERY_MAX: usize = 4096;
/// Most headers of a call to a service.
const HEADERS_MAX: usize = 100;
/// Most bytes of their names and values together, as of a text that is shown.
const HEADERS_MAX_BYTES: usize = Shown::MAX;
/// Longest command, in bytes.
const COMMAND_MAX: usize = 32 * 1024;
/// Longest list of rights of a call, in bytes.
const RIGHTS_MAX: usize = 1024;
/// Longest name of a branch, in bytes.
const BRANCH_MAX: usize = 240;
/// Longest that an answer about a call is held back, in seconds.
const WAIT_MAX: u8 = 30;
/// Longest name of the branch of a push that an app describes, in bytes: with a longer one an
/// approval page has no room beside its buttons to say that the commits are not shown.
const PUSHED_MAX: usize = 120;

// The broker's own checks of a call start with those that follow, and add their stricter rules.

/// Whether a call of GitHub's API can have this method.
#[must_use]
pub fn is_method(method: &str) -> bool {
    matches!(method, "GET" | "HEAD" | "POST" | "PUT" | "PATCH" | "DELETE")
}

/// Whether `path` has the form of the path of a call. The broker takes fewer: none with an empty
/// or a dot segment.
#[must_use]
pub fn is_path(path: &str) -> bool {
    path.len() <= PATH_MAX
        && path.starts_with('/')
        && path
            .bytes()
            .all(|b| b.is_ascii_graphic() && !b"?#\\;%".contains(&b))
}

/// Whether `query`, without the question mark, has the form of the query of a call. The broker
/// takes fewer: only parameters that it knows, each once.
#[must_use]
pub fn is_query(query: &str) -> bool {
    query.len() <= QUERY_MAX
        && query
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-._~=&%+,:/".contains(&b))
}

/// Whether `query`, without the question mark, has the form of the query of a call to a service. It
/// is what a URL takes as it is, so that what is shown is what is sent: a URL has quotes, `<` and
/// `>` written in another way.
#[must_use]
pub fn is_service_query(query: &str) -> bool {
    query.len() <= QUERY_MAX
        && query
            .bytes()
            .all(|b| b.is_ascii_graphic() && !b"#\\\"'<>".contains(&b))
}

/// Whether `headers` have the form of the headers of a call to a service, each a name and a value.
/// The broker takes fewer: none that carries a credential, or that frames or routes the call. A
/// space at either end of a value would not arrive.
#[must_use]
pub fn is_headers(headers: &[(String, String)]) -> bool {
    let bytes = headers.iter().map(|(name, value)| name.len() + value.len());
    headers.len() <= HEADERS_MAX
        && bytes.sum::<usize>() <= HEADERS_MAX_BYTES
        && headers.iter().all(|(name, value)| {
            !name.is_empty()
                && name
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b))
                && value.bytes().all(|b| b == b' ' || b.is_ascii_graphic())
                && value.trim_matches(' ') == value
        })
}

/// Whether `command` can be the one of a call over SSH. It is shown whole or not at all, so each of
/// its characters shows as itself, as in the text of a [`Shown`].
#[must_use]
pub fn is_command(command: &str) -> bool {
    command.len() <= COMMAND_MAX && !command.trim().is_empty() && shows_exactly(command)
}

/// Whether `rights` are GitHub permissions with a comma between them, sorted and each once. Each
/// is compared as its whole `name:level` string, byte by byte: `a0:read` comes before `a:read`,
/// and `issues:read,issues:write` is taken. The broker takes fewer: none that is sensitive, and
/// none that does not go with the method.
#[must_use]
pub fn is_rights(rights: &str) -> bool {
    let mut last = "";
    rights.len() <= RIGHTS_MAX
        && rights.split(',').all(|right| {
            let follows = last < right && right.parse::<Permission>().is_ok();
            last = right;
            follows
        })
}

/// Whether `branch` has the form of the name of a branch, without `refs/heads/`. The push that an
/// app describes has a shorter one, and the broker takes none that starts as a main or a release
/// branch does.
#[must_use]
pub fn is_branch(branch: &str) -> bool {
    branch.len() <= BRANCH_MAX
        && !branch.ends_with('.')
        && !branch.contains("..")
        && !branch.eq_ignore_ascii_case("HEAD")
        && !branch.starts_with('-')
        && branch.split('/').all(|part| {
            !part.is_empty()
                && !part.starts_with('.')
                && !part.to_ascii_lowercase().ends_with(".lock")
                && part
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
        })
}

/// Whether the push that an app describes can be to `branch`, as far as its form says.
#[must_use]
pub fn is_pushed_branch(branch: &str) -> bool {
    branch.len() <= PUSHED_MAX && is_branch(branch)
}

/// Whether `id` has the form of the ID of a commit, 40 lower-case hexadecimal characters. That of
/// no commit, 40 zeros, has it too.
#[must_use]
pub fn is_commit(id: &str) -> bool {
    id.len() == 40
        && id
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
}

/// The error if a part does not hold says `why`, without the part.
const fn check(holds: bool, why: &'static str) -> Result<(), ParseError> {
    if holds { Ok(()) } else { Err(invalid(why)) }
}

fn check_method(method: &str) -> Result<(), ParseError> {
    check(
        is_method(method),
        "method must be GET, HEAD, POST, PUT, PATCH or DELETE",
    )
}

fn check_path(path: &str) -> Result<(), ParseError> {
    check(
        is_path(path),
        "path must start with / and be at most 512 printable ASCII characters without ?, #, \\, \
         ; or %",
    )
}

fn check_query(query: &str) -> Result<(), ParseError> {
    check(
        is_query(query),
        "query must be at most 4096 ASCII letters, digits or -._~=&%+,:/",
    )
}

fn check_service_query(query: &str) -> Result<(), ParseError> {
    check(
        is_service_query(query),
        "query must be at most 4096 printable ASCII characters without space, #, \\, quotes, < or >",
    )
}

fn check_headers(headers: &[(String, String)]) -> Result<(), ParseError> {
    check(
        is_headers(headers),
        "headers must be at most 100, and 8192 bytes together, each the name of a header and a \
         value of printable ASCII characters that neither starts nor ends with a space",
    )
}

fn check_command(command: &str) -> Result<(), ParseError> {
    check(
        is_command(command),
        "command must be at most 32 KiB of text that is not blank and in which each character \
         shows as itself",
    )
}

fn check_right(right: &str) -> Result<(), ParseError> {
    check(
        is_rights(right),
        "right must be GitHub permissions such as issues:write, sorted and each once, in at most \
         1024 bytes",
    )
}

fn check_branch(branch: &str) -> Result<(), ParseError> {
    check(
        is_pushed_branch(branch),
        "branch must be the name of a branch: at most 120 ASCII letters, digits or ._-/, and one \
             that git takes",
    )
}

fn check_commit(id: &str) -> Result<(), ParseError> {
    check(
        is_commit(id),
        "old and new must be 40 lower-case hexadecimal characters",
    )
}

fn check_pack(pack: &Shown) -> Result<(), ParseError> {
    check(pack.text.is_none(), "a pack has no text")
}

/// Reads a string that passes `check`.
fn read<'de, D: Deserializer<'de>>(
    input: D,
    check: fn(&str) -> Result<(), ParseError>,
) -> Result<String, D::Error> {
    let text = String::deserialize(input)?;
    check(&text).map_err(de::Error::custom)?;
    Ok(text)
}

fn method<'de, D: Deserializer<'de>>(input: D) -> Result<String, D::Error> {
    read(input, check_method)
}

fn path<'de, D: Deserializer<'de>>(input: D) -> Result<String, D::Error> {
    read(input, check_path)
}

fn query<'de, D: Deserializer<'de>>(input: D) -> Result<String, D::Error> {
    read(input, check_query)
}

fn service_query<'de, D: Deserializer<'de>>(input: D) -> Result<String, D::Error> {
    read(input, check_service_query)
}

fn headers<'de, D: Deserializer<'de>>(input: D) -> Result<Vec<(String, String)>, D::Error> {
    let headers = Vec::deserialize(input)?;
    check_headers(&headers).map_err(de::Error::custom)?;
    Ok(headers)
}

fn command<'de, D: Deserializer<'de>>(input: D) -> Result<String, D::Error> {
    read(input, check_command)
}

fn right<'de, D: Deserializer<'de>>(input: D) -> Result<String, D::Error> {
    read(input, check_right)
}

fn branch<'de, D: Deserializer<'de>>(input: D) -> Result<String, D::Error> {
    read(input, check_branch)
}

fn commit<'de, D: Deserializer<'de>>(input: D) -> Result<String, D::Error> {
    read(input, check_commit)
}

fn pack<'de, D: Deserializer<'de>>(input: D) -> Result<Shown, D::Error> {
    let pack = Shown::deserialize(input)?;
    check_pack(&pack).map_err(de::Error::custom)?;
    Ok(pack)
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
/// Reading one checks the form of each part, as [`Self::check`] does. Whether the call is one
/// that warden knows, and needs this right, the broker tells from its bytes.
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
    /// One request of a git fetch. What it asks git for is not shown, only that it can change
    /// nothing. The approval is still of its exact bytes, by [`CreateCall::digest`].
    Fetch {},
    /// The list of branches and tags that git gives to whoever is about to push. Its bytes are also
    /// those that ask for the list of a fetch, so only this says which of the two was approved.
    PushRefs {},
    /// One update of one branch by a git push. What the commits hold is not shown.
    Push {
        /// Without `refs/heads/`.
        #[serde(deserialize_with = "branch")]
        branch: String,
        /// The commit that the branch is at. It is 40 zeros for a branch that the push creates.
        #[serde(deserialize_with = "commit")]
        old: String,
        #[serde(deserialize_with = "commit")]
        new: String,
        /// The commits and files as git packs them. It never has a text.
        #[serde(deserialize_with = "pack")]
        pack: Shown,
    },
    /// One call of a service, with the credential that the broker has for it.
    Api {
        service: SecretName,
        #[serde(deserialize_with = "method")]
        method: String,
        /// Without the query.
        #[serde(deserialize_with = "path")]
        path: String,
        /// Without the question mark. Empty if there is none.
        #[serde(deserialize_with = "service_query")]
        query: String,
        /// Each a name and a value, in the order in which they are sent.
        #[serde(deserialize_with = "headers")]
        headers: Vec<(String, String)>,
        body: Shown,
    },
    /// One command on an SSH target, by the login that the broker has for it.
    Ssh {
        target: TargetName,
        user: UnixUser,
        /// All of it, as it is what runs.
        #[serde(deserialize_with = "command")]
        command: String,
        /// What the command gets as its standard input.
        stdin: Shown,
    },
}

impl Call {
    /// Checks one that was made in code as reading does, so that what is approved can be stored
    /// and read again.
    ///
    /// # Errors
    /// If a part does not have its form, the body has a text that is not that of its bytes, or a pack
    /// has one.
    pub fn check(&self) -> Result<(), ParseError> {
        match self {
            Self::Github {
                method,
                path,
                query,
                right,
                body,
            } => {
                check_method(method)?;
                check_path(path)?;
                check_query(query)?;
                check_right(right)?;
                body.check()
            }
            Self::Fetch {} | Self::PushRefs {} => Ok(()),
            Self::Push {
                branch,
                old,
                new,
                pack,
            } => {
                check_branch(branch)?;
                check_commit(old)?;
                check_commit(new)?;
                check_pack(pack)
            }
            Self::Api {
                service: _,
                method,
                path,
                query,
                headers,
                body,
            } => {
                check_method(method)?;
                check_path(path)?;
                check_service_query(query)?;
                check_headers(headers)?;
                body.check()
            }
            Self::Ssh { command, stdin, .. } => {
                check_command(command)?;
                stdin.check()
            }
        }
    }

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
            Self::Fetch {} => CallAction::Fetch {},
            Self::PushRefs {} => CallAction::PushRefs {},
            Self::Push { branch, .. } => CallAction::Push {
                branch: branch.clone(),
            },
            Self::Api {
                service,
                method,
                path,
                ..
            } => CallAction::Api {
                service: service.clone(),
                method: method.clone(),
                path: path.clone(),
            },
            Self::Ssh { target, user, .. } => CallAction::Ssh {
                target: target.clone(),
                user: user.clone(),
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
    Fetch {},
    PushRefs {},
    Push {
        /// Without `refs/heads/`.
        #[serde(deserialize_with = "branch")]
        branch: String,
    },
    Api {
        service: SecretName,
        #[serde(deserialize_with = "method")]
        method: String,
        /// Without the query.
        #[serde(deserialize_with = "path")]
        path: String,
    },
    Ssh {
        target: TargetName,
        user: UnixUser,
    },
}

impl CallAction {
    /// Who gets the call, as a person knows it.
    #[must_use]
    pub fn provider_name(&self) -> &str {
        match self {
            Self::Github { .. } | Self::Fetch {} | Self::PushRefs {} | Self::Push { .. } => {
                "GitHub"
            }
            Self::Api { service, .. } => service.as_str(),
            Self::Ssh { target, .. } => target.as_str(),
        }
    }

    /// The GitHub permissions that it needs, such as `contents:read,issues:write`. `None` if it
    /// does not go to GitHub.
    #[must_use]
    pub fn rights(&self) -> Option<&str> {
        match self {
            Self::Github { right, .. } => Some(right),
            Self::Fetch {} => Some("contents:read"),
            // GitHub gives the list of a push only to whoever may write.
            Self::PushRefs {} | Self::Push { .. } => Some("contents:write"),
            Self::Api { .. } | Self::Ssh { .. } => None,
        }
    }
}

/// Asks for one call. All of it is what the app says. A [`Shown`] without a text can have a false
/// size or leave out a text that could be shown, so the broker compares the body with the real one
/// before it sends anything.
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

/// One call that a trusted app asks for, as its request stores it. It holds no query, header, body,
/// command or credential.
///
/// Its digest is still a plain SHA-256 of the call's bytes, without a salt, and it is stored and
/// printed with `Debug`. Whoever sees it can confirm a guess of the bytes, so a body that is easy
/// to guess is not hidden by it.
///
/// Reading one takes a label by the rules for stored text, which let some blank characters
/// through. Whoever makes one from what an app sent applies the rules for new text to the label.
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
    /// This is for the scope that a person is asked about. When the call is sent, that of the live
    /// scope comes from [`Self::live_commitment`] alone.
    ///
    /// # Errors
    /// If `shown` could not be read, or does something else than what this stores.
    pub fn commitment(&self, shown: &Call) -> Result<Digest, ParseError> {
        shown.check()?;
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

    /// [`Self::commitment`] when the call is about to be sent: the only way to obtain
    /// [`Scope::call`] of the `live` scope that [`Operation::verify_bytes`] takes. The scope that
    /// was approved is never passed as the live one, as it would agree with itself.
    ///
    /// `derived` is what the broker reads in `bytes`, with [`Shown::of`] the real body. It is
    /// never what the app described: the app could describe a harmless call and give the digest
    /// of the bytes of another. This cannot check that `derived` was read from `bytes`: that is
    /// the caller's duty.
    ///
    /// The result is that of the approved scope only if the person was shown `derived`.
    /// [`Operation::verify_bytes`] compares the two.
    ///
    /// [`Scope::call`]: crate::operation::Scope::call
    /// [`Operation::verify_bytes`]: crate::operation::Operation::verify_bytes
    ///
    /// # Errors
    /// If `bytes` are not those that this was stored for, or `derived` could not be read or does
    /// something else than what this stores.
    pub fn live_commitment(&self, derived: &Call, bytes: &[u8]) -> Result<Digest, ParseError> {
        if self.digest != Digest::of(bytes) {
            return Err(invalid("the bytes are not those that were asked for"));
        }
        self.commitment(derived)
    }
}
