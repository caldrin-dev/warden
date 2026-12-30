//! The form that each part of a call has, checked by itself and while it is read.

use serde::{Deserialize, Deserializer, de};

use super::{CallAction, Shown, invalid};
use crate::{ParseError, free_text::shows_exactly, github_permissions::Permission};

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
/// Longest commit object that is signed for a launch, in bytes.
pub const MAX_COMMIT_BYTES: usize = 256 * 1024;
/// Longest list of rights of a call, in bytes.
const RIGHTS_MAX: usize = 1024;
/// Longest name of a branch, in bytes.
const BRANCH_MAX: usize = 240;
/// Longest that an answer about a call is held back, in seconds.
const WAIT_MAX: u8 = 30;
/// Most calls that are checked at once.
const CHECKED_MAX: usize = 20;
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

pub(super) fn check_method(method: &str) -> Result<(), ParseError> {
    check(
        is_method(method),
        "method must be GET, HEAD, POST, PUT, PATCH or DELETE",
    )
}

pub(super) fn check_path(path: &str) -> Result<(), ParseError> {
    check(
        is_path(path),
        "path must start with / and be at most 512 printable ASCII characters without ?, #, \\, \
         ; or %",
    )
}

pub(super) fn check_query(query: &str) -> Result<(), ParseError> {
    check(
        is_query(query),
        "query must be at most 4096 ASCII letters, digits or -._~=&%+,:/",
    )
}

pub(super) fn check_service_query(query: &str) -> Result<(), ParseError> {
    check(
        is_service_query(query),
        "query must be at most 4096 printable ASCII characters without space, #, \\, quotes, < or >",
    )
}

pub(super) fn check_headers(headers: &[(String, String)]) -> Result<(), ParseError> {
    check(
        is_headers(headers),
        "headers must be at most 100, and 8192 bytes together, each the name of a header and a \
         value of printable ASCII characters that neither starts nor ends with a space",
    )
}

pub(super) fn check_command(command: &str) -> Result<(), ParseError> {
    check(
        is_command(command),
        "command must be at most 32 KiB of text that is not blank and in which each character \
         shows as itself",
    )
}

pub(super) fn check_right(right: &str) -> Result<(), ParseError> {
    check(
        is_rights(right),
        "right must be GitHub permissions such as issues:write, sorted and each once, in at most \
         1024 bytes",
    )
}

pub(super) fn check_branch(branch: &str) -> Result<(), ParseError> {
    check(
        is_pushed_branch(branch),
        "branch must be the name of a branch: at most 120 ASCII letters, digits or ._-/, and one \
             that git takes",
    )
}

pub(super) fn check_commit(id: &str) -> Result<(), ParseError> {
    check(
        is_commit(id),
        "old and new must be 40 lower-case hexadecimal characters",
    )
}

pub(super) fn check_pack(pack: &Shown) -> Result<(), ParseError> {
    check(pack.text.is_none(), "a pack has no text")
}

pub(super) fn check_object(object: &Shown) -> Result<(), ParseError> {
    let fits =
        usize::try_from(object.bytes).is_ok_and(|bytes| (1..=MAX_COMMIT_BYTES).contains(&bytes));
    check(fits, "a commit object must be 1 byte to 256 KiB")?;
    object.check()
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

pub(super) fn method<'de, D: Deserializer<'de>>(input: D) -> Result<String, D::Error> {
    read(input, check_method)
}

pub(super) fn path<'de, D: Deserializer<'de>>(input: D) -> Result<String, D::Error> {
    read(input, check_path)
}

pub(super) fn query<'de, D: Deserializer<'de>>(input: D) -> Result<String, D::Error> {
    read(input, check_query)
}

pub(super) fn service_query<'de, D: Deserializer<'de>>(input: D) -> Result<String, D::Error> {
    read(input, check_service_query)
}

pub(super) fn headers<'de, D: Deserializer<'de>>(
    input: D,
) -> Result<Vec<(String, String)>, D::Error> {
    let headers = Vec::deserialize(input)?;
    check_headers(&headers).map_err(de::Error::custom)?;
    Ok(headers)
}

pub(super) fn command<'de, D: Deserializer<'de>>(input: D) -> Result<String, D::Error> {
    read(input, check_command)
}

pub(super) fn right<'de, D: Deserializer<'de>>(input: D) -> Result<String, D::Error> {
    read(input, check_right)
}

pub(super) fn branch<'de, D: Deserializer<'de>>(input: D) -> Result<String, D::Error> {
    read(input, check_branch)
}

pub(super) fn commit<'de, D: Deserializer<'de>>(input: D) -> Result<String, D::Error> {
    read(input, check_commit)
}

pub(super) fn pack<'de, D: Deserializer<'de>>(input: D) -> Result<Shown, D::Error> {
    let pack = Shown::deserialize(input)?;
    check_pack(&pack).map_err(de::Error::custom)?;
    Ok(pack)
}

pub(super) fn object<'de, D: Deserializer<'de>>(input: D) -> Result<Shown, D::Error> {
    let object = Shown::deserialize(input)?;
    check_object(&object).map_err(de::Error::custom)?;
    Ok(object)
}

pub(super) fn checked<'de, D: Deserializer<'de>>(input: D) -> Result<Vec<CallAction>, D::Error> {
    let calls = Vec::deserialize(input)?;
    if (1..=CHECKED_MAX).contains(&calls.len()) {
        Ok(calls)
    } else {
        Err(de::Error::custom(invalid("a check is of 1 to 20 calls")))
    }
}

pub(super) fn wait<'de, D: Deserializer<'de>>(input: D) -> Result<u8, D::Error> {
    let seconds = u8::deserialize(input)?;
    if seconds <= WAIT_MAX {
        Ok(seconds)
    } else {
        Err(de::Error::custom(invalid("wait must be 0 to 30 seconds")))
    }
}
