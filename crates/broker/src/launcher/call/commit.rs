//! A signature on one commit: with which key, and whether bytes are a commit. The rules for what is
//! signed are those of [`payload::parse`], as for every caller. Here a person reads the commit first, so
//! it must also be one that git shows as warden does.

use warden_broker_proto::launch::call::{Call, Shown};

use crate::AppState;
use crate::commit_signing::payload::{self, ParsedCommit};
use crate::policy::{CommitSigner, CommitSigningPolicy, PolicyError};
use crate::upstream::failure::Failure;

/// The key that warden signs commits with, if there is one that it can use for nothing else.
///
/// # Errors
/// Those of the backend.
pub(super) async fn policy(state: &AppState) -> Result<Option<CommitSigningPolicy>, PolicyError> {
    let key = state.backend.commit_signing_key_of_its_own().await;
    match key.and_then(|key| key.policy()) {
        Ok(policy) => Ok(Some(policy)),
        Err(PolicyError::NoCommitSigningKey) => Ok(None),
        Err(e @ PolicyError::CommitSigningKey(_)) => {
            // It says what is wrong with the item, and nothing of the key.
            tracing::warn!(error = %e, "no commit is signed for a launcher");
            Ok(None)
        }
        Err(e) => Err(e),
    }
}

/// The name and the email address for whom that key signs, as a commit has them, if its item says so.
///
/// # Errors
/// Those of the backend.
pub(super) async fn signer(state: &AppState) -> Result<Option<String>, PolicyError> {
    match state.backend.commit_signer().await {
        Ok(CommitSigner { name, email, .. }) => Ok(Some(format!("{name} <{email}>"))),
        // The registration of a launch logs why.
        Err(PolicyError::NoCommitSigningKey | PolicyError::CommitSigningKey(_)) => Ok(None),
        Err(e) => Err(e),
    }
}

/// The commit that `bytes` are, if git shows it as its owner is shown it: in UTF-8. Git shows the
/// headers and the message of one with an `encoding` header as that header says, which can make
/// another text even of plain ASCII. By the names that git itself takes for UTF-8.
fn parse(bytes: &[u8]) -> Option<ParsedCommit> {
    let parsed = payload::parse(bytes).ok()?;
    let is_utf8 = |name: &String| {
        ["utf-8", "utf8"]
            .iter()
            .any(|utf8| name.eq_ignore_ascii_case(utf8))
    };
    parsed
        .encoding
        .as_ref()
        .is_none_or(is_utf8)
        .then_some(parsed)
}

/// Whether a commit can have what is shown of `object`: a text says it, and a size alone does not.
pub(super) fn is_possible(object: &Shown) -> bool {
    let text = object.text.as_ref();
    text.is_none_or(|text| parse(text.as_bytes()).is_some())
}

/// What a person is shown of the commit that `bytes` are.
///
/// # Errors
/// [`Failure::Invalid`] if they are none, or have anything beside it, or are too many, or if git
/// would show it in another encoding than UTF-8.
pub(super) fn read(bytes: &[u8]) -> Result<Call, Failure> {
    parse(bytes).ok_or(Failure::Invalid)?;
    let shown = Call::Commit {
        object: Shown::of(bytes),
    };
    shown.check().map_err(|_| Failure::Invalid)?;
    Ok(shown)
}
