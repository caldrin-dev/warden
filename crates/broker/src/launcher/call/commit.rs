//! A signature on one commit: with which key, and whether bytes are a commit. The rules for what is
//! signed are those of [`payload::parse`], as for every caller.

use warden_broker_proto::launch::call::{Call, Shown};

use crate::AppState;
use crate::commit_signing::payload;
use crate::policy::{CommitSigningPolicy, PolicyError};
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

/// Whether a commit can have what is shown of `object`: a text says it, and a size alone does not.
pub(super) fn is_possible(object: &Shown) -> bool {
    let text = object.text.as_ref();
    text.is_none_or(|text| payload::parse(text.as_bytes()).is_ok())
}

/// What a person is shown of the commit that `bytes` are.
///
/// # Errors
/// [`Failure::Invalid`] if they are none, or have anything beside it, or are too many.
pub(super) fn read(bytes: &[u8]) -> Result<Call, Failure> {
    payload::parse(bytes).map_err(|_| Failure::Invalid)?;
    let shown = Call::Commit {
        object: Shown::of(bytes),
    };
    shown.check().map_err(|_| Failure::Invalid)?;
    Ok(shown)
}
