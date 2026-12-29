//! Whether the bytes that an app hands over make the call that the owner approved. Only here are
//! the parts checked that the app claimed while the broker did not have them.

use warden_broker_proto::launch::call::Call;
use warden_broker_proto::release::RepoName;

use super::read;
use crate::api::PROXY_BODY_LIMIT;
use crate::upstream::failure::Failure;
use crate::upstream::github;

#[cfg(test)]
mod tests;

/// A call whose bytes make exactly what was described.
pub(crate) struct Verified {
    /// What is sent, as it was read from the bytes.
    pub(crate) call: github::Call,
    /// What the bytes say of the call, in the form in which it was described: without the text of
    /// the body if that was left out. The live scope commits to this.
    pub(crate) shown: Call,
}

/// The call that `bytes` make, if it is `claimed` on `repository`. All of it is derived again, with
/// the permissions that it needs, and must equal `claimed` field for field. A body that was
/// described by its size and its hash alone must have both.
///
/// # Errors
/// [`Failure::Invalid`] for any difference, for bytes that make no call that is taken, and for more
/// than are ever described. It does not say which.
pub(crate) fn verify(
    claimed: &Call,
    repository: &RepoName,
    bytes: &[u8],
) -> Result<Verified, Failure> {
    if bytes.len() > PROXY_BODY_LIMIT {
        return Err(Failure::Invalid);
    }
    let (call, mut shown) = read(bytes).map_err(|_| Failure::Invalid)?;
    let Call::Github { body: given, .. } = claimed;
    let Call::Github { body, .. } = &mut shown;
    if given.text.is_none() {
        body.text = None;
    }
    if call.repository() == repository && shown == *claimed {
        Ok(Verified { call, shown })
    } else {
        Err(Failure::Invalid)
    }
}
