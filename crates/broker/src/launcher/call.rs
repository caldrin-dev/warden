//! What a call does, read from the bytes that make it: an app is never asked what they do.

use warden_broker_proto::launch::call::{Call, Shown};
use warden_broker_proto::release::RepoName;

use crate::delegate::intent::Action;
use crate::upstream::failure::Failure;
use crate::upstream::github;

#[cfg(test)]
mod tests;

/// The call that `bytes` make, as whoever asks for it must describe it, and its repository. The
/// bytes, the calls that are taken and the permissions that each needs are those of a delegate's.
///
/// The body is the one that GitHub gets, which can be written differently in `bytes`.
///
/// # Errors
/// Those of [`github::parse`], and [`Failure::Denied`] for a call that could not be read again.
pub(crate) fn describe(bytes: &[u8]) -> Result<(RepoName, Call), Failure> {
    let parsed = github::parse(bytes)?;
    // `parse` makes no other action. One that it did would be refused.
    let Action::Github {
        method,
        path,
        right,
    } = parsed.action()
    else {
        return Err(Failure::Denied);
    };
    let call = Call::Github {
        method: method.clone(),
        path: path.clone(),
        query: parsed.query().to_owned(),
        right: right.clone(),
        body: Shown::of(parsed.body()),
    };
    call.check().map_err(|_| Failure::Denied)?;
    Ok((parsed.repository().clone(), call))
}
