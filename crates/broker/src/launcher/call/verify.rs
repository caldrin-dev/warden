//! Whether the bytes that an app hands over make the call that the owner approved. Only here are
//! the parts checked that the app claimed while the broker did not have them.

use warden_broker_proto::launch::call::{Call, CallAccess, CallAction, Shown};
use warden_broker_proto::operation::Digest;

use super::{commit, read, service, ssh};
use crate::api::PROXY_BODY_LIMIT;
use crate::upstream::failure::Failure;
use crate::upstream::ssh::Command;
use crate::upstream::{api, git, github};

#[cfg(test)]
mod tests;

/// A call whose bytes make exactly what the owner was shown.
pub(crate) struct Verified<C = github::Call> {
    /// What is sent, as it was read from the bytes.
    pub(crate) call: C,
    /// What the bytes say of the call, in the form in which it was shown: without the text of the
    /// body if that was left out.
    pub(crate) shown: Call,
    /// What the live scope has of the call: [`CallAccess::live_commitment`] to `shown`.
    pub(crate) commitment: Digest,
}

/// The call that `bytes` make, if it is the one that its request stores as `access` and that the
/// owner was shown: `approved` is the commitment to that, which the approved scope has.
///
/// The broker keeps no description of an approved call. So all of it is derived again from the
/// bytes, with the permissions that it needs, and must give that commitment. An app may have left
/// out the text of the body, and the owner then saw its size and its hash. So both forms are tried,
/// and both have the size and the hash of the real body.
///
/// # Errors
/// [`Failure::Invalid`] for any difference, for bytes that make no call that is taken, and for more
/// than are ever described. It does not say which.
pub(crate) fn verify(
    access: &CallAccess,
    approved: Option<&Digest>,
    bytes: &[u8],
) -> Result<Verified, Failure> {
    if bytes.len() > PROXY_BODY_LIMIT {
        return Err(Failure::Invalid);
    }
    let (call, with_text) = read(bytes).map_err(|_| Failure::Invalid)?;
    if *call.repository() != access.repository {
        return Err(Failure::Invalid);
    }
    was_shown(call, with_text, (access, approved, bytes))
}

/// As [`verify`], for a call to a service: the bytes say its query, its headers and its body. The
/// service, the method and the path are what is stored, to which the approval commits too.
///
/// # Errors
/// As for [`verify`].
pub(crate) fn verify_service(
    access: &CallAccess,
    approved: Option<&Digest>,
    bytes: &[u8],
) -> Result<Verified<api::Call>, Failure> {
    if bytes.len() > PROXY_BODY_LIMIT {
        return Err(Failure::Invalid);
    }
    let named = match &access.action {
        CallAction::Api {
            service,
            method,
            path,
        } => (service, method.as_str(), path.as_str()),
        CallAction::Github { .. }
        | CallAction::Fetch {}
        | CallAction::PushRefs {}
        | CallAction::Push { .. }
        | CallAction::Ssh { .. }
        | CallAction::Commit {} => return Err(Failure::Invalid),
    };
    let (call, with_text) = service::read(named, bytes)?;
    was_shown(call, with_text, (access, approved, bytes))
}

/// As [`verify`], for a command: the bytes say all of it and its input. The target and the user are
/// what is stored, to which the approval commits too.
///
/// # Errors
/// As for [`verify`].
pub(crate) fn verify_command(
    access: &CallAccess,
    approved: Option<&Digest>,
    bytes: &[u8],
) -> Result<Verified<Command>, Failure> {
    if bytes.len() > PROXY_BODY_LIMIT {
        return Err(Failure::Invalid);
    }
    let account = match &access.action {
        CallAction::Ssh { target, user } => (target, user),
        CallAction::Github { .. }
        | CallAction::Fetch {}
        | CallAction::PushRefs {}
        | CallAction::Push { .. }
        | CallAction::Api { .. }
        | CallAction::Commit {} => return Err(Failure::Invalid),
    };
    let (command, with_text) = ssh::read(account, bytes)?;
    was_shown(command, with_text, (access, approved, bytes))
}

/// As [`verify`], for a signature: the bytes are the commit object itself, and nothing else. What the
/// live scope has of it.
///
/// # Errors
/// As for [`verify`].
pub(crate) fn verify_commit(
    access: &CallAccess,
    approved: Option<&Digest>,
    bytes: &[u8],
) -> Result<Digest, Failure> {
    let with_text = commit::read(bytes)?;
    was_shown((), with_text, (access, approved, bytes)).map(|verified| verified.commitment)
}

/// `call`, which `bytes` make, if the owner was shown `with_text` or the same without the text of
/// its body.
fn was_shown<C>(
    call: C,
    with_text: Call,
    (access, approved, bytes): (&CallAccess, Option<&Digest>, &[u8]),
) -> Result<Verified<C>, Failure> {
    let mut without_text = with_text.clone();
    match &mut without_text {
        Call::Github { body, .. }
        | Call::Api { body, .. }
        | Call::Ssh { stdin: body, .. }
        | Call::Commit { object: body } => {
            body.text = None;
        }
        // They have no text.
        Call::Fetch {} | Call::PushRefs {} | Call::Push { .. } => {}
    }
    let found = [with_text, without_text].into_iter().find_map(|shown| {
        let commitment = access.live_commitment(&shown, bytes).ok()?;
        (approved == Some(&commitment)).then_some((shown, commitment))
    });
    let (shown, commitment) = found.ok_or(Failure::Invalid)?;
    Ok(Verified {
        call,
        shown,
        commitment,
    })
}

/// As [`verify`], for a request of git: what the live scope has of it, if `bytes` are those that the
/// owner approved. The owner was told that a fetch only reads, and to which branch a push goes with
/// which commits, and only here is that checked.
///
/// # Errors
/// As for [`verify`].
pub(crate) fn verify_git(
    access: &CallAccess,
    approved: Option<&Digest>,
    bytes: &[u8],
) -> Result<Digest, Failure> {
    let derived = match &access.action {
        CallAction::Github { .. }
        | CallAction::Api { .. }
        | CallAction::Ssh { .. }
        | CallAction::Commit {} => {
            return Err(Failure::Invalid);
        }
        CallAction::Fetch {} => {
            git::check_fetch(bytes).map_err(|_| Failure::Invalid)?;
            Call::Fetch {}
        }
        CallAction::PushRefs {} => {
            if !git::is_advertise(bytes) {
                return Err(Failure::Invalid);
            }
            Call::PushRefs {}
        }
        // Its branch is compared with the stored one below, with all else that was shown.
        CallAction::Push { .. } => {
            let change = git::change_of(bytes).map_err(|_| Failure::Invalid)?;
            Call::Push {
                branch: change.branch.to_owned(),
                old: change.old.to_owned(),
                new: change.new.to_owned(),
                pack: Shown::unshown(change.pack),
            }
        }
    };
    let commitment = access.live_commitment(&derived, bytes);
    commitment
        .ok()
        .filter(|commitment| approved == Some(commitment))
        .ok_or(Failure::Invalid)
}
