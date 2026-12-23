//! What becomes of an approved grant that `warden request` cannot use.

use anyhow::{Result, anyhow, bail};
use warden_broker_proto::{GrantView, Id, SessionLabel};

use super::CANCEL_TIMEOUT;
use crate::client::Client;
use crate::{revoke, unix_now};

/// Pass on `used`, what came of checking `grant` and of installing it if it is an
/// SSH grant. The request had the label `session`. If that failed, the grant is not
/// left live and unnamed: one this command's request created (`created_here`) is
/// revoked, and any other, which may be in use, is left live.
///
/// Another session of this agent may have waited on the request created here and hold
/// the same grant. It loses nothing it could safely use: it asked for the same
/// access, so a grant of the wrong kind, for another secret or repository, or wider
/// than asked is as wrong for it. A grant that is right and only could not be
/// recorded here is therefore not for this function, but for [`unrecorded`].
///
/// A grant created here is revoked even if it has ended by this machine's clock: a
/// fast clock says so of a live one, and the broker accepts the revoke of an ended
/// one. If the clock is wrong, that costs a session on another machine that waited
/// on the same request its grant, which is safer than leaving one live unsaid.
///
/// # Errors
/// That of `used`, with the grant and whether it is gone, or the command that
/// revokes it.
pub(super) async fn used_or_revoked<T>(
    client: &Client,
    session: Option<&SessionLabel>,
    grant: &GrantView,
    created_here: bool,
    used: Result<T>,
) -> Result<T> {
    let e = match used {
        Ok(value) => return Ok(value),
        Err(e) => e,
    };
    let id = &grant.grant_id;
    if created_here {
        return Err(revoke_unusable(client, id, session, &e).await);
    }
    let state = if grant.not_after <= unix_now() {
        "has ended by this machine's clock, but is live if that clock is wrong. It was not revoked"
    } else {
        "cannot be used here and was left live"
    };
    bail!(
        "{e:#}; grant {id} {state}, as the broker does not say that this command's request \
         created it: if it is not wanted, revoke it with `{}`",
        revoke::command(id, session)
    )
}

/// Revoke grant `id`, whose request had the label `session` and which cannot be used
/// here for the reason `failure`. Returns the error for the command, which says
/// whether the grant is gone, within [`CANCEL_TIMEOUT`].
pub(super) async fn revoke_unusable(
    client: &Client,
    id: &Id,
    session: Option<&SessionLabel>,
    failure: &anyhow::Error,
) -> anyhow::Error {
    let problem = match tokio::time::timeout(CANCEL_TIMEOUT, client.revoke(id)).await {
        Ok(Ok(())) => {
            return anyhow!("{failure:#}; grant {id} could not be used here and was revoked");
        }
        Ok(Err(e)) => e.to_string(),
        Err(_) => "the broker did not answer in time".to_owned(),
    };
    anyhow!(
        "{failure:#}; grant {id} cannot be used here and may still be live, as revoking it \
         failed ({problem}): revoke it with `{}`",
        revoke::command(id, session)
    )
}

/// The error for API grant `id`, which is what the request, labelled `session`, asked
/// for but could not be recorded here for the reason `failure`. It is left live
/// whoever created it: another session may be using it, and it can still be collected.
pub(super) fn unrecorded(
    id: &Id,
    session: Option<&SessionLabel>,
    failure: &anyhow::Error,
) -> anyhow::Error {
    anyhow!(
        "cannot record grant {id} here: {failure:#}. The grant is approved and was left live. \
         Once the problem is fixed, use it with `warden request collect {id}`; if it is not \
         wanted, revoke it with `{}`",
        revoke::command(id, session)
    )
}
