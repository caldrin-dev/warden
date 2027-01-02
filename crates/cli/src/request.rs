//! `warden request`: ask the owner for access, wait for the decision and
//! take the grant, or withdraw a pending request.

use std::time::{Duration, Instant};
use warden_broker_proto::output::{eprintln, println};

use anyhow::{Result, anyhow, bail};
use ssh_key::PrivateKey;
use ssh_key::private::Ed25519Keypair;
use warden_broker_proto::doctor::sanitize;
use warden_broker_proto::{
    Access, CreateRequest, CreatedResponse, Goal, GrantView, Id, RequestStatus, SessionLabel,
    SessionLink, Window, Withheld,
};
use zeroize::Zeroizing;

use crate::client::{CallError, Client, MAX_WAIT_SECS};
use crate::config::Config;
use crate::interruption::Interruption;
use crate::request_context::{self, Answered, RequestContext, compare};
use crate::{
    EXIT_CANCELLED, EXIT_DENIED, EXIT_ERROR, EXIT_EXPIRED, EXIT_INTERRUPTED, EXIT_NO_GRANT,
    EXIT_REVOKED, EXIT_USAGE, Exit, client, guidance, local_time, revoke, tell, tell_done,
    unix_now,
};

/// How long Ctrl-C waits for the broker to confirm the cancellation of the
/// request being waited for.
const CANCEL_TIMEOUT: Duration = Duration::from_secs(5);

/// First pause before retrying an unavailable broker.
const FIRST_RETRY_DELAY: Duration = Duration::from_secs(1);

/// [`FIRST_RETRY_DELAY`], or the milliseconds that a test of this binary sets.
fn first_retry_delay() -> Duration {
    #[cfg(feature = "testkit")]
    if let Some(millis) = std::env::var("TESTKIT_FIRST_RETRY_MS")
        .ok()
        .and_then(|millis| millis.parse().ok())
    {
        return Duration::from_millis(millis);
    }
    FIRST_RETRY_DELAY
}

/// The exit code for a request that reached `status`, or `None` while it is
/// still pending.
pub(crate) fn terminal_exit_code(status: &RequestStatus) -> Option<u8> {
    match status {
        RequestStatus::Pending => None,
        RequestStatus::Approved(_) | RequestStatus::Allowed { .. } => Some(0),
        RequestStatus::Denied => Some(EXIT_DENIED),
        RequestStatus::Expired => Some(EXIT_EXPIRED),
        RequestStatus::Cancelled => Some(EXIT_CANCELLED),
        RequestStatus::Revoked => Some(EXIT_REVOKED),
        RequestStatus::Error { .. } => Some(EXIT_ERROR),
    }
}

/// Withdraw what `id` names, which can be a request or a set: the broker does not say which.
pub(crate) async fn cancel(id: &Id) -> Result<()> {
    let (_, client) = client()?;
    client.cancel(id).await?;
    println!("cancelled: {id}");
    Ok(())
}

/// The label and link to send; wrong ones are a usage error, before anything
/// else happens.
fn resolve_context(context: RequestContext) -> Result<(Option<SessionLabel>, Option<SessionLink>)> {
    context
        .resolve(std::env::var_os(request_context::SESSION_ENV))
        .map_err(|message| Exit::new(EXIT_USAGE, message).into())
}

/// A new key for one SSH grant, and its public half as a request sends it.
pub(crate) fn new_ssh_key() -> Result<(PrivateKey, String)> {
    let mut seed = Zeroizing::new([0; 32]);
    getrandom::fill(seed.as_mut())
        .map_err(|_| anyhow!("OS random number generator unavailable"))?;
    let key = PrivateKey::new(Ed25519Keypair::from_seed(&seed).into(), "")
        .map_err(|e| anyhow!("cannot generate a key: {e}"))?;
    let public_key = key
        .public_key()
        .to_openssh()
        .map_err(|e| anyhow!("cannot encode the public key: {e}"))?;
    Ok((key, public_key))
}

/// Ask the owner for `access` alone, for `window`, wait for the decision and set the grant up
/// here. An SSH request gets a key of its own, whatever `access` has.
pub(crate) async fn request_one(
    (mut access, window): (Access, Window),
    goal: Goal,
    context: RequestContext,
) -> Result<()> {
    let (session, link) = resolve_context(context)?;
    let (config, client) = client()?;
    prepare(&config, &access).await?;
    let key = own_key(&mut access)?;
    let subject = subject(&access);
    let req = CreateRequest {
        goal,
        access,
        window,
        session,
        link,
    };
    let (grant, created) = request_grant(&config, &client, &req, &subject, Pending::Same).await?;
    let more = set_up(&config, &client, &req, key.as_ref(), &grant, created).await?;
    announce(&grant, more.as_deref())
}

/// The error for an automatic request that ended without a grant. A broker that
/// could not be reached or refused the request, an interruption and a usage error
/// keep their own; the rest means the owner did not grant it.
fn not_granted(e: anyhow::Error) -> anyhow::Error {
    let keep = e.downcast_ref::<CallError>().is_some()
        || e.downcast_ref::<Exit>()
            .is_some_and(|exit| matches!(exit.code, EXIT_INTERRUPTED | EXIT_USAGE));
    if keep {
        return e;
    }
    Exit::new(
        EXIT_NO_GRANT,
        format!(
            "no GitHub token for git and gh: {e:#}. Do not retry this in a loop or look for \
             another way to reach GitHub: ask the owner for the access"
        ),
    )
    .into()
}

/// The words that say `grant` was approved, and what the owner left out of the request
/// if they did. The latter has plain strings from the broker, so it is made safe to
/// print.
fn approved(grant: &GrantView) -> String {
    let what = format!(
        "grant {} until {}",
        grant.grant_id,
        local_time(grant.not_after)
    );
    let withheld = grant.withheld.as_deref();
    let Some(left_out) = withheld.and_then(Withheld::summary) else {
        return format!("approved: {what}");
    };
    // A git or gh command in a repository without a grant asks the owner for one.
    let no_commands = if withheld.is_some_and(|w| !w.repositories.is_empty()) {
        ", and do not run git or gh there"
    } else {
        ""
    };
    format!(
        "approved in part: {what}\nnot granted: {}\nThe owner left these out. Do not ask for \
         them again or work around it{no_commands}; say what you cannot do.",
        sanitize(&left_out)
    )
}

/// Says that `grant` was approved and is ready to use, then `more` about it.
///
/// # Errors
/// As [`tell_done`].
pub(crate) fn announce(grant: &GrantView, more: Option<&str>) -> Result<()> {
    let mut report = approved(grant);
    if let Some(more) = more {
        report.push('\n');
        report.push_str(more);
    }
    tell_done(&report, &grant.grant_id)
}

/// Which pending request, already in the broker's slot for this request, may be
/// waited on in its place.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Pending {
    /// Only one with this request's fingerprint: approving another might not grant
    /// what was asked.
    Same,
    /// Any: for an access whose slot is all of its parameters (a GitHub request's
    /// repositories and extra permissions), so that every request in the slot asks
    /// for alike.
    AnyOfKind,
}

/// What the owner approved.
enum Approval {
    /// A grant, and whether the broker says that this command's request created it: `false`
    /// for one reused from an earlier request or made elsewhere, and when the broker does
    /// not say.
    Grant(GrantView, bool),
    /// What was asked for, without a grant, until this time if it has an end: calls of `warden
    /// launch`, by a rule, or the role of a trusted app.
    Allowed { until: Option<i64> },
}

/// [`decision`] for an access that comes with a grant.
///
/// # Errors
/// Those of [`decision`], and an approval without a grant.
async fn request_grant(
    config: &Config,
    client: &Client,
    req: &CreateRequest,
    subject: &str,
    pending: Pending,
) -> Result<(GrantView, bool)> {
    match decision(config, client, req, subject, pending).await? {
        Approval::Grant(grant, created_here) => Ok((grant, created_here)),
        Approval::Allowed { .. } => bail!("the broker approved this request without a grant"),
    }
}

/// Create `req`, wait for the owner's decision and return what they
/// approved. `subject` completes "a request …" in messages. Denied, expired,
/// revoked, cancelled and failed requests end the process with their own exit
/// codes. Ctrl-C while waiting cancels the request (best effort, for at most
/// [`CANCEL_TIMEOUT`]) and exits 130; a second Ctrl-C during that, or a
/// Ctrl-C once the grant is returned (while the caller installs it), exits
/// 130 at once. "Ctrl-C" stands for either signal of [`Interruption::listen`]
/// in this module.
///
/// `pending` says whether a request already pending in this one's place, with
/// another fingerprint, is waited on instead. Ctrl-C withdraws only a request
/// this command made ([`made_here`]): never such a request, nor one with the
/// same fingerprint that the broker says was already pending.
async fn decision(
    config: &Config,
    client: &Client,
    req: &CreateRequest,
    subject: &str,
    pending: Pending,
) -> Result<Approval> {
    // Registered before anything is sent, so an interruption is never lost.
    let mut interrupt = Interruption::listen()?;
    let create = client.create(req);
    tokio::pin!(create);
    let created = tokio::select! {
        created = &mut create => Some(created?),
        () = interrupt.recv() => None,
    };
    let Some(created) = created else {
        exit_on_interrupt(
            interrupt,
            "interrupted again; the request may have been made: check `warden status` and revoke any grant it shows"
                .to_owned(),
        );
        tell("warden: interrupted; withdrawing the request (Ctrl-C again to stop at once)…");
        // The request may be made already: give the broker's answer a
        // moment, then withdraw what it made.
        let exit = match tokio::time::timeout(CANCEL_TIMEOUT, &mut create).await {
            Ok(Ok(created))
                if made_here(&created, compare(&created.fingerprint, &config.agent, req)) =>
            {
                // Nothing has waited for it, so the broker keeps it until it expires.
                withdraw_after_interrupt(client, &created.id, EXPIRES_UNANSWERED).await
            }
            Ok(Ok(created)) => Exit::new(EXIT_INTERRUPTED, left_pending(&created)),
            Ok(Err(_)) | Err(_) => Exit::new(
                EXIT_INTERRUPTED,
                "interrupted; the request may have been made; it expires unanswered on the broker",
            ),
        };
        return Err(exit.into());
    };
    let ours = match answered_is_ours(config, req, subject, pending, &created) {
        Ok(ours) => ours,
        // The broker made it for this command, which will not wait on it: withdraw
        // it rather than leave the owner a request nobody uses (best effort).
        Err(refused) if created.created == Some(true) => {
            let _ = tokio::time::timeout(CANCEL_TIMEOUT, client.cancel(&created.id)).await;
            return Err(refused);
        }
        Err(refused) => return Err(refused),
    };
    if let Some(note) = &created.rule_note {
        tell(&sanitize(&guidance::not_covered(note)));
    }
    show_request_decision(&created);

    let created_at = unix_now();
    let deadline = Instant::now() + decision_timeout(created.expires_at, created_at);
    let poll = || client.status(&created.id, MAX_WAIT_SECS);
    let waited = tokio::select! {
        waited = wait_for_decision(poll, deadline, first_retry_delay()) => Some(waited),
        () = interrupt.recv() => None,
    };
    let Some(waited) = waited else {
        if !ours {
            return Err(Exit::new(EXIT_INTERRUPTED, left_pending(&created)).into());
        }
        let left = if_left_pending(&created);
        exit_on_interrupt(
            interrupt,
            format!(
                "interrupted again; request {} may still be pending or approved: check \
                 `warden status` and revoke any grant. If it is still pending, {left}",
                created.id
            ),
        );
        tell(&format!(
            "warden: interrupted; withdrawing request {} (Ctrl-C again to stop at once)…",
            created.id
        ));
        return Err(withdraw_after_interrupt(client, &created.id, left)
            .await
            .into());
    };
    let answer = match waited {
        Ok(answer) => answer,
        Err(gave_up) => {
            return Err(gave_up_exit(&gave_up, &created, created_at).into());
        }
    };
    match answer.status {
        RequestStatus::Approved(grant) => {
            exit_on_interrupt(
                interrupt,
                format!(
                    "interrupted while installing grant {}; revoke it with `{}` if it is not \
                     wanted",
                    grant.grant_id,
                    revoke::command(&grant.grant_id, req.session.as_ref())
                ),
            );
            Ok(Approval::Grant(grant, created.created == Some(true)))
        }
        RequestStatus::Allowed { until } => Ok(Approval::Allowed { until }),
        RequestStatus::Error { message } => {
            Err(Exit::new(EXIT_ERROR, format!("request failed: {message}")).into())
        }
        other => {
            let code = terminal_exit_code(&other).unwrap_or(EXIT_ERROR);
            let message = guidance::request_ended(&other, answer.ended.as_ref());
            Err(Exit::new(code, message).into())
        }
    }
}

fn show_request_decision(created: &CreatedResponse) {
    use warden_broker_proto::AutomaticApproval;
    match created.automatic {
        Some(AutomaticApproval::Granted) => {
            eprintln!("request {} automatically approved", created.id);
        }
        Some(AutomaticApproval::Reused) => {
            eprintln!("request {} matched an existing grant", created.id);
        }
        None => eprintln!(
            "request {}, fingerprint {} ({}) — waiting for approval…",
            created.id,
            created.fingerprint.words(),
            created.fingerprint
        ),
    }
}

/// Whether `created`, the broker's answer to `req`, may be waited on, and if so
/// whether this command made it, which only then is its to withdraw on Ctrl-C.
///
/// # Errors
/// With `pending` [`Pending::Same`], a request of another fingerprint.
fn answered_is_ours(
    config: &Config,
    req: &CreateRequest,
    subject: &str,
    pending: Pending,
    created: &CreatedResponse,
) -> Result<bool> {
    let answered = compare(&created.fingerprint, &config.agent, req);
    match answered {
        // The access is the same and only what this CLI added is missing. The
        // owner sees the request as its fingerprint says, so waiting on it is safe.
        Answered::WithoutContext => eprintln!("warden: {}", guidance::CONTEXT_NOT_SHOWN),
        // Made here, yet hashed otherwise: the broker does not see this request as
        // this CLI does, so approving it might not grant what was asked.
        Answered::Other if pending == Pending::Same && created.created == Some(true) => {
            bail!(guidance::hashed_otherwise(subject, created));
        }
        // Approving it might not grant what was asked here.
        Answered::Other if pending == Pending::Same => {
            bail!(guidance::already_pending(subject, created));
        }
        Answered::Same | Answered::Other => {}
    }
    let ours = made_here(created, answered);
    if !ours && created.automatic.is_none() {
        // Said up front, since a command that is killed says nothing.
        let after = if created.expires_at.is_some() {
            format!(": {}", if_left_pending(created))
        } else {
            String::new()
        };
        eprintln!(
            "warden: {} made elsewhere is already pending (id {}); waiting on it instead. \
             It is not this command's, so Ctrl-C leaves it pending{after}",
            if answered == Answered::Other {
                "a matching request"
            } else {
                "the same request"
            },
            created.id
        );
    }
    Ok(ours)
}

/// Whether this command made `created`, the broker's answer to its request, whose
/// fingerprint compares to it as `answered`. The broker says whether it made the
/// request or answered with one already pending, which another process may have
/// made. A broker older than that flag does not say, and then a request with this
/// one's fingerprint is taken to be this command's, as before the flag.
fn made_here(created: &CreatedResponse, answered: Answered) -> bool {
    created.created.unwrap_or(answered != Answered::Other)
}

/// From now on, end the process at once on Ctrl-C: print `message` and exit
/// 130. Used once Ctrl-C has started a withdrawal (a second one skips the
/// wait) and once a grant is being installed (nothing is left to withdraw).
/// The exit skips destructors on purpose: it is the user's way out of a
/// wait, as the default Ctrl-C handling would be.
fn exit_on_interrupt(mut interrupt: Interruption, message: String) {
    tokio::spawn(async move {
        interrupt.recv().await;
        tell(&format!("warden: {message}"));
        std::process::exit(i32::from(EXIT_INTERRUPTED));
    });
}

/// Withdraw request `id` after Ctrl-C and say what came of it, within
/// [`CANCEL_TIMEOUT`]. The exit is the same either way; a request that could
/// not be cancelled is left on the broker, where `left` says what becomes of it,
/// except one the owner approved first, whose grant is revoked.
async fn withdraw_after_interrupt(client: &Client, id: &Id, left: &str) -> Exit {
    let message = tokio::time::timeout(CANCEL_TIMEOUT, cancel_or_revoke(client, id, left))
        .await
        .unwrap_or_else(|_| {
            format!(
                "interrupted; withdrawing request {id} timed out; its outcome is unknown: check `warden status` and revoke any grant. If it is still pending, {left}"
            )
        });
    Exit::new(EXIT_INTERRUPTED, message)
}

/// Cancel request `id`. If the broker refuses because it was decided in the
/// meantime, look at how: an approval has produced a grant nobody will use,
/// which is revoked.
async fn cancel_or_revoke(client: &Client, id: &Id, left: &str) -> String {
    let refused = match client.cancel(id).await {
        Ok(()) => return format!("interrupted; request {id} cancelled"),
        Err(e @ CallError::Unavailable(_)) => {
            return format!("interrupted; could not cancel request {id} ({e}); {left}");
        }
        Err(e) => e,
    };
    match client.status(id, 0).await.map(|answer| answer.status) {
        Ok(RequestStatus::Approved(grant)) => match client.revoke(&grant.grant_id).await {
            Ok(()) => format!(
                "interrupted; request {id} was approved before it could be cancelled; grant {} revoked",
                grant.grant_id
            ),
            Err(e) => format!(
                "interrupted; request {id} was approved before it could be cancelled; could not revoke grant {} ({e})",
                grant.grant_id
            ),
        },
        Ok(RequestStatus::Allowed { .. }) => {
            format!("interrupted; {}", permission::approved_first(id))
        }
        Ok(other) => format!(
            "interrupted; request {id} was already {}; nothing to cancel",
            status_word(&other)
        ),
        Err(_) => format!("interrupted; could not cancel request {id} ({refused}); {left}"),
    }
}

/// The word for a terminal or pending `status` in messages.
pub(crate) const fn status_word(status: &RequestStatus) -> &'static str {
    match status {
        RequestStatus::Pending => "pending",
        RequestStatus::Approved(_) | RequestStatus::Allowed { .. } => "approved",
        RequestStatus::Denied => "denied",
        RequestStatus::Expired => "expired",
        RequestStatus::Cancelled => "cancelled",
        RequestStatus::Revoked => "revoked",
        RequestStatus::Error { .. } => "failed",
    }
}

mod app;
mod github;
mod leftover;
mod permission;
mod set;
mod setup;
mod wait;

pub(crate) use app::{AppNeed, request_app};
pub(crate) use github::{default_window, request_github_for_tool};
pub(crate) use permission::request_permission;
pub(crate) use set::{SetArgs, request_set};
pub(crate) use setup::api_scope;
#[cfg(test)]
use setup::{check_scope_not_wider, signing_line};
use setup::{own_key, prepare, set_up, subject};
pub(crate) use wait::OLD_BROKER_PENDING_SECS;
use wait::{
    EXPIRES_UNANSWERED, decision_timeout, gave_up_exit, if_left_pending, left_pending,
    wait_for_decision,
};
#[cfg(test)]
use wait::{GaveUp, next_retry_delay};

#[cfg(test)]
mod tests;
