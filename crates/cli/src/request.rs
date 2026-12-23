//! `warden request`: ask the owner for access, wait for the decision and
//! take the grant, or withdraw a pending request.

use std::time::{Duration, Instant};
use warden_broker_proto::output::{eprintln, println};

use anyhow::{Context as _, Result, anyhow, bail, ensure};
use ssh_key::PrivateKey;
use ssh_key::private::Ed25519Keypair;
use warden_broker_proto::doctor::sanitize;
use warden_broker_proto::release::{CommitId, ReleaseTag, RepoName};
use warden_broker_proto::{
    Access, ApiGrant, CreateRequest, CreatedResponse, Goal, GrantAccess, GrantView, Id,
    RequestStatus, SecretName, SessionLabel, SessionLink, TargetName, UnixUser, Window,
    is_read_only, modifying_methods, under_prefix,
};
use zeroize::Zeroizing;

use crate::client::{CallError, Client, MAX_WAIT_SECS};
use crate::config::Config;
use crate::install::install_grant;
use crate::interruption::Interruption;
use crate::release;
use crate::request_context::{self, Answered, RequestContext, compare};
use crate::{
    EXIT_CANCELLED, EXIT_DENIED, EXIT_ERROR, EXIT_EXPIRED, EXIT_INTERRUPTED, EXIT_NO_GRANT,
    EXIT_REVOKED, EXIT_USAGE, Exit, agent, client, guidance, http, local_time, revoke, tell,
    tell_done, unix_now,
};

/// How long Ctrl-C waits for the broker to confirm the cancellation of the
/// request being waited for.
const CANCEL_TIMEOUT: Duration = Duration::from_secs(5);

/// How long `warden request` waits for a decision (pending requests expire
/// on the server after 10 minutes).
const DECISION_TIMEOUT: Duration = Duration::from_mins(11);

/// How long the broker keeps a request pending, in seconds.
pub(crate) const PENDING_EXPIRY_SECS: i64 = 600;

/// First pause before retrying an unavailable broker.
const FIRST_RETRY_DELAY: Duration = Duration::from_secs(1);

/// Longest pause between retries.
const MAX_RETRY_DELAY: Duration = Duration::from_secs(15);

/// The exit code for a request that reached `status`, or `None` while it is
/// still pending.
pub(crate) fn terminal_exit_code(status: &RequestStatus) -> Option<u8> {
    match status {
        RequestStatus::Pending => None,
        RequestStatus::Approved(_) => Some(0),
        RequestStatus::Denied => Some(EXIT_DENIED),
        RequestStatus::Expired => Some(EXIT_EXPIRED),
        RequestStatus::Cancelled => Some(EXIT_CANCELLED),
        RequestStatus::Revoked => Some(EXIT_REVOKED),
        RequestStatus::Error { .. } => Some(EXIT_ERROR),
    }
}

pub(crate) async fn cancel(id: &Id) -> Result<()> {
    let (_, client) = client()?;
    client.cancel(id).await?;
    println!("cancelled: request {id}");
    Ok(())
}

/// The label and link to send; wrong ones are a usage error, before anything
/// else happens.
fn resolve_context(context: RequestContext) -> Result<(Option<SessionLabel>, Option<SessionLink>)> {
    context
        .resolve(std::env::var_os(request_context::SESSION_ENV))
        .map_err(|message| Exit::new(EXIT_USAGE, message).into())
}

pub(crate) async fn request_ssh(
    target: TargetName,
    user: UnixUser,
    window: Window,
    goal: Goal,
    context: RequestContext,
) -> Result<()> {
    let (session, link) = resolve_context(context)?;
    let (config, client) = client()?;
    agent::prepare().context("cannot hold an SSH grant here, so the owner was not asked")?;
    let key = {
        let mut seed = Zeroizing::new([0; 32]);
        getrandom::fill(seed.as_mut())
            .map_err(|_| anyhow!("OS random number generator unavailable"))?;
        PrivateKey::new(Ed25519Keypair::from_seed(&seed).into(), "")
            .map_err(|e| anyhow!("cannot generate a key: {e}"))?
    };
    let public_key = key
        .public_key()
        .to_openssh()
        .map_err(|e| anyhow!("cannot encode the public key: {e}"))?;
    let req = CreateRequest {
        goal,
        access: Access::Ssh {
            target: target.clone(),
            user: user.clone(),
            public_key,
        },
        window,
        session,
        link,
    };
    let (grant, _) = request_grant(
        &config,
        &client,
        &req,
        &format!("for {target}"),
        Pending::Same,
    )
    .await?;
    let installed = install_grant(&target, &user, &key, &grant).await;
    // Whatever the broker says of who created it, this grant is for a key only this
    // process holds: nobody else can be using it.
    used_or_revoked(&client, req.session.as_ref(), &grant, true, installed).await?;
    announce(&grant, None)
}

/// Pass on `used`, what came of checking `grant` and keeping what using it takes.
/// The request had the label `session`. If that failed, the grant is not left live
/// and unnamed: one this command's request created (`created_here`) is revoked, as
/// nothing here would use it. One reused from an earlier request, or made elsewhere,
/// may be in use and is left live. One that has ended needs neither.
///
/// # Errors
/// That of `used`, with the grant and whether it is gone, or the command that
/// revokes it.
async fn used_or_revoked<T>(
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
    if grant.not_after <= unix_now() {
        bail!("{e:#} (grant {id}, which needs no revoke as it has ended)");
    }
    if created_here {
        return Err(revoke_uninstalled(client, id, session, &e).await);
    }
    bail!(
        "{e:#}; grant {id} cannot be used here and was left live, as this command's request did \
         not create it: if it is not wanted, revoke it with `{}`",
        revoke::command(id, session)
    )
}

/// Revoke grant `id`, whose request had the label `session` and which cannot be used
/// here for the reason `failure`. Returns the error for the command, which says
/// whether the grant is gone, within [`CANCEL_TIMEOUT`].
async fn revoke_uninstalled(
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

pub(crate) async fn request_api(
    secret: SecretName,
    methods: Option<Vec<String>>,
    path: Option<String>,
    window: Window,
    goal: Goal,
    context: RequestContext,
) -> Result<()> {
    let (session, link) = resolve_context(context)?;
    let (config, client) = client()?;
    let methods: Option<Vec<String>> = methods.map(|m| {
        m.iter()
            .map(|method| method.trim().to_ascii_uppercase())
            .collect()
    });
    let req = CreateRequest {
        goal,
        access: Access::Api {
            secret: secret.clone(),
            methods: methods.clone(),
            path_prefix: path.clone(),
        },
        window,
        session,
        link,
    };
    let (grant, created) = request_grant(
        &config,
        &client,
        &req,
        &format!("for api secret {secret}"),
        Pending::Same,
    )
    .await?;
    let recorded = record_api_grant(&grant, &secret, methods.as_deref(), path.as_deref());
    let api = used_or_revoked(&client, req.session.as_ref(), &grant, created, recorded).await?;
    announce(&grant, Some(&api_scope(api)))
}

/// Record `grant` for `warden http`, if it is a live API grant for `secret` no wider
/// than the `methods` and `path` asked for.
///
/// # Errors
/// If it is not one, or the record cannot be written.
fn record_api_grant<'a>(
    grant: &'a GrantView,
    secret: &SecretName,
    methods: Option<&[String]>,
    path: Option<&str>,
) -> Result<&'a ApiGrant> {
    let GrantAccess::Api(api) = &grant.access else {
        bail!("the broker returned a non-api grant for an api request");
    };
    ensure!(
        api.secret == *secret,
        "the grant is for secret {}, not {secret}",
        api.secret
    );
    ensure!(grant.not_after > unix_now(), "the grant has already ended");
    if let Err(problem) = check_scope_not_wider(api, methods, path) {
        bail!(
            "the broker granted a wider scope than requested ({problem}); upgrade the broker \
             to 0.4 or later"
        );
    }
    http::save(&http::ApiRecord::new(
        grant.grant_id.clone(),
        api,
        grant.not_after,
    ))?;
    Ok(api)
}

pub(crate) async fn request_signing(
    window: Window,
    goal: Goal,
    context: RequestContext,
) -> Result<()> {
    let (session, link) = resolve_context(context)?;
    let (config, client) = client()?;
    let req = CreateRequest {
        goal,
        access: Access::CommitSigning {},
        window,
        session,
        link,
    };
    let (grant, created) =
        request_grant(&config, &client, &req, "for commit signing", Pending::Same).await?;
    let checked = match &grant.access {
        GrantAccess::CommitSigning(signing) => Ok(signing),
        _ => Err(anyhow!(
            "the broker returned another kind of grant for a commit signing request"
        )),
    };
    let signing = used_or_revoked(&client, req.session.as_ref(), &grant, created, checked).await?;
    announce(&grant, Some(&signing_line(&signing.key_fingerprint)))
}

/// What is said once commit signing is approved. The fingerprint comes from the
/// broker as a plain string, so the line is made safe to print.
fn signing_line(key_fingerprint: &str) -> String {
    sanitize(&format!(
        "commits are signed with key {key_fingerprint} until then. Set git up with `warden \
         setup git` if it is not yet set up."
    ))
}

pub(crate) async fn request_release(
    repository: RepoName,
    tag: ReleaseTag,
    commit: CommitId,
    window: Window,
    goal: Goal,
    context: RequestContext,
) -> Result<()> {
    let (session, link) = resolve_context(context)?;
    let (config, client) = client()?;
    let req = release::release_request(repository, tag, commit, window, goal, session, link);
    let (grant, created) =
        request_grant(&config, &client, &req, release::SUBJECT, Pending::Same).await?;
    let checked = release::approved_steps(&grant);
    let steps = used_or_revoked(&client, req.session.as_ref(), &grant, created, checked).await?;
    announce(&grant, Some(&release::steps_line(steps)))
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

/// Whether `api` is inside what was asked for. A broker older than 0.4
/// ignores `--methods` and `--path` and grants the whole item, so the CLI
/// must not record such a grant as if it were narrow. Without `methods` the
/// request means read-only; without `path` any prefix the broker picks is
/// its own to choose.
///
/// # Errors
/// What is wider, for the message.
fn check_scope_not_wider(
    api: &ApiGrant,
    methods: Option<&[String]>,
    path: Option<&str>,
) -> Result<(), String> {
    let extra: Vec<&str> = match methods {
        Some(requested) => api
            .methods
            .iter()
            .map(String::as_str)
            .filter(|m| !requested.iter().any(|r| r == m))
            .collect(),
        None if is_read_only(&api.methods) => Vec::new(),
        None => modifying_methods(&api.methods),
    };
    if !extra.is_empty() {
        return Err(format!("methods {}", extra.join(", ")));
    }
    if let Some(wanted) = path
        && !under_prefix(&api.path_prefix, wanted)
    {
        return Err(format!("path {} is not under {wanted}", api.path_prefix));
    }
    Ok(())
}

/// The scope of `api` for the owner-facing line after approval: whether it
/// can modify anything, the methods and where it applies. These come from the
/// broker as plain strings, so the line is made safe to print.
pub(crate) fn api_scope(api: &ApiGrant) -> String {
    let access = if is_read_only(&api.methods) {
        "read-only".to_owned()
    } else {
        format!("can modify: {}", modifying_methods(&api.methods).join(", "))
    };
    sanitize(&format!(
        "scope: {access}; methods {}; {}{}",
        api.methods.join(", "),
        api.origin,
        api.path_prefix
    ))
}

/// Says that `grant` was approved and is ready to use, then `more` about it.
///
/// # Errors
/// As [`tell_done`].
pub(crate) fn announce(grant: &GrantView, more: Option<&str>) -> Result<()> {
    let mut report = format!(
        "approved: grant {} until {}",
        grant.grant_id,
        local_time(grant.not_after)
    );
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

/// Create `req`, wait for the owner's decision and return the approved
/// grant. `subject` completes "a request …" in messages. Denied, expired,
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
///
/// Returns the grant, and whether the broker says this command's request created it:
/// `false` for one reused from an earlier request or made elsewhere, and when the
/// broker does not say.
async fn request_grant(
    config: &Config,
    client: &Client,
    req: &CreateRequest,
    subject: &str,
    pending: Pending,
) -> Result<(GrantView, bool)> {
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
                withdraw_after_interrupt(client, &created.id).await
            }
            Ok(Ok(created)) => Exit::new(EXIT_INTERRUPTED, left_pending(&created.id)),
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
    show_request_decision(&created);

    let created_at = unix_now();
    let deadline = Instant::now() + DECISION_TIMEOUT;
    let poll = || client.status(&created.id, MAX_WAIT_SECS);
    let waited = tokio::select! {
        waited = wait_for_decision(poll, deadline, FIRST_RETRY_DELAY) => Some(waited),
        () = interrupt.recv() => None,
    };
    let Some(waited) = waited else {
        if !ours {
            return Err(Exit::new(EXIT_INTERRUPTED, left_pending(&created.id)).into());
        }
        exit_on_interrupt(
            interrupt,
            format!(
                "interrupted again; request {} may still be pending or approved: check \
                 `warden status` and revoke any grant",
                created.id
            ),
        );
        tell(&format!(
            "warden: interrupted; withdrawing request {} (Ctrl-C again to stop at once)…",
            created.id
        ));
        return Err(withdraw_after_interrupt(client, &created.id).await.into());
    };
    let status = match waited {
        Ok(status) => status,
        Err(gave_up) => {
            let message = format!(
                "{gave_up}; request {} may still be pending on the broker, where it expires \
                 unanswered at about {}",
                created.id,
                local_time(created_at.saturating_add(PENDING_EXPIRY_SECS))
            );
            return Err(Exit::new(gave_up.exit_code(), message).into());
        }
    };
    match status {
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
            Ok((grant, created.created == Some(true)))
        }
        RequestStatus::Error { message } => {
            Err(Exit::new(EXIT_ERROR, format!("request failed: {message}")).into())
        }
        other => {
            let code = terminal_exit_code(&other).unwrap_or(EXIT_ERROR);
            Err(Exit::new(code, guidance::request_ended(&other)).into())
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
        eprintln!(
            "warden: {} made elsewhere is already pending (id {}); waiting on it instead. \
             It is not this command's, so Ctrl-C leaves it pending",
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

/// What Ctrl-C says about request `id`, made elsewhere, which it leaves alone.
fn left_pending(id: &Id) -> String {
    format!("interrupted; request {id} was made elsewhere and is left pending")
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
/// not be cancelled is left to expire on its own, except one the owner
/// approved first, whose grant is revoked.
async fn withdraw_after_interrupt(client: &Client, id: &Id) -> Exit {
    let message = tokio::time::timeout(CANCEL_TIMEOUT, cancel_or_revoke(client, id))
        .await
        .unwrap_or_else(|_| {
            format!(
                "interrupted; withdrawing request {id} timed out; its outcome is unknown: check `warden status` and revoke any grant"
            )
        });
    Exit::new(EXIT_INTERRUPTED, message)
}

/// Cancel request `id`. If the broker refuses because it was decided in the
/// meantime, look at how: an approval has produced a grant nobody will use,
/// which is revoked.
async fn cancel_or_revoke(client: &Client, id: &Id) -> String {
    let refused = match client.cancel(id).await {
        Ok(()) => return format!("interrupted; request {id} cancelled"),
        Err(e @ CallError::Unavailable(_)) => {
            return format!(
                "interrupted; could not cancel request {id} ({e}); it expires unanswered on the broker"
            );
        }
        Err(e) => e,
    };
    match client.status(id, 0).await {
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
        Ok(other) => format!(
            "interrupted; request {id} was already {}; nothing to cancel",
            status_word(&other)
        ),
        Err(_) => format!(
            "interrupted; could not cancel request {id} ({refused}); it expires unanswered on the broker"
        ),
    }
}

/// The word for a terminal or pending `status` in messages.
pub(crate) const fn status_word(status: &RequestStatus) -> &'static str {
    match status {
        RequestStatus::Pending => "pending",
        RequestStatus::Approved(_) => "approved",
        RequestStatus::Denied => "denied",
        RequestStatus::Expired => "expired",
        RequestStatus::Cancelled => "cancelled",
        RequestStatus::Revoked => "revoked",
        RequestStatus::Error { .. } => "failed",
    }
}

/// Why the wait for a decision ended without one.
#[derive(Debug, PartialEq, Eq)]
enum GaveUp {
    /// The time ran out, and the broker last said the request was pending.
    NoDecision,
    /// The time ran out while the broker could not be reached, for this reason:
    /// the owner may have decided.
    Unreachable(String),
    /// The broker refused to say, with this message.
    Refused(String),
}

impl GaveUp {
    /// Only an owner who did not answer is "no decision in time"; the rest is an
    /// error to look into.
    const fn exit_code(&self) -> u8 {
        match self {
            Self::NoDecision => EXIT_EXPIRED,
            Self::Unreachable(_) | Self::Refused(_) => EXIT_ERROR,
        }
    }
}

impl std::fmt::Display for GaveUp {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let minutes = DECISION_TIMEOUT.as_secs() / 60;
        match self {
            Self::NoDecision => write!(f, "no decision within {minutes} minutes"),
            Self::Unreachable(message) => {
                write!(f, "no decision seen within {minutes} minutes ({message})")
            }
            Self::Refused(message) => f.write_str(message),
        }
    }
}

/// Long-poll until the request reaches a terminal status. Transport errors,
/// 5xx answers and the 429 for too many waits are retried with exponential
/// backoff (from `first_delay`,
/// doubling, at most [`MAX_RETRY_DELAY`]) until `deadline`, with one note on
/// stderr per failure. Returns why it gave up: a refusal (4xx) or the
/// deadline.
async fn wait_for_decision<F, Fut>(
    mut poll: F,
    deadline: Instant,
    first_delay: Duration,
) -> Result<RequestStatus, GaveUp>
where
    F: FnMut() -> Fut,
    Fut: Future<Output = Result<RequestStatus, CallError>>,
{
    let mut delay = first_delay;
    // Why the last poll failed, if it did.
    let mut unreachable = None;
    loop {
        let Some(left) = deadline
            .checked_duration_since(Instant::now())
            .filter(|d| !d.is_zero())
        else {
            return Err(unreachable.map_or(GaveUp::NoDecision, GaveUp::Unreachable));
        };
        match poll().await {
            Ok(status) if terminal_exit_code(&status).is_some() => return Ok(status),
            Ok(_) => {
                delay = first_delay;
                unreachable = None;
            }
            Err(
                CallError::Refused(message)
                | CallError::Revoked(message)
                | CallError::Expired(message)
                | CallError::CallStopped(message),
            ) => return Err(GaveUp::Refused(message)),
            Err(CallError::Unavailable(message)) => {
                let pause = delay.min(left);
                eprintln!("warden: {message}; retrying in {} ms", pause.as_millis());
                tokio::time::sleep(pause).await;
                delay = next_retry_delay(delay);
                unreachable = Some(message);
            }
        }
    }
}

/// The delay after `delay`: doubled, at most [`MAX_RETRY_DELAY`].
fn next_retry_delay(delay: Duration) -> Duration {
    delay.saturating_mul(2).min(MAX_RETRY_DELAY)
}

mod github;

pub(crate) use github::{request_github, request_github_for_tool};

#[cfg(test)]
mod tests;
