//! `warden request --file`: ask the owner in one go for what is missing of a list, wait for the
//! decision on each and set up what was approved.
//!
//! Each permission is an ordinary request, and is set up as one asked for alone. One that fails
//! costs none of the others: it is reported in its place.

use std::collections::HashSet;
use std::pin::pin;
use std::time::Instant;

use anyhow::{Context as _, Result, anyhow, bail, ensure};
use clap::Args;
use futures_util::StreamExt as _;
use futures_util::future::join_all;
use futures_util::stream::{self, FuturesUnordered};
use serde::Serialize;
use ssh_key::PrivateKey;
use warden_broker_proto::doctor::sanitize;
use warden_broker_proto::output;
use warden_broker_proto::permissions::{Answer, Need, Needs};
use warden_broker_proto::request_set::{Requested, SetRequest, SetResponse};
use warden_broker_proto::{
    Access, CreateRequest, CreatedResponse, Goal, GrantView, Id, RequestStatus, SessionLabel,
    StatusAnswer, TargetName, UnixUser, Withheld,
};

use self::kept::Kept;
use self::waiting::Wait;
use super::wait::{ENDS_UNATTENDED, GaveUp, decision_timeout};
use super::{
    CANCEL_TIMEOUT, Pending, answered_is_ours, approved, exit_on_interrupt, own_key, permission,
    prepare, resolve_context, set_up, status_word, subject,
};
use crate::check::{self, held_or_new_key};
use crate::client::{CallError, Client};
use crate::config::Config;
use crate::interruption::Interruption;
use crate::needs::{Launches, describe, from_file, offered};
use crate::request_context::RequestContext;
use crate::{
    EXIT_ERROR, EXIT_INTERRUPTED, EXIT_NO_GRANT, EXIT_USAGE, Exit, client, guidance, local_time,
    revoke, tell, unix_now,
};

mod kept;
mod waiting;

/// The options of `warden request --file`.
#[derive(Debug, Args)]
pub(crate) struct SetArgs {
    /// Ask for what you do not have yet of the permissions in this JSON file, or in standard
    /// input for `-`: a list of `{"access": …, "secs": …}`, as `warden check --file` reads it.
    /// Leave out the `public_key` of SSH access: this command makes the key.
    #[arg(long, required = true)]
    file: Option<String>,
    /// What the permissions are for, shown to the owner.
    #[arg(long, required = true)]
    goal: Option<Goal>,
    #[command(flatten)]
    context: RequestContext,
    /// Print what became of each permission as JSON, in the order of the list.
    #[arg(long)]
    json: bool,
}

/// One permission that is missing, with the request for it.
struct Member {
    /// Its place in the list.
    at: usize,
    secs: u32,
    req: CreateRequest,
    /// The key of an SSH request.
    key: Option<PrivateKey>,
}

/// What became of one permission. All of its text is safe to print.
#[derive(Debug, Clone, Serialize)]
#[serde(tag = "result", rename_all = "snake_case")]
enum Outcome {
    /// It was allowed already.
    Allowed {
        #[serde(skip_serializing_if = "Option::is_none")]
        until: Option<i64>,
    },
    /// It was approved. Its grant is set up here, unless it is for calls of `warden launch`,
    /// which have none.
    Approved {
        request: Id,
        #[serde(skip_serializing_if = "Option::is_none")]
        grant: Option<Id>,
        /// Absent if it has no end.
        #[serde(skip_serializing_if = "Option::is_none")]
        until: Option<i64>,
        /// Whether all that was asked is allowed now. `None` if the broker did not say.
        covers_request: Option<bool>,
        /// What the owner left out.
        #[serde(skip_serializing_if = "Option::is_none")]
        left_out: Option<String>,
        /// The same for people.
        #[serde(skip)]
        said: String,
    },
    /// Its request ended without a grant.
    NotGranted {
        request: Id,
        status: &'static str,
        reason: String,
    },
    /// Warden cannot give it, whoever approves.
    Impossible { reason: String },
    /// It could not be asked for, waited for or set up.
    Failed { reason: String },
}

/// What `--json` prints.
#[derive(Debug, Serialize)]
struct Report<'a> {
    #[serde(skip_serializing_if = "Option::is_none")]
    set: Option<&'a Id>,
    results: &'a [Outcome],
}

/// `warden request --file`.
///
/// # Errors
/// With [`EXIT_NO_GRANT`] if not all of the list is allowed in the end, with [`EXIT_ERROR`] if
/// something failed, and with [`EXIT_INTERRUPTED`] on Ctrl-C.
pub(crate) async fn request_set(args: SetArgs) -> Result<()> {
    // The parser asks for both unless a single permission is named.
    let (Some(file), Some(goal)) = (args.file, args.goal) else {
        bail!(Exit::new(EXIT_USAGE, "give both --file and --goal"));
    };
    let (session, link) = resolve_context(args.context)?;
    let needs = read(&file).await?;
    let (config, client) = client()?;
    // Also finds what is allowed by an SSH grant whose key is here, as each request below has a
    // key of its own.
    let Some((_, checked)) = check::ask(&client, &needs).await? else {
        bail!(Exit::new(EXIT_ERROR, TOO_OLD));
    };
    check::tell_notes(&checked.notes);
    let mut outcomes = Vec::with_capacity(checked.answers.len());
    let mut members = Vec::new();
    for (at, (need, answer)) in needs.as_slice().iter().zip(checked.answers).enumerate() {
        if let Answer::Allowed { until } = answer {
            outcomes.push(Some(Outcome::Allowed { until }));
            continue;
        }
        outcomes.push(None);
        let mut access = need.access.clone();
        ensure!(
            !matches!(access, Access::Operation(_)),
            Exit::new(
                EXIT_USAGE,
                format!(
                    "permission {} is one exact call of `warden launch`, which cannot be \
                     requested in advance. Nothing was requested",
                    at + 1
                )
            )
        );
        prepare(&config, &access).await?;
        let key = own_key(&mut access)?;
        let req = CreateRequest {
            goal: goal.clone(),
            access,
            window: need.window()?,
            session: session.clone(),
            link: link.clone(),
        };
        members.push(Member {
            at,
            secs: need.secs,
            req,
            key,
        });
    }
    let mut set = None;
    if !members.is_empty() {
        let missing: Vec<Need> = members.iter().map(Member::need).collect();
        let asked = SetRequest {
            goal,
            needs: Needs::try_from(missing)?,
            session,
            link,
        };
        let (made, decided) = Asking {
            config: &config,
            client: &client,
            members: &members,
        }
        .run(&asked)
        .await?;
        set = made;
        for (member, outcome) in members.iter().zip(decided) {
            outcomes[member.at] = Some(outcome);
        }
    }
    let outcomes: Vec<Outcome> = outcomes
        .into_iter()
        .collect::<Option<_>>()
        .context("a permission was left without an answer")?;
    let report = if args.json {
        let results = &outcomes;
        let set = set.as_ref();
        serde_json::to_string_pretty(&Report { set, results }).context("cannot write the answer")?
    } else {
        let lines = needs.as_slice().iter().zip(&outcomes);
        let lines: Vec<String> = lines.map(|(need, o)| line(&need.access, o)).collect();
        lines.join("\n")
    };
    output::report(format_args!("{report}"))
        .map_err(|e| anyhow!(guidance::set_done_but_not_written(&report, &e)))?;
    verdict(&outcomes)
}

/// The list in `file`, where SSH access has the key of a grant held here, or a new one.
///
/// # Errors
/// As [`from_file`], and a usage error for SSH access that names a key: this command could not
/// use a grant for it.
async fn read(file: &str) -> Result<Needs> {
    let mut found = HashSet::new();
    let key_for = async |target: &TargetName, user: &UnixUser| {
        let key = held_or_new_key(target, user).await?;
        found.insert(key.clone());
        Ok(key)
    };
    let needs = from_file(file, key_for, Launches::here, offered).await?;
    for (at, need) in needs.as_slice().iter().enumerate() {
        ensure!(
            !matches!(need.access, Access::Call(_)),
            Exit::new(
                EXIT_USAGE,
                format!(
                    "permission {} is one call that only a trusted app can ask for, for its \
                     launch. Nothing was requested",
                    at + 1
                )
            )
        );
        if let Access::Ssh { public_key, .. } = &need.access {
            ensure!(
                found.contains(public_key),
                Exit::new(
                    EXIT_USAGE,
                    format!(
                        "permission {} names a public_key: leave it out, as this command makes \
                         the key and holds it for you. Nothing was requested",
                        at + 1
                    )
                )
            );
        }
    }
    Ok(needs)
}

impl Member {
    fn need(&self) -> Need {
        Need {
            access: self.req.access.clone(),
            secs: self.secs,
        }
    }
}

/// One run: the requests for the `members`, until each is decided.
struct Asking<'a> {
    config: &'a Config,
    client: &'a Client,
    members: &'a [Member],
}

impl Asking<'_> {
    /// Ask for `asked`, the needs of the members. Returns the set, if the owner was asked for
    /// any, and what became of each member.
    ///
    /// # Errors
    /// If they could not be asked for, and on Ctrl-C, which withdraws them.
    async fn run(&self, asked: &SetRequest) -> Result<(Option<Id>, Vec<Outcome>)> {
        // Registered before anything is sent, so an interruption is never lost.
        let mut interrupt = Interruption::listen()?;
        let made = {
            let mut create = pin!(self.client.request_set(asked));
            let made = tokio::select! {
                made = &mut create => Some(made?),
                () = interrupt.recv() => None,
            };
            let Some(made) = made else {
                begin_withdrawal(interrupt);
                let exit = match tokio::time::timeout(CANCEL_TIMEOUT, &mut create).await {
                    Ok(Ok(Some(made))) => {
                        let undecided = self.made_here(&made);
                        self.withdraw(made.set.as_ref(), &undecided, &[]).await
                    }
                    Ok(Ok(None)) => {
                        Exit::new(EXIT_INTERRUPTED, "interrupted; nothing was requested")
                    }
                    Ok(Err(_)) | Err(_) => Exit::new(
                        EXIT_INTERRUPTED,
                        "interrupted; the requests may have been made; they expire unanswered \
                         on the broker",
                    ),
                };
                return Err(exit.into());
            };
            made
        };
        let Some(made) = made else {
            bail!(Exit::new(EXIT_ERROR, TOO_OLD));
        };
        if made.results.len() != self.members.len() {
            if let Some(set) = &made.set {
                self.cancel(set).await;
            }
            bail!("the broker did not answer for each permission, so its requests were withdrawn");
        }
        self.say_asked(&made);
        let (mut outcomes, in_set, alone) = self.sort(&made).await;

        let mut decisions = pin!(stream::select(
            self.decisions_of_set(&in_set),
            alone
                .iter()
                .map(|wait| self.decision(wait))
                .collect::<FuturesUnordered<_>>(),
        ));
        loop {
            let decided = tokio::select! {
                decided = decisions.next() => decided,
                () = interrupt.recv() => {
                    begin_withdrawal(interrupt);
                    return Err(self.interrupted(&made, &outcomes).await.into());
                }
            };
            let Some((wait, decision)) = decided else {
                break;
            };
            let outcome = tokio::select! {
                outcome = self.settle(wait, decision) => outcome,
                () = interrupt.recv() => {
                    begin_withdrawal(interrupt);
                    return Err(self.interrupted(&made, &outcomes).await.into());
                }
            };
            outcomes[wait.member] = Some(outcome);
        }
        exit_on_interrupt(
            interrupt,
            "interrupted once the grants were set up; `warden status` shows them".to_owned(),
        );
        let mut outcomes: Vec<Outcome> = outcomes
            .into_iter()
            .collect::<Option<_>>()
            .context("a request was left undecided")?;
        self.look_at_cover(&mut outcomes).await;
        Ok((made.set, outcomes))
    }

    /// Say on stderr what was asked, before the wait.
    fn say_asked(&self, made: &SetResponse) {
        for (member, result) in self.members.iter().zip(&made.results) {
            let what = describe(&member.req.access);
            if let Requested::Waiting {
                rule_note: Some(note),
                ..
            } = result
            {
                tell(&sanitize(&format!(
                    "{}: {what}",
                    guidance::not_covered(note)
                )));
            }
            tell(&sanitize(&match result {
                Requested::Allowed { .. } => format!("allowed already: {what}"),
                Requested::Approved { id } => {
                    format!("approved by a rule of the owner: {what} (request {id})")
                }
                Requested::Impossible { reason } => format!("not possible: {what}: {reason}"),
                Requested::Waiting {
                    id, fingerprint, ..
                } => format!(
                    "waiting for approval: {what} (request {id}, fingerprint {} ({fingerprint}))",
                    fingerprint.words()
                ),
            }));
        }
        if let Some(set) = &made.set {
            tell(&format!(
                "set {set}: the owner was notified once and decides on one page. To withdraw all \
                 of it: warden request cancel {set}"
            ));
        }
    }

    /// The outcomes that are known already, and the requests to wait for: those of the set, and
    /// the others.
    async fn sort(&self, made: &SetResponse) -> (Vec<Option<Outcome>>, Vec<Wait>, Vec<Wait>) {
        let now = unix_now();
        let mut outcomes = Vec::with_capacity(self.members.len());
        let (mut in_set, mut alone) = (Vec::new(), Vec::new());
        for (at, (member, result)) in self.members.iter().zip(&made.results).enumerate() {
            let wait = |id: &Id, created_here, expires_at| Wait {
                member: at,
                id: id.clone(),
                created_here,
                deadline: Instant::now() + decision_timeout(expires_at, now),
            };
            outcomes.push(match result {
                Requested::Allowed { until } => Some(Outcome::Allowed { until: *until }),
                Requested::Impossible { reason } => Some(Outcome::Impossible {
                    reason: sanitize(reason),
                }),
                Requested::Approved { id } => {
                    // It may be the grant of an earlier request.
                    alone.push(wait(id, false, None));
                    None
                }
                Requested::Waiting {
                    id,
                    fingerprint,
                    created,
                    expires_at,
                    ..
                } => {
                    let answered = CreatedResponse {
                        id: id.clone(),
                        fingerprint: fingerprint.clone(),
                        created: Some(*created),
                        automatic: None,
                        expires_at: *expires_at,
                        rule_note: None,
                    };
                    let subject = subject(&member.req.access);
                    let same = Pending::Same;
                    match answered_is_ours(self.config, &member.req, &subject, same, &answered) {
                        Ok(true) => {
                            in_set.push(wait(id, true, *expires_at));
                            None
                        }
                        Ok(false) => {
                            alone.push(wait(id, false, *expires_at));
                            None
                        }
                        Err(refused) => {
                            if *created {
                                self.cancel(id).await;
                            }
                            Some(failed(&refused))
                        }
                    }
                }
            });
        }
        (outcomes, in_set, alone)
    }

    /// Set up what `decision` approved, or say why there is nothing to set up.
    async fn settle(&self, wait: &Wait, decision: Result<StatusAnswer, GaveUp>) -> Outcome {
        let not_granted = |status, reason: String| Outcome::NotGranted {
            request: wait.id.clone(),
            status,
            reason: sanitize(&reason),
        };
        let answer = match decision {
            Ok(answer) => answer,
            Err(gave_up) => {
                let reason = format!(
                    "{gave_up}; request {} may still be pending: `warden status` shows it",
                    wait.id
                );
                return match gave_up {
                    GaveUp::NoDecision => not_granted("undecided", reason),
                    GaveUp::Unreachable(_) | GaveUp::Refused(_) => failed(&anyhow!(reason)),
                };
            }
        };
        let grant = match answer.status {
            RequestStatus::Approved(grant) => grant,
            RequestStatus::Allowed { until } => {
                return Outcome::Approved {
                    request: wait.id.clone(),
                    grant: None,
                    until,
                    covers_request: None,
                    left_out: None,
                    said: format!(
                        "approved {}",
                        permission::approved(&self.members[wait.member].req.access, until)
                    ),
                };
            }
            RequestStatus::Error { message } => {
                return failed(&anyhow!("request failed: {message}"));
            }
            other => {
                let reason = guidance::request_ended(&other, answer.ended.as_ref());
                return not_granted(status_word(&other), reason);
            }
        };
        let Member { req, key, .. } = &self.members[wait.member];
        let (config, client, key) = (self.config, self.client, key.as_ref());
        match set_up(config, client, req, key, &grant, wait.created_here).await {
            Ok(more) => approved_outcome(&wait.id, &grant, more),
            Err(e) => failed(&e),
        }
    }

    /// Ask the broker whether what was approved covers what was asked: the owner may have
    /// chosen a shorter time or left something out.
    async fn look_at_cover(&self, outcomes: &mut [Outcome]) {
        let mut covers = Vec::new();
        let mut needs = Vec::new();
        for (member, outcome) in self.members.iter().zip(outcomes) {
            if let Outcome::Approved { covers_request, .. } = outcome {
                let mut need = member.need();
                if let Access::Ssh {
                    target,
                    user,
                    public_key,
                } = &mut need.access
                    && let Ok(held) = held_or_new_key(target, user).await
                {
                    // An earlier grant held here may last longer.
                    *public_key = held;
                }
                needs.push(need);
                covers.push(covers_request);
            }
        }
        let Ok(needs) = Needs::try_from(needs) else {
            // Nothing was approved.
            return;
        };
        match check::ask(self.client, &needs).await {
            Ok(Some((_, checked))) => {
                for (covers, answer) in covers.into_iter().zip(checked.answers) {
                    *covers = Some(matches!(answer, Answer::Allowed { .. }));
                }
            }
            Ok(None) => {}
            Err(e) => tell(&format!("warden: warning: {e:#}")),
        }
    }

    /// The requests of `made` that only this command can use: those it created, and SSH ones,
    /// which are for a key that only this process holds.
    fn made_here<'m>(&self, made: &'m SetResponse) -> Vec<(usize, &'m Id)> {
        let results = self.members.iter().zip(&made.results).enumerate();
        results
            .filter_map(|(at, (member, result))| match result {
                Requested::Waiting {
                    id, created: true, ..
                } => Some((at, id)),
                Requested::Approved { id } if member.key.is_some() => Some((at, id)),
                _ => None,
            })
            .collect()
    }

    /// Ctrl-C during the wait: withdraw what is undecided and say what stays.
    async fn interrupted(&self, made: &SetResponse, outcomes: &[Option<Outcome>]) -> Exit {
        let mut undecided = self.made_here(made);
        undecided.retain(|(at, _)| outcomes[*at].is_none());
        let kept: Vec<Kept<'_>> = self
            .members
            .iter()
            .zip(outcomes)
            .filter_map(|(member, outcome)| match outcome {
                Some(Outcome::Approved { grant, .. }) => Some(Kept {
                    what: describe(&member.req.access),
                    grant: grant.as_ref(),
                }),
                _ => None,
            })
            .collect();
        self.withdraw(made.set.as_ref(), &undecided, &kept).await
    }

    /// Withdraw what still waits of `set`. An approval of one of the `undecided` that came
    /// first has a grant that nobody will use, which is revoked. What is `kept` stays. All of it
    /// within [`CANCEL_TIMEOUT`].
    async fn withdraw(
        &self,
        set: Option<&Id>,
        undecided: &[(usize, &Id)],
        kept: &[Kept<'_>],
    ) -> Exit {
        let session = self.members.first().and_then(|m| m.req.session.as_ref());
        let work = async {
            let mut said = Vec::new();
            if let Some(set) = set {
                match self.client.cancel(set).await {
                    Ok(()) => said.push(format!("set {set} withdrawn")),
                    Err(e @ CallError::Unavailable(_)) => said.push(format!(
                        "could not withdraw set {set} ({e}); {ENDS_UNATTENDED}"
                    )),
                    // Nothing of it waits any more, or the statuses below say what does.
                    Err(_) => {}
                }
            }
            let left = undecided.iter().map(|(_, id)| self.end(id, session));
            said.extend(join_all(left).await.into_iter().flatten());
            said
        };
        let mut said = match tokio::time::timeout(CANCEL_TIMEOUT, work).await {
            Ok(said) => said,
            Err(_) => vec![
                "withdrawing the requests timed out; its outcome is unknown: check `warden \
                 status`, cancel what waits and revoke any grant"
                    .to_owned(),
            ],
        };
        if said.is_empty() {
            said.push("no request of this command was waiting".to_owned());
        }
        said.extend(kept.iter().map(|kept| kept.say(session)));
        Exit::new(
            EXIT_INTERRUPTED,
            sanitize(&format!("interrupted; {}", said.join("; "))),
        )
    }

    /// What is left to say of request `id` after its set was withdrawn, once its grant is
    /// revoked if it has one.
    async fn end(&self, id: &Id, session: Option<&SessionLabel>) -> Option<String> {
        match self.client.status(id, 0).await.map(|answer| answer.status) {
            Ok(RequestStatus::Approved(grant)) => {
                let grant = grant.grant_id;
                Some(match self.client.revoke(&grant).await {
                    Ok(()) => format!("request {id} was approved first; grant {grant} revoked"),
                    Err(e) => format!(
                        "request {id} was approved first; could not revoke grant {grant} ({e}): \
                         revoke it with `{}`",
                        revoke::command(&grant, session)
                    ),
                })
            }
            Ok(RequestStatus::Pending) => {
                Some(format!("request {id} is still pending; {ENDS_UNATTENDED}"))
            }
            Ok(RequestStatus::Allowed { .. }) => Some(permission::approved_first(id)),
            Ok(_) => None,
            Err(e) => Some(format!("what became of request {id} is unknown ({e})")),
        }
    }

    /// Cancel a request or a set that this command will not wait for (best effort).
    async fn cancel(&self, id: &Id) {
        let cancelled = tokio::time::timeout(CANCEL_TIMEOUT, self.client.cancel(id)).await;
        if !matches!(cancelled, Ok(Ok(()))) {
            tell(&format!(
                "warden: warning: could not withdraw {id}; it expires unanswered on the broker"
            ));
        }
    }
}

/// The first Ctrl-C withdraws, and the next one ends the process.
fn begin_withdrawal(interrupt: Interruption) {
    exit_on_interrupt(
        interrupt,
        "interrupted again; some requests may still be pending or approved: check `warden \
         status`, cancel what waits and revoke any grant"
            .to_owned(),
    );
    tell("warden: interrupted; withdrawing the requests (Ctrl-C again to stop at once)…");
}

fn failed(e: &anyhow::Error) -> Outcome {
    Outcome::Failed {
        reason: sanitize(&format!("{e:#}")),
    }
}

fn approved_outcome(request: &Id, grant: &GrantView, more: Option<String>) -> Outcome {
    let mut said = approved(grant);
    if let Some(more) = more {
        said.push('\n');
        said.push_str(&more);
    }
    let left_out = grant.withheld.as_deref().and_then(Withheld::summary);
    Outcome::Approved {
        request: request.clone(),
        grant: Some(grant.grant_id.clone()),
        until: Some(grant.not_after),
        covers_request: None,
        left_out: left_out.map(|text| sanitize(&text)),
        said,
    }
}

/// What became of `access`, for people.
fn line(access: &Access, outcome: &Outcome) -> String {
    let what = sanitize(&if matches!(outcome, Outcome::Approved { .. }) {
        permission::approved_what(access)
    } else {
        describe(access)
    });
    match outcome {
        Outcome::Allowed { until: None } => format!("{what}: allowed already"),
        Outcome::Allowed { until: Some(until) } => {
            format!("{what}: allowed already, until {}", local_time(*until))
        }
        Outcome::Approved {
            covers_request,
            said,
            ..
        } => {
            let less = if *covers_request == Some(false) {
                "\nThis is less than you asked for. Do not ask again for the rest: plan for what \
                 you have."
            } else {
                ""
            };
            format!("{what}: {said}{less}")
        }
        Outcome::NotGranted { reason, .. } => format!("{what}: not allowed: {reason}"),
        Outcome::Impossible { reason } => format!("{what}: not possible: {reason}"),
        Outcome::Failed { reason } => format!("{what}: failed: {reason}"),
    }
}

/// Success only if all of the list is allowed.
///
/// # Errors
/// With the exit code that says what is missing.
fn verdict(outcomes: &[Outcome]) -> Result<()> {
    let any = |of: fn(&Outcome) -> bool| outcomes.iter().any(of);
    ensure!(
        !any(|o| matches!(o, Outcome::Failed { .. })),
        Exit::new(
            EXIT_ERROR,
            "some of this failed, as said for each. What was approved and set up can be used"
        )
    );
    ensure!(
        !any(|o| matches!(
            o,
            Outcome::NotGranted { .. }
                | Outcome::Impossible { .. }
                | Outcome::Approved {
                    covers_request: Some(false),
                    ..
                }
        )),
        Exit::new(
            EXIT_NO_GRANT,
            "not all of this is allowed. What was approved can be used. Tell the owner what you \
             cannot do without the rest, and do not work around it"
        )
    );
    ensure!(
        !any(|o| matches!(
            o,
            Outcome::Approved {
                covers_request: None,
                ..
            }
        )),
        Exit::new(
            EXIT_ERROR,
            "what was approved is set up, but the broker did not say whether it is all that was \
             asked: run `warden check` with the same list"
        )
    );
    Ok(())
}

/// It names no version: the one of this CLI may be that of a broker without the route.
const TOO_OLD: &str = "this broker is too old to be asked for several permissions at once, and \
                       nothing was requested. The owner can upgrade it. Until then, ask for each \
                       with its own `warden request`";
