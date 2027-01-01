//! `warden request nomad`, `aws`, `cloudflare`, `tailscale` and `release --next`: ask the owner ahead
//! for the calls that `warden launch` will make, or for the next releases. An approval is a rule
//! on the broker, so there is nothing to set up here.

use anyhow::{Result, anyhow, bail};
use warden_broker_proto::doctor::sanitize;
use warden_broker_proto::output;
use warden_broker_proto::permissions::Answer;
use warden_broker_proto::{Access, CreateRequest, Goal, Id, Window};

use super::{Approval, Pending, decision, resolve_context, subject};
use crate::needs::{describe, one};
use crate::request_context::RequestContext;
use crate::{EXIT_ERROR, EXIT_USAGE, Exit, check, client, guidance, local_time};

/// Ask the owner for `access`, which [asks ahead](Access::asks_ahead), for `window`, unless it is
/// allowed for all of it already.
///
/// # Errors
/// A usage error for one that no request could ask for, and those of any request.
pub(crate) async fn request_permission(
    (access, window): (Access, Window),
    goal: Goal,
    context: RequestContext,
) -> Result<()> {
    let (session, link) = resolve_context(context)?;
    let needs = one(access.clone(), window)?;
    let (config, client) = client()?;
    let Some((_, checked)) = check::ask(&client, &needs).await? else {
        bail!(Exit::new(EXIT_ERROR, check::TOO_OLD));
    };
    let what = describe(&access);
    match checked.answers.as_slice() {
        [Answer::Allowed { until }] => {
            return tell(&format!("allowed already: {what}, {}", time(*until)));
        }
        [
            Answer::Impossible {
                reason,
                misnamed: true,
            },
        ] => bail!(Exit::new(
            EXIT_USAGE,
            sanitize(&format!("{reason}. Nothing was requested"))
        )),
        _ => check::tell_notes(&checked.notes),
    }
    let subject = subject(&access);
    let req = CreateRequest {
        goal,
        access,
        window,
        session,
        link,
    };
    match decision(&config, &client, &req, &subject, Pending::Same).await? {
        Approval::Allowed { until } => tell(&format!(
            "approved: {}, {}",
            approved_what(&req.access),
            approved(&req.access, until)
        )),
        Approval::Grant(..) => bail!("the broker returned a grant for a permission"),
    }
}

/// Print `report`, which says what is allowed.
///
/// # Errors
/// If it cannot be written, with the report.
fn tell(report: &str) -> Result<()> {
    let report = sanitize(report);
    output::report(format_args!("{report}"))
        .map_err(|e| anyhow!(guidance::calls_allowed_but_not_written(&report, &e)))
}

fn time(until: Option<i64>) -> String {
    until.map_or_else(
        || "with no end".to_owned(),
        |until| format!("until {}", local_time(until)),
    )
}

/// What the owner approved, in a few words, not yet safe to print. The broker does not say how
/// many releases that was, which may be fewer than were asked, so no number is named.
pub(super) fn approved_what(access: &Access) -> String {
    if let Access::ReleasePermission { repository, .. } = access {
        format!("releases of {repository} ahead")
    } else {
        describe(access)
    }
}

/// How long what the owner approved of `access` lasts, and what it is good for.
pub(super) fn approved(access: &Access, until: Option<i64>) -> String {
    let good_for = match access {
        Access::ReleasePermission { .. } => {
            "`warden request release` for a tag and commit on the default branch is then \
             approved without asking, until the number that the owner approved, which may be \
             lower than asked, is used up"
        }
        Access::Ssh { .. }
        | Access::Api { .. }
        | Access::CommitSigning {}
        | Access::GithubToken(_)
        | Access::Release { .. }
        | Access::Operation(_)
        | Access::Call(_)
        | Access::Permission(_)
        | Access::TrustedApp(_) => {
            "`warden launch` makes these calls without asking while it lasts"
        }
    };
    format!("{}. {good_for}", time(until))
}

/// What is said of request `id`, which was approved before it could be withdrawn. An agent
/// cannot end a rule, nor the role of a trusted app.
pub(super) fn approved_first(id: &Id) -> String {
    format!(
        "request {id} was approved first, and what it asked for stays allowed until the \
         approval ends. Only the owner can end it sooner, on the Access page: tell them if it is \
         not needed"
    )
}
