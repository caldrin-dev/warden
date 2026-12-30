//! What ends when a rule is paused or removed, and what warden cannot end, by its kind.

use warden_broker_proto::Access;

use crate::requests::automatic::{ExactDetails, RuleTarget};

const ALREADY_SENT: &str = " What was already sent may still take effect.";

/// What stopping a rule for one release, or for the next ones, revokes, and what goes on.
const RELEASES: (&str, &str) = (
    "its release grants",
    " A step that already started may still take effect.",
);

/// What stopping a rule for `target` revokes, after "This revokes", and what goes on all the
/// same, if anything. `None` is a rule that cannot be read: it can be of any kind.
fn ending(target: Option<&RuleTarget>) -> (&'static str, &'static str) {
    match target {
        Some(RuleTarget::Operation(_) | RuleTarget::Call(_)) => (
            "the calls that it approved and that have not finished",
            ALREADY_SENT,
        ),
        Some(RuleTarget::Github(_) | RuleTarget::Installation { .. }) => (
            "its GitHub token grants",
            " Tokens already issued can work for up to an hour.",
        ),
        Some(RuleTarget::Exact(exact)) => match (&exact.access, &exact.details) {
            (Access::Ssh { .. }, ExactDetails::Ssh { relay: true, .. }) => (
                "its SSH grants and closes their open sessions",
                " Commands already started on the target can go on.",
            ),
            (Access::Ssh { .. }, ExactDetails::Ssh { relay: false, .. }) => (
                "its SSH grants",
                " Certificates already issued work until they expire, and open sessions can \
                 continue.",
            ),
            (Access::Api { .. }, ExactDetails::Api(_)) => {
                ("its API grants and stops calls in progress", ALREADY_SENT)
            }
            (Access::CommitSigning {}, ExactDetails::CommitSigning(_)) => (
                "its commit signing grants",
                " Commits already signed stay signed.",
            ),
            (Access::Release { .. }, ExactDetails::Release { .. }) => RELEASES,
            _ => ending(None),
        },
        Some(RuleTarget::Releases(_)) => RELEASES,
        None => (
            "what it approved",
            " Certificates and tokens already issued can work until they expire, and SSH \
             sessions may stay open. What was already sent may still take effect.",
        ),
    }
}

/// What a rule of a trusted device never covers, so stopping it does not end that either.
fn device_reads(identity: &str) -> &'static str {
    if identity.starts_with("device:") {
        " Separate device GETs enabled by the operator stay available."
    } else {
        ""
    }
}

/// What removing a rule for `target` will do, for the question before it. `identity` is the
/// key that the rule is bound to, empty if it cannot be read.
pub(super) fn before(target: Option<&RuleTarget>, identity: &str) -> String {
    let (revokes, stays) = ending(target);
    let reads = device_reads(identity);
    format!("This revokes {revokes}.{stays} Future requests need approval.{reads}")
}

/// What stopping such a rule did. It is `deleted`, or else paused.
pub(in crate::approval) fn after(
    target: Option<&RuleTarget>,
    identity: &str,
    deleted: bool,
) -> String {
    let (revokes, stays) = ending(target);
    let stopped = if deleted { "removed" } else { "paused" };
    let reads = device_reads(identity);
    format!("Rule {stopped}. This revokes {revokes}.{stays}{reads}")
}
