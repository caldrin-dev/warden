//! What ends when a rule is paused or removed, and what warden cannot end, by its kind.

use warden_broker_proto::Access;

use crate::requests::automatic::{ExactDetails, RuleTarget};

const ALREADY_SENT: &str = " What was already sent may still take effect.";

/// What stopping a rule for `target` revokes, after "This revokes", and what goes on all the
/// same, if anything. `None` is a rule that cannot be read: it can be of any kind.
fn ending(target: Option<&RuleTarget>) -> (&'static str, &'static str) {
    match target {
        Some(RuleTarget::Operation(_)) => (
            "the calls that it approved and that have not finished",
            ALREADY_SENT,
        ),
        Some(RuleTarget::Github(_) | RuleTarget::Installation { .. }) => (
            "its GitHub token grants",
            " Tokens already issued can work for up to an hour.",
        ),
        Some(RuleTarget::Exact(exact)) => match (&exact.access, &exact.details) {
            (Access::Ssh { .. }, ExactDetails::Ssh { relay: true, .. }) => {
                ("its SSH grants and closes their open sessions", "")
            }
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
            (Access::Release { .. }, ExactDetails::Release { .. }) => (
                "its release grants",
                " A step that already started may still take effect.",
            ),
            _ => ending(None),
        },
        None => (
            "what it approved",
            " Certificates and tokens already issued can work until they expire, and SSH \
             sessions may stay open. What was already sent may still take effect.",
        ),
    }
}

/// What removing a rule for `target` will do, for the question before it.
pub(super) fn before(target: Option<&RuleTarget>) -> String {
    let (revokes, stays) = ending(target);
    format!("This revokes {revokes}.{stays} Future requests need approval.")
}

/// What stopping a rule for `target` did. It is `deleted`, or else paused.
pub(in crate::approval) fn after(target: Option<&RuleTarget>, deleted: bool) -> String {
    let (revokes, stays) = ending(target);
    let stopped = if deleted { "removed" } else { "paused" };
    format!("Rule {stopped}. This revokes {revokes}.{stays}")
}
