//! Whether a rule for exact access, or for the next releases of a repository, covers a request.

use warden_broker_proto::Access;

use super::issue::wrong_kind;
use super::releases::Taken;
use super::{ExactScope, RuleTarget};
use crate::requests::create::Checked;
use crate::requests::{Destination, RequestError};

/// What such a rule says of a request.
pub(super) enum Fit {
    /// It gives a grant for exactly this. A rule for several releases gives one of them.
    Covered(Box<ExactScope>, Option<Taken>),
    /// What the owner reviewed changed.
    Changed,
    /// The rule is as it was, and is not for this.
    Outside,
}

/// Whether a rule for `target` covers `access`, which leads to `destination` now.
///
/// # Errors
/// [`RequestError::Corrupt`] for a rule of another kind, and an access that its destination no
/// longer allows.
pub(super) fn fit(
    target: &RuleTarget,
    access: &Access,
    destination: &Destination,
    checked: &Checked,
) -> Result<Fit, RequestError> {
    let exact = || ExactScope::new(access, destination, checked.release.as_ref()).map(Box::new);
    match (target, access) {
        (RuleTarget::Exact(scope), _) => {
            let exact = exact()?;
            Ok(if *exact == *scope {
                Fit::Covered(exact, None)
            } else {
                Fit::Changed
            })
        }
        (RuleTarget::Releases(scope), Access::Release { commit, .. }) => {
            let facts = checked
                .release
                .as_ref()
                .ok_or(RequestError::Internal("a release request without facts"))?;
            if !facts.on_default_branch || facts.tag_in_place {
                return Ok(Fit::Outside);
            }
            if destination.digest() != scope.destination_digest {
                return Ok(Fit::Changed);
            }
            let taken = Taken::new(checked.dedupe_key.clone(), commit.clone(), scope.count);
            Ok(Fit::Covered(exact()?, Some(taken)))
        }
        (
            RuleTarget::Releases(_)
            | RuleTarget::Installation { .. }
            | RuleTarget::Github(_)
            | RuleTarget::Operation(_)
            | RuleTarget::Call(_),
            _,
        ) => Err(wrong_kind()),
    }
}
