//! Whether a pending request can be always approved, and if not, why. Every page and
//! route that offers or makes a rule of a request asks here.

use crate::launcher::words::{NO_RULE_UNSHOWN, hides_body};
use crate::requests::{Destination, PendingView, RequestError, Requests};

/// Why no rule can be made of a request to trust an app.
pub(crate) const PASSKEY_ONLY: &str = "Trusting an app needs your passkey each time.";

/// A saved rule prevents offering a new one for this call.
pub(crate) const SAVED_OPERATION: &str =
    "You already have a rule for these calls in Access. Decide this request separately.";

/// Why there is no rule to offer beside approving a permission for the next releases.
const SAVES_ITS_RULE: &str =
    "Approving this saves the rule, with the number and the end that you choose here.";

/// [`SAVES_ITS_RULE`] on the page of a set, which has no field for the number.
const SAVES_ITS_RULE_IN_SET: &str =
    "Approving this saves the rule, for the number asked and the duration you choose here.";

/// The command that a reason can name, which a page shows as code.
pub(crate) const ENROLL_COMMAND: &str = "warden-server enroll";

/// Whether a rule can be made of a request. Each variant but [`Self::Offered`] is
/// something warden cannot enforce or do, never a choice that only seems unwise.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Eligibility {
    Offered,
    /// A part of the request is being approved, and a rule matches a whole one.
    Partial,
    /// No passkey is enrolled to sign the rule with.
    NoPasskey,
    /// Only the passkey gives it, each time.
    PasskeyOnly,
    /// A trusted app asks for it, and gave only the size and the hash of a part of it. A rule saved
    /// with it would come with the approval of something that the owner did not see.
    NotShown,
    /// Approving it saves its rule already.
    SavesItsRule,
    /// A call cannot create a second rule or replace one that does not need review.
    SavedOperation,
}

impl Eligibility {
    /// What the owner is told in place of the offer; `None` when there is one.
    pub(crate) fn reason(self) -> Option<String> {
        match self {
            Self::Offered => None,
            Self::Partial => {
                Some("A rule needs the whole request. You are approving part of it.".to_owned())
            }
            Self::NoPasskey => Some(format!(
                "No passkey is enrolled. Run {ENROLL_COMMAND} on the server."
            )),
            Self::PasskeyOnly => Some(PASSKEY_ONLY.to_owned()),
            Self::NotShown => Some(NO_RULE_UNSHOWN.to_owned()),
            Self::SavesItsRule => Some(SAVES_ITS_RULE.to_owned()),
            Self::SavedOperation => Some(SAVED_OPERATION.to_owned()),
        }
    }

    /// [`Self::reason`] for a request that is decided on the page of its set.
    pub(crate) fn reason_in_set(self) -> Option<String> {
        match self {
            Self::SavesItsRule => Some(SAVES_ITS_RULE_IN_SET.to_owned()),
            Self::Offered
            | Self::SavedOperation
            | Self::Partial
            | Self::NoPasskey
            | Self::PasskeyOnly
            | Self::NotShown => self.reason(),
        }
    }

    /// The answer for `view`, on a broker with or without a passkey. One reason is given:
    /// first what enrolling a passkey would not change.
    pub(crate) fn of(view: &PendingView, has_passkey: bool) -> Self {
        match &view.destination {
            Destination::ReleasePermission(_) => return Self::SavesItsRule,
            Destination::TrustedApp(_) => return Self::PasskeyOnly,
            Destination::Call(held) if hides_body(held.call()) => return Self::NotShown,
            Destination::Call(_)
            | Destination::Ssh(_)
            | Destination::Api(_)
            | Destination::CommitSigning(_)
            | Destination::GithubToken(_)
            | Destination::Release(_)
            | Destination::Operation(_)
            | Destination::Permission(_) => {}
        }
        // A renewal without a part of the default is a part too.
        let whole = view.api.is_none()
            && view.github.as_ref().is_none_or(|github| {
                github.left_out.is_empty() && github.permissions.left_out_before.is_empty()
            });
        match (whole, has_passkey) {
            (false, _) => Self::Partial,
            (true, false) => Self::NoPasskey,
            (true, true) => Self::Offered,
        }
    }
}

impl Requests {
    pub(crate) async fn rule_eligibility(
        &self,
        view: &PendingView,
    ) -> Result<Eligibility, RequestError> {
        let has_passkey = sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM passkeys)")
            .fetch_one(&self.pool)
            .await?;
        let eligibility = Eligibility::of(view, has_passkey);
        // A rule may have been saved on another request while this one waited.
        // Paused and expired rules also keep their slot. Only a rule in review
        // can be replaced here, as checked again when preparing and saving it. One
        // that cannot be read keeps its slot too, and the owner can still decide the call.
        if eligibility == Eligibility::Offered
            && let Some(scope) = view.operation.as_ref().and_then(|call| call.rule_scope())
        {
            return match self.rule_for_slot_of(&view.agent, &scope).await {
                Ok(Some(rule)) if !rule.needs_review() => Ok(Eligibility::SavedOperation),
                Err(RequestError::Corrupt(_) | RequestError::Encoding(_)) => {
                    Ok(Eligibility::SavedOperation)
                }
                Ok(_) => Ok(eligibility),
                Err(e) => Err(e),
            };
        }
        Ok(eligibility)
    }
}
