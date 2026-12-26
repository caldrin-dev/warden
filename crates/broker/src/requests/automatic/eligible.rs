//! Whether a pending request can be always approved, and if not, why. Every page and
//! route that offers or makes a rule of a request asks here.

use warden_broker_proto::Access;

use crate::requests::{PendingView, RequestError, Requests};

/// The command that a reason can name, which a page shows as code.
pub(crate) const ENROLL_COMMAND: &str = "warden-server enroll";

/// Whether a rule can be made of a request. Each variant but [`Self::Offered`] is
/// something warden cannot enforce or do, never a choice that only seems unwise.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Eligibility {
    Offered,
    /// A part of the request is being approved, and a rule matches a whole one.
    Partial,
    /// An operation of `warden launch`, which no rule can cover.
    Operation,
    /// No passkey is enrolled to sign the rule with.
    NoPasskey,
}

impl Eligibility {
    /// What the owner is told in place of the offer; `None` when there is one.
    pub(crate) fn reason(self) -> Option<String> {
        match self {
            Self::Offered => None,
            Self::Partial => {
                Some("A rule needs the whole request. You are approving part of it.".to_owned())
            }
            Self::Operation => {
                Some("Operations of warden launch are approved one at a time.".to_owned())
            }
            Self::NoPasskey => Some(format!(
                "No passkey is enrolled. Run {ENROLL_COMMAND} on the server."
            )),
        }
    }

    /// The answer for `view`, on a broker with or without a passkey. One reason is given:
    /// first what enrolling a passkey would not change.
    pub(crate) fn of(view: &PendingView, has_passkey: bool) -> Self {
        if matches!(view.request.access, Access::Operation(_)) {
            return Self::Operation;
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
        Ok(Eligibility::of(view, has_passkey))
    }
}
