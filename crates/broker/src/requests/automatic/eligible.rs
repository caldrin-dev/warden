//! Whether a pending request can be always approved, and if not, why. Every page and
//! route that offers or makes a rule of a request asks here.

use super::enrolled_key;
use crate::approval::passkeys::PasskeyError;
use crate::requests::{PendingView, RequestError, Requests};

/// Whether a rule can be made of a request. Each variant but [`Self::Offered`] is
/// something warden cannot enforce or do, never a choice that only seems unwise.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Eligibility {
    Offered,
    /// The agent has no signing key or trusted device to bind a rule to.
    NoKey,
    /// A part of the request is being approved, and a rule matches a whole one.
    Partial,
    /// No passkey is enrolled to sign the rule with.
    NoPasskey,
}

impl Eligibility {
    /// What the owner is told in place of the offer; `None` when there is one.
    pub(crate) fn reason(self) -> Option<String> {
        match self {
            Self::Offered => None,
            Self::NoKey => Some(
                "This agent uses a plain token, so warden cannot tie a rule to it. Enroll it \
                 with a key to use rules."
                    .to_owned(),
            ),
            Self::Partial => {
                Some("A rule needs the whole request. You are approving part of it.".to_owned())
            }
            Self::NoPasskey => Some(PasskeyError::NoPasskeys.to_string()),
        }
    }

    /// The answer for `view`, of an agent with or without a key, on a broker with or
    /// without a passkey. One reason is given: first what enrolling a passkey would
    /// not change.
    pub(crate) fn of(view: &PendingView, has_key: bool, has_passkey: bool) -> Self {
        // A renewal without a part of the default is a part too.
        let whole = view.api.is_none()
            && view.github.as_ref().is_none_or(|github| {
                github.left_out.is_empty() && github.permissions.left_out_before.is_empty()
            });
        match (has_key, whole, has_passkey) {
            (false, ..) => Self::NoKey,
            (true, false, _) => Self::Partial,
            (true, true, false) => Self::NoPasskey,
            (true, true, true) => Self::Offered,
        }
    }
}

impl Requests {
    pub(crate) async fn rule_eligibility(
        &self,
        view: &PendingView,
    ) -> Result<Eligibility, RequestError> {
        let mut conn = self.pool.acquire().await?;
        let has_key = enrolled_key(&mut conn, &view.agent).await?.is_some();
        let has_passkey = sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM passkeys)")
            .fetch_one(&mut *conn)
            .await?;
        Ok(Eligibility::of(view, has_key, has_passkey))
    }
}
