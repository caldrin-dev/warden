//! Approving a request to trust an app for a role, which only a passkey can do.

use warden_broker_proto::{Id, Window};

use super::checked::Recorded;
use super::passkeys::Assertion;
use crate::AppState;
use crate::requests::{LinkHash, RequestError, TrustedAppTerms};

/// Approve the request `id` behind `link`, which gives what `terms` say, for `window`.
///
/// # Errors
/// What the request is refused for, or a failure of the storage.
pub(super) async fn approve(
    state: &AppState,
    (link, id): (&LinkHash, &Id),
    window: Window,
    terms: &TrustedAppTerms,
    assertion: Assertion,
) -> Result<Recorded, RequestError> {
    let ends_at = state
        .requests
        .approve_trusted_app(link, id, terms, window, assertion)
        .await?;
    tracing::info!(request = %id, app = %terms.app, role = terms.role.as_str(), "app trusted");
    Ok(Recorded {
        message: format!("Trusted for {window}."),
        not_after: None,
        rule: None,
        trusted_until: Some(ends_at),
    })
}
