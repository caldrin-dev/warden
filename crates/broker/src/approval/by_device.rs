//! An approval by the decision of an approver device, which goes the one way that approves a
//! request: [`checked`]. Two things differ from an approval with the passkey. The request is found
//! by its ID, as a new link for the owner does not end a decision. And the text that the approver
//! device showed is compared again, as a decision is bound to it.

use super::checked::{self, Recorded};
use super::refusal::{Refusal, over_since};
use crate::AppState;
use crate::approver::DeviceProof;
use crate::approver::challenge::Chosen;
use crate::requests::RequestError;

/// Approve what the owner chose, as `proof` says that the approver device signed.
///
/// # Errors
/// Why nothing was approved, in the words of the approval page, or that this is not certain.
pub(crate) async fn approve(
    state: &AppState,
    chosen: &Chosen,
    proof: DeviceProof,
) -> Result<Recorded, Refusal> {
    let request = &chosen.request;
    let link = match state.requests.link_of(request).await {
        Ok(link) => link,
        Err(RequestError::NotFound) => {
            let why = state.requests.why_request_ended(request).await;
            return Err(over_since(state, why, chosen.request_expires_at));
        }
        Err(e) => return Err(Refusal::from(&e)),
    };
    let checked = checked::check(state, chosen.binding(link)).await?;
    checked.shows(&chosen.display_sha256)?;
    checked::record(state, checked, proof).await
}
