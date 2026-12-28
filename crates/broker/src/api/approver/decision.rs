//! What the owner decided on an approver device: the signed approval, and the denial, which an
//! approval screen can make by itself.

use axum::Json;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use serde::{Deserialize, Serialize};
use warden_broker_proto::Id;
use warden_broker_proto::approver::{Decision, Outcome, UnixSeconds};

use super::{Nothing, Refused, receipt_of, unknown_device, usable_now};
use crate::AppState;
use crate::api::ApiJson;
use crate::approval::by_device;
use crate::approval::checked::{Gave, Recorded};
use crate::approval::{DENIED_UNAUDITED, Refusal};
use crate::approver::challenge::ApproverError;
use crate::approver::proof::verify;
use crate::approver::{ReceiptKey, store};
use crate::identity::{ApprovalScreen, WithRole};
use crate::requests::{ActingApp, AuditOutcome, RequestError};

/// A decision as an app carries it. It names what was decided only by the challenge.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(in crate::api) struct Carried {
    /// The ID of the challenge.
    challenge: String,
    signed_at: i64,
    /// Base64 of `r || s`.
    signature: String,
}

#[derive(Serialize)]
pub(in crate::api) struct Decided {
    /// The exact bytes of the outcome.
    receipt: String,
    /// The receipt key's signature of them.
    signature: String,
    /// What the approval page would say. It is not signed.
    message: String,
}

/// `POST /v1/approver/decisions`: approve what a challenge is about, if the approver device
/// signed it. Whatever is refused before its signature verified gets an error, and after that a
/// signed outcome, unless it is not certain what became of the approval.
pub(in crate::api) async fn decide(
    WithRole { app, .. }: WithRole<ApprovalScreen>,
    State(state): State<AppState>,
    ApiJson(signed): ApiJson<Carried>,
) -> Result<Json<Decided>, Refused> {
    let (receipt, _) = receipt_of(&state)?;
    let id: Id = signed
        .challenge
        .parse()
        .map_err(|_| ApproverError::NotFound)?;
    // Used up from here on, whatever follows.
    let challenges = state.approver.challenges();
    let challenge = challenges.take(&id, &app.id, usable_now(&state)?)?;
    let chosen = &challenge.chosen;
    let device = &chosen.device;

    // Before anything else is said of the request, or of the signature.
    let live = store::live(&state.pool, &device.id, receipt).await?;
    live.filter(|live| live.app_id == app.id && live.key == device.key)
        .ok_or_else(unknown_device)?;

    let by = (signed.signed_at, signed.signature.as_str());
    let now = usable_now(&state)?;
    let (decision, proof) = verify(&challenge, app.name.clone(), by, &state.audience, now)
        .inspect_err(|e| {
            tracing::warn!(app = %app.name, device = %device.id, request = %chosen.request,
                error = %e, "a decision was refused");
        })?;
    // Made before anything is committed, as nothing may fail after that.
    let at = UnixSeconds::try_from(now).map_err(|_| RequestError::Internal("before 1970"))?;

    match by_device::approve(&state, chosen, proof).await {
        Ok(recorded) => approved(receipt, &decision, recorded, at),
        Err(refusal) if refusal.is_certain => {
            tracing::info!(app = %app.name, device = %device.id, request = %chosen.request,
                why = %refusal.message, "a decision approved nothing");
            answer(receipt, &Outcome::refused(&decision, at), refusal.message)
        }
        Err(refusal) => Err(refusal.into()),
    }
}

/// The answer to a decision that was committed.
fn approved(
    receipt: &ReceiptKey,
    decision: &Decision<'_>,
    recorded: Recorded,
    at: UnixSeconds,
) -> Result<Json<Decided>, Refused> {
    let (rule, until) = match &recorded.gave {
        Gave::Call => (None, None),
        Gave::Grant { not_after } => (None, Some(*not_after)),
        Gave::Rule { id, ends } => (Some(id), *ends),
        Gave::Role { ends_at } => (None, Some(*ends_at)),
    };
    let until = until
        .map(UnixSeconds::try_from)
        .transpose()
        .map_err(|_| RequestError::Internal("access that ended before 1970"))?;
    let outcome = Outcome::approved(decision, rule, until, at);
    answer(receipt, &outcome, recorded.message)
}

fn answer(
    receipt: &ReceiptKey,
    outcome: &Outcome<'_>,
    message: String,
) -> Result<Json<Decided>, Refused> {
    let text = outcome.message();
    let signature = receipt
        .sign(&text)
        .ok_or(RequestError::Internal("the receipt key is not Ed25519"))?;
    Ok(Json(Decided {
        receipt: text,
        signature,
        message,
    }))
}

#[derive(Serialize)]
pub(in crate::api) struct Denied {
    message: &'static str,
}

/// `POST /v1/approver/requests/{id}/deny`: it can only refuse access, so it takes no signature of
/// an approver device, and works while there is no receipt key.
pub(in crate::api) async fn deny(
    WithRole { app, .. }: WithRole<ApprovalScreen>,
    State(state): State<AppState>,
    Path(id): Path<String>,
    ApiJson(Nothing {}): ApiJson<Nothing>,
) -> Result<Json<Denied>, Refused> {
    let id: Id = id.parse().map_err(|_| not_pending())?;
    let acting = ActingApp {
        id: app.id,
        name: app.name.clone(),
    };
    let message = match state.requests.deny_in_app(&id, acting).await {
        Ok(AuditOutcome::Recorded) => "Denied.",
        Ok(AuditOutcome::Missing) => DENIED_UNAUDITED,
        Err(RequestError::NotFound) => return Err(not_pending()),
        Err(e) => return Err(Refusal::from(&e).into()),
    };
    tracing::info!(app = %app.name, request = %id, "request denied in an app");
    Ok(Json(Denied { message }))
}

fn not_pending() -> Refused {
    let why = "no such request is waiting".to_owned();
    Refused::Coded(StatusCode::NOT_FOUND, "not_pending", why)
}
