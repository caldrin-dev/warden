//! The owner's list of approver devices, confirming a new one by the code that it shows, and
//! removing one. Only the passkey adds one; removing takes the owner's login alone.

use axum::Json;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use serde::{Deserialize, Serialize};
use warden_broker_proto::approver::CheckCode;
use warden_broker_proto::{AppName, AppRole, Id};
use webauthn_rs::prelude::{PublicKeyCredential, RequestChallengeResponse};

use super::{
    ApprovalState, CeremonyStarted, Refusal, clock_wrong, done, internal, internal_page,
    json_error, pages, passkey_error, request_error,
};
use crate::AppState;
use crate::approver;
use crate::approver::enrolment::{CodeError, Waiting};
use crate::identity::is_held;
use crate::requests::{AuditOutcome, NO_ROLE, OVER, RequestError, rules_saved_by_device};

/// `GET /devices`.
pub(super) async fn page(State(state): State<AppState>) -> Response {
    let now = state.clock.now();
    let devices = match approver::list(&state.pool, None).await {
        Ok(devices) => devices,
        Err(e) => return internal_page("approver devices", &e),
    };
    // Without them the page is still where a phone is removed.
    let rules = rules_saved_by_device(&state.pool, None, now)
        .await
        .inspect_err(|e| tracing::error!(error = %e, "the rules of phones cannot be listed"))
        .ok();
    let receipt = state.approver.receipt_fingerprint();
    pages::devices::page(&devices, rules.as_deref(), receipt, now).into_response()
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Begin {
    /// The check code, as the owner typed it.
    code: String,
}

/// What the owner confirms, next to the ceremony that confirms it.
#[derive(Serialize)]
struct Begun {
    #[serde(flatten)]
    started: CeremonyStarted<RequestChallengeResponse>,
    /// What the app calls the phone.
    label: String,
    app: AppName,
}

/// Refuses an enrolment whose app is no approval screen now, and ends it.
async fn check_role(state: &AppState, waiting: &Waiting, now: i64) -> Result<(), Response> {
    match is_held(&state.pool, &waiting.app_id, AppRole::ApprovalScreen, now).await {
        Ok(true) => Ok(()),
        Ok(false) => {
            let enrolments = state.approver.enrolments();
            enrolments.end(&waiting.binding.enrolment, now);
            Err(json_error(StatusCode::CONFLICT, NO_ROLE))
        }
        Err(e) => Err(internal("the role of an app", &e)),
    }
}

/// `POST /devices/enrol/begin`: the enrolment that has the typed code, and a ceremony for it.
pub(super) async fn begin(State(state): State<ApprovalState>, Json(body): Json<Begin>) -> Response {
    let Some(now) = state.clock.usable_now() else {
        return clock_wrong();
    };
    let Ok(typed) = body.code.parse::<CheckCode>() else {
        return json_error(
            StatusCode::BAD_REQUEST,
            "the code has 8 characters, from A to Z and 2 to 7",
        );
    };
    let waiting = match state.approver.enrolments().with_code(&typed, now) {
        Ok(waiting) => waiting,
        Err(e) => {
            let status = match e {
                CodeError::Unknown => StatusCode::NOT_FOUND,
                CodeError::Ambiguous => StatusCode::CONFLICT,
                CodeError::TooMany => StatusCode::TOO_MANY_REQUESTS,
                CodeError::Internal(_) => return internal("approver device", &e),
            };
            tracing::warn!(error = %e, "a check code was refused");
            return json_error(status, e.to_string());
        }
    };
    if let Err(refusal) = check_role(&state, &waiting, now).await {
        return refusal;
    }
    let Waiting {
        binding,
        label,
        app,
        ..
    } = waiting;
    match state.passkeys.begin_device(binding).await {
        Ok((ceremony, options)) => Json(Begun {
            started: CeremonyStarted { ceremony, options },
            label,
            app,
        })
        .into_response(),
        Err(e) => passkey_error(&e),
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Finish {
    ceremony: Id,
    credential: PublicKeyCredential,
}

/// `POST /devices/enrol/finish`: trust the key that the ceremony was begun for.
pub(super) async fn finish(
    State(state): State<ApprovalState>,
    Json(body): Json<Finish>,
) -> Response {
    let ceremony = match state.passkeys.take_device(&body.ceremony) {
        Ok(ceremony) => ceremony,
        Err(e) => return passkey_error(&e),
    };
    let Some(now) = state.clock.usable_now() else {
        return clock_wrong();
    };
    let approver = &state.approver;
    let (Some(waiting), Some(receipt)) = (
        approver.enrolments().still_waiting(&ceremony.binding, now),
        approver.receipt(),
    ) else {
        return json_error(StatusCode::CONFLICT, OVER);
    };
    if let Err(refusal) = check_role(&state, &waiting, now).await {
        return refusal;
    }
    let assertion = match state
        .passkeys
        .finish_device(ceremony, &body.credential)
        .await
    {
        Ok(assertion) => assertion,
        Err(e) => return passkey_error(&e),
    };
    let id = waiting.binding.enrolment.clone();
    let receipt_key = receipt.fingerprint().to_owned();
    let stored = state
        .requests
        .enrol_approver_device(approver.clone(), waiting, receipt_key, assertion)
        .await;
    match stored {
        Ok(()) => {
            tracing::info!(device = %id, "approver device enrolled");
            done("Enrolled. This phone can now approve ordinary requests.")
        }
        Err(RequestError::Rejected(why)) => json_error(StatusCode::CONFLICT, why),
        Err(RequestError::Audit(cause)) if cause.is_unconfirmed() => {
            Refusal::unconfirmed(&cause, LOOK).into_response()
        }
        Err(e) => request_error(&e),
    }
}

/// Where the owner sees whether a change that was not confirmed was made. What the general answer
/// names does not list approver devices.
const LOOK: &str = "The approver devices page shows whether it was.";

/// `POST /devices/{id}/remove`.
pub(super) async fn remove(State(state): State<AppState>, Path(id): Path<Id>) -> Response {
    match state.requests.remove_approver_device(&id, None).await {
        Ok(AuditOutcome::Recorded) => done("Removed."),
        Ok(AuditOutcome::Missing) => done("Removed. Audit entries are waiting to be written."),
        Err(RequestError::NotFound) => json_error(
            StatusCode::NOT_FOUND,
            "this phone is not enrolled any more; reload the page",
        ),
        Err(RequestError::Audit(cause)) if cause.is_unconfirmed() => {
            Refusal::unconfirmed(&cause, LOOK).into_response()
        }
        Err(e) => request_error(&e),
    }
}
