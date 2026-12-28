//! What an approval screen can do for approver devices: carry an enrolment, and list and remove
//! those that it enrolled. The formats are in `docs/approver-devices.md`.

use axum::Json;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use hex::FromHex as _;
use serde::{Deserialize, Serialize};
use warden_broker_proto::Id;
use warden_broker_proto::approver::{DeviceKey, Enrolled, Statement, UnixSeconds};
use warden_broker_proto::signing::Audience;

use super::{ApiJson, Failure};
use crate::AppState;
use crate::approval::{Refusal, call_ended, check_policy};
use crate::approver::display::{Display, display};
use crate::approver::enrolment::{EnrolmentError, Progress, label_shown};
use crate::approver::{self, ReceiptKey, store};
use crate::identity::{ApprovalScreen, WithRole};
use crate::requests::{PendingView, RemovingApp, RequestError};

/// Why a call failed.
pub(super) enum Refused {
    /// A reason that an app can act on, by its `code`.
    Coded(StatusCode, &'static str, String),
    /// Any other, as every route of the agent API answers it.
    Plain(Failure),
}

#[derive(Serialize)]
struct CodedError {
    error: String,
    code: &'static str,
}

impl IntoResponse for Refused {
    fn into_response(self) -> Response {
        match self {
            Self::Coded(status, code, error) => {
                (status, Json(CodedError { error, code })).into_response()
            }
            Self::Plain(failure) => failure.into_response(),
        }
    }
}

impl From<EnrolmentError> for Refused {
    fn from(e: EnrolmentError) -> Self {
        let (status, code) = match e {
            EnrolmentError::Busy => (StatusCode::TOO_MANY_REQUESTS, "busy"),
            EnrolmentError::NotFound => (StatusCode::NOT_FOUND, "not_found"),
            EnrolmentError::NotPending => (StatusCode::NOT_FOUND, "not_pending"),
            EnrolmentError::Mismatch => (StatusCode::BAD_REQUEST, "mismatch"),
            EnrolmentError::Internal(what) => return RequestError::Internal(what).into(),
        };
        Self::Coded(status, code, e.to_string())
    }
}

impl From<RequestError> for Refused {
    fn from(e: RequestError) -> Self {
        Self::Plain(e.into())
    }
}

impl From<sqlx::Error> for Refused {
    fn from(e: sqlx::Error) -> Self {
        RequestError::from(e).into()
    }
}

/// As the approval page answers it.
impl From<Refusal> for Refused {
    fn from(refusal: Refusal) -> Self {
        Self::Plain(Failure::Client(refusal.status, refusal.message))
    }
}

fn malformed(why: &str) -> Refused {
    Refused::Plain(Failure::Client(StatusCode::BAD_REQUEST, why.to_owned()))
}

fn no_device() -> Refused {
    let why = "no such approver device".to_owned();
    Refused::Coded(StatusCode::NOT_FOUND, "not_found", why)
}

fn no_request() -> Refused {
    let why = "no such request is waiting".to_owned();
    Refused::Coded(StatusCode::NOT_FOUND, "not_found", why)
}

/// The refusal of a request that the approval page would not approve either, for `why`.
fn not_approvable(why: String) -> Refused {
    Refused::Coded(StatusCode::CONFLICT, "not_approvable", why)
}

/// The receipt key and its public half.
fn receipt_of(state: &AppState) -> Result<(&ReceiptKey, [u8; 32]), Refused> {
    let receipt = state.approver.receipt().ok_or_else(|| {
        let why = "approver devices are off: the broker has no receipt key".to_owned();
        Refused::Coded(StatusCode::SERVICE_UNAVAILABLE, "unavailable", why)
    })?;
    let public = receipt
        .public()
        .ok_or(RequestError::Internal("the receipt key is not Ed25519"))?;
    Ok((receipt, public))
}

/// What an approver device is.
#[derive(Clone, Copy, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum DeviceKind {
    Phone,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Start {
    kind: DeviceKind,
    label: String,
    /// 64 lowercase hex characters.
    commitment: String,
}

#[derive(Serialize)]
pub(super) struct Started {
    id: Id,
    audience: Audience,
    receipt_key: String,
    broker_nonce: String,
    expires_at: i64,
}

fn commitment_in(text: &str) -> Option<[u8; 32]> {
    let is_lowercase = !text.bytes().any(|b| b.is_ascii_uppercase());
    let mut commitment = [0; 32];
    (is_lowercase && hex::decode_to_slice(text, &mut commitment).is_ok()).then_some(commitment)
}

/// `POST /v1/approver/enrolments`: keep a commitment, and give the broker's nonce for it.
pub(super) async fn start(
    WithRole { app, .. }: WithRole<ApprovalScreen>,
    State(state): State<AppState>,
    ApiJson(Start {
        // The only kind there is, so there is nothing to keep of it.
        kind: DeviceKind::Phone,
        label,
        commitment,
    }): ApiJson<Start>,
) -> Result<(StatusCode, Json<Started>), Refused> {
    let (_, public) = receipt_of(&state)?;
    let label = label_shown(&label)
        .ok_or_else(|| malformed("label must be 1 to 64 characters, all of them visible"))?;
    let commitment = commitment_in(&commitment)
        .ok_or_else(|| malformed("commitment must be 64 lowercase hex characters"))?;
    let enrolments = state.approver.enrolments();
    let started = enrolments.start((&app.id, &app.name), label, commitment, state.clock.now())?;
    tracing::info!(app = %app.name, enrolment = %started.id, "enrolment of an approver device started");
    Ok((
        StatusCode::CREATED,
        Json(Started {
            id: started.id,
            audience: state.audience,
            receipt_key: STANDARD.encode(public),
            broker_nonce: STANDARD.encode(started.broker_nonce),
            expires_at: started.expires_at,
        }),
    ))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Reveal {
    public_key: String,
    device_nonce: String,
}

/// How far an enrolment is.
#[derive(Serialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub(super) enum Standing {
    Committed,
    Waiting,
    /// What the approver device rebuilds the signed message from.
    Enrolled {
        device: Id,
        audience: Audience,
        at: i64,
        signature: String,
    },
}

fn enrolment_id(raw: &str) -> Result<Id, Refused> {
    raw.parse().map_err(|_| EnrolmentError::NotFound.into())
}

/// `POST /v1/approver/enrolments/{id}/reveal`: take what was committed to, once.
pub(super) async fn reveal(
    WithRole { app, .. }: WithRole<ApprovalScreen>,
    State(state): State<AppState>,
    Path(id): Path<String>,
    ApiJson(body): ApiJson<Reveal>,
) -> Result<Json<Standing>, Refused> {
    let id = enrolment_id(&id)?;
    let (_, public) = receipt_of(&state)?;
    let key: DeviceKey = body
        .public_key
        .parse()
        .map_err(|_| malformed("public_key must be base64 of 65 bytes: 0x04, then X and Y"))?;
    let nonce = STANDARD.decode(&body.device_nonce).ok();
    let nonce: [u8; 32] = nonce
        .and_then(|bytes| bytes.try_into().ok())
        .ok_or_else(|| malformed("device_nonce must be base64 of 32 bytes"))?;
    let enrolments = state.approver.enrolments();
    enrolments
        .reveal((&id, &app.id), key, &nonce, &public, state.clock.now())
        .inspect_err(|e| {
            tracing::warn!(app = %app.name, enrolment = %id, error = %e, "a reveal was refused");
        })?;
    Ok(Json(Standing::Waiting))
}

/// `GET /v1/approver/enrolments/{id}`. The approver device has the ID of its enrolment, so what is
/// stored answers first, also after a restart.
pub(super) async fn standing(
    WithRole { app, .. }: WithRole<ApprovalScreen>,
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> Result<Json<Standing>, Refused> {
    let id = enrolment_id(&id)?;
    let (receipt, _) = receipt_of(&state)?;
    // Looked at before the database: an enrolment that is stored in between is then found there.
    // The other way round it could be in neither, and its app would be told that it is over.
    let enrolments = state.approver.enrolments();
    let progress = enrolments.progress((&id, &app.id), state.clock.now());
    let live = store::live(&state.pool, &id, receipt).await?;
    if let Some(device) = live.filter(|device| device.app_id == app.id) {
        let at = UnixSeconds::try_from(device.created_at)
            .map_err(|_| RequestError::Internal("an approver device from before 1970"))?;
        let message = Enrolled {
            audience: &state.audience,
            device: &id,
            key_sha256: store::sha256(&device.key),
            at,
        }
        .message();
        let signature = receipt
            .sign(&message)
            .ok_or(RequestError::Internal("the receipt key is not Ed25519"))?;
        return Ok(Json(Standing::Enrolled {
            device: id,
            audience: state.audience,
            at: device.created_at,
            signature,
        }));
    }
    Ok(Json(match progress? {
        Progress::Committed => Standing::Committed,
        Progress::Waiting => Standing::Waiting,
    }))
}

/// The waiting request `id`, and what an approver device shows of it now. Refused if no proof could
/// approve it, or only the passkey can.
async fn described(state: &AppState, id: &Id) -> Result<(PendingView, Display), Refused> {
    let view = match state.requests.pending_by_id(id).await {
        Ok(view) => view,
        Err(RequestError::NotFound) => return Err(no_request()),
        Err(e) => return Err(Refusal::from(&e).into()),
    };
    check_policy(&view, state.requests.relay()).map_err(not_approvable)?;
    if let Some(ended) = call_ended(state, &view).await {
        return Err(not_approvable(ended.message));
    }
    let shown = display(&view).map_err(|why| {
        let why = format!("{why}: open the request on the approval page");
        Refused::Coded(StatusCode::CONFLICT, "needs_passkey", why)
    })?;
    Ok((view, shown))
}

#[derive(Serialize)]
pub(super) struct Shown {
    display: String,
    statement: String,
    signature: String,
}

/// `GET /v1/approver/requests/{id}/display`: what an approver device shows of a waiting request,
/// and the broker's word for what may be chosen. It names no approver device, so any can use it.
pub(super) async fn show(
    WithRole { .. }: WithRole<ApprovalScreen>,
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> Result<Json<Shown>, Refused> {
    let id: Id = id.parse().map_err(|_| no_request())?;
    let (receipt, _) = receipt_of(&state)?;
    let (view, shown) = described(&state, &id).await?;
    let destination = <[u8; 32]>::from_hex(view.destination_digest())
        .map_err(|_| RequestError::Internal("a destination digest is not 32 bytes of hex"))?;
    let nothing_offered = |_| RequestError::Internal("nothing to choose for a request");
    let statement = Statement {
        audience: &state.audience,
        request: &view.id,
        fingerprint: &view.fingerprint,
        destination,
        display_sha256: shown.sha256(),
        windows: &shown.windows.try_into().map_err(nothing_offered)?,
        scopes: &shown.scopes.try_into().map_err(nothing_offered)?,
        expires_at: UnixSeconds::try_from(view.expires_at)
            .map_err(|_| RequestError::Internal("a request that expired before 1970"))?,
    }
    .message();
    let signature = receipt
        .sign(&statement)
        .ok_or(RequestError::Internal("the receipt key is not Ed25519"))?;
    Ok(Json(Shown {
        display: shown.text,
        statement,
        signature,
    }))
}

#[derive(Serialize)]
struct Listed {
    id: Id,
    kind: DeviceKind,
    label: String,
    created_at: i64,
    removed_at: Option<i64>,
}

#[derive(Serialize)]
pub(super) struct Devices {
    devices: Vec<Listed>,
}

/// `GET /v1/approver/devices`: those whose enrolment this app carried, removed ones too.
pub(super) async fn list(
    WithRole { app, .. }: WithRole<ApprovalScreen>,
    State(state): State<AppState>,
) -> Result<Json<Devices>, Refused> {
    let devices = approver::list(&state.pool, Some(&app.id)).await?;
    let devices = devices.into_iter().map(|device| Listed {
        id: device.id,
        kind: DeviceKind::Phone,
        label: device.label,
        created_at: device.created_at,
        removed_at: device.removed_at,
    });
    Ok(Json(Devices {
        devices: devices.collect(),
    }))
}

/// The body `{}`.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Nothing {}

/// `POST /v1/approver/devices/{id}/remove`: one of its own. It can only reduce what is trusted,
/// so it takes no passkey.
pub(super) async fn remove(
    WithRole { app, .. }: WithRole<ApprovalScreen>,
    State(state): State<AppState>,
    Path(id): Path<String>,
    ApiJson(Nothing {}): ApiJson<Nothing>,
) -> Result<Json<serde_json::Value>, Refused> {
    let id: Id = id.parse().map_err(|_| no_device())?;
    let by = RemovingApp {
        id: app.id,
        name: app.name.clone(),
    };
    match state.requests.remove_approver_device(&id, Some(by)).await {
        Ok(_) => {}
        Err(RequestError::NotFound) => return Err(no_device()),
        Err(e) => return Err(e.into()),
    }
    tracing::info!(app = %app.name, device = %id, "approver device removed by its app");
    Ok(Json(serde_json::json!({})))
}
