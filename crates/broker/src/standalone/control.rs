//! What the control socket answers. It grants nothing, and no header means anything here: who
//! calls is what the kernel says of the connection.

use axum::extract::State;
use axum::http::{HeaderValue, StatusCode, header};
use axum::response::{IntoResponse as _, Response};
use axum::routing::get;
use axum::{Extension, Json, Router};
use serde::Serialize;
use tokio::sync::watch;
use warden_broker_proto::Id;

use super::socket::{Caller, Peer};
use super::state::ServiceState;
use crate::audit::AuditLog;
use crate::requests::{Clock as _, SystemClock};

/// `/healthz` and `/v1/status`. The start sequence sends the state, and the audit log while it is
/// open.
pub(crate) fn router(
    service: watch::Receiver<ServiceState>,
    audit: watch::Receiver<Option<AuditLog>>,
) -> Router {
    let process = Process {
        instance: Id::random(),
        started_at: SystemClock.now(),
        service,
        audit,
    };
    Router::new()
        .route("/healthz", get(async || "ok"))
        .route("/v1/status", get(status))
        .fallback(async || refuse(StatusCode::NOT_FOUND, "not found"))
        .method_not_allowed_fallback(async || {
            refuse(StatusCode::METHOD_NOT_ALLOWED, "method not allowed")
        })
        .layer(axum::middleware::map_response(no_store))
        .with_state(process)
}

fn refuse(status: StatusCode, error: &'static str) -> Response {
    (status, Json(serde_json::json!({ "error": error }))).into_response()
}

async fn no_store(mut response: Response) -> Response {
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}

/// This run of the service.
#[derive(Clone)]
struct Process {
    /// New at each start, so that a caller can tell a restart.
    instance: Id,
    started_at: i64,
    service: watch::Receiver<ServiceState>,
    audit: watch::Receiver<Option<AuditLog>>,
}

#[derive(Serialize)]
struct Status {
    mode: &'static str,
    version: &'static str,
    instance: Id,
    started_at: i64,
    service: Service,
    /// Whether the audit log is open and verified when that was last checked.
    audit_log_takes_entries: bool,
    /// Who asks.
    you: Caller,
}

/// [`ServiceState`] as the answer has it.
#[derive(Serialize)]
struct Service {
    state: &'static str,
    #[serde(flatten)]
    kept_by: Option<KeptBy>,
}

#[derive(Serialize)]
struct KeptBy {
    reason: &'static str,
    says: &'static str,
}

impl From<ServiceState> for Service {
    fn from(state: ServiceState) -> Self {
        let (state, reason) = match state {
            ServiceState::Waiting(reason) => ("waiting", Some(reason)),
            ServiceState::Refused(reason) => ("refused", Some(reason)),
            ServiceState::Running => ("running", None),
        };
        Self {
            state,
            kept_by: reason.map(|reason| KeptBy {
                reason: reason.code(),
                says: reason.says(),
            }),
        }
    }
}

async fn status(State(process): State<Process>, Extension(peer): Extension<Peer>) -> Json<Status> {
    let service = *process.service.borrow();
    let audit_log_takes_entries = process
        .audit
        .borrow()
        .as_ref()
        .is_some_and(|log| log.refuse_if_broken().is_ok());
    Json(Status {
        mode: "standalone",
        version: env!("CARGO_PKG_VERSION"),
        instance: process.instance,
        started_at: process.started_at,
        service: service.into(),
        audit_log_takes_entries,
        you: peer.caller(),
    })
}
