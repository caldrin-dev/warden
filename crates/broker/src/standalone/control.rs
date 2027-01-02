//! What the control socket answers. It grants nothing, and no header means anything here: who
//! calls is what the kernel says of the connection.

use std::time::Duration;

use axum::extract::State;
use axum::http::{HeaderValue, StatusCode, header};
use axum::response::{IntoResponse as _, Response};
use axum::routing::get;
use axum::{Extension, Json, Router};
use serde::Serialize;
use sqlx::PgPool;
use tokio::sync::watch;
use tokio::time::timeout;
use warden_broker_proto::Id;

use super::setup::{Facts, Next, SetupState};
use super::socket::{Caller, Peer};
use super::state::ServiceState;
use crate::audit::AuditLog;
use crate::requests::{Clock as _, SystemClock};

/// How long the setup may take to read. Whoever asks waits for it.
const SETUP_TAKES: Duration = Duration::from_secs(2);

/// What the service has open. The start sequence sends it, and nothing once it closes it.
pub(crate) struct Opened {
    pub(crate) log: AuditLog,
    /// Whether the log took entries when that was last checked.
    pub(crate) takes_entries: bool,
    /// There once every step of the start has passed.
    pub(crate) setup: Option<SetupSource>,
}

/// What the setup is read from, at each question.
#[derive(Clone)]
pub(crate) struct SetupSource {
    pub(crate) pool: PgPool,
    /// The fingerprint of the present receipt key.
    pub(crate) receipt: String,
}

/// `/healthz` and `/v1/status`. The start sequence sends the state, and what is open.
pub(crate) fn router(
    service: watch::Receiver<ServiceState>,
    opened: watch::Receiver<Option<Opened>>,
) -> Router {
    let process = Process {
        instance: Id::random(),
        started_at: SystemClock.now(),
        service,
        opened,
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
    opened: watch::Receiver<Option<Opened>>,
}

impl Process {
    /// The state, and whether the audit log takes entries.
    fn now(&self) -> (ServiceState, bool) {
        let service = *self.service.borrow();
        let opened = self.opened.borrow();
        let takes_entries = opened.as_ref().is_some_and(|opened| opened.takes_entries);
        (service, takes_entries)
    }
}

#[derive(Serialize)]
struct Status {
    mode: &'static str,
    version: &'static str,
    instance: Id,
    started_at: i64,
    service: Service,
    /// Whether the audit log is open and took entries when that was last checked.
    audit_log_takes_entries: bool,
    /// `null` if it cannot be read, and before the service runs.
    setup: Option<Setup>,
    /// Who asks.
    you: Caller,
}

/// What is there and what is missing.
#[derive(Serialize)]
struct Setup {
    state: SetupState,
    #[serde(flatten)]
    facts: Facts,
    /// `null` if nothing is missing.
    next: Option<Next>,
}

impl SetupSource {
    /// The setup as it is now, or `None` if it cannot be read in time.
    async fn read(&self) -> Option<Setup> {
        // Nothing in this version can link a secret store.
        let reading = Facts::read(&self.pool, &self.receipt, false);
        let facts = timeout(SETUP_TAKES, reading).await.ok()?.ok()?;
        let state = facts.state();
        Some(Setup {
            state,
            facts,
            next: state.next(),
        })
    }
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
    let (mut service, mut audit_log_takes_entries) = process.now();
    let mut setup = None;
    if service == ServiceState::Running {
        let source = process
            .opened
            .borrow()
            .as_ref()
            .and_then(|opened| opened.setup.clone());
        if let Some(source) = source {
            setup = source.read().await;
        }
        // That can take a while. A service that found out meanwhile that it may not trust its
        // database says nothing of what is in it.
        (service, audit_log_takes_entries) = process.now();
        setup = setup.filter(|_| service == ServiceState::Running);
    }
    Json(Status {
        mode: "standalone",
        version: env!("CARGO_PKG_VERSION"),
        instance: process.instance,
        started_at: process.started_at,
        service: service.into(),
        audit_log_takes_entries,
        setup,
        you: peer.caller(),
    })
}
