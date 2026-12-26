//! The agent can name a registered launch and propose application bytes.
//! Only the broker selects effect, audience, TTL, destination and disclosure.
use super::{AppState, Failure, Identity, Launcher, Ledger, denied, unavailable};
use crate::{
    operation::{Status, nomad},
    requests::sha256_hex,
};
use axum::{
    Json,
    extract::{State, rejection::JsonRejection},
};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use http::{HeaderName, HeaderValue, Method, uri::PathAndQuery};
use sqlx::Row as _;
use std::{
    collections::HashMap,
    sync::{Arc, Mutex},
};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use warden_broker_proto::{
    AgentName, Goal, Id, TargetName,
    launch::{self, Create, Entry, Execute, Reference, Reply},
    operation::{Digest, Operation, Principal, Request, Scope, Transport},
    release::RepoName,
};
use zeroize::Zeroizing;
mod repeat;
mod streaming;
mod workflow;
pub(in crate::api) use streaming::stream;
pub(crate) use workflow::Step;
use workflow::Workflow;

#[derive(PartialEq, Eq)]
struct Launch {
    agent: AgentName,
    fingerprint: String,
    session: Id,
    project: Id,
    repository: RepoName,
    target: TargetName,
    goal: Goal,
    origin: String,
    revision: i64,
}

impl Launch {
    fn device_wide(&self) -> bool {
        self.fingerprint.starts_with("device:")
    }

    async fn proposal_destination(
        &self,
        state: &AppState,
        step: Option<&Step>,
    ) -> Result<Digest, Failure> {
        let destination = self.destination(state).await?;
        if step.is_some_and(|s| s.root().scope().destination != destination) {
            return Err(denied());
        }
        Ok(destination)
    }

    async fn destination(&self, state: &AppState) -> Result<Digest, Failure> {
        let management = state
            .backend
            .nomad_management(&self.target)
            .await
            .map_err(|_| unavailable())?;
        if management.origin() != self.origin {
            return Err(denied());
        }
        management.destination().parse().map_err(|_| denied())
    }
}

async fn current(
    state: &AppState,
    agent: &AgentName,
    fingerprint: &str,
    generation: &Id,
) -> Result<(Launch, i64), Failure> {
    let row=sqlx::query(
        "SELECT l.session_id,l.project,l.repository,l.target,l.goal,l.origin,l.revision,l.confirmed_before
           FROM proxy_launches l
           JOIN proxy_launcher_policy p ON (p.revision,p.agent,p.project,p.repository,p.target,p.origin)
             = (l.revision,l.agent,l.project,l.repository,l.target,l.origin)
           JOIN agent_identities a ON a.name=p.agent AND a.key_fingerprint=p.fingerprint
          WHERE l.agent=$1 AND l.generation=$2 AND p.fingerprint=$3
            AND a.auth_kind IN ('ssh-key','device') AND a.revoked_at IS NULL
            AND l.started <= $4 AND l.confirmed_before > $4
            AND NOT EXISTS (SELECT 1 FROM proxy_closed WHERE principal=$5 AND generation=$2)")
        .bind(agent.as_str()).bind(generation.as_str()).bind(fingerprint)
        .bind(state.clock.usable_now().ok_or_else(unavailable)?)
        .bind(format!("agent:{agent}")).fetch_optional(&state.pool).await.map_err(|_|unavailable())?.ok_or_else(denied)?;
    let field = |column: &str| row.try_get::<String, _>(column).map_err(|_| unavailable());
    let target: TargetName = field("target")?.parse().map_err(|_| denied())?;
    let origin = field("origin")?;
    Ok((
        Launch {
            agent: agent.clone(),
            fingerprint: fingerprint.to_owned(),
            session: field("session_id")?.parse().map_err(|_| denied())?,
            project: field("project")?.parse().map_err(|_| denied())?,
            repository: field("repository")?.parse().map_err(|_| denied())?,
            target,
            goal: field("goal")?.parse().map_err(|_| denied())?,
            origin,
            revision: row.try_get("revision").map_err(|_| unavailable())?,
        },
        row.try_get("confirmed_before").map_err(|_| unavailable())?,
    ))
}

// The private link, review details and launch snapshot never enter the ledger.
// A restart loses these capabilities and cannot silently resume a dispatch.
pub(crate) struct Review {
    pub(crate) pattern: Option<crate::operation::rules::Pattern>,
    workflow: Option<Workflow>,
    step: Option<Step>,
    _capacity: (OwnedSemaphorePermit, OwnedSemaphorePermit),
    launch: Launch,
    encoded: String,
    pub(crate) op: Operation,
    pub(crate) effects: String,
    pub(crate) disclosure: String,
    pub(crate) line: String,
    pub(crate) details: Zeroizing<String>,
}

impl Review {
    pub(crate) fn device_wide(&self) -> bool {
        self.launch.device_wide()
    }

    pub(crate) fn deployment_log(&self) -> Option<&launch::Log> {
        self.workflow.as_ref()?.log.as_ref()
    }
    pub(crate) fn deployment(&self) -> bool {
        self.workflow.is_some()
    }
    pub(crate) fn goal(&self) -> &Goal {
        &self.launch.goal
    }
    pub(crate) fn agent(&self) -> &AgentName {
        &self.launch.agent
    }
    pub(crate) fn origin(&self) -> &str {
        &self.launch.origin
    }

    pub(crate) async fn live(&self, state: &AppState) -> Option<Scope> {
        let scope = self.op.scope();
        // Check the lease and policy *after* any slow catalog I/O.
        if self.launch.destination(state).await.ok()? != scope.destination {
            return None;
        }
        let (fresh, deadline) = current(
            state,
            self.agent(),
            &self.launch.fingerprint,
            &scope.generation,
        )
        .await
        .ok()?;
        if let Some(step) = &self.step {
            Ledger::new(state).workflow_live(step).await.ok()?;
        }
        (self.launch == fresh && scope.end_before <= deadline && state.audience == scope.audience)
            .then(|| scope.clone())
    }
}

pub(crate) struct Reviews {
    entries: Mutex<HashMap<String, Arc<Review>>>,
    count: Arc<Semaphore>,
    bytes: Arc<Semaphore>,
}

impl Default for Reviews {
    fn default() -> Self {
        Self {
            entries: Mutex::default(),
            count: Arc::new(Semaphore::new(128)),
            bytes: Arc::new(Semaphore::new(16 * 1024 * 1024)),
        }
    }
}

impl Reviews {
    pub(crate) fn expire(&self, now: i64) {
        if let Ok(mut reviews) = self.entries.lock() {
            reviews.retain(|_, r| r.op.scope().end_before > now);
        }
    }

    fn reserve(
        &self,
        now: i64,
        size: usize,
    ) -> Result<(OwnedSemaphorePermit, OwnedSemaphorePermit), Failure> {
        self.expire(now);
        let bytes = u32::try_from(size).map_err(|_| unavailable())?;
        Ok((
            self.count
                .clone()
                .try_acquire_owned()
                .map_err(|_| unavailable())?,
            self.bytes
                .clone()
                .try_acquire_many_owned(bytes)
                .map_err(|_| unavailable())?,
        ))
    }

    fn insert(&self, review: Review) -> Result<Id, Failure> {
        let mut reviews = self.entries.lock().map_err(|_| unavailable())?;
        if review.deployment()
            && reviews.values().any(|r| {
                r.deployment()
                    && r.agent() == review.agent()
                    && r.op.scope().generation == review.op.scope().generation
            })
        {
            return Err(denied());
        }
        let token = Id::random();
        let hash = sha256_hex(token.as_str());
        if reviews.contains_key(&hash) {
            return Err(unavailable());
        }
        reviews.insert(hash, Arc::new(review));
        Ok(token)
    }

    fn workflow(&self, agent: &AgentName, generation: &Id) -> Result<Option<Arc<Review>>, Failure> {
        Ok(self
            .entries
            .lock()
            .map_err(|_| unavailable())?
            .values()
            .find(|r| {
                r.agent() == agent && r.deployment() && &r.op.scope().generation == generation
            })
            .cloned())
    }

    pub(crate) fn owner(&self, token: &str) -> Option<Arc<Review>> {
        self.entries.lock().ok()?.get(&sha256_hex(token)).cloned()
    }

    fn authenticated(&self, signer: &Identity, encoded: &str) -> Result<Arc<Review>, Failure> {
        self.entries
            .lock()
            .map_err(|_| unavailable())?
            .values()
            .find(|r| {
                signer.agent() == r.agent()
                    && signer.key_fingerprint() == r.launch.fingerprint
                    && encoded == r.encoded
            })
            .cloned()
            .ok_or_else(denied)
    }
}

struct Bytes {
    transport: Transport,
    method: Method,
    path: PathAndQuery,
    headers: Vec<(HeaderName, HeaderValue)>,
    body: Zeroizing<Vec<u8>>,
}

impl Bytes {
    fn decode(raw: &launch::Request) -> Result<Self, Failure> {
        let path: PathAndQuery = raw.path_and_query.parse().map_err(|_| denied())?;
        let body = Zeroizing::new(STANDARD.decode(&raw.body_b64).map_err(|_| denied())?);
        if raw.method.len() > 32
            || !raw.headers.iter().any(|(name, _)| name == "accept")
            || !raw.path_and_query.is_ascii()
            || path.as_str() != raw.path_and_query
            || body.len() > 1024 * 1024
            || raw.headers.len() > 100
            || !raw.headers.is_sorted_by(|a, b| a.0 <= b.0)
        {
            return Err(denied());
        }
        let mut headers = Vec::new();
        for (name, value) in &raw.headers {
            if name == "accept-encoding" || name.starts_with("sec-websocket-") {
                return Err(denied());
            }
            let name = HeaderName::from_lowercase(name.as_bytes()).map_err(|_| denied())?;
            let value = HeaderValue::from_bytes(&STANDARD.decode(value).map_err(|_| denied())?)
                .map_err(|_| denied())?;
            headers.push((name, value));
        }
        Ok(Self {
            transport: match raw.transport {
                launch::Transport::Http => Transport::Http,
                launch::Transport::WebSocket => Transport::WebSocket,
            },
            method: raw.method.parse().map_err(|_| denied())?,
            path,
            headers,
            body,
        })
    }

    fn request<'a>(
        &'a self,
        headers: &'a mut Vec<(&'a HeaderName, &'a HeaderValue)>,
    ) -> Request<'a> {
        headers.extend(self.headers.iter().map(|(n, v)| (n, v)));
        Request {
            transport: self.transport,
            method: &self.method,
            path_and_query: &self.path,
            headers,
            body: &self.body,
        }
    }

    fn details(&self) -> Zeroizing<String> {
        let mut details = Zeroizing::new(String::new());
        for (name, value) in &self.headers {
            details.push_str(name.as_str());
            details.push_str(": ");
            details.extend(value.as_bytes().escape_ascii().map(char::from));
            details.push('\n');
        }
        details.push_str("Body: ");
        details.extend(self.body.escape_ascii().map(char::from));
        details
    }
}

type Body<T> = Result<Json<T>, JsonRejection>;

pub(in crate::api) async fn create(
    State(state): State<AppState>,
    Launcher(signer): Launcher,
    body: Body<Create>,
) -> Result<Json<Entry>, Failure> {
    let Json(Create {
        generation,
        request: raw,
    }) = body.map_err(|_| denied())?;
    propose(&state, &signer, generation, raw, None).await
}

pub(in crate::api) async fn deploy(
    State(state): State<AppState>,
    Launcher(signer): Launcher,
    body: Body<launch::Deploy>,
) -> Result<Json<Entry>, Failure> {
    let Json(deploy) = body.map_err(|_| denied())?;
    propose(
        &state,
        &signer,
        deploy.generation.clone(),
        deploy.plan.clone(),
        Some(&deploy),
    )
    .await
}

fn reserve_step(
    root: &Arc<Review>,
    launch: &Launch,
    request: Request<'_>,
    policy: &nomad::Classification,
    deploying: bool,
) -> Result<Option<Step>, Failure> {
    let workflow = root.workflow.as_ref().ok_or_else(denied)?;
    if &root.launch != launch || deploying || root.op.scope().provider != policy.provider {
        return Err(denied());
    }
    if workflow.purge(request)? {
        return Ok(None);
    }
    workflow.reserve(root.clone(), request).map(Some)
}

async fn propose(
    state: &AppState,
    signer: &Identity,
    generation: Id,
    raw: launch::Request,
    deploy: Option<&launch::Deploy>,
) -> Result<Json<Entry>, Failure> {
    let bytes = Bytes::decode(&raw)?;
    let mut headers = vec![];
    let request = bytes.request(&mut headers);
    let mut policy = nomad::classify(request).map_err(|_| denied())?;
    let (launch, end) =
        current(state, signer.agent(), signer.key_fingerprint(), &generation).await?;
    let issued = state.clock.usable_now().ok_or_else(unavailable)?;
    let mut deadline = end.min(issued.saturating_add(300));
    let line = match request.transport {
        Transport::Http => format!("{} {}", bytes.method, bytes.path),
        Transport::WebSocket => format!("WebSocket {} {}", bytes.method, bytes.path),
    };
    let mut details = bytes.details();
    let workflow = deploy
        .map(|d| Workflow::new(d, request, &mut policy, &mut details))
        .transpose()?;
    let parent = state
        .requests
        .reviews
        .workflow(signer.agent(), &generation)?;
    let step = match &parent {
        Some(root) => reserve_step(root, &launch, request, &policy, workflow.is_some())?,
        None => None,
    };
    if let Some(child) = &step {
        deadline = deadline.min(child.root().scope().end_before);
    }
    if request.method == Method::DELETE && request.path_and_query.path().starts_with("/v1/job/") {
        policy.effects.push_str(
            " Nomad cannot compare the job index on stop. A concurrent replacement can be deleted.",
        );
    }
    let capacity = state
        .requests
        .reviews
        .reserve(issued, line.len() + details.len())?;
    let operation = Id::random();
    if step.is_none() {
        state
            .requests
            .reserve_review(signer.agent(), operation.as_str(), deadline)
            .await?;
    }
    let destination = launch.proposal_destination(state, step.as_ref()).await?;
    let repeatable = parent.is_none() && policy.repeatable(request);
    let scope = Scope {
        audience: state.audience.clone(),
        principal: Principal::Agent(signer.agent().clone()),
        session: launch.session.clone(),
        project: launch.project.clone(),
        generation,
        repository: launch.repository.clone(),
        target: launch.target.clone(),
        provider: policy.provider,
        destination,
        authority: policy.authority,
        deployment: workflow
            .as_ref()
            .map(Workflow::digest)
            .or_else(|| step.as_ref().map(|s| s.root().digest())),
        output: policy.output,
        operation,
        nonce: Id::random(),
        issued,
        dispatch_before: deadline,
        end_before: deadline,
    };
    let pattern = repeatable
        .then(|| {
            repeat::pattern(
                &launch,
                &scope,
                request,
                workflow.as_ref(),
                &policy.disclosure,
            )
        })
        .transpose()?;
    if nomad::is_stream(request) {
        streaming::check_opening(&scope, request, raw)?;
    }
    let ledger = Ledger::new(state);
    let refused = |e| super::failed(&e, denied(), NOT_HANDED_OUT);
    let op = ledger.create(&scope, request).await.map_err(refused)?;
    let review = Review {
        pattern,
        workflow,
        step,
        _capacity: capacity,
        launch,
        encoded: STANDARD.encode(op.encode()),
        op,
        effects: policy.effects,
        disclosure: policy.disclosure,
        line,
        details,
    };
    deliver(state, review).await
}

/// What follows from a change to an operation that the launcher never got: nobody can
/// approve or send it, whatever became of the change.
const NOT_HANDED_OUT: &str = "The operation was not handed out, so nothing was sent and nothing \
                              can use it: ask for another one";

async fn deliver(state: &AppState, review: Review) -> Result<Json<Entry>, Failure> {
    let ledger = Ledger::new(state);
    let op = review.op.clone();
    let operation_b64 = review.encoded.clone();
    let mut derived = review.step.is_some();
    if let Some(child) = &review.step {
        ledger
            .approve_step(&op, child)
            .await
            .map_err(|e| super::failed(&e, denied(), NOT_HANDED_OUT))?;
    }
    if let Some(pattern) = &review.pattern {
        derived = ledger
            .automatic(&op, pattern)
            .await
            .map_err(|e| super::failed(&e, unavailable(), NOT_HANDED_OUT))?;
    }
    if let Ok(token) = state.requests.reviews.insert(review)
        && (derived || state.requests.ring_operation(token.as_str()).await)
    {
        return Ok(Json(Entry {
            operation_b64,
            status: if derived {
                launch::Status::Approved
            } else {
                launch::Status::Pending
            },
        }));
    }
    ledger.cancel(&op).await.map_err(|_| unavailable())?;
    Err(unavailable())
}

async fn entry(
    state: &AppState,
    signer: &Identity,
    body: Body<Reference>,
    cancel: bool,
) -> Result<Json<Entry>, Failure> {
    let Json(Reference { operation_b64 }) = body.map_err(|_| denied())?;
    let review = state
        .requests
        .reviews
        .authenticated(signer, &operation_b64)?;
    let ledger = Ledger::new(state);
    if cancel {
        ledger.cancel(&review.op).await.map_err(|e| {
            let look = "The status of the operation shows whether it was cancelled";
            super::failed(&e, denied(), look)
        })?;
    }
    let status = match ledger.status(&review.op).await.map_err(|_| unavailable())? {
        Status::Pending => launch::Status::Pending,
        Status::Approved => launch::Status::Approved,
        Status::Expired => launch::Status::Expired,
        Status::Denied => launch::Status::Denied,
        Status::Cancelled => launch::Status::Cancelled,
        Status::Revoked => launch::Status::Revoked,
        Status::Uncertain => launch::Status::Uncertain,
        Status::Completed => launch::Status::Completed,
    };
    Ok(Json(Entry {
        operation_b64,
        status,
    }))
}

pub(in crate::api) async fn status(
    State(state): State<AppState>,
    Launcher(signer): Launcher,
    body: Body<Reference>,
) -> Result<Json<Entry>, Failure> {
    entry(&state, &signer, body, false).await
}

pub(in crate::api) async fn cancel(
    State(state): State<AppState>,
    Launcher(signer): Launcher,
    body: Body<Reference>,
) -> Result<Json<Entry>, Failure> {
    entry(&state, &signer, body, true).await
}

pub(in crate::api) async fn execute(
    State(state): State<AppState>,
    Launcher(signer): Launcher,
    body: Body<Execute>,
) -> Result<Json<Reply>, Failure> {
    let Json(Execute {
        operation_b64,
        request,
    }) = body.map_err(|_| denied())?;
    let review = state
        .requests
        .reviews
        .authenticated(&signer, &operation_b64)?;
    let bytes = Bytes::decode(&request)?;
    let mut headers = vec![];
    let request = bytes.request(&mut headers);
    let dispatch = consume(&state, &review, request, false).await?;
    let mut reply = dispatch
        .run(
            || review.live(&state),
            async |guard| nomad::execute(guard, request).await,
        )
        .await
        .map_err(|_| unavailable())?;
    if reply.status == 200
        && let Some(workflow) = &review.workflow
    {
        workflow.planned(&reply)?;
    }
    if let Some(step) = &review.step {
        step.observe(&mut reply)?;
    }
    Ok(Json(Reply {
        status: reply.status,
        headers: reply
            .headers
            .into_iter()
            .map(|(name, value)| (name, STANDARD.encode(value)))
            .collect(),
        body_b64: STANDARD.encode(reply.body),
    }))
}

async fn consume<'a>(
    state: &'a AppState,
    review: &Review,
    request: Request<'_>,
    stream: bool,
) -> Result<crate::operation::Dispatch<'a>, Failure> {
    let ledger = Ledger::new(state);
    if nomad::is_stream(request) != stream
        || ledger.status(&review.op).await.map_err(|_| unavailable())? != Status::Approved
    {
        return Err(denied());
    }
    // Reject substitutions before the catalog read. The ledger still
    // verifies the live scope and spends the decision atomically below.
    review
        .op
        .verify(
            review.op.scope(),
            request,
            state.clock.usable_now().ok_or_else(unavailable)?,
        )
        .map_err(|_| denied())?;
    let policy = nomad::classify(request).map_err(|_| denied())?;
    let mut scope = review.live(state).await.ok_or_else(denied)?;
    scope.provider = policy.provider;
    scope.authority = policy.authority;
    scope.output = policy.output;
    ledger
        .consume(&review.op, &scope, request)
        .await
        .map_err(|e| {
            let look = "Nothing was sent. The status of the operation shows whether its approval \
                        is spent";
            super::failed(&e, denied(), look)
        })
}
