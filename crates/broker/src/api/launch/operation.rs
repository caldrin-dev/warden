//! The agent can name a registered launch and propose application bytes.
//! Only the broker selects effect, audience, TTL, destination and disclosure.
use super::{
    AppState, Error, Failure, Identity, Launcher, Ledger, Review, denied, failed, reviews::Full,
    unavailable,
};
use crate::{
    operation::{Status, nomad},
    requests::{Admission, RequestError, automatic::CallType},
};
use axum::{
    Json,
    extract::{State, rejection::JsonRejection},
};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use http::{HeaderName, HeaderValue, Method, StatusCode, uri::PathAndQuery};
use sqlx::Row as _;
use std::sync::{Arc, atomic::AtomicI64};
use warden_broker_proto::{
    AgentName, Ended, Goal, Id, TargetName,
    launch::{self, Create, Entry, Execute, LIVE_SECS, Reference, Reply},
    operation::{Digest, Operation, OperationAccess, Principal, Request, Scope, Transport},
    release::RepoName,
};
use zeroize::Zeroizing;
mod streaming;
mod workflow;
pub(in crate::api) use streaming::stream;
pub(crate) use workflow::Step;
pub(super) use workflow::Workflow;

#[derive(PartialEq, Eq)]
pub(super) struct Launch {
    pub(super) agent: AgentName,
    pub(super) fingerprint: String,
    session: Id,
    project: Id,
    repository: RepoName,
    target: TargetName,
    pub(super) goal: Goal,
    pub(super) origin: String,
    pub(super) revision: i64,
    protocol: i64,
}

/// The times of a new operation.
struct Times {
    /// The latest its request can wait for the owner.
    waits_until: i64,
    /// When it is over at the latest. Its approval ends it sooner.
    ends: i64,
}

impl Times {
    /// A step has what is left of its deployment `root`, which was approved.
    fn of_step(root: &Review) -> Self {
        Self {
            waits_until: root.over_at(),
            ends: root.over_at(),
        }
    }
}

impl Launch {
    /// The times of an operation asked for at `now`, while the lease of its launch ends at
    /// `lease`.
    fn times(&self, state: &AppState, now: i64, lease: i64) -> Times {
        if self.protocol == 1 {
            // Its launcher does not renew the lease, and refuses an envelope that outlives it.
            return Times {
                waits_until: lease,
                ends: lease,
            };
        }
        let waits_until = state.requests.pending_until(now);
        Times {
            waits_until,
            // Even one approved at the last moment has its whole time.
            ends: waits_until.saturating_add(LIVE_SECS),
        }
    }

    /// The launch of `op`, for the fixtures of the pages.
    #[cfg(test)]
    pub(super) fn fixture(op: &Operation, agent: AgentName, goal: Goal, device: bool) -> Self {
        let scope = op.scope();
        Self {
            agent,
            fingerprint: if device {
                "device:build-agent"
            } else {
                "SHA256:key"
            }
            .to_owned(),
            session: scope.session.clone(),
            project: scope.project.clone(),
            repository: scope.repository.clone(),
            target: scope.target.clone(),
            goal,
            origin: "https://cluster.example:4646".to_owned(),
            revision: 0,
            protocol: 2,
        }
    }

    pub(super) fn device_wide(&self) -> bool {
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

    pub(super) async fn destination(&self, state: &AppState) -> Result<Digest, Failure> {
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

/// The live launch `generation` of `agent`, and when its lease ends.
pub(super) async fn current(
    state: &AppState,
    agent: &AgentName,
    fingerprint: &str,
    generation: &Id,
) -> Result<(Launch, i64), Failure> {
    let row=sqlx::query(
        "SELECT l.session_id,l.project,l.repository,l.target,l.goal,l.origin,l.revision,l.protocol,l.confirmed_before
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
            protocol: row.try_get("protocol").map_err(|_| unavailable())?,
        },
        row.try_get("confirmed_before").map_err(|_| unavailable())?,
    ))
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

    /// The first line of the call, as the owner reviews it.
    fn line(&self) -> String {
        let line = format!("{} {}", self.method, self.path);
        match self.transport {
            Transport::Http => line,
            Transport::WebSocket => format!("WebSocket {line}"),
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

/// What the launcher is told when there is no room to hold its call.
fn no_room(full: Full) -> Failure {
    match full {
        Full::Agent => Failure::Client(
            StatusCode::TOO_MANY_REQUESTS,
            "the broker holds too many calls of this agent: wait until some have ended".into(),
        ),
        Full::Broker => unavailable(),
    }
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
    let (launch, lease) =
        current(state, signer.agent(), signer.key_fingerprint(), &generation).await?;
    let issued = state.clock.usable_now().ok_or_else(unavailable)?;
    let line = bytes.line();
    let mut details = bytes.details();
    let workflow = deploy
        .map(|d| Workflow::new(d, request, &mut policy, &mut details))
        .transpose()?;
    let reviews = &state.requests.reviews;
    let parent = reviews.workflow(signer.agent(), &generation, issued);
    let step = match &parent {
        Some(root) => reserve_step(root, &launch, request, &policy, workflow.is_some())?,
        None => None,
    };
    let times = match (&step, &parent) {
        (Some(_), Some(root)) => Times::of_step(root),
        _ => launch.times(state, issued, lease),
    };
    let capacity = reviews
        .reserve(signer.agent(), issued, line.len() + details.len())
        .map_err(no_room)?;
    // Before the backend is read. A step of an approved deployment asks nobody.
    let admission = match &step {
        None => Some(admit(state, &launch, &policy, workflow.as_ref()).await?),
        Some(_) => None,
    };
    let destination = launch.proposal_destination(state, step.as_ref()).await?;
    let access = |digest| OperationAccess {
        provider: policy.provider.clone(),
        target: launch.target.clone(),
        repository: launch.repository.clone(),
        project: launch.project.clone(),
        transport: request.transport,
        method: bytes.method.to_string(),
        path: bytes.path.path().to_owned(),
        action: policy.permission.action.stored(),
        job: policy.job.clone(),
        digest,
        generation: generation.clone(),
        deployment: workflow.is_some(),
        logs: workflow.as_ref().is_some_and(|deploy| deploy.log.is_some()),
    };
    let scope = Scope {
        audience: state.audience.clone(),
        principal: Principal::Agent(signer.agent().clone()),
        session: launch.session.clone(),
        project: launch.project.clone(),
        generation: generation.clone(),
        repository: launch.repository.clone(),
        target: launch.target.clone(),
        provider: policy.provider.clone(),
        destination,
        authority: policy.authority.clone(),
        deployment: workflow
            .as_ref()
            .map(Workflow::digest)
            .or_else(|| step.as_ref().map(|s| s.root().digest())),
        output: policy.output.clone(),
        operation: Id::random(),
        nonce: Id::random(),
        issued,
        dispatch_before: times.ends,
        end_before: times.ends,
    };
    if nomad::is_stream(request) {
        streaming::check_opening(&scope, request, raw)?;
    }
    let now = state.clock.usable_now().ok_or_else(unavailable)?;
    let op = Operation::bind(&scope, request, now).map_err(|_| denied())?;
    let access = access(op.digest());
    let review = Review {
        waits_until: times.waits_until,
        over_at: AtomicI64::new(times.ends),
        workflow,
        step,
        _capacity: capacity,
        launch,
        encoded: STANDARD.encode(op.encode()),
        op,
        permission: policy.permission,
        job: policy.job,
        effects: policy.effects,
        disclosure: policy.disclosure,
        line,
        details,
    };
    let operation_b64 = review.encoded.clone();
    let status = match admission {
        Some(admission) => ask(state, access, review, admission).await?,
        None => deliver_step(state, review).await?,
    };
    Ok(not_ended(operation_b64, status))
}

/// Charge the rule for calls such as this one of `launch`, if there is one, or take a place
/// among the agent's requests. Only the second can ring the owner, so only that counts against
/// the request limits.
async fn admit(
    state: &AppState,
    launch: &Launch,
    policy: &nomad::Classification,
    deploy: Option<&Workflow>,
) -> Result<Admission, Failure> {
    let call = CallType {
        target: &launch.target,
        project: &launch.project,
        repository: &launch.repository,
        place: &policy.permission.action.place(&policy.provider),
        permission: &policy.permission,
        logs: deploy.is_some_and(|deploy| deploy.log.is_some()),
    };
    let (requests, agent) = (&state.requests, &launch.agent);
    let rule = requests.charged_rule(agent, &launch.fingerprint, call);
    Ok(match Box::pin(rule).await.map_err(not_handed_out)? {
        Some(rule) => Admission::Rule(Box::new(rule)),
        None => Admission::Place(requests.take_place(agent).await?),
    })
}

/// Have the rule that let the call in `review` in approve it, or ask the owner. `access`
/// describes the call.
async fn ask(
    state: &AppState,
    access: OperationAccess,
    review: Review,
    admission: Admission,
) -> Result<launch::Status, Failure> {
    let (goal, agent) = (review.goal().clone(), review.agent().clone());
    let requests = &state.requests;
    let admission = match admission {
        Admission::Rule(rule) => {
            let rule = requests.covering_rule(*rule, review.rule_scope());
            match Box::pin(rule).await.map_err(not_handed_out)? {
                Some(rule) => Admission::Rule(Box::new(rule)),
                None => Admission::Place(requests.take_place(&agent).await?),
            }
        }
        place @ Admission::Place(_) => place,
    };
    let created = requests.create_operation(state, &agent, access, &goal, review, admission);
    let created = Box::pin(created).await.map_err(not_handed_out)?;
    Ok(if created.automatic.is_some() {
        launch::Status::Approved
    } else {
        launch::Status::Pending
    })
}

/// What follows from a change to an operation that the launcher never got: nobody can
/// approve or send it, whatever became of the change.
const NOT_HANDED_OUT: &str = "The operation was not handed out, so nothing was sent and nothing \
                              can use it: ask for another one";

/// The answer for an operation that was just made.
fn not_ended(operation_b64: String, status: launch::Status) -> Json<Entry> {
    Json(Entry {
        operation_b64,
        status,
        ended: None,
    })
}

/// What the launcher is told when its request was not stored, because of `e`.
fn not_handed_out(e: RequestError) -> Failure {
    match e {
        RequestError::Limited(_) => e.into(),
        RequestError::Rejected(_) | RequestError::AgentRevoked => denied(),
        e => failed(&e.into(), unavailable(), NOT_HANDED_OUT),
    }
}

/// Approve the step of an approved deployment in `review`, and hold it for its dispatch.
async fn deliver_step(state: &AppState, review: Review) -> Result<launch::Status, Failure> {
    let ledger = Ledger::new(state);
    let op = review.op.clone();
    let step = review.step.as_ref().ok_or_else(unavailable)?;
    ledger
        .approve_step(&op, step)
        .await
        .map_err(|e| failed(&e, denied(), NOT_HANDED_OUT))?;
    let held = state.requests.reviews.insert(&op.scope().operation, review);
    if held.is_err() {
        ledger.cancel(&op).await.map_err(|_| unavailable())?;
        return Err(unavailable());
    }
    Ok(launch::Status::Approved)
}

/// What became of `op`, which `signer` made. Its request says so until it is approved, and
/// the ledger from then on. A launcher that asks while it waits counts as listening, like a
/// long poll that has just ended.
async fn status_of(state: &AppState, op: &Operation) -> Result<launch::Status, Failure> {
    let request = state.requests.operation_request(op).await;
    if let Some((id, status)) = request.map_err(|_| unavailable())?
        && status != "approved"
    {
        return match status.as_str() {
            "pending" => {
                drop(state.requests.listen(&id).await);
                Ok(launch::Status::Pending)
            }
            "denied" => Ok(launch::Status::Denied),
            "expired" => Ok(launch::Status::Expired),
            // Also when the owner could not be told of it.
            "cancelled" | "error" => Ok(launch::Status::Cancelled),
            "revoked" => Ok(launch::Status::Revoked),
            _ => Err(unavailable()),
        };
    }
    let status = Ledger::new(state).status(op).await;
    Ok(
        match status.map_err(|_| unavailable())?.ok_or_else(denied)? {
            Status::Approved => launch::Status::Approved,
            Status::Expired => launch::Status::Expired,
            Status::Revoked => launch::Status::Revoked,
            Status::Uncertain => launch::Status::Uncertain,
            Status::Completed => launch::Status::Completed,
            Status::NeverSent(status) => launch::Status::NeverSent { status },
        },
    )
}

/// End `op`, whether it waits for the owner or was approved.
async fn withdraw(state: &AppState, signer: &Identity, op: &Operation) -> Result<(), Failure> {
    let look = "The status of the operation shows whether it was cancelled";
    let request = state.requests.operation_request(op).await;
    if let Some((id, status)) = request.map_err(|_| unavailable())?
        && status == "pending"
    {
        match state.requests.cancel(signer.agent(), &id).await {
            Ok(()) => return Ok(()),
            // Approved meanwhile, or ended, which the ledger does not have.
            Err(RequestError::AlreadyDecided) => {}
            Err(e) => return Err(failed(&Error::from(e), unavailable(), look)),
        }
    }
    let ended = Ledger::new(state).cancel(op).await;
    ended.map_err(|e| failed(&e, denied(), look))?;
    // Its launch can ask for another one at once, a deployment too.
    state.requests.reviews.end_call(op);
    Ok(())
}

/// End `op` as its command stopped waiting. One that was sent goes on, and so does a step of a
/// deployment, which waits for nobody.
async fn abandoned(state: &AppState, op: &Operation) -> Result<(), Failure> {
    let request = state.requests.operation_request(op).await;
    if let Some((id, _)) = request.map_err(|_| unavailable())? {
        let look = "The status of the operation shows whether it was ended";
        let ended = state.requests.abandon_operation(state, &id, op).await;
        ended.map_err(|e| failed(&Error::from(e), unavailable(), look))?;
    }
    Ok(())
}

/// What ended `op`, whose status is `status`, if its launcher knows the field for it: one of
/// protocol 1 refuses an answer with a field it does not know.
async fn ending_of(
    state: &AppState,
    signer: &Identity,
    op: &Operation,
    status: launch::Status,
) -> Result<Option<Ended>, Failure> {
    use launch::Status::{Cancelled, Denied, Expired, Revoked};
    if !matches!(status, Cancelled | Denied | Expired | Revoked) {
        return Ok(None);
    }
    let knows: Option<bool> = sqlx::query_scalar(
        "SELECT protocol >= 2 FROM proxy_launches WHERE generation = $1 AND agent = $2",
    )
    .bind(op.scope().generation.as_str())
    .bind(signer.agent().as_str())
    .fetch_optional(&state.pool)
    .await
    .map_err(|_| unavailable())?;
    let request = state.requests.operation_request(op).await;
    match request.map_err(|_| unavailable())? {
        Some((id, _)) if knows == Some(true) => {
            let told = state.requests.ending_told(signer.agent(), &id).await;
            told.map_err(|_| unavailable())
        }
        _ => Ok(None),
    }
}

/// What a launcher does with an operation that it names.
#[derive(Clone, Copy)]
enum Act {
    Look,
    Cancel,
    Abandon,
}

async fn entry(
    state: &AppState,
    signer: &Identity,
    body: Body<Reference>,
    act: Act,
) -> Result<Json<Entry>, Failure> {
    let Json(Reference { operation_b64 }) = body.map_err(|_| denied())?;
    // From the envelope and the database: the call itself is forgotten once its request
    // ends. An envelope that the broker did not make matches no record.
    let bytes = STANDARD.decode(&operation_b64).map_err(|_| denied())?;
    let op = Operation::decode(&bytes).map_err(|_| denied())?;
    if op.scope().principal != Principal::Agent(signer.agent().clone()) {
        return Err(denied());
    }
    match act {
        Act::Look => {}
        Act::Cancel => withdraw(state, signer, &op).await?,
        Act::Abandon => abandoned(state, &op).await?,
    }
    let status = status_of(state, &op).await?;
    let ended = ending_of(state, signer, &op, status).await?;
    Ok(Json(Entry {
        operation_b64,
        status,
        ended,
    }))
}

pub(in crate::api) async fn status(
    State(state): State<AppState>,
    Launcher(signer): Launcher,
    body: Body<Reference>,
) -> Result<Json<Entry>, Failure> {
    entry(&state, &signer, body, Act::Look).await
}

pub(in crate::api) async fn cancel(
    State(state): State<AppState>,
    Launcher(signer): Launcher,
    body: Body<Reference>,
) -> Result<Json<Entry>, Failure> {
    entry(&state, &signer, body, Act::Cancel).await
}

/// The command stopped waiting for the operation, so an answer would reach nobody.
pub(in crate::api) async fn abandon(
    State(state): State<AppState>,
    Launcher(signer): Launcher,
    body: Body<Reference>,
) -> Result<Json<Entry>, Failure> {
    entry(&state, &signer, body, Act::Abandon).await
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
    let sent = dispatch
        .run(
            || review.live(&state),
            async |guard| nomad::execute(guard, request).await,
        )
        .await;
    release(&state, &review);
    let mut reply = sent.map_err(|e| match e {
        Error::NeverSent(status) => Failure::Client(
            StatusCode::SERVICE_UNAVAILABLE,
            launch::not_sent(review.op.scope().provider.name(), status),
        ),
        _ => unavailable(),
    })?;
    if reply.status == 200
        && let Some(workflow) = &review.workflow
    {
        workflow.planned(&reply)?;
    }
    if let Some(step) = &review.step {
        // Its own refusals read as if nothing had been sent.
        step.observe(&mut reply).map_err(|_| unfit())?;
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

/// The end of a deployment whose call was sent and answered, because of `why`.
fn answered(why: &str) -> Failure {
    Failure::Client(
        StatusCode::BAD_GATEWAY,
        format!("the call was sent and answered, but {why}"),
    )
}

fn unfit() -> Failure {
    answered("the answer does not allow the next step of the deployment")
}

/// Give up the bytes of the call in `review`, which was sent and is over. A deployment keeps
/// its own until its time is over: its steps depend on it.
fn release(state: &AppState, review: &Review) {
    if !review.deployment() {
        state.requests.reviews.end_call(&review.op);
    }
}

async fn consume<'a>(
    state: &'a AppState,
    review: &Review,
    request: Request<'_>,
    stream: bool,
) -> Result<crate::operation::Dispatch<'a>, Failure> {
    let ledger = Ledger::new(state);
    if nomad::is_stream(request) != stream
        || ledger.status(&review.op).await.map_err(|_| unavailable())? != Some(Status::Approved)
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
            failed(&e, denied(), look)
        })
}
