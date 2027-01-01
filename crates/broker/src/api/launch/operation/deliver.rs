//! Sends an approved call once, and tells its launcher what became of it.

use axum::Json;
use axum::extract::State;
use base64::{Engine as _, engine::general_purpose::STANDARD};
use http::StatusCode;
use warden_broker_proto::launch::{self, Execute, Reply};
use warden_broker_proto::operation::{Operation, Provider, Request};

use super::{
    AppState, Body, Caller, Error, Failure, Ledger, Policy, Refused, Review, Status, denied,
    failed, nomad, provider, unavailable, upload,
};
use crate::launcher::words::CALL_NOT_PREPARED;
use crate::operation::NoAnswer;

pub(in crate::api) async fn execute<const UPLOAD: bool>(
    State(state): State<AppState>,
    caller: Caller,
    headers: http::HeaderMap,
    body: Body<Execute>,
) -> Result<Json<Reply>, Refused> {
    let Json(body) = body.map_err(|_| denied())?;
    // Launchers through 0.46 reject any additional response headers. A call with a host goes to
    // AWS, where this path is only the name of a bucket.
    let legacy = body.request.host.is_none()
        && body.request.path_and_query.starts_with("/r2-s3/")
        && headers
            .get(warden_broker_proto::cloudflare::r2::OPT_IN)
            .is_none_or(|v| v != "1");
    let mut reply = deliver(state, caller, body, UPLOAD, None).await?;
    if legacy {
        reply
            .headers
            .retain(|(name, _)| !matches!(name.as_str(), "content-length" | "content-range"));
    }
    Ok(reply)
}

pub(super) async fn deliver(
    state: AppState,
    caller: Caller,
    body: Execute,
    large: bool,
    stream: Option<upload::Payload>,
) -> Result<Json<Reply>, Refused> {
    let Execute {
        operation_b64,
        request,
    } = body;
    let review = state
        .requests
        .reviews
        .authenticated(&caller, &operation_b64)?;
    let bytes = review.launch.decode(&request, large)?;
    drop(request);
    let mut headers = vec![];
    let request = bytes.request(&mut headers);
    let manifest = crate::operation::cloudflare::manifest(request).map_err(|_| denied())?;
    let payload = match (stream, manifest) {
        (None, None) => None,
        (Some(input), Some(info)) if review.launch.origin == crate::policy::cloudflare::ORIGIN => {
            Some(input.verified(info)?)
        }
        _ => return Err(denied().into()),
    };
    let dispatch = consume(&state, &review, request, false).await?;
    let sent = dispatch
        .run(
            || review.live(&state),
            async |guard| provider::send(guard, request, payload).await,
        )
        .await;
    release(&state, &review);
    let mut reply = match sent {
        Ok(reply) => reply,
        Err(e @ (Error::NeverSent(_) | Error::NotPrepared)) => {
            let path = request.path_and_query.path();
            return Err(never_sent(&state, &review.op, path, &e).await.into());
        }
        Err(Error::JobWithheld) => {
            return Err(Refused::Coded(
                StatusCode::BAD_GATEWAY,
                launch::JOB_WITHHELD,
                launch::JOB_WITHHELD_REASON.into(),
            ));
        }
        Err(e) => return Err(without_answer(&review.op, &e).into()),
    };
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

/// What the launcher is told of `op`, a call that was sent or may have been, and that has no answer
/// for `why`. Only the adapter of AWS says more than that the state is unavailable.
fn without_answer(op: &Operation, why: &Error) -> Failure {
    let why = match (why, op.scope().on_target()) {
        (Error::NoAnswer(why), _) => *why,
        (Error::Uncertain, Some((_, Provider::Aws { .. }))) => NoAnswer::Over,
        _ => return unavailable(),
    };
    let provider = op.scope().on_target();
    let provider = provider.map_or("the provider", |(_, provider)| provider.name());
    Failure::Client(StatusCode::SERVICE_UNAVAILABLE, why.words(provider))
}

/// What the launcher is told of `op`, a call to `path` that was not sent for `why`: the words of
/// History, which can name what was missing.
async fn never_sent(state: &AppState, op: &Operation, path: &str, why: &Error) -> Failure {
    let told = match state.requests.operation_request(op).await {
        Ok(Some((id, _))) => state.requests.call_words(&id).await.ok().flatten(),
        _ => None,
    };
    let words = told.or_else(|| {
        let Error::NeverSent(status) = why else {
            return Some(CALL_NOT_PREPARED.to_owned());
        };
        let (_, provider) = op.scope().on_target()?;
        Some(launch::not_sent_call(provider, path, *status))
    });
    words.map_or_else(unavailable, |words| {
        Failure::Client(StatusCode::SERVICE_UNAVAILABLE, words)
    })
}

/// The end of a deployment whose call was sent and answered, because of `why`.
pub(super) fn answered(why: &str) -> Failure {
    Failure::Client(
        StatusCode::BAD_GATEWAY,
        format!("the call was sent and answered, but {why}"),
    )
}

pub(super) fn unfit() -> Failure {
    answered("the answer does not allow the next step of the deployment")
}

/// Give up the bytes of the call in `review`, which was sent and is over. A deployment keeps
/// its own until its time is over: its steps depend on it.
pub(super) fn release(state: &AppState, review: &Review) {
    if !review.deployment() {
        state.requests.reviews.end_call(&review.op);
    }
}

pub(super) async fn consume<'a>(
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
    let mut scope = review.live(state).await.ok_or_else(denied)?;
    // As it was just read, which the adapter checks again.
    let (target, provider) = scope.on_target().ok_or_else(denied)?;
    let policy = match provider {
        Provider::Aws { .. } => {
            let target = state.backend.aws_target(target).await;
            Policy::aws(request, &target.map_err(|_| unavailable())?)?
        }
        Provider::Cloudflare { .. } => Policy::cloudflare(state, target, request).await?,
        Provider::Nomad { .. } | Provider::Tailscale { .. } => {
            let tailnet = state.ceilings.target(target);
            Policy::of(request, tailnet.as_ref())?
        }
    };
    scope.provider = Some(policy.provider);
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
