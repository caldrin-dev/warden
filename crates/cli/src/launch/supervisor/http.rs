//! Translate one authenticated HTTP/1 request. The broker independently checks
//! scope and disclosure. No redirect, retry, or alternate credential path.

use std::{
    convert::Infallible,
    sync::{Arc, Mutex, PoisonError, atomic::Ordering},
};

use anyhow::{Context, Result, ensure};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use http_body_util::{BodyExt, Full, Limited, combinators::UnsyncBoxBody};
use hyper::{
    Request, Response, StatusCode,
    body::{Bytes, Incoming},
    header::{CONTENT_TYPE, HeaderMap, HeaderName, HeaderValue, RETRY_AFTER},
    server::conn::http1,
    service::service_fn,
};
use hyper_util::rt::TokioIo;
use warden_broker_proto::launch::{self, Reference, Reply, Transport};
use warden_broker_proto::tailscale;

use super::{Generation, Step};
use crate::launch::broker::{Refused, Use, stream};
use crate::launch::call::Call;
use crate::launch::caller::{Caller, Gone};
use crate::launch::provider::{Auth, PLACEHOLDER, Rules};
use crate::launch::upload;
use tokio::process::ChildStdin;
use tokio::sync::oneshot;
use warden_broker_proto::cloudflare::{
    r2,
    upload::{MARKER, VERSION},
};
mod aws;
mod progress;
#[cfg(test)]
mod tests;
mod transfer;
mod withheld;
type Body = UnsyncBoxBody<Bytes, Infallible>;
type JobSender = oneshot::Sender<transfer::Job>;
use crate::launch::tls::{Channel, host_matches};

use crate::launch::broker::{MAX, canonical};

/// The path and query of `req`, which the tool made to `expected`.
fn target<'a>(req: &'a Request<Incoming>, expected: &str) -> Result<&'a str> {
    ensure!(
        host_matches(req, expected)
            && req.uri().authority().is_none()
            && req.uri().scheme().is_none()
            && req.method() != hyper::Method::CONNECT,
        "invalid client destination"
    );
    let path = req
        .uri()
        .path_and_query()
        .context("missing target")?
        .as_str();
    ensure!(
        path.starts_with('/') && !path.starts_with("//") && !path.contains('\\'),
        "invalid path"
    );
    Ok(path)
}

/// Whether `offered`, an `Accept-Encoding`, lets an answer have no compression. Only a weight of 0
/// for `identity`, or for `*` if it does not name `identity`, says that it must have one. A weight
/// that is no number counts as 0.
fn takes_none(offered: &str) -> bool {
    let takes = |wanted: &str| {
        let weights = offered.split(',').filter_map(|item| {
            let (name, weight) = match item.split_once(';') {
                Some((name, weight)) => (name, Some(weight)),
                None => (item, None),
            };
            name.trim().eq_ignore_ascii_case(wanted).then_some(weight)
        });
        weights
            .map(|weight| {
                weight.is_none_or(|weight| {
                    let number = weight.split_once('=').map(|(_, number)| number.trim());
                    number
                        .and_then(|number| number.parse::<f32>().ok())
                        .is_some_and(|number| number > 0.0)
                })
            })
            .reduce(|all, one| all && one)
    };
    takes("identity").or_else(|| takes("*")).unwrap_or(true)
}

/// Those of `headers` that belong to the call, and not to the connection or to a credential that
/// `rules` leave out. `ws` says that the call opens a stream.
fn kept(headers: &HeaderMap, ws: bool, rules: &Rules) -> Result<Vec<(String, String)>> {
    let mut kept = Vec::new();
    for (name, value) in headers {
        match name.as_str() {
            "upgrade" | "connection" | "sec-websocket-version" | "sec-websocket-key" if ws => {}
            "host" | "content-length" => {}
            "expect"
                if rules.auth.takes_uploads()
                    && value.as_bytes().eq_ignore_ascii_case(b"100-continue") => {}
            "transfer-encoding"
                if rules.auth.takes_uploads()
                    && !headers.contains_key("content-length")
                    && headers.get_all("transfer-encoding").iter().count() == 1
                    && value.as_bytes().eq_ignore_ascii_case(b"chunked") => {}
            "accept-encoding" => {
                let offered = value.to_str()?;
                // Stock Nomad offers gzip. Only accept simple lists that
                // also permit an uncompressed response.
                let is_taken = if rules.any_compression {
                    takes_none(offered)
                } else {
                    offered.split(',').map(str::trim).all(|name| {
                        name.eq_ignore_ascii_case("gzip") || name.eq_ignore_ascii_case("identity")
                    })
                };
                ensure!(is_taken, "unsupported compression preference");
            }
            // It is worth nothing where the call goes, and the broker adds its own.
            "authorization" if rules.auth != Auth::None => {}
            "connection"
                if value.as_bytes().eq_ignore_ascii_case(b"close")
                    || value.as_bytes().eq_ignore_ascii_case(b"keep-alive") => {}
            MARKER
            | "authorization"
            | "cookie"
            | "connection"
            | "transfer-encoding"
            | "te"
            | "upgrade"
            | "keep-alive"
            | "proxy-authorization"
            | "proxy-connection"
            | "trailer"
            | "x-nomad-token"
            | "sec-websocket-key"
            | "sec-websocket-version" => anyhow::bail!("reserved header"),
            _ => kept.push((name.as_str().to_owned(), STANDARD.encode(value))),
        }
    }
    Ok(kept)
}

/// Where the calls on one connection go.
#[derive(Clone, Copy)]
struct Destination<'a> {
    /// What each must have as its `Host`.
    expected: &'a str,
    /// The host that the broker is told, if the launch goes to more than one.
    host: Option<&'a str>,
}

/// What `req`, made to `to`, asks of the broker.
async fn capture(
    req: Request<Incoming>,
    to: Destination<'_>,
    (ws, interactive): (bool, bool),
    rules: &Rules,
) -> Result<(launch::Request, Option<upload::Upload>)> {
    if rules.auth == Auth::Aws {
        ensure!(!ws, "unsupported upgrade");
        return Ok((aws::capture(req, to, rules).await?, None));
    }
    let path = target(&req, to.expected)?;
    let mut headers = kept(req.headers(), ws, rules)?;
    if path.starts_with("/r2-s3/") && rules.auth == Auth::Cloudflare {
        // The broker signs its own request. Never carry a client signature forward.
        headers.retain(|(name, _)| {
            !matches!(
                name.as_str(),
                "x-amz-date" | "x-amz-content-sha256" | "amz-sdk-invocation-id" | "amz-sdk-request"
            )
        });
    }
    let mut path_and_query = path.to_owned();
    if ws {
        ensure!(
            stream::exec(path) && req.method() == hyper::Method::GET,
            "unsupported upgrade"
        );
        let query = req.uri().query().context("missing exec query")?;
        ensure!(
            !url::form_urlencoded::parse(query.as_bytes())
                .any(|(name, _)| name.eq_ignore_ascii_case("stdin")),
            "reserved exec parameter"
        );
        if interactive {
            path_and_query.push_str("&stdin=true");
        }
    }
    let method = req.method().to_string();
    let (body, upload) =
        if rules.auth == Auth::Cloudflare && matches!(method.as_str(), "POST" | "PUT" | "PATCH") {
            upload::capture(req.into_body()).await?
        } else {
            let body = Limited::new(req.into_body(), MAX)
                .collect()
                .await
                .map_err(|_| anyhow::anyhow!("invalid client body"))?;
            ensure!(body.trailers().is_none(), "unexpected trailers");
            (body.to_bytes().to_vec(), None)
        };
    if upload.is_some() {
        headers.push((MARKER.into(), STANDARD.encode(VERSION)));
    }
    Ok((
        canonical(launch::Request {
            transport: if ws {
                Transport::WebSocket
            } else {
                Transport::Http
            },
            method,
            host: to.host.map(str::to_owned),
            path_and_query,
            headers,
            body_b64: STANDARD.encode(body),
        })?,
        upload,
    ))
}

pub(super) async fn preview(channel: Channel) -> Result<launch::Request> {
    let (tx, rx) = oneshot::channel();
    let sender = Mutex::new(Some(tx));
    let server = http1::Builder::new()
        .keep_alive(false)
        .max_buf_size(32768)
        .serve_connection(
            TokioIo::new(channel.stream),
            service_fn(|req| async {
                // Only a deployment to Nomad is previewed.
                let rules = Rules::of(None);
                let to = Destination {
                    expected: &channel.expected_host,
                    host: channel.host.as_deref(),
                };
                let (request, _) = capture(req, to, (false, false), rules).await?;
                let tx = sender
                    .lock()
                    .ok()
                    .and_then(|mut slot| slot.take())
                    .context("duplicate preview")?;
                tx.send(request)
                    .map_err(|_| anyhow::anyhow!("preview cancelled"))?;
                std::future::pending::<Result<Response<Full<Bytes>>>>().await
            }),
        );
    tokio::select! {
        request=rx=>Ok(request?),
        result=server=>{ result?;anyhow::bail!("incomplete preview") }
    }
}

fn response(reply: Reply, rules: &Rules, method: &str, target: &str) -> Result<Response<Bytes>> {
    let status = StatusCode::from_u16(reply.status)?;
    let of_aws = rules.auth == Auth::Aws;
    // S3 answers so for an object that has not changed, and for a bucket in another region.
    ensure!(
        status.is_success()
            || status.is_client_error()
            || status.is_server_error()
            || (of_aws && status.is_redirection()),
        "invalid response status"
    );
    let body = STANDARD.decode(reply.body_b64)?;
    ensure!(body.len() <= MAX, "response too large");
    let mut result = Response::new(Bytes::from(body));
    *result.status_mut() = status;
    let object = rules.auth == Auth::Cloudflare && target.starts_with("/r2-s3/");
    for (name, value) in reply.headers {
        let value = HeaderValue::from_bytes(&STANDARD.decode(value)?)?;
        ensure!(
            rules.returned.contains(&name.as_str())
                || (of_aws
                    && (name.starts_with("x-amz")
                        || (method == "HEAD" && name == "content-length")))
                || (object
                    && r2::field(method, reply.status) == Some(name.as_str())
                    && r2::valid(method, reply.status, value.to_str()?, result.body().len())),
            "unapproved response header"
        );
        let name = HeaderName::from_bytes(name.as_bytes())?;
        let is_repeated = result.headers_mut().append(&name, value);
        // AWS repeats some of its own, and only the tool can say what that means.
        ensure!(
            !is_repeated || (of_aws && name.as_str().starts_with("x-amz")),
            "duplicate response header"
        );
    }
    if object && method == "GET" && status == StatusCode::PARTIAL_CONTENT {
        ensure!(
            result.headers().contains_key("content-range"),
            "missing R2 range"
        );
    }
    Ok(result)
}

/// Have the broker end `reference`, whose tool has left. It must not be sent any more.
async fn abandon(generation: &Generation<'_>, reference: &Reference) -> anyhow::Error {
    let told = generation.broker.abandon(reference).await.is_ok();
    Gone::Unsent { told }.into()
}

/// The approved operation for `request`. `previous` says whether the launch made a call before.
async fn approved(
    request: &launch::Request,
    previous: bool,
    caller: &Caller,
    generation: &Generation<'_>,
    progress: Option<progress::Writer<impl tokio::io::AsyncWrite + Unpin>>,
) -> Result<Reference> {
    if let Step::Node(node) = &generation.step {
        ensure!(
            !previous && node.accepts(request),
            "changed or repeated worker request"
        );
    }
    if let Step::Ordinary(Some(approved)) | Step::Plan(approved) = &generation.step {
        ensure!(!previous, "upfront operation already used");
        return Ok(approved.clone());
    }
    let root = match &generation.step {
        Step::Run(m) => Some(&m.root),
        Step::Logs(digest) => Some(*digest),
        Step::Cleanup(_, digest) if request.method == "GET" => Some(*digest),
        _ => None,
    };
    // Not given up when the tool leaves: nobody could name the request to end it.
    let proposal = generation.broker.propose(request, root).await?;
    let progress = progress.filter(|_| proposal.is_pending());
    let decision = async {
        tokio::select! {
            biased;
            () = caller.gone() => None,
            decided = generation.broker.decision(&proposal) => Some(decided),
        }
    };
    match progress::while_pending(progress, decision).await {
        Ok(Some(decided)) => decided.map(|()| proposal.reference),
        Ok(None) => Err(abandon(generation, &proposal.reference).await),
        Err(error) => {
            generation.broker.abandon(&proposal.reference).await?;
            Err(error.into())
        }
    }
}

/// The request that sends an approved operation.
enum Ready {
    Call(Use),
    Stream(stream::Opening),
}

impl Ready {
    fn prepare(
        broker: &super::Broker,
        body: &launch::Execute,
        upload: Option<upload::Upload>,
        streaming: bool,
    ) -> Result<Self> {
        match (upload, streaming) {
            (Some(upload), false) => broker.ready_upload(body, upload).map(Self::Call),
            (None, true) => broker.ready_stream(body).map(Self::Stream),
            (None, false) => broker.ready_use(body).map(Self::Call),
            (Some(_), true) => anyhow::bail!("unexpected streaming upgrade"),
        }
    }
}

/// Send the `ready` call of `caller` and return its answer. It is waited for even if the tool
/// leaves, so that its outcome is recorded.
async fn call(
    ready: Use,
    reference: &Reference,
    request: &launch::Request,
    caller: &Arc<Caller>,
    generation: &Generation<'_>,
) -> Result<Response<Bytes>> {
    let target = &request.path_and_query;
    let exchange = generation.broker.execute(ready);
    tokio::pin!(exchange);
    let answer = tokio::select! {
        biased;
        answer = &mut exchange => {
            // If that cannot be told, the agent checks once too often, not once too seldom.
            if caller.left().await.unwrap_or(true) {
                generation.sent.leave(caller);
            }
            answer
        }
        () = caller.gone() => {
            generation.sent.leave(caller);
            exchange.await
        }
    };
    let answer = match answer {
        // Only the broker's own answer can say that nothing was sent.
        Err(why) if why.is::<Refused>() => {
            return Err(explained(why, reference, request, caller, generation).await);
        }
        answer => answer?,
    };
    let _ = caller.answered.set(answer.status);
    let rules = generation.broker.rules();
    let reply = response(answer, rules, &request.method, target)?;
    generation.sent.finish(caller);
    if rules.withholds
        && withheld::is_partial(target, reply.body())
        && generation.sent.is_first_partial()
    {
        crate::tell(&format!(
            "warden: the answer to {} lacks what warden withholds, such as descriptions, error \
             messages, changed values and why a group could not be placed. If one is missing or \
             empty, that does not mean that there is none. This is said once, and holds for later \
             answers too",
            caller.name()
        ));
    }
    Ok(reply)
}

/// Only clear this call when the broker confirms what happened to it.
async fn explained(
    why: anyhow::Error,
    reference: &Reference,
    request: &launch::Request,
    caller: &Arc<Caller>,
    generation: &Generation<'_>,
) -> anyhow::Error {
    use warden_broker_proto::operation::Provider;
    let target = &request.path_and_query;
    match generation.broker.recorded(reference).await {
        Some((launch::Status::NeverSent { status }, provider)) => {
            generation.sent.never_sent(caller);
            let words = launch::not_sent_call(&provider, target, status);
            Refused::new(StatusCode::SERVICE_UNAVAILABLE, Some(words), None).into()
        }
        Some((launch::Status::Completed, Provider::Nomad { .. }))
            if request.method == "GET"
                && target.starts_with("/v1/job/")
                && why
                    .downcast_ref::<Refused>()
                    .is_some_and(|e| e.job_withheld) =>
        {
            let _ = caller.answered.set(200);
            generation.sent.finish(caller);
            anyhow::anyhow!(launch::JOB_WITHHELD_REASON)
        }
        _ => why,
    }
}

/// Whether `req` asks for a token that the launcher itself answers, however its path is spelled.
/// What the server may read as another path is the owner's to decide on, as any call.
fn asks_token(req: &Request<Incoming>, expected: &str, rules: &Rules) -> Result<bool> {
    target(req, expected)?;
    Ok(rules.auth == Auth::Tailscale
        && req.method() == hyper::Method::POST
        && tailscale::is_token(req.uri().path()))
}

/// The placeholder as the token that `req` asks for. The credentials in it can be real ones, so
/// they are read to their end and go nowhere. This is no call: nothing is asked or sent.
async fn placeholder(req: Request<Incoming>) -> Result<Response<Body>> {
    let mut body = Limited::new(req.into_body(), MAX);
    while let Some(frame) = body.frame().await {
        frame.map_err(|_| anyhow::anyhow!("invalid client body"))?;
    }
    let token = serde_json::json!({
        "access_token": PLACEHOLDER,
        "token_type": "Bearer",
        "expires_in": 3600,
    });
    let answer = Full::new(token.to_string().into()).boxed_unsync();
    let mut answer = Response::new(answer);
    let json = HeaderValue::from_static("application/json");
    answer.headers_mut().insert(CONTENT_TYPE, json);
    Ok(answer)
}

/// The input of the launch, for the first stream that takes it.
fn take_input(generation: &Generation<'_>) -> Result<Option<ChildStdin>> {
    let input = generation.stdin.lock();
    let mut input = input.map_err(|_| anyhow::anyhow!("input unavailable"))?;
    Ok(input.take())
}

async fn dispatch(
    mut req: Request<Incoming>,
    to: Destination<'_>,
    caller: &Arc<Caller>,
    generation: &Generation<'_>,
    sender: JobSender,
    progress: Option<progress::Writer<impl tokio::io::AsyncWrite + Unpin>>,
) -> Result<Response<Body>> {
    if asks_token(&req, to.expected, generation.broker.rules())? {
        return placeholder(req).await;
    }
    let upgrade = transfer::upgrade(&mut req)?;
    let input = match upgrade {
        Some(_) => take_input(generation)?,
        None => None,
    };
    let stream = (upgrade.is_some(), input.is_some());
    let (request, upload) = capture(req, to, stream, generation.broker.rules()).await?;
    let _ = caller.call.set(Call::of(&request));
    // It can be the same call again, which must not be done twice.
    if generation.sent.look().await {
        return Err(Gone::Afterwards.into());
    }
    let streaming = upgrade.is_some()
        || (generation.broker.rules().auth == Auth::None
            && request.method == "GET"
            && stream::logs(&request.path_and_query));
    let terminal = match &generation.step {
        Step::Logs(_) => streaming,
        Step::Cleanup(job, _) => {
            let path = request.path_and_query.split('?').next().unwrap_or_default();
            let exact = path == format!("/v1/job/{job}");
            ensure!(
                !streaming
                    && match request.method.as_str() {
                        "GET" =>
                            request.path_and_query == format!("/v1/jobs?per_page=20&prefix={job}")
                                || request.path_and_query
                                    == format!("/v1/job/{job}?namespace=default"),
                        "DELETE" => exact,
                        _ => false,
                    },
                "unexpected cleanup operation"
            );
            request.method == "DELETE"
        }
        _ => true,
    };
    let previous = terminal && generation.started.swap(true, Ordering::AcqRel);
    ensure!(
        !previous || !matches!(generation.step, Step::Logs(_) | Step::Cleanup(..)),
        "duplicate deployment step"
    );
    match &generation.step {
        Step::Run(monitor) => ensure!(
            if previous {
                request.method == "GET" && !streaming
            } else {
                request == monitor.expected
            },
            "changed deployment request"
        ),
        Step::Logs(_) => {
            ensure!(
                request.method == "GET" && upgrade.is_none(),
                "unexpected log operation"
            );
            // Stock Nomad probes a direct node route. Keep it on the
            // authenticated server instead of returning a node address.
            if request.path_and_query.starts_with("/v1/node/") {
                let mut fallback = Response::new(Full::new(Bytes::new()).boxed_unsync());
                *fallback.status_mut() = StatusCode::NOT_FOUND;
                return Ok(fallback);
            }
        }
        _ => {}
    }
    let reference = approved(&request, previous, caller, generation, progress).await?;
    let body = super::Broker::prepare(reference.clone(), request)?;
    let ready = Ready::prepare(generation.broker, &body, upload, streaming)?;
    // The tool can have left while the approval arrived. Nothing but the send may follow this
    // look.
    if caller.left().await? {
        return Err(abandon(generation, &reference).await);
    }
    generation.sent.begin(caller);
    let reply = match ready {
        Ready::Call(ready) => call(ready, &reference, &body.request, caller, generation).await?,
        Ready::Stream(opening) => {
            return tokio::select! {
                biased;
                opened = transfer::open(generation, &body, opening, upgrade, input, sender) => {
                    match opened {
                        Err(why) => {
                            Err(explained(why, &reference, &body.request, caller, generation).await)
                        }
                        opened => opened,
                    }
                }
                () = caller.gone() => Err(anyhow::anyhow!("stream reader disconnected")),
            };
        }
    };
    observe_step(generation, &body.request.path_and_query, &reply)?;
    Ok(reply.map(|body| Full::new(body).boxed_unsync()))
}

/// Verify the reply even if the tool exits successfully on an HTTP error.
fn observe_step(generation: &Generation<'_>, target: &str, reply: &Response<Bytes>) -> Result<()> {
    if let Step::Node(node) = &generation.step {
        return node.observe(reply.status().as_u16(), reply.body());
    }
    if matches!(generation.step, Step::Ordinary(_)) {
        return Ok(());
    }
    ensure!(
        reply.status().is_success(),
        "unsuccessful deployment operation"
    );
    if let Step::Run(monitor) = &generation.step {
        monitor.observe(target, reply.body())?;
    }
    Ok(())
}

/// What the tool gets for a call that failed because of `why`. It learns the reason only from
/// the broker. `is_sent` says that a call was sent whose outcome is not known, and `auth` which
/// launch it is of.
fn denial(why: &anyhow::Error, is_sent: bool, auth: Auth) -> Response<Body> {
    let refused = why.downcast_ref::<Refused>();
    let mut denial = Response::new(match refused {
        Some(refused) => Full::new(format!("warden: {refused}").into()).boxed_unsync(),
        None => Full::new(Bytes::new()).boxed_unsync(),
    });
    let limited = refused
        .filter(|refused| refused.status == StatusCode::TOO_MANY_REQUESTS && !refused.may_be_sent);
    *denial.status_mut() = if limited.is_some() {
        StatusCode::TOO_MANY_REQUESTS
    } else if is_sent && !why.is::<Gone>() && auth != Auth::Aws {
        StatusCode::BAD_GATEWAY
    } else {
        // Many tools repeat a call by themselves after a bad gateway, as do the usual client
        // libraries for AWS.
        StatusCode::FORBIDDEN
    };
    let headers = denial.headers_mut();
    if refused.is_some() {
        let text = HeaderValue::from_static("text/plain; charset=utf-8");
        headers.insert(CONTENT_TYPE, text);
    }
    if let Some(seconds) = limited.and_then(|refused| refused.retry_after) {
        headers.insert(RETRY_AFTER, seconds.into());
    }
    denial
}

pub(super) async fn serve(
    channel: Channel,
    caller: &Arc<Caller>,
    generation: &Generation<'_>,
) -> Result<()> {
    let (tx, mut rx) = oneshot::channel();
    let sender = &Mutex::new(Some(tx));
    // Why a request was refused.
    let failed = &Mutex::new(None);
    let to = Destination {
        expected: &channel.expected_host,
        host: channel.host.as_deref(),
    };
    let service = |req, progress| async move {
        generation.pending.fetch_add(1, Ordering::AcqRel);
        let next = sender.lock().ok().and_then(|mut value| value.take());
        let result = if let Some(tx) = next {
            dispatch(req, to, caller, generation, tx, progress).await
        } else {
            Err(anyhow::anyhow!("unexpected pipelining"))
        };
        let response = result.unwrap_or_else(|e| {
            let auth = generation.broker.rules().auth;
            let denial = denial(&e, generation.sent.is_open(), auth);
            failed
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .get_or_insert(e);
            denial
        });
        Ok::<_, Infallible>(response)
    };
    // Hyper would take the end of the tool's stream for the end of the tool, and drop the call
    // with it. `caller` tells the two apart.
    let mut server = Box::pin(progress::serve(
        channel.stream,
        generation.wrangler,
        service,
    ));
    let mut streamed = false;
    let result = async {
        let (job, finished) = tokio::select! {
            biased;
            job=&mut rx=>(job.ok(),false),
            result=&mut server=>{result?;(rx.try_recv().ok(),true)},
        };
        let finish = async {
            if !finished {
                server.await?;
            }
            Ok::<_, anyhow::Error>(())
        };
        if let Some(job) = job {
            streamed = true;
            tokio::try_join!(finish, job.run(caller))?;
            generation.sent.finish(caller);
        } else {
            finish.await?;
        }
        Ok::<_, anyhow::Error>(())
    }
    .await;
    let failure = failed.lock().unwrap_or_else(PoisonError::into_inner).take();
    // A tool that gave up on a call that was not sent may go on, and says itself how it ends.
    if let Some(why) = failure {
        if why.is::<Gone>() || generation.sent.has_left(caller) {
            generation.leave(why);
            return Ok(());
        }
        // Several calls can be under way, so this names the one that ends the launch.
        let what = if generation.sent.has(caller) {
            "failed"
        } else {
            "was not sent"
        };
        // Before `result`: the refusal cannot reach a tool that left, which says less.
        return Err(why.context(format!("{} {what}", caller.name())));
    }
    if let Err(why) = result {
        if !streamed && caller.left().await.unwrap_or(false) {
            if caller.answered.get().is_some() {
                generation.sent.leave(caller);
            } else {
                generation.leave(why.context("the command left before it had its answer"));
            }
            return Ok(());
        }
        return Err(why);
    }
    ensure!(
        sender.lock().is_ok_and(|v| v.is_none()),
        "the command connected without making a call"
    );
    generation.pending.fetch_sub(1, Ordering::AcqRel);
    Ok(())
}
