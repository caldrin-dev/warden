//! Sends an approved call to Tailscale, with the token of an identity made for it alone.

use std::time::Duration;

use http::header::{AUTHORIZATION, CONTENT_TYPE, ETAG, RETRY_AFTER};
use warden_broker_proto::Id;
use warden_broker_proto::operation::{Operation, Request};
use zeroize::Zeroizing;

use super::{Needs, classify_for};
use crate::AppState;
use crate::github_http;
use crate::operation::{Guard, Reply, Sent};
use crate::policy::TailscaleTarget;
use crate::tailscale::{Asked, Held, Refusal, Token};

/// The longest answer that is passed on, in bytes.
const MAX_ANSWER: usize = 1024 * 1024;

/// Why a call is not ready to be sent. Nothing was sent either way.
enum Unready {
    /// Warden could not get a token for it, or set it up, with Tailscale's status if it refused.
    Refused(Option<u16>),
    /// The call or its launch is over, which whatever ended it has recorded.
    Over,
}

const SETUP: Unready = Unready::Refused(None);

struct Prepared {
    client: reqwest::Client,
    call: reqwest::Request,
    /// Until this is dropped the token works.
    held: Held,
}

/// Rebuild the operation from actual bytes and trusted catalog state, and send it. A failure to
/// get the token or to set the call up sends nothing and is [`Sent::Never`]. Any other failure
/// says nothing of how far the call got, so the spend stays uncertain. The identity made for the
/// call is deleted once this ends or is dropped.
pub async fn execute(guard: Guard<'_>, request: Request<'_>) -> Sent<Reply> {
    let prepared = match prepare(&guard, request).await {
        Ok(prepared) => prepared,
        Err(Unready::Refused(status)) => return Sent::Never(status),
        Err(Unready::Over) => return Sent::Unknown,
    };
    send(guard, prepared)
        .await
        .map_or(Sent::Unknown, Sent::Answered)
}

async fn prepare(guard: &Guard<'_>, request: Request<'_>) -> Result<Prepared, Unready> {
    let (state, scope) = (guard.state(), guard.scope());
    let read = async || {
        let read = state.backend.tailscale(&scope.target).await;
        read.map_err(|_| SETUP)
    };
    let target = read().await?;
    let policy = classify_for(request, &target).map_err(|_| SETUP)?;
    if scope.destination.as_str() != target.destination
        || scope.provider != policy.provider
        || scope.authority != policy.authority
        || scope.output != policy.output
        || Operation::bind(scope, request, state.clock.now())
            .map_err(|_| SETUP)?
            .digest()
            != guard.digest()
    {
        return Err(SETUP);
    }
    let mut call = call(&target, request).ok_or(SETUP)?;
    guard.check_live().await.map_err(|_| Unready::Over)?;
    let id = request_of(state, &scope.operation).await.ok_or(SETUP)?;
    let children = state.requests.children();
    let (scopes, tags) = match given(state, guard, &target, &policy.needs).await {
        Ok(given) => given,
        Err(missing) => {
            if let Some(missing) = missing {
                children.refused(&id, &scope.target, &missing).await;
            }
            return Err(SETUP);
        }
    };
    let client = target.client.clone();
    let destination = target.destination.clone();
    let asked = Asked {
        request: id,
        name: scope.target.clone(),
        target,
        issuer: state.backend.issuer().await.map_err(|_| SETUP)?,
        scopes,
        tags,
    };
    let held = children.make(asked).await;
    let held = held.map_err(|Refusal(status, _)| Unready::Refused(status))?;
    // The owner of the item can have changed it since.
    if read().await?.destination != destination {
        return Err(SETUP);
    }
    let bearer = held.token().header().ok_or(SETUP)?;
    call.headers_mut().insert(AUTHORIZATION, bearer);
    Ok(Prepared { client, call, held })
}

/// `request` as it goes to `target`, without a token. `None` if its URL would not be exactly the
/// one that the owner approved.
fn call(target: &TailscaleTarget, request: Request<'_>) -> Option<reqwest::Request> {
    let origin = target.origin.origin();
    let address = format!("{}{}", origin.ascii_serialization(), request.path_and_query);
    let url = url::Url::parse(&address).ok()?;
    if url.as_str() != address || url.origin() != origin || url.fragment().is_some() {
        return None;
    }
    let mut call = target.client.request(request.method.clone(), url);
    for &(name, value) in request.headers {
        call = call.header(name, value);
    }
    call.body(request.body.to_vec()).build().ok()
}

/// The request that the owner approved, for the operation `operation`.
async fn request_of(state: &AppState, operation: &Id) -> Option<Id> {
    let found: Option<String> =
        sqlx::query_scalar("SELECT request_id FROM proxy_operations WHERE operation=$1")
            .bind(operation.as_str())
            .fetch_optional(&state.pool)
            .await
            .ok()?;
    found?.parse().ok()
}

/// The scopes and the tags of the token.
///
/// # Errors
/// The first one that the parent identity does not hold, or `None` if they depend on what it
/// holds and that cannot be read.
async fn given(
    state: &AppState,
    guard: &Guard<'_>,
    target: &TailscaleTarget,
    needs: &Needs,
) -> Result<(Vec<String>, Vec<String>), Option<String>> {
    let ceilings = &state.ceilings;
    let known = || ceilings.get(&guard.scope().target, &target.destination);
    let mut ceiling = known();
    if ceiling.is_none() {
        let (backend, clock) = (state.backend.as_ref(), state.clock.as_ref());
        ceilings.refresh(backend, clock).await;
        ceiling = known();
    }
    let (scopes, tags) = needs.given(ceiling.as_ref()).ok_or(None)?;
    // Without a ceiling Tailscale alone decides.
    if let Some(ceiling) = &ceiling {
        ceiling.allows(&scopes, &tags).map_err(Some)?;
    }
    Ok((scopes, tags))
}

async fn send(guard: Guard<'_>, prepared: Prepared) -> Option<Reply> {
    let state = guard.state();
    let live_until = guard.live_until();
    let limit = state.config.proxy.max_response_bytes.min(MAX_ANSWER);
    let Prepared {
        client,
        mut call,
        held,
    } = prepared;
    guard.before_send().await.ok()?;
    let left = u64::try_from(live_until - state.clock.now()).ok()?;
    *call.timeout_mut() = Some(Duration::from_secs(left));
    let response = client.execute(call).await.ok()?;
    read(response, limit, held.token()).await
}

/// The whole body of `response` and the headers that say how to use it, unless it is encoded,
/// longer than `limit` or repeats `token`.
async fn read(response: reqwest::Response, limit: usize, token: &Token) -> Option<Reply> {
    let status = response.status().as_u16();
    let mut headers = Vec::new();
    for name in [CONTENT_TYPE, ETAG, RETRY_AFTER] {
        let mut values = response.headers().get_all(&name).iter();
        let Some(value) = values.next() else {
            continue;
        };
        if values.next().is_some() || token.is_in(value.as_bytes()) {
            return None;
        }
        headers.push((name.to_string(), value.to_str().ok()?.to_owned()));
    }
    let body: Zeroizing<Vec<u8>> = github_http::read_answer(response, limit).await.ok()?;
    if token.is_in(&body) {
        return None;
    }
    Some(Reply {
        status,
        headers,
        body: body.to_vec(),
    })
}
