//! Sends an approved call to AWS, signed with a credential that is made for it alone.
//!
//! The credential is in the memory of one [`execute`] and nowhere else, and is wiped when that ends
//! or is dropped. AWS keeps it valid for up to 15 minutes.

use std::time::Duration;

use http::HeaderName;
use http::header::{
    ACCEPT_RANGES, CACHE_CONTROL, CONTENT_DISPOSITION, CONTENT_ENCODING, CONTENT_LENGTH,
    CONTENT_RANGE, CONTENT_TYPE, ETAG, EXPIRES, LAST_MODIFIED, LOCATION, RETRY_AFTER,
};
use warden_broker_proto::operation::{Operation, Request};
use zeroize::Zeroizing;

use super::{Classification, Group, classify, policy, sent_headers};
use crate::github_http;
use crate::operation::dispatch::Unready;
use crate::operation::{Guard, Reply, Sent, address};
use crate::policy::AwsTarget;
use crate::proxy::{Needles, redact};
use crate::upstream::aws::login::{LoginError, Names, Session, login};
use crate::upstream::aws::signed;

/// The longest answer that is passed on, in bytes.
const MAX_ANSWER: usize = 1024 * 1024;

/// The headers of an answer that are passed on besides those that start with [`OF_AWS`]. Services
/// return a part of their results in them. [`CONTENT_LENGTH`] is only in the answer to a `HEAD`:
/// any other has its body.
const PASSED_ON: [HeaderName; 11] = [
    ACCEPT_RANGES,
    CACHE_CONTROL,
    CONTENT_DISPOSITION,
    CONTENT_ENCODING,
    CONTENT_RANGE,
    CONTENT_TYPE,
    ETAG,
    EXPIRES,
    LAST_MODIFIED,
    LOCATION,
    RETRY_AFTER,
];
const OF_AWS: &str = "x-amz";

struct Prepared {
    client: reqwest::Client,
    call: reqwest::Request,
    /// What the call is signed with. `None` if AWS takes it without a signature.
    session: Option<Session>,
}

/// Classify the actual bytes for the target as it is now, log in for them, and send them once. If
/// there is no credential or the call cannot be set up, nothing was sent, and the result says so.
/// Any other failure says nothing of how far the call got, so the spend stays uncertain.
pub(crate) async fn execute(guard: Guard<'_>, request: Request<'_>) -> Sent<Reply> {
    let prepared = match prepare(&guard, request).await {
        Ok(prepared) => prepared,
        Err(why) => return why.into(),
    };
    send(guard, prepared)
        .await
        .map_or(Sent::Unknown, Sent::Answered)
}

async fn prepare(guard: &Guard<'_>, request: Request<'_>) -> Result<Prepared, Unready> {
    const SETUP: Unready = Unready::NotPrepared;
    let (state, scope) = (guard.state(), guard.scope());
    let (name, provider) = scope.on_target().ok_or(SETUP)?;
    let read = async || state.backend.aws_target(name).await.map_err(|_| SETUP);
    let target = read().await?;
    let found = classify(request, &target).map_err(|_| SETUP)?;
    if scope.destination.as_str() != target.destination
        || *provider != found.provider
        || scope.authority != found.authority
        || scope.output != found.output
        || Operation::bind(scope, request, state.clock.now())
            .map_err(|_| SETUP)?
            .digest()
            != guard.digest()
    {
        return Err(SETUP);
    }
    let mut call = call(&target.client, request).ok_or(SETUP)?;
    guard.check_live().await.map_err(|_| Unready::Over)?;
    let is_unsigned = found.danger.iter().any(|w| w.group == Group::Unsigned);
    let session = if is_unsigned {
        None
    } else {
        Some(log_in(guard, &target, &found).await?)
    };
    // The owner of the item can have changed it since.
    if read().await?.destination != target.destination {
        return Err(SETUP);
    }
    if let Some(session) = &session {
        let (region, service) = (found.region.as_str(), found.service.signing_name);
        let now = state.clock.now();
        call = signed(call, region, service, session.credentials(), now).map_err(|_| SETUP)?;
    }
    Ok(Prepared {
        client: target.client,
        call,
        session,
    })
}

/// A session of the role of `target` that can do only what `found` says, named after the request
/// that was approved.
async fn log_in(
    guard: &Guard<'_>,
    target: &AwsTarget,
    found: &Classification,
) -> Result<Session, Unready> {
    let request = guard.request().await.ok_or(Unready::NotPrepared)?;
    let name = format!("warden-{request}");
    let names = Names {
        source_identity: &name,
        session_name: &name,
    };
    let (limit, now) = (policy(&found.narrowing), guard.state().clock.now());
    let session = login(target, &found.region, names, limit, now).await;
    session.map_err(|e| match e {
        LoginError::Refused(status) => Unready::Refused(Some(status)),
        LoginError::Unanswered => Unready::Refused(None),
        LoginError::Unusable => Unready::NotPrepared,
    })
}

/// `request` as it goes to its host, without a signature. `None` if its URL would not be exactly the
/// one that the owner approved.
fn call(client: &reqwest::Client, request: Request<'_>) -> Option<reqwest::Request> {
    let origin = format!("https://{}", request.host?);
    let url = address(&origin, request.path_and_query.as_str()).ok()?;
    let mut call = client.request(request.method.clone(), url);
    for (name, value) in sent_headers(request) {
        call = call.header(name, value);
    }
    call.body(request.body.to_vec()).build().ok()
}

async fn send(guard: Guard<'_>, prepared: Prepared) -> Option<Reply> {
    let state = guard.state();
    let live_until = guard.live_until();
    let limit = state.config.proxy.max_response_bytes.min(MAX_ANSWER);
    let Prepared {
        client,
        mut call,
        session,
    } = prepared;
    let secrets = session.map(|session| Secrets::of(&session, &call));
    let is_head = call.method() == http::Method::HEAD;
    guard.before_send().await.ok()?;
    let left = u64::try_from(live_until - state.clock.now()).ok()?;
    *call.timeout_mut() = Some(Duration::from_secs(left));
    let response = client.execute(call).await.ok()?;
    let answer = read(response, limit, is_head).await?;
    match secrets {
        // It is a megabyte at most, searched for many forms of each.
        Some(secrets) => tokio::task::spawn_blocking(move || secrets.without(answer))
            .await
            .ok()?,
        None => Some(answer),
    }
}

/// The body of `response` and the headers that belong to its result, unless it is encoded or longer
/// than `limit`.
async fn read(response: reqwest::Response, limit: usize, is_head: bool) -> Option<Reply> {
    let status = response.status().as_u16();
    let mut headers = Vec::new();
    for (name, value) in response.headers() {
        if name.as_str().starts_with(OF_AWS)
            || PASSED_ON.contains(name)
            || (is_head && name == CONTENT_LENGTH)
        {
            let value = std::str::from_utf8(value.as_bytes()).ok()?;
            headers.push((name.to_string(), value.to_owned()));
        }
    }
    let body = if is_head {
        // Its headers are about a body that is not there.
        Zeroizing::default()
    } else {
        github_http::read_answer(response, limit).await.ok()?
    };
    Some(Reply {
        status,
        headers,
        body,
    })
}

/// What an answer must not repeat of the credential of its call.
struct Secrets {
    /// The token and the signature. An answer that has one of them, or the key, is withheld.
    token: Needles,
    key: Needles,
    /// The ID of the key, which opens nothing alone. AWS names it in some of its errors.
    id: Needles,
}

impl Secrets {
    fn of(session: &Session, call: &reqwest::Request) -> Self {
        let signature = call.headers().get(http::header::AUTHORIZATION);
        let signature = signature.and_then(|value| value.to_str().ok());
        Self {
            token: Needles::new(&session.token, signature.unwrap_or_default()),
            key: Needles::new(&session.secret_access_key, ""),
            id: Needles::new(&session.access_key_id, ""),
        }
    }

    /// `text` without the ID of the key, or `None` if it repeats a secret.
    fn cleaned(&self, text: &[u8]) -> Option<Vec<u8>> {
        let repeats = |needles| redact(text, needles).1 != 0;
        (!repeats(&self.token) && !repeats(&self.key)).then(|| redact(text, &self.id).0)
    }

    /// `answer` without the ID of the key, or `None` if it repeats a secret.
    fn without(&self, answer: Reply) -> Option<Reply> {
        let clean = |(name, value): (String, String)| {
            // The name is the service's too.
            self.cleaned(name.as_bytes())
                .filter(|n| *n == name.as_bytes())?;
            let value = String::from_utf8(self.cleaned(value.as_bytes())?).ok()?;
            Some((name, value))
        };
        Some(Reply {
            status: answer.status,
            headers: answer
                .headers
                .into_iter()
                .map(clean)
                .collect::<Option<_>>()?,
            body: Zeroizing::new(self.cleaned(&answer.body)?),
        })
    }
}
