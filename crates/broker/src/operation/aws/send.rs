//! Sends an approved call to AWS, signed with a credential that is made for it alone.
//!
//! The credential is in the memory of one [`execute`] and nowhere else, which wipes its own copy when
//! it ends or is dropped. The headers of the call also have the token and the signature, and the HTTP
//! client frees those without wiping them. AWS keeps the credential valid for up to 15 minutes.

use std::time::Duration;

use http::HeaderName;
use http::header::{
    ACCEPT_RANGES, CACHE_CONTROL, CONTENT_DISPOSITION, CONTENT_ENCODING, CONTENT_LENGTH,
    CONTENT_RANGE, CONTENT_TYPE, ETAG, EXPIRES, LAST_MODIFIED, LOCATION, RETRY_AFTER,
};
use warden_broker_proto::operation::{Operation, Request};
use zeroize::Zeroizing;

use super::{Classification, Group, classify, policy, sent_headers};
use crate::audit::AuditEvent;
use crate::github_http::{self, Failure};
use crate::operation::dispatch::Unready;
use crate::operation::{Guard, Reply, Sent, address};
use crate::policy::AwsTarget;
use crate::proxy::redact::{Needles, redact, redact_name};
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
    /// Boxed, as it is large and stays in the future of the send.
    secrets: Option<Box<Secrets>>,
}

/// Why an answer that arrived is not passed on.
#[derive(Clone, Copy)]
enum Withheld {
    RepeatsCredential,
    TooLong,
    Encoded,
    NotText,
}

impl Withheld {
    const fn why(self) -> &'static str {
        match self {
            Self::RepeatsCredential => "it repeats the credential of the call",
            Self::TooLong => "it is too long",
            Self::Encoded => "its body is encoded",
            Self::NotText => "one of its headers is not UTF-8",
        }
    }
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
    let secrets = if let Some(session) = session {
        let (region, service) = (found.region.as_str(), found.service.signing_name);
        let now = state.clock.now();
        call = signed(call, region, service, session.credentials(), now).map_err(|_| SETUP)?;
        Some(Box::new(Secrets::of(&session, &call).ok_or(SETUP)?))
    } else {
        None
    };
    Ok(Prepared {
        client: target.client,
        call,
        secrets,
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
    let operation = guard.scope().operation.clone();
    let Prepared {
        client,
        mut call,
        secrets,
    } = prepared;
    let is_head = call.method() == http::Method::HEAD;
    guard.before_send().await.ok()?;
    let left = u64::try_from(live_until - state.clock.now()).ok()?;
    *call.timeout_mut() = Some(Duration::from_secs(left));
    let response = client.execute(call).await.ok()?;
    let status = response.status().as_u16();
    let answer = match (read(response, limit, is_head).await?, secrets) {
        // It is a megabyte at most, searched for many forms of each.
        (Ok(answer), Some(secrets)) => {
            let search = move || secrets.without(answer).ok_or(Withheld::RepeatsCredential);
            tokio::task::spawn_blocking(search).await.ok()?
        }
        (answer, _) => answer,
    };
    match answer {
        Ok(answer) => Some(answer),
        Err(why) => {
            // The outcome reads as unknown, so only this says that AWS answered, and what.
            let event = AuditEvent::Error {
                context: "call to AWS".to_owned(),
                message: format!(
                    "the answer to operation {operation}, with status {status}, was withheld: {}",
                    why.why()
                ),
            };
            state.audit.append_late(event).await;
            None
        }
    }
}

/// The body of `response` and the headers that belong to its result, unless it is encoded or longer
/// than `limit`. `None` if it ended early.
async fn read(
    response: reqwest::Response,
    limit: usize,
    is_head: bool,
) -> Option<Result<Reply, Withheld>> {
    let status = response.status().as_u16();
    let mut headers = Vec::new();
    for (name, value) in response.headers() {
        if name.as_str().starts_with(OF_AWS)
            || PASSED_ON.contains(name)
            || (is_head && name == CONTENT_LENGTH)
        {
            let Ok(value) = std::str::from_utf8(value.as_bytes()) else {
                return Some(Err(Withheld::NotText));
            };
            headers.push((name.to_string(), value.to_owned()));
        }
    }
    let body = if is_head {
        // Its headers are about a body that is not there.
        Zeroizing::default()
    } else {
        match github_http::read_answer(response, limit).await {
            Ok(body) => body,
            Err(Failure::TooLarge) => return Some(Err(Withheld::TooLong)),
            Err(Failure::Encoded) => return Some(Err(Withheld::Encoded)),
            Err(Failure::Unreachable | Failure::Key) => return None,
        }
    };
    Some(Ok(Reply {
        status,
        headers,
        body,
    }))
}

/// What an answer must not repeat of the credential of its call.
struct Secrets {
    /// The token and the signature. An answer that has one of them, or the key, is withheld.
    token: Needles,
    /// The signature in upper case: it is hex, so it is the same one in any case.
    upper_signature: Needles,
    key: Needles,
    /// The ID of the key, which opens nothing alone. AWS names it in some of its errors.
    id: Needles,
}

/// Whether `text` has one of `needles`, whatever became of its case.
fn holds_in_any_case(text: &[u8], needles: &Needles) -> bool {
    // The second finds what changed its case, and the first an escape, which keeps it.
    redact(text, needles).1 != 0 || redact_name(text, needles).1 != 0
}

impl Secrets {
    /// Those of `session` and of `call`, which it signed. `None` if `call` has no signature.
    fn of(session: &Session, call: &reqwest::Request) -> Option<Self> {
        let header = call.headers().get(http::header::AUTHORIZATION)?;
        let (_, signature) = header.to_str().ok()?.rsplit_once("Signature=")?;
        // Alone, as it is also part of whatever repeats the whole header.
        (!signature.is_empty()).then(|| Self {
            token: Needles::new(&session.token, signature),
            upper_signature: Needles::new(&signature.to_ascii_uppercase(), ""),
            key: Needles::new(&session.secret_access_key, ""),
            id: Needles::new(&session.access_key_id, ""),
        })
    }

    /// `text` without the ID of the key, or `None` if it repeats a secret.
    fn cleaned(&self, text: &[u8]) -> Option<Vec<u8>> {
        let repeats = |needles| redact(text, needles).1 != 0;
        let is_secret = repeats(&self.token)
            || repeats(&self.key)
            || holds_in_any_case(text, &self.upper_signature);
        (!is_secret).then(|| redact(text, &self.id).0)
    }

    /// `answer` without the ID of the key, or `None` if it repeats a secret, or has any of them in the
    /// name of a header.
    fn without(&self, answer: Reply) -> Option<Reply> {
        let clean = |(name, value): (String, String)| {
            let mut all = [&self.token, &self.upper_signature, &self.key, &self.id].into_iter();
            if all.any(|needles| holds_in_any_case(name.as_bytes(), needles)) {
                return None;
            }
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

#[cfg(test)]
mod tests;
