//! A broker-derived Nomad policy bound to one owner decision.
use super::permission::Permission;
use super::{Answer, Error, Guard, Sent};
use http::{HeaderValue, Method};
use sha2::{Digest as _, Sha256};
use std::time::Duration;
use warden_broker_proto::operation::{Digest, Operation, Provider, Request, Transport};
use warden_broker_proto::signing::MAX_TARGET_LEN;

mod actions;
mod disclosure;
mod routing;
mod streams;
pub use actions::Action;
#[cfg(test)]
pub(crate) use actions::tests::{KNOWN, NODE, call};
use disclosure::Projection;
#[cfg(feature = "fuzzing")]
pub(crate) use streams::fuzz_frame;
pub use streams::{Frame, is_stream, stream};

/// The owner reviews these effects and disclosures alongside the exact request.
pub struct Classification {
    pub provider: Provider,
    /// The job that a registration or a plan names, which its path may not.
    pub job: Option<String>,
    pub authority: Digest,
    pub output: Digest,
    /// What this call does beyond what `permission` says, or nothing. It can quote the query
    /// and the body, so it is held in memory only.
    pub effects: String,
    pub disclosure: String,
    /// The type of permission it needs, which a rule can cover. What the owner is told that
    /// the call can do comes from it.
    pub permission: Permission,
    projection: Projection,
}

/// Only the permitted projection ever leaves the broker.
pub struct Reply {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl Answer for Reply {
    fn http_status(&self) -> u16 {
        self.status
    }
}

/// More than the parameters that a request target has room for. Go reads no parameter at all of
/// a query with more than 10,000, so Nomad would take a longer one for a call in the default
/// namespace and region, without a filter or a purge.
const _: () = assert!(MAX_TARGET_LEN < 10_000);

fn identity(name: &str) -> bool {
    (1..=128).contains(&name.len())
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

fn digest(value: &str) -> Result<Digest, Error> {
    hex::encode(Sha256::digest(value.as_bytes()))
        .parse()
        .map_err(|_| Error::Refused)
}

/// Determine the effective query scope and versioned adapter policy.
///
/// # Errors
/// Refuse ambiguous routing, credentials in the query and unsupported transports.
pub fn classify(request: Request<'_>) -> Result<Classification, Error> {
    let path = request.path_and_query.path();
    let query = request.path_and_query.query().unwrap_or_default();
    if (!matches!(request.transport, Transport::Http) && !is_stream(request))
        || !path.starts_with("/v1/")
        || path.len() == 4
        || query.contains(';')
        || request.body.len() > 1024 * 1024
        || request.headers.iter().any(|(name, _)| {
            matches!(
                name.as_str(),
                "x-nomad-namespace"
                    | "accept-encoding"
                    | "x-nomad-region"
                    | "x-http-method-override"
                    | "content-encoding"
            )
        })
    {
        return Err(Error::Refused);
    }
    let mut namespace = None;
    let mut region = None;
    for (name, value) in url::form_urlencoded::parse(query.as_bytes()) {
        let slot = match name.as_ref() {
            "namespace" if identity(&value) || value == "*" => &mut namespace,
            "region" if identity(&value) => &mut region,
            _ if ["namespace", "region", "token"]
                .iter()
                .any(|key| name.eq_ignore_ascii_case(key)) =>
            {
                return Err(Error::Refused);
            }
            _ => continue,
        };
        if slot.replace(value.into_owned()).is_some() {
            return Err(Error::Refused);
        }
    }
    let body = routing::merge_job_scope(request, &mut namespace, &mut region)?;
    let namespace = namespace.unwrap_or_else(|| "default".into());
    let region = region.unwrap_or_else(|| "global".into());
    if is_stream(request) {
        return streams::classify(request, Provider::Nomad { namespace, region });
    }
    let projection = Projection::for_request(request);
    let permission = actions::permission(request, &namespace, &region, body.job.as_deref());
    let effects = body.note;
    let does = serde_json::to_string(&permission).map_err(|_| Error::Refused)?;
    let disclosure = projection.description();
    Ok(Classification {
        permission,
        provider: Provider::Nomad { namespace, region },
        job: body.job,
        authority: digest(&format!("nomad-management-v2/{does}/{effects}"))?,
        output: digest(&format!("nomad-response-v2/{projection:?}/{disclosure}"))?,
        effects,
        disclosure: disclosure.into(),
        projection,
    })
}

/// Rebuild the operation from actual bytes and trusted catalog state. A failure to log in or
/// set the call up sends nothing and is [`Sent::Never`]. Any other failure says nothing of how
/// far the call got, so the spend stays uncertain.
pub async fn execute(guard: Guard<'_>, request: Request<'_>) -> Sent<Reply> {
    if is_stream(request) {
        return Sent::Unknown;
    }
    let prepared = match prepare(&guard, request).await {
        Ok(prepared) => prepared,
        Err(why) => return why.into(),
    };
    send(guard, prepared)
        .await
        .map_or(Sent::Unknown, Sent::Answered)
}

async fn send(guard: Guard<'_>, prepared: Prepared) -> Option<Reply> {
    let state = guard.state();
    let Prepared {
        client,
        call,
        token,
        expiry,
        policy,
    } = prepared;
    guard.before_send().await.ok()?;
    let reply = tokio::time::timeout(remaining(expiry, state.clock.now())?, async {
        let response = client.execute(call).await.ok()?;
        policy
            .projection
            .read(response, state.config.proxy.max_response_bytes, &token)
            .await
    })
    .await
    .ok()??;
    (state.clock.now() < expiry).then_some(reply)
}

struct Prepared {
    client: reqwest::Client,
    call: reqwest::Request,
    token: zeroize::Zeroizing<String>,
    expiry: i64,
    policy: Classification,
}

/// Why a call is not ready to be sent. Nothing was sent either way.
enum Unready {
    /// Warden's own login or setup failed, with the provider's status if it refused.
    Refused(Option<u16>),
    /// The call or its launch is over, which whatever ended it has recorded.
    Over,
}

impl<T> From<Unready> for Sent<T> {
    fn from(why: Unready) -> Self {
        match why {
            Unready::Refused(status) => Self::Never(status),
            Unready::Over => Self::Unknown,
        }
    }
}

async fn prepare(guard: &Guard<'_>, request: Request<'_>) -> Result<Prepared, Unready> {
    const SETUP: Unready = Unready::Refused(None);
    let state = guard.state();
    let scope = guard.scope();
    let policy = classify(request).map_err(|_| SETUP)?;
    if scope.provider != policy.provider
        || scope.authority != policy.authority
        || scope.output != policy.output
        || Operation::bind(scope, request, state.clock.now())
            .map_err(|_| SETUP)?
            .digest()
            != guard.digest()
    {
        return Err(SETUP);
    }
    let target = state.backend.nomad_management(&scope.target).await;
    let target = target.map_err(|_| SETUP)?;
    if scope.destination.as_str() != target.destination() {
        return Err(SETUP);
    }
    let path = streams::upstream_path(request);
    let address = format!("{}{path}", target.origin());
    let url = url::Url::parse(&address).map_err(|_| SETUP)?;
    if url.as_str() != address
        || url.origin() != target.0.origin.origin()
        || url.fragment().is_some()
    {
        return Err(SETUP);
    }
    let mut call = target.0.client.request(request.method.clone(), url);
    for &(name, value) in request.headers {
        call = call.header(name, value);
    }
    let call = call.body(request.body.to_vec()).build();
    let mut call = call.map_err(|_| SETUP)?;
    guard.check_live().await.map_err(|_| Unready::Over)?;
    let (token, expiry) = crate::delegate::management_login(guard, &target, state)
        .await
        .map_err(Unready::Refused)?;
    // Rotation can race a successful login. Re-read the destination and
    // peer identities before the final launch and revocation check.
    let current = state.backend.nomad_management(&scope.target).await;
    if current.map_err(|_| SETUP)?.destination() != target.destination() {
        return Err(SETUP);
    }
    let mut header = HeaderValue::from_str(&token).map_err(|_| SETUP)?;
    header.set_sensitive(true);
    call.headers_mut().insert("x-nomad-token", header);
    Ok(Prepared {
        client: target.0.client.clone(),
        call,
        token,
        expiry,
        policy,
    })
}

fn remaining(expiry: i64, now: i64) -> Option<Duration> {
    // The clock has one-second resolution. End early rather than permitting
    // an in-flight call to cross the token deadline.
    let seconds = expiry.checked_sub(now)?.checked_sub(1)?;
    if seconds <= 0 {
        return None;
    }
    Some(Duration::from_secs(u64::try_from(seconds).ok()?))
}
