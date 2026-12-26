//! A broker-derived Nomad policy bound to one owner decision.
use super::permission::Permission;
use super::{Answer, Error, Guard};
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
pub(crate) use actions::reach;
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
    /// Can quote the query and the body, so it is held in memory only.
    pub effects: String,
    /// The part of `effects` that is stored: text of the broker's own, and so nothing of
    /// the request.
    pub stored_effects: &'static str,
    pub disclosure: String,
    /// The type of permission it needs, which a rule can cover.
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

const CHECK_NODE: &str = "Check one Nomad node's HTTP status with management access.";
const READ_METADATA: &str = "Read workload metadata with management access.";
const PLAN: &str = "Plan a job with management access. Planning can disclose cluster capacity.";
const SEARCH: &str = "Search by stored values with management access. Whether something is found tells about values that warden withholds.";

/// More than the parameters that a request target has room for. Go reads no parameter at all of
/// a query with more than 10,000, so Nomad would take a longer one for a call in the default
/// namespace and region, without a filter or a purge.
const _: () = assert!(MAX_TARGET_LEN < 10_000);

/// Whether a call with these stored effects changes nothing and returns no task output.
/// Any other text, such as that of another version, says no.
pub(crate) fn only_reads(stored_effects: &str) -> bool {
    [CHECK_NODE, READ_METADATA].contains(&stored_effects)
}

/// Whether a call with these stored effects only plans a job.
pub(crate) fn only_plans(stored_effects: &str) -> bool {
    stored_effects == PLAN
}

/// Whether a call with these stored effects searches by values that its answer may withhold.
pub(crate) fn only_searches(stored_effects: &str) -> bool {
    stored_effects == SEARCH
}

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
    let super::permission::Action::Nomad(action) = &permission.action;
    let stored_effects = if action.searches() {
        SEARCH
    } else if projection == Projection::NodeStatus {
        CHECK_NODE
    } else if request.method == Method::GET && projection != Projection::Status {
        READ_METADATA
    } else if projection == Projection::Plan {
        PLAN
    } else if request.method == Method::DELETE && path.starts_with("/v1/job/") {
        "Management access. A job change can execute code, persist access or replace the broker. Nomad cannot compare the job index on stop. A concurrent replacement can be deleted."
    } else if path.starts_with("/v1/job") {
        "Management access. A job change can execute code, persist access or replace the broker."
    } else {
        "Unclassified management operation. May create credentials, grant lasting access, execute code or change the broker."
    };
    let effects = format!("{stored_effects}{}", body.note);
    let disclosure = projection.description();
    Ok(Classification {
        permission,
        provider: Provider::Nomad { namespace, region },
        job: body.job,
        authority: digest(&format!("nomad-management-v1/{effects}"))?,
        output: digest(&format!("nomad-response-v2/{projection:?}/{disclosure}"))?,
        effects,
        stored_effects,
        disclosure: disclosure.into(),
        projection,
    })
}

/// Rebuild the operation from actual bytes and trusted catalog state. Any
/// failure returns no result to the ledger, so the spend stays uncertain.
pub async fn execute(guard: Guard<'_>, request: Request<'_>) -> Option<Reply> {
    if is_stream(request) {
        return None;
    }
    let state = guard.state();
    let Prepared {
        client,
        call,
        token,
        expiry,
        policy,
    } = prepare(&guard, request).await?;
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

async fn prepare(guard: &Guard<'_>, request: Request<'_>) -> Option<Prepared> {
    let state = guard.state();
    let scope = guard.scope();
    let policy = classify(request).ok()?;
    if scope.provider != policy.provider
        || scope.authority != policy.authority
        || scope.output != policy.output
        || Operation::bind(scope, request, state.clock.now())
            .ok()?
            .digest()
            != guard.digest()
    {
        return None;
    }
    let target = state.backend.nomad_management(&scope.target).await.ok()?;
    if scope.destination.as_str() != target.destination() {
        return None;
    }
    let path = streams::upstream_path(request);
    let address = format!("{}{path}", target.origin());
    let url = url::Url::parse(&address).ok()?;
    if url.as_str() != address
        || url.origin() != target.0.origin.origin()
        || url.fragment().is_some()
    {
        return None;
    }
    let mut call = target.0.client.request(request.method.clone(), url);
    for &(name, value) in request.headers {
        call = call.header(name, value);
    }
    let mut call = call.body(request.body.to_vec()).build().ok()?;
    guard.check_live().await.ok()?;
    let (token, expiry) = crate::delegate::management_login(guard, &target, state).await?;
    // Rotation can race a successful login. Re-read the destination and
    // peer identities before the final launch and revocation check.
    let current = state.backend.nomad_management(&scope.target).await.ok()?;
    if current.destination() != target.destination() {
        return None;
    }
    let mut header = HeaderValue::from_str(&token).ok()?;
    header.set_sensitive(true);
    call.headers_mut().insert("x-nomad-token", header);
    Some(Prepared {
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
