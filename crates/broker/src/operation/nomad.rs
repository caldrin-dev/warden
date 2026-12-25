//! A broker-derived Nomad policy bound to one owner decision.
use super::{Error, Guard};
use http::{HeaderValue, Method};
use sha2::{Digest as _, Sha256};
use std::time::Duration;
use warden_broker_proto::operation::{Digest, Operation, Provider, Request, Transport};

mod routing;

/// The owner reviews these effects and disclosures alongside the exact request.
pub struct Classification {
    pub provider: Provider,
    pub authority: Digest,
    pub output: Digest,
    pub effects: String,
    pub disclosure: String,
    index: bool,
}

/// Only the permitted projection ever leaves the broker.
pub struct Reply {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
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
    if !matches!(request.transport, Transport::Http)
        || !path.starts_with("/v1/")
        || path.len() == 4
        || query.contains(';')
        || request.body.len() > 1024 * 1024
        || request.headers.iter().any(|(name, _)| {
            matches!(
                name.as_str(),
                "x-nomad-namespace"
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
    routing::merge_job_scope(request, &mut namespace, &mut region)?;
    let namespace = namespace.unwrap_or_else(|| "default".into());
    let region = region.unwrap_or_else(|| "global".into());
    let index = request.method == Method::GET
        && request.body.is_empty()
        && (path == "/v1/jobs" || path.strip_prefix("/v1/job/").is_some_and(identity));
    let effects = if index {
        "Read job metadata with management access."
    } else if path.starts_with("/v1/job") {
        "Management access. A job change can execute code, persist access or replace the broker."
    } else {
        "Unclassified management operation. May create credentials, grant lasting access, execute code or change the broker."
    };
    let disclosure = if index {
        "HTTP status and numeric Nomad index only."
    } else {
        "HTTP status only."
    };
    Ok(Classification {
        provider: Provider::Nomad { namespace, region },
        authority: digest(&format!("nomad-management-v1/{effects}"))?,
        output: digest(&format!("nomad-response-v1/{disclosure}"))?,
        effects: effects.into(),
        disclosure: disclosure.into(),
        index,
    })
}

/// Rebuild the operation from actual bytes and trusted catalog state. Any
/// failure returns no result to the ledger, so the spend stays uncertain.
pub async fn execute(guard: Guard<'_>, request: Request<'_>) -> Option<Reply> {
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
    let address = format!("{}{}", target.origin(), request.path_and_query);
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
    let (token, expiry) = crate::delegate::management_login(&guard, &target, state).await?;
    // Rotation can race a successful login. Re-read the destination and
    // peer identities before the final launch and revocation check.
    let current = state.backend.nomad_management(&scope.target).await.ok()?;
    if current.destination() != target.destination() {
        return None;
    }
    let mut header = HeaderValue::from_str(&token).ok()?;
    header.set_sensitive(true);
    call.headers_mut().insert("x-nomad-token", header);
    guard.before_send().await.ok()?;
    // The clock has one-second resolution. End early rather than permitting
    // an in-flight call to cross the token deadline.
    let seconds = expiry.checked_sub(state.clock.now())?.checked_sub(1)?;
    if seconds <= 0 {
        return None;
    }
    let response = tokio::time::timeout(
        Duration::from_secs(u64::try_from(seconds).ok()?),
        target.0.client.execute(call),
    )
    .await
    .ok()?
    .ok()?;
    if state.clock.now() >= expiry {
        return None;
    }
    let mut headers = Vec::new();
    if policy.index
        && let Some(value) = response.headers().get("x-nomad-index")
    {
        let index: u64 = value.to_str().ok()?.parse().ok()?;
        headers.push(("x-nomad-index".into(), index.to_string()));
    }
    Some(Reply {
        status: response.status().as_u16(),
        headers,
        body: Vec::new(),
    })
}
