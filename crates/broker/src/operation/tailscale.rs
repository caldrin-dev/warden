//! What a call to Tailscale's API is, as the owner decides on it: what it does, what its token
//! needs and what the session gets back. Nothing here sends one.

use http::Method;
use warden_broker_proto::operation::{Digest, Provider, Request, Transport};

use super::digest;
use super::permission::Permission;

mod actions;
#[cfg(test)]
pub(crate) use actions::tests::{KNOWN, TAILNET, call};
pub use actions::{Action, Needs, Tags};

/// Where every path of the API starts.
const ROOT: &str = "/api/v2/";

/// Longest body that a call can have, in bytes.
const MAX_BODY: usize = 1024 * 1024;

/// Why a call is refused before the owner is asked. It never includes bytes of the call.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum Refusal {
    #[error("warden does not send this call to Tailscale")]
    Call,
    #[error("{UNTAGGED}")]
    Untagged,
}

/// Why, for an agent.
const UNTAGGED: &str = "this names no tag: Tailscale makes no auth key without one for warden, and \
     no credential with the scope auth_keys or devices:core";

/// What the owner reviews alongside the exact request, and what its token needs.
pub struct Classification {
    pub provider: Provider,
    pub authority: Digest,
    pub output: Digest,
    /// What the body asks of a key, in words, or what else there is to know of the call, such as
    /// that its token has every tag. It can quote the body, so it is held in memory only.
    pub effects: String,
    /// The type of permission it needs, which a rule can cover. What the owner is told that the
    /// call can do comes from it.
    pub permission: Permission,
    pub needs: Needs,
    /// Whether the answer can carry a new secret, which the session then has. Warden cannot rule
    /// that out for a call that it does not know.
    pub returns_secret: bool,
}

/// Determine what `request` does in `tailnet`, the one of its target.
///
/// # Errors
/// Refuse a call outside the API or to another tailnet, a body that is too long or that the
/// method has no use for, headers that change how a call is read, and a key without the tag that
/// Tailscale asks for.
pub fn classify(request: Request<'_>, tailnet: &str) -> Result<Classification, Refusal> {
    let path = request.path_and_query.path();
    let bodiless = matches!(*request.method, Method::GET | Method::HEAD);
    if !matches!(request.transport, Transport::Http)
        || path.strip_prefix(ROOT).is_none_or(str::is_empty)
        || !stays_in(path, tailnet)
        || request.body.len() > MAX_BODY
        || (bodiless && !request.body.is_empty())
        || request.headers.iter().any(|(name, _)| {
            matches!(
                name.as_str(),
                "accept-encoding"
                    | "content-encoding"
                    | "x-http-method"
                    | "x-http-method-override"
                    | "x-method-override"
            )
        })
    {
        return Err(Refusal::Call);
    }
    let found = actions::find(request)?;
    let does = serde_json::to_string(&(&found.permission, &found.needs, &found.effects))
        .map_err(|_| Refusal::Call)?;
    let digest = |policy: &str| digest(policy).map_err(|_| Refusal::Call);
    Ok(Classification {
        provider: Provider::Tailscale {
            tailnet: tailnet.to_owned(),
        },
        authority: digest(&format!("tailscale-federation-v1/{does}"))?,
        output: digest(&format!(
            "tailscale-response-v1/{}",
            if found.returns_secret { "secret" } else { "" }
        ))?,
        effects: found.effects,
        permission: found.permission,
        needs: found.needs,
        returns_secret: found.returns_secret,
    })
}

/// Whether `path`, however a server reads it, is in the API and names no tailnet but `tailnet`.
/// `-` is the one that the token is for.
fn stays_in(path: &str, tailnet: &str) -> bool {
    let decoded = decoded(path);
    let mut parts = Vec::new();
    for part in decoded.split(|b| *b == b'/') {
        match part {
            b"" | b"." => {}
            b".." => {
                if parts.pop().is_none() {
                    return false;
                }
            }
            part => parts.push(part),
        }
    }
    match parts.as_slice() {
        [b"api", b"v2", kind, name, ..] if kind.eq_ignore_ascii_case(b"tailnet") => {
            *name == b"-" || *name == tailnet.as_bytes()
        }
        [b"api", b"v2", ..] => true,
        _ => false,
    }
}

/// The bytes that the escapes of `path` stand for. What is no escape stays as it is.
fn decoded(path: &str) -> Vec<u8> {
    let digit = |b: Option<&u8>| char::from(*b?).to_digit(16);
    let mut left = path.as_bytes();
    let mut decoded = Vec::with_capacity(left.len());
    while let Some((first, rest)) = left.split_first() {
        let escaped = digit(rest.first())
            .zip(digit(rest.get(1)))
            .and_then(|(high, low)| u8::try_from(high * 16 + low).ok())
            .filter(|_| *first == b'%');
        decoded.push(escaped.unwrap_or(*first));
        left = if escaped.is_some() {
            rest.get(2..).unwrap_or_default()
        } else {
            rest
        };
    }
    decoded
}
