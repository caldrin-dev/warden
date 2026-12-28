//! What a call to Tailscale's API is, as the owner decides on it: what it does, what its token
//! needs and what the session gets back. [`execute`] sends an approved one.

use http::Method;
use warden_broker_proto::operation::{Digest, Provider, Request, Transport};

use super::digest;
use super::permission::{self, Permission};
use crate::policy::TailscaleTarget;

mod actions;
mod send;
#[cfg(test)]
pub(crate) use actions::tests::{KNOWN, TAILNET, call};
pub use actions::{Action, Needs, Tags};
pub use send::execute;

/// Where every path of the API starts.
const ROOT: &str = "/api/v2/";

/// Whether `request` can only be one to Tailscale: no path of Nomad's starts like this.
pub(crate) fn is_call(request: Request<'_>) -> bool {
    request.path_and_query.path().starts_with(ROOT)
}

/// Longest body that a call can have, in bytes.
const MAX_BODY: usize = 1024 * 1024;

/// Why a call is refused before the owner is asked. It never includes bytes of the call.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum Refusal {
    #[error("warden does not send this call to Tailscale")]
    Call,
    #[error("{UNTAGGED}")]
    Untagged,
    #[error("{REWRITTEN}")]
    Rewritten,
}

const REWRITTEN: &str = "warden cannot send this URL exactly as it is written: percent-encode \
     characters such as ' (%27), and leave out the path segments . and ..";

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
    /// What the session gets back, and whether that can carry a new secret.
    pub disclosure: &'static str,
}

/// [`classify`] for a call to `target`, whose parent identity is warden's own login: a change of
/// that is an action of its own.
///
/// # Errors
/// As for [`classify`], and a URL that could not be sent exactly as the owner would approve it.
pub fn classify_for(
    request: Request<'_>,
    target: &TailscaleTarget,
) -> Result<Classification, Refusal> {
    let found = classify(request, &target.tailnet)?;
    address(request, target)?;
    with_own_login(found, &target.parent)
}

/// Where `request` goes at `target`.
///
/// # Errors
/// [`Refusal::Rewritten`] if the URL would not be exactly the one of the request: the HTTP client
/// takes only URLs in their normal form, in which some characters are escaped.
fn address(request: Request<'_>, target: &TailscaleTarget) -> Result<url::Url, Refusal> {
    let origin = target.origin.origin();
    let address = format!("{}{}", origin.ascii_serialization(), request.path_and_query);
    url::Url::parse(&address)
        .ok()
        .filter(|url| url.as_str() == address && url.origin() == origin && url.fragment().is_none())
        .ok_or(Refusal::Rewritten)
}

/// `found`, with an action of its own if it is on the identity `parent`. The end of a client ID
/// is taken for the whole, in any case: Tailscale does not say that it knows no key by that.
fn with_own_login(mut found: Classification, parent: &str) -> Result<Classification, Refusal> {
    let end = parent.rsplit_once('-').map_or(parent, |(_, end)| end);
    let is_parent = |key: &str| key.eq_ignore_ascii_case(parent) || key.eq_ignore_ascii_case(end);
    if let permission::Action::Tailscale(action) = &found.permission.action
        && found.permission.resource.as_deref().is_some_and(is_parent)
        && let Some(own) = action.on_own_login()
    {
        found.permission.action = permission::Action::Tailscale(own);
        found.authority = authority(&found.permission, &found.needs, &found.effects)?;
    }
    Ok(found)
}

/// What the owner's decision commits to of a call, besides its bytes.
fn authority(permission: &Permission, needs: &Needs, effects: &str) -> Result<Digest, Refusal> {
    let does = serde_json::to_string(&(permission, needs, effects)).map_err(|_| Refusal::Call)?;
    digest(&format!("tailscale-federation-v1/{does}")).map_err(|_| Refusal::Call)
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
    Ok(Classification {
        provider: Provider::Tailscale {
            tailnet: tailnet.to_owned(),
        },
        authority: authority(&found.permission, &found.needs, &found.effects)?,
        output: digest(&format!("tailscale-response-v1/{}", found.disclosure))
            .map_err(|_| Refusal::Call)?,
        effects: found.effects,
        permission: found.permission,
        needs: found.needs,
        disclosure: found.disclosure,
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
