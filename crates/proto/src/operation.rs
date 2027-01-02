//! A commitment to one transparent proxy operation. This is not a grant.
//!
//! The trusted broker constructs the scope and the forwarded request before
//! approval, then reconstructs both before dispatch. Only the commitment goes
//! into the approval record. The broker must separately authenticate the
//! caller, bind the owner's decision to the full digest, check revocation and
//! consume the operation once. See `docs/proxy-operation.md`.

use std::{fmt, str::FromStr};

use http::{HeaderName, HeaderValue, Method, uri::PathAndQuery};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};

use crate::{
    AgentName, DelegateName, Id, ParseError, TargetName,
    aws::RoleArn,
    is_lower_hex,
    release::RepoName,
    signing::{Audience, MAX_TARGET_LEN},
};

/// A full SHA-256 digest. The short human-readable fingerprint is insufficient.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct Digest(String);

impl TryFrom<String> for Digest {
    type Error = ParseError;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        if is_lower_hex(&value, 64) {
            Ok(Self(value))
        } else {
            Err(invalid("expected 64 lowercase hex digits"))
        }
    }
}
string_newtype!(Digest);

impl Digest {
    /// That of `bytes` alone.
    #[must_use]
    pub fn of(bytes: &[u8]) -> Self {
        Self(hex::encode(Sha256::digest(bytes)))
    }
}

const fn invalid(reason: &'static str) -> ParseError {
    ParseError::new("proxy operation", reason)
}

/// Identity observed by the broker. A delegate does not inherit agent grants.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Principal {
    Agent(AgentName),
    Delegate(DelegateName),
    /// A trusted app with the role `launcher`, by the ID that the broker gave it: its name can
    /// become that of another app.
    Launcher(Id),
}

/// Effective provider routing, including defaults resolved by the broker.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum Provider {
    /// The account and the name of the role that a call is made with, and the region it is signed
    /// for. Each is only ever left out, and then empty, by an agent that
    /// [asks ahead](crate::permissions::OperationPermission): the broker has them from the target.
    Aws {
        #[serde(default, skip_serializing_if = "String::is_empty")]
        account: String,
        #[serde(default, skip_serializing_if = "String::is_empty")]
        role: String,
        #[serde(default, skip_serializing_if = "String::is_empty")]
        region: String,
    },
    Cloudflare {
        account: String,
    },
    Nomad {
        namespace: String,
        region: String,
    },
    Tailscale {
        tailnet: String,
    },
}

impl Provider {
    /// Its JSON.
    ///
    /// # Errors
    /// Refuse an unencodable provider.
    pub fn to_json(&self) -> serde_json::Result<String> {
        serde_json::to_string(self)
    }

    /// The name that people know it by.
    #[must_use]
    pub const fn name(&self) -> &'static str {
        match self {
            Self::Aws { .. } => "AWS",
            Self::Nomad { .. } => "Nomad",
            Self::Cloudflare { .. } => "Cloudflare",
            Self::Tailscale { .. } => "Tailscale",
        }
    }

    /// [`Self::check`] for what an agent asks for ahead, which can leave out the region at AWS, and
    /// the account together with the role.
    pub(crate) fn check_ahead(&self) -> Result<(), ParseError> {
        let Self::Aws {
            account,
            role,
            region,
        } = self
        else {
            return self.check();
        };
        if !(account.is_empty() && role.is_empty()) {
            check_role(account, role)?;
        }
        if region.is_empty() {
            return Ok(());
        }
        check_region(region)
    }

    /// Checks that each part is a name that the provider could have.
    pub(crate) fn check(&self) -> Result<(), ParseError> {
        let (namespace, region) = match self {
            Self::Nomad { namespace, region } => (namespace, region),
            Self::Tailscale { tailnet } => return check_tailnet(tailnet),
            Self::Aws {
                account,
                role,
                region,
            } => {
                check_role(account, role)?;
                return check_region(region);
            }
            Self::Cloudflare { account } => {
                return is_lower_hex(account, 32)
                    .then_some(())
                    .ok_or_else(|| invalid("invalid Cloudflare account ID"));
            }
        };
        let name = |s: &str| {
            (1..=128).contains(&s.len())
                && s.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
        };
        if !(namespace == "*" || name(namespace)) {
            return Err(invalid(
                "the namespace must be * or 1 to 128 letters, digits, dots, dashes or underscores",
            ));
        }
        if !name(region) {
            return Err(invalid(
                "the region must be 1 to 128 letters, digits, dots, dashes or underscores",
            ));
        }
        Ok(())
    }
}

/// Checks that `role` is a name, without a path, that a role of the AWS account `account` could
/// have.
fn check_role(account: &str, role: &str) -> Result<(), ParseError> {
    format!("arn:aws:iam::{account}:role/{role}").parse::<RoleArn>()?;
    if role.contains('/') {
        return Err(invalid("the role must be a name without a path"));
    }
    Ok(())
}

/// Checks that `region` could be a region of AWS.
fn check_region(region: &str) -> Result<(), ParseError> {
    if (1..=32).contains(&region.len())
        && region
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    {
        Ok(())
    } else {
        Err(invalid(
            "the region must be 1 to 32 lower-case letters, digits or dashes",
        ))
    }
}

/// Checks that `tailnet` is a name or an ID that a tailnet could have, which is one part of a path.
fn check_tailnet(tailnet: &str) -> Result<(), ParseError> {
    if (1..=253).contains(&tailnet.len())
        && tailnet
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.'))
    {
        Ok(())
    } else {
        Err(invalid(
            "the tailnet must be 1 to 253 letters, digits, dots or dashes",
        ))
    }
}

/// Inputs from authenticated launch state, the broker clock and policy.
/// No part of this structure is a caller's claim to authority.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Scope {
    pub audience: Audience,
    pub principal: Principal,
    pub session: Id,
    pub generation: Id,
    pub project: Id,
    pub repository: RepoName,
    /// What an agent or a delegate calls, with [`Self::provider`]. Read both with
    /// [`Self::on_target`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target: Option<TargetName>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provider: Option<Provider>,
    /// [`CallAccess::commitment`](crate::launch::call::CallAccess::commitment) of a launcher's
    /// call, whose principal is a [`Principal::Launcher`] and which has no [`Self::deployment`].
    /// A scope has either this or a target and its provider. [`Operation`] checks all of this
    /// whenever one is made or read.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub call: Option<Digest>,
    /// Origin, transport trust, provider identity and configuration.
    pub destination: Digest,
    /// Effective permissions, workflow constraints and operation effects.
    pub authority: Digest,
    /// Root descriptor digest on a plan, root operation digest on each child.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub deployment: Option<Digest>,
    /// Permitted disclosures, including headers, errors and stream frames.
    pub output: Digest,
    pub operation: Id,
    pub nonce: Id,
    /// Inclusive start in Unix seconds.
    pub issued: i64,
    /// Exclusive last instant for sending the request.
    pub dispatch_before: i64,
    /// Exclusive deadline for an active response or interactive stream.
    pub end_before: i64,
}

impl Scope {
    /// The target and its provider, or `None` for the call of a launcher and for a scope that is
    /// not clearly of a target.
    #[must_use]
    pub const fn on_target(&self) -> Option<(&TargetName, &Provider)> {
        match (&self.target, &self.provider, &self.call) {
            (Some(target), Some(provider), None) => Some((target, provider)),
            _ => None,
        }
    }

    /// Whether it is of a launcher's call, and of nothing else.
    const fn is_of_call(&self) -> bool {
        matches!(
            (&self.target, &self.provider, &self.call),
            (None, None, Some(_))
        )
    }

    fn check(&self, now: i64) -> Result<(), ParseError> {
        self.check_form()?;
        if now < self.issued || now >= self.dispatch_before {
            return Err(invalid("outside dispatch window"));
        }
        Ok(())
    }

    /// What holds for a scope at any time.
    fn check_form(&self) -> Result<(), ParseError> {
        let ids = [
            &self.session,
            &self.generation,
            &self.project,
            &self.operation,
            &self.nonce,
        ];
        if ids
            .iter()
            .enumerate()
            .any(|(i, id)| ids.iter().take(i).any(|other| other == id))
        {
            return Err(invalid("identifiers must be distinct"));
        }
        if self.issued <= 0
            || self.issued >= self.dispatch_before
            || self.dispatch_before > self.end_before
        {
            return Err(invalid("outside dispatch window"));
        }
        if self
            .repository
            .as_str()
            .bytes()
            .any(|b| b.is_ascii_uppercase())
        {
            return Err(invalid("expected lowercase repository"));
        }
        match self.on_target() {
            Some((_, provider)) => provider.check(),
            None if self.is_of_call() => self.check_call(),
            None => Err(invalid(
                "a scope is of a target or a call, and never of both",
            )),
        }
    }

    /// What else holds for the scope of a call.
    const fn check_call(&self) -> Result<(), ParseError> {
        if !matches!(self.principal, Principal::Launcher(_)) {
            return Err(invalid("a call is of a launcher"));
        }
        if self.deployment.is_some() {
            return Err(invalid("a call has no deployment"));
        }
        Ok(())
    }
}

/// One call an agent asks to make through `warden launch`, as its request stores it. It
/// holds nothing of the query except the provider's scope, nothing of the headers, and nothing
/// of the body except [`Self::job`]: those can hold secrets.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OperationAccess {
    pub provider: Provider,
    pub target: TargetName,
    pub repository: RepoName,
    pub project: Id,
    pub transport: Transport,
    pub method: String,
    /// Without the query.
    pub path: String,
    /// What the call does, by the broker's name for it. The broker tells it from the query and
    /// the body too, and this holds no value of them. Without one, or with one that a broker
    /// does not know, the call is unknown to that broker.
    #[serde(default)]
    pub action: serde_json::Value,
    /// The ID of the job that the call registers or plans, as the broker read it in the body and
    /// checked it. The path of a registration does not name the job.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub job: Option<String>,
    /// Commits to every byte of the call and to its launch.
    pub digest: Digest,
    /// The launch it belongs to.
    pub generation: Id,
    /// Whether it is the plan of a deployment, whose approval covers the steps after it.
    pub deployment: bool,
    /// Whether the deployment also returns the log of a task.
    pub logs: bool,
}

/// Longest path that is shown whole in one line or in a list, in bytes. It is ASCII.
const SHOWN_PATH: usize = 120;

/// The start of `path`, if it is too long to be shown whole in one line or in a list. Whoever
/// shows it says that it is shortened.
#[must_use]
pub fn shortened_path(path: &str) -> Option<&str> {
    path.get(..SHOWN_PATH)
        .filter(|start| start.len() < path.len())
}

/// `method` and `path`, or the start of a long path.
#[must_use]
pub fn method_line(method: &str, path: &str) -> String {
    let (path, more) = shortened_path(path).map_or((path, ""), |start| (start, "... (shortened)"));
    format!("{method} {path}{more}")
}

impl OperationAccess {
    /// The start of the path, if [`shortened_path`] shortens it.
    #[must_use]
    pub fn shortened_path(&self) -> Option<&str> {
        shortened_path(&self.path)
    }

    /// The kind of call and its target, such as `Nomad call on cluster`.
    #[must_use]
    pub fn kind(&self) -> String {
        let what = if self.deployment {
            "deployment"
        } else {
            "call"
        };
        format!("{} {what} on {}", self.provider.name(), self.target)
    }

    /// The method and the path, or the start of a long path.
    #[must_use]
    pub fn line(&self) -> String {
        method_line(&self.method, &self.path)
    }

    /// The call in one line.
    #[must_use]
    pub fn summary(&self) -> String {
        let job = self.job.as_ref();
        let job = job.map_or_else(String::new, |job| format!(" for job {job}"));
        format!("{}{job}: {}", self.kind(), self.line())
    }
}

/// The broker recreates the WebSocket handshake instead of forwarding
/// connection-specific header fields.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Transport {
    Http,
    WebSocket,
}

/// The exact application request before adding broker-owned credentials.
/// Borrow payloads so that hashing neither copies them nor formats them in
/// diagnostics. The adapter must bound the request before buffering it.
#[derive(Clone, Copy)]
pub struct Request<'a> {
    pub transport: Transport,
    pub method: &'a Method,
    /// The host that the tool called, if its launch goes to more than one. See [`is_host`].
    pub host: Option<&'a str>,
    pub path_and_query: &'a PathAndQuery,
    pub headers: &'a [(&'a HeaderName, &'a HeaderValue)],
    pub body: &'a [u8],
}

/// Whether `host` has the one form in which a [`Request`] names a host: at most 253 bytes of
/// labels between dots, each of 1 to 63 lower-case ASCII letters, digits and inner hyphens. So it
/// has no port, and no dot at its end.
#[must_use]
pub fn is_host(host: &str) -> bool {
    host.len() <= 253
        && host.split('.').all(|label| {
            (1..=63).contains(&label.len())
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'-'))
        })
}

/// Adds `bytes` with their length before them, so that no two lists of fields hash the same.
pub(crate) fn frame(hash: &mut Sha256, bytes: &[u8]) -> Result<(), ParseError> {
    let len = u64::try_from(bytes.len()).map_err(|_| invalid("oversized field"))?;
    hash.update(len.to_be_bytes());
    hash.update(bytes);
    Ok(())
}

impl Request<'_> {
    /// Check the same request constraints used when binding an operation.
    ///
    /// # Errors
    /// Rejects reserved headers, unsupported request targets or methods.
    pub fn validate(self) -> Result<(), ParseError> {
        let target = self.path_and_query.as_str();
        if self.method == Method::CONNECT
            || !target.starts_with('/')
            || target.starts_with("//")
            || target.contains('\\')
            || target.len() > MAX_TARGET_LEN
        {
            return Err(invalid("invalid request target or method"));
        }
        if !self.host.is_none_or(is_host) {
            return Err(invalid("invalid host"));
        }
        if self.transport == Transport::WebSocket
            && (self.method != Method::GET || !self.body.is_empty())
        {
            return Err(invalid("invalid WebSocket handshake"));
        }
        let is_reserved = |name: &HeaderName| {
            matches!(
                name.as_str(),
                "authorization"
                    | "connection"
                    | "content-length"
                    | "cookie"
                    | "host"
                    | "keep-alive"
                    | "proxy-authorization"
                    | "proxy-connection"
                    | "te"
                    | "trailer"
                    | "transfer-encoding"
                    | "upgrade"
                    | "x-nomad-token"
                    | "sec-websocket-key"
                    | "sec-websocket-version"
            )
        };
        if self.headers.iter().any(|(name, _)| is_reserved(name)) {
            return Err(invalid("reserved header"));
        }
        Ok(())
    }

    /// Compute the canonical request fingerprint used by deployment steps.
    ///
    /// # Errors
    /// Rejects invalid requests using the same checks as operation binding.
    pub fn digest(self) -> Result<Digest, ParseError> {
        self.validate()?;
        let mut hash = Sha256::new();
        // Its own tag, so that no request with a host hashes as one without.
        hash.update(match self.host {
            None => b"warden-proxy-request-v1\0",
            Some(_) => b"warden-proxy-request-v2\0",
        });
        hash.update(match self.transport {
            Transport::Http => [0],
            Transport::WebSocket => [1],
        });
        frame(&mut hash, self.method.as_str().as_bytes())?;
        frame(&mut hash, self.path_and_query.as_str().as_bytes())?;
        if let Some(host) = self.host {
            frame(&mut hash, host.as_bytes())?;
        }
        for (name, value) in self.headers {
            frame(&mut hash, name.as_str().as_bytes())?;
            frame(&mut hash, value.as_bytes())?;
        }
        // An empty name cannot occur in HTTP. It terminates the header list.
        frame(&mut hash, b"")?;
        frame(&mut hash, self.body)?;
        Ok(Digest(hex::encode(hash.finalize())))
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Wire {
    version: u8,
    scope: Scope,
    request: Digest,
}

/// Immutable commitment. Never accept a caller-supplied operation as proof
/// that an owner has approved it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Operation(Wire);

impl Operation {
    /// Build from the broker's effective scope and request.
    ///
    /// # Errors
    /// Rejects inconsistent scopes, that of a launcher's call, expired dispatches and invalid
    /// requests.
    pub fn bind(scope: &Scope, request: Request<'_>, now: i64) -> Result<Self, ParseError> {
        if scope.on_target().is_none() {
            return Err(invalid("a request needs the scope of a target"));
        }
        Self::commit(scope, request.digest()?, now)
    }

    /// Build from the broker's effective scope of a launcher's call and the SHA-256 of the exact
    /// bytes that make it, which are not known yet when the owner is asked.
    ///
    /// The launcher chooses those bytes, so they could spell what [`Request::digest`] hashes.
    /// That is why neither this nor [`Self::bind`] takes the scope of the other.
    ///
    /// # Errors
    /// Rejects inconsistent scopes, that of a target and expired dispatches.
    pub fn bind_bytes(scope: &Scope, bytes: &Digest, now: i64) -> Result<Self, ParseError> {
        if !scope.is_of_call() {
            return Err(invalid("a call needs the scope of a call"));
        }
        Self::commit(scope, bytes.clone(), now)
    }

    fn commit(scope: &Scope, request: Digest, now: i64) -> Result<Self, ParseError> {
        scope.check(now)?;
        Ok(Self(Wire {
            version: 1,
            scope: scope.clone(),
            request,
        }))
    }

    /// Read a live, canonical operation. This checks structure, not approval.
    ///
    /// # Errors
    /// Rejects malformed, noncanonical, unknown or expired envelopes.
    pub fn parse(bytes: &[u8], now: i64) -> Result<Self, ParseError> {
        let value = Self::decode(bytes)?;
        value.scope().check(now)?;
        Ok(value)
    }

    /// Read a canonical operation whatever the time, to look up what became of it.
    ///
    /// # Errors
    /// Rejects malformed, noncanonical or unknown envelopes.
    pub fn decode(bytes: &[u8]) -> Result<Self, ParseError> {
        if bytes.len() > 4096 {
            return Err(invalid("oversized envelope"));
        }
        let wire: Wire =
            serde_json::from_slice(bytes).map_err(|_| invalid("malformed envelope"))?;
        if wire.version != 1 {
            return Err(invalid("unsupported version"));
        }
        wire.scope.check_form()?;
        let value = Self(wire);
        if value.encode() != bytes {
            return Err(invalid("noncanonical envelope"));
        }
        Ok(value)
    }

    /// Canonical bytes used for storage and hashing.
    ///
    /// # Panics
    /// Only if a future wire type introduces a fallible JSON serializer.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        #[expect(
            clippy::expect_used,
            reason = "wire fields contain only named structs, enums, strings and integers"
        )]
        serde_json::to_vec(&self.0).expect("plain wire types always serialize")
    }

    /// The complete commitment to bind to the owner's decision.
    #[must_use]
    pub fn digest(&self) -> Digest {
        let mut hash = Sha256::new();
        hash.update(b"warden-proxy-operation-v1\0");
        hash.update(self.encode());
        Digest(hex::encode(hash.finalize()))
    }

    /// The digest of what it sends: that of the [`Request`], or for a launcher's call that of the
    /// exact bytes that make it, which its request stores too.
    #[must_use]
    pub const fn request(&self) -> &Digest {
        &self.0.request
    }

    /// Scope recorded at approval, for comparison with trusted live state.
    #[must_use]
    pub fn scope(&self) -> &Scope {
        &self.0.scope
    }

    /// Compare the approved commitment with a reconstruction from trusted
    /// live state and the exact request about to be sent.
    ///
    /// # Errors
    /// Refuses changes to any field or an operation outside its dispatch window.
    pub fn verify(&self, live: &Scope, actual: Request<'_>, now: i64) -> Result<(), ParseError> {
        if *self != Self::bind(live, actual, now)? {
            return Err(invalid("operation changed"));
        }
        Ok(())
    }

    /// As [`Self::verify`], of a launcher's call: compare the approved commitment with a
    /// reconstruction from trusted live state and the exact bytes about to be sent.
    ///
    /// `live` is made again from those bytes. Its [`Scope::call`] comes from
    /// [`CallAccess::live_commitment`] and from nowhere else. Never pass [`Self::scope`]: that
    /// verifies any bytes whose digest the launcher gave, also when it described a harmless call
    /// to the owner and these bytes make another.
    ///
    /// [`CallAccess::live_commitment`]: crate::launch::call::CallAccess::live_commitment
    ///
    /// # Errors
    /// Refuses another scope, a change to any byte or an operation outside its dispatch window.
    pub fn verify_bytes(&self, live: &Scope, bytes: &[u8], now: i64) -> Result<(), ParseError> {
        if *self != Self::bind_bytes(live, &Digest::of(bytes), now)? {
            return Err(invalid("operation changed"));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests;
