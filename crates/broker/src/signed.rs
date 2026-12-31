//! Signed agent requests, protocol `warden-request-v1`
//! (`docs/agent-protocol.md`, section 3).
//!
//! [`verify`] is a middleware on every agent route. A request without any
//! `Warden-*` header passes through untouched, to the bearer-key check of
//! [`crate::identity::AuthedAgent`]. A request with one is checked here, in
//! the documented order, stopping at the first failure:
//!
//! 1. the four `Warden-*` headers are present, each once, and well formed,
//!    the signature at most [`MAX_SIGNATURE_LEN`] characters, no other
//!    (reserved) `Warden-*` header and no `Authorization` header is present;
//! 2. the public key the signature carries is registered to an agent that is
//!    not revoked, or to a trusted app that is not removed: the
//!    key's agent, which below also means such an app;
//! 3. the timestamp is within [`MAX_CLOCK_SKEW_SECS`] of the broker's clock;
//! 4. the body fits what is left of the [`BodyBudget`] for bodies read before
//!    their signature is verified and of the key's agent's [`BodyShares`]
//!    share of it, and the agent does not have as many bodies being read as it
//!    may (503 if not); the body is then read within the
//!    route's body limit (413 beyond it) and within the time
//!    [`BodyReadTimeout`] allows for that limit (408 beyond it);
//! 5. the SSHSIG verifies: namespace [`NAMESPACE`], hash `sha512` or
//!    `sha256`, made by exactly the registered key, over the canonical
//!    message rebuilt from the request as received; and `Warden-Agent` names
//!    the key's agent;
//! 6. the nonce is recorded as new for the agent; only now, so callers that
//!    cannot sign cannot fill the nonce table.
//!
//! Until step 5, nothing looks at whether the agent named in `Warden-Agent`
//! exists. What a caller is told, how long it takes and whose share its body
//! counts in depend only on the key its signature carries, so a caller that
//! has no enrolled public key learns nothing about a name and makes the broker
//! read no body.
//!
//! Every failure except the budget and the body's size and time limits is a 401 with the fixed body
//! `{"error":"unauthorized"}`; the reason is logged with the key's
//! fingerprint, never private key material or signature bytes. A request that
//! passes carries its body, already read, for the handler, and one extension:
//! a [`SignedAgent`], or a `SignedApp` if a trusted app signed it.

#![deny(clippy::indexing_slicing, clippy::string_slice)]

use std::num::NonZeroU64;
use std::time::Duration;

use axum::body::{Body, Bytes, HttpBody as _};
use axum::extract::{FromRequest as _, OriginalUri, Request, State};
use axum::http::{Extensions, HeaderMap, StatusCode, header};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use p256::ecdsa::signature::Verifier as _;
use sha2::{Digest as _, Sha256};
use sqlx::PgPool;
use ssh_encoding::{Decode as _, Decoder, Encode as _};
use ssh_key::public::{EcdsaPublicKey, KeyData};
use ssh_key::{HashAlg, Mpint, PublicKey, SshSig};
use warden_broker_proto::signing::{
    AGENT_HEADER, MAX_CLOCK_SKEW_SECS, NAMESPACE, NONCE_HEADER, Nonce, SIGNATURE_HEADER,
    SignedRequestParts, TIMESTAMP_HEADER, canonical_message, parse_timestamp,
};
use warden_broker_proto::{AgentName, ApiError, AppName, Id};

use crate::AppState;
use crate::agents::AgentError;
use crate::apps::{self, Signer};
use crate::identity::{AuthRejection, clock_wrong};
use crate::load::{BodyBudget, BodyShares};

/// Longest accepted `Warden-Signature`, in characters; longer values are
/// refused before they are decoded. Real signatures are under 400.
pub const MAX_SIGNATURE_LEN: usize = 4096;

/// How long a used nonce is remembered, in seconds: longer than the whole
/// window in which its signature could be accepted (the clock skew allowed
/// on either side).
pub const NONCE_RETENTION_SECS: i64 = 600;

/// How long reading the body of a signed request may take before it is
/// verified: the larger of [`BodyReadTimeout::floor`] and the route's body
/// limit at [`BodyReadTimeout::bytes_per_sec`]. A caller that has an agent's
/// public key but cannot sign cannot hold a connection open with a trickled
/// body longer than this; it gets a 408.
///
/// The broker always uses [`BodyReadTimeout::default`] (at least 10 s, at
/// 128 KiB/s: 10 s for 16 KiB, 16 s for 2 MiB); tests shorten it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BodyReadTimeout {
    /// The shortest time allowed, whatever the limit.
    pub floor: Duration,
    /// The slowest rate a full-size body must arrive at.
    pub bytes_per_sec: NonZeroU64,
}

impl Default for BodyReadTimeout {
    fn default() -> Self {
        Self {
            floor: Duration::from_secs(10),
            // 128 KiB/s; checked non-zero at compile time.
            bytes_per_sec: const { NonZeroU64::new(128 * 1024).unwrap() },
        }
    }
}

impl BodyReadTimeout {
    /// The time allowed for a body of at most `limit` bytes, to the
    /// millisecond (rounded up).
    #[must_use]
    pub fn for_limit(self, limit: usize) -> Duration {
        let millis = u64::try_from(limit)
            .unwrap_or(u64::MAX)
            .saturating_mul(1000)
            .div_ceil(self.bytes_per_sec.get());
        Duration::from_millis(millis).max(self.floor)
    }
}

/// The state of [`verify`] on one route: the broker's, and the route's body
/// limit, which [`verify`] needs to time the body.
#[derive(Clone)]
pub struct SignedRoute {
    state: AppState,
    body_limit: usize,
    budget: BodyBudget,
    shares: BodyShares,
}

impl SignedRoute {
    /// [`verify`] for a route whose bodies are at most `body_limit` bytes
    /// (the limit of its [`axum::extract::DefaultBodyLimit`]), read within
    /// `budget` overall and `shares` per agent until their signature is
    /// verified.
    #[must_use]
    pub const fn new(
        state: AppState,
        body_limit: usize,
        budget: BodyBudget,
        shares: BodyShares,
    ) -> Self {
        Self {
            state,
            body_limit,
            budget,
            shares,
        }
    }
}

/// The protocol's headers; any other `Warden-*` name is reserved and refused.
const SIGNING_HEADERS: [&str; 4] = [
    AGENT_HEADER,
    TIMESTAMP_HEADER,
    NONCE_HEADER,
    SIGNATURE_HEADER,
];

/// The only SSHSIG version there is.
const SSHSIG_VERSION: u32 = 1;

/// Prefix of the protocol's header names, lowercase as `http` stores them.
const HEADER_PREFIX: &str = "warden-";

/// Request extension: the agent whose signature [`verify`] checked. Only
/// this module can make one, so its presence proves the check passed.
#[derive(Debug, Clone)]
pub struct SignedAgent(AgentName, String);

impl SignedAgent {
    /// The agent that signed the request.
    #[must_use]
    pub const fn agent(&self) -> &AgentName {
        &self.0
    }

    /// The enrolled key that authenticated this particular request.
    pub(crate) fn key_fingerprint(&self) -> &str {
        &self.1
    }
}

/// Request extension: the trusted app whose signature [`verify`] checked, in
/// place of a [`SignedAgent`], never with one. Only this module can make one.
#[derive(Debug, Clone)]
pub(crate) struct SignedApp {
    id: Id,
    name: AppName,
}

impl SignedApp {
    /// The ID of the app.
    pub(crate) const fn id(&self) -> &Id {
        &self.id
    }

    /// The name of the app.
    pub(crate) const fn name(&self) -> &AppName {
        &self.name
    }
}

/// Whether `headers` carry any `Warden-*` header, which makes the request a
/// signed one: it is then authenticated by its signature or not at all.
#[must_use]
pub fn has_signing_headers(headers: &HeaderMap) -> bool {
    headers
        .keys()
        .any(|name| name.as_str().starts_with(HEADER_PREFIX))
}

/// Why a signed request was refused.
#[derive(Debug)]
enum Refusal {
    /// An authentication failure; the reason is only logged.
    Unauthorized(&'static str),
    /// The body could not be read within the route's limit (or at all).
    Body(StatusCode),
    /// The body did not arrive within the route's [`BodyReadTimeout`].
    BodyTimeout,
    /// The [`BodyBudget`], the agent's [`BodyShares`] share or its number of
    /// bodies being read has no room for the body now; which one is only
    /// logged.
    Busy(&'static str),
    /// The broker's clock is unusable: no timestamp can be judged, and a nonce
    /// dated by it would be kept for good.
    ClockWrong,
    /// The database failed.
    Internal,
}

impl Refusal {
    /// The answer, logged with who asked: `caller` is the agent named in
    /// `Warden-Agent`, which the caller only claims, and the fingerprint of the
    /// key its signature carries; `None` if the headers did not parse.
    fn into_response(self, caller: Option<(&AgentName, &str)>) -> Response {
        let agent = caller.map(|(agent, _)| agent);
        let key = caller.map(|(_, key)| key);
        match self {
            Self::Unauthorized(reason) => {
                tracing::warn!(
                    agent = agent.map(tracing::field::display),
                    key,
                    reason,
                    "signed request refused"
                );
                AuthRejection::Unauthorized.into_response()
            }
            Self::Body(status) => (
                status,
                axum::Json(ApiError {
                    error: "request body rejected".to_owned(),
                }),
            )
                .into_response(),
            Self::BodyTimeout => {
                tracing::warn!(
                    agent = agent.map(tracing::field::display),
                    key,
                    "signed request body too slow"
                );
                (
                    StatusCode::REQUEST_TIMEOUT,
                    axum::Json(ApiError {
                        error: "request body timed out".to_owned(),
                    }),
                )
                    .into_response()
            }
            Self::Busy(reason) => {
                tracing::warn!(
                    agent = agent.map(tracing::field::display),
                    key,
                    reason,
                    "signed request refused: no room for its body"
                );
                (
                    StatusCode::SERVICE_UNAVAILABLE,
                    axum::Json(ApiError {
                        error: "broker busy; try again".to_owned(),
                    }),
                )
                    .into_response()
            }
            Self::ClockWrong => clock_wrong(),
            Self::Internal => AuthRejection::Internal.into_response(),
        }
    }
}

/// The `Warden-*` headers of a request, parsed.
struct SignatureHeaders {
    agent: AgentName,
    timestamp: i64,
    nonce: Nonce,
    signature: SshSig,
}

/// The single value of header `name` as text.
fn single<'a>(headers: &'a HeaderMap, name: &str) -> Result<&'a str, Refusal> {
    let mut values = headers.get_all(name).iter();
    let (Some(value), None) = (values.next(), values.next()) else {
        return Err(Refusal::Unauthorized("Warden-* header missing or repeated"));
    };
    value
        .to_str()
        .map_err(|_| Refusal::Unauthorized("Warden-* header is not visible ASCII"))
}

/// Decode a `Warden-Signature` value: canonical standard base64 of exactly
/// one SSHSIG blob, itself in its only valid encoding.
fn decode_signature(value: &str) -> Result<SshSig, Refusal> {
    if value.len() > MAX_SIGNATURE_LEN {
        return Err(Refusal::Unauthorized("Warden-Signature too long"));
    }
    let blob = STANDARD
        .decode(value)
        .map_err(|_| Refusal::Unauthorized("Warden-Signature is not base64"))?;
    let mut reader = Decoder::from_bytes(&blob)
        .map_err(|_| Refusal::Unauthorized("Warden-Signature too long"))?;
    let signature = SshSig::decode(&mut reader)
        .map_err(|_| Refusal::Unauthorized("Warden-Signature is not an SSHSIG"))?;
    if !reader.is_finished() {
        return Err(Refusal::Unauthorized("Warden-Signature has trailing bytes"));
    }
    // One signature, one encoding: the blob is what the parsed value encodes to.
    let mut canonical = Vec::with_capacity(blob.len());
    signature
        .encode(&mut canonical)
        .map_err(|_| Refusal::Unauthorized("Warden-Signature cannot be re-encoded"))?;
    if canonical != blob {
        return Err(Refusal::Unauthorized("Warden-Signature is not canonical"));
    }
    Ok(signature)
}

impl SignatureHeaders {
    /// Step 1: the headers are present, each once, and well formed, and no
    /// `Authorization` header comes with them.
    fn parse(headers: &HeaderMap) -> Result<Self, Refusal> {
        if headers.contains_key(header::AUTHORIZATION) {
            return Err(Refusal::Unauthorized(
                "Authorization and Warden-* headers together",
            ));
        }
        if headers.keys().any(|name| {
            name.as_str().starts_with(HEADER_PREFIX)
                && !SIGNING_HEADERS
                    .iter()
                    .any(|known| name.as_str().eq_ignore_ascii_case(known))
        }) {
            return Err(Refusal::Unauthorized("reserved Warden-* header"));
        }
        let agent = AgentName::try_from(single(headers, AGENT_HEADER)?.to_owned())
            .map_err(|_| Refusal::Unauthorized("Warden-Agent is not an agent name"))?;
        let timestamp = parse_timestamp(single(headers, TIMESTAMP_HEADER)?)
            .map_err(|_| Refusal::Unauthorized("Warden-Timestamp is malformed"))?;
        let nonce = Nonce::try_from(single(headers, NONCE_HEADER)?.to_owned())
            .map_err(|_| Refusal::Unauthorized("Warden-Nonce is malformed"))?;
        let signature = decode_signature(single(headers, SIGNATURE_HEADER)?)?;
        Ok(Self {
            agent,
            timestamp,
            nonce,
            signature,
        })
    }
}

/// Whether `proof`, encoded as a `Warden-Signature` is, is an SSHSIG over `message` in
/// `namespace` by exactly `key`, an OpenSSH public key line, under the rules of step 5.
pub(crate) fn proves(key: &str, namespace: &str, message: &[u8], proof: &str) -> bool {
    let Ok(key) = PublicKey::from_openssh(key) else {
        return false;
    };
    decode_signature(proof)
        .and_then(|signature| check_signature(&key, &signature, namespace, message))
        .is_ok()
}

/// Step 5: `signature` is an SSHSIG over `message` in `namespace`, which is
/// [`NAMESPACE`] for a request, with an allowed hash, by exactly `key`.
fn check_signature(
    key: &PublicKey,
    signature: &SshSig,
    namespace: &str,
    message: &[u8],
) -> Result<(), Refusal> {
    if signature.version() != SSHSIG_VERSION {
        return Err(Refusal::Unauthorized("unsupported SSHSIG version"));
    }
    if signature.namespace() != namespace {
        return Err(Refusal::Unauthorized("signature for another namespace"));
    }
    if !signature.reserved().is_empty() {
        return Err(Refusal::Unauthorized("SSHSIG reserved field not empty"));
    }
    if !matches!(signature.hash_alg(), HashAlg::Sha512 | HashAlg::Sha256) {
        return Err(Refusal::Unauthorized("signature hash not allowed"));
    }
    if signature.public_key() != key.key_data() {
        return Err(Refusal::Unauthorized("signed by another key"));
    }
    if !sshsig_verifies(key, signature, message) {
        return Err(Refusal::Unauthorized("signature does not verify"));
    }
    Ok(())
}

/// Whether `signature` is by `key` over `message`, in `signature`'s own
/// namespace and with its own hash: the caller has checked those. False for
/// a key that is neither Ed25519 nor ECDSA P-256, the only types enrolment
/// accepts.
///
/// P-256 uses the protocol’s strict SSH signature decoding below.
#[must_use]
pub fn sshsig_verifies(key: &PublicKey, signature: &SshSig, message: &[u8]) -> bool {
    match key.key_data() {
        KeyData::Ed25519(_) => key
            .verify(signature.namespace(), message, signature)
            .is_ok(),
        KeyData::Ecdsa(EcdsaPublicKey::NistP256(point)) => {
            p256_sshsig_verifies(point.as_bytes(), key, signature, message).unwrap_or(false)
        }
        _ => false,
    }
}

/// `None` where a part cannot be parsed, which is a failure like `false`.
fn p256_sshsig_verifies(
    point: &[u8],
    key: &PublicKey,
    signature: &SshSig,
    message: &[u8],
) -> Option<bool> {
    let raw = signature.signature();
    if signature.public_key() != key.key_data() || raw.algorithm() != key.algorithm() {
        return Some(false);
    }
    let signed = SshSig::signed_data(signature.namespace(), signature.hash_alg(), message).ok()?;
    let parsed = p256_signature(raw.as_bytes())?;
    let verifying = p256::ecdsa::VerifyingKey::from_sec1_bytes(point).ok()?;
    Some(verifying.verify(&signed, &parsed).is_ok())
}

/// An SSH ECDSA signature blob (`mpint r`, `mpint s`) as a P-256 signature.
/// `from_scalars` refuses `r` or `s` of zero or not below the curve's order.
fn p256_signature(blob: &[u8]) -> Option<p256::ecdsa::Signature> {
    let mut reader = Decoder::from_bytes(blob).ok()?;
    let r = Mpint::decode(&mut reader).ok()?;
    let s = Mpint::decode(&mut reader).ok()?;
    // Decoding accepts redundant leading zeros, so a signature would have more
    // than one encoding: only the canonical one, with nothing after it, passes.
    let mut canonical = Vec::with_capacity(blob.len());
    r.encode(&mut canonical).ok()?;
    s.encode(&mut canonical).ok()?;
    if canonical != blob {
        return None;
    }
    p256::ecdsa::Signature::from_scalars(field_bytes(&r)?, field_bytes(&s)?).ok()
}

/// An `mpint` as big-endian P-256 field bytes, if it fits.
fn field_bytes(value: &Mpint) -> Option<p256::FieldBytes> {
    let bytes = value.as_bytes();
    let mut out = p256::FieldBytes::default();
    let start = out.len().checked_sub(bytes.len())?;
    out.get_mut(start..)?.copy_from_slice(bytes);
    Some(out)
}

/// Middleware: authenticate a signed request (see the module
/// documentation) or pass an unsigned one on unchanged.
///
/// Must sit inside the route's [`axum::extract::DefaultBodyLimit`], whose
/// limit it applies when it reads the body, and be given the same limit in
/// its [`SignedRoute`].
pub async fn verify(State(route): State<SignedRoute>, req: Request, next: Next) -> Response {
    if !has_signing_headers(req.headers()) {
        return next.run(req).await;
    }
    let headers = match SignatureHeaders::parse(req.headers()) {
        Ok(headers) => headers,
        Err(refusal) => return refusal.into_response(None),
    };
    let agent = headers.agent.clone();
    let key = headers
        .signature
        .public_key()
        .fingerprint(HashAlg::Sha256)
        .to_string();
    match authenticate(&route, headers, &key, req).await {
        Ok(req) => next.run(req).await,
        Err(refusal) => refusal.into_response(Some((&agent, &key))),
    }
}

/// Steps 2 to 6 for a request whose headers parsed and whose signature carries
/// the key of this `fingerprint`; the request to hand on, with its body and a
/// [`SignedAgent`] or a [`SignedApp`].
async fn authenticate(
    route: &SignedRoute,
    headers: SignatureHeaders,
    fingerprint: &str,
    req: Request,
) -> Result<Request, Refusal> {
    let state = &route.state;
    let SignatureHeaders {
        agent,
        timestamp,
        nonce,
        signature,
    } = headers;

    // 2. The agent or app the signature's key is registered to, not revoked or
    // removed. The agent the caller names plays no part until the signature is checked: an
    // answer that depended on it would tell which names exist.
    let (signer, key) = match apps::signer(&state.pool, fingerprint).await {
        Ok(found) => found,
        Err(AgentError::Unknown) => {
            return Err(Refusal::Unauthorized("signing key is not enrolled"));
        }
        Err(AgentError::Revoked) => {
            return Err(Refusal::Unauthorized(
                "the signing key's agent is revoked, or its app removed",
            ));
        }
        Err(e) => {
            tracing::error!(agent = %agent, key = fingerprint, error = %e, "signing key lookup failed");
            return Err(Refusal::Internal);
        }
    };

    // 3. The clock.
    let now = state.clock.usable_now().ok_or(Refusal::ClockWrong)?;
    if now.abs_diff(timestamp) > MAX_CLOCK_SKEW_SECS.unsigned_abs() {
        return Err(Refusal::Unauthorized(
            "timestamp outside the allowed clock skew",
        ));
    }

    // 4. The body, within the limit the route's DefaultBodyLimit set and the
    // time allowed for it, and only if the budget of bodies read before their
    // signature is verified, and the signer's share of it, have room for it:
    // as much as its length says, or the route's limit when it has none. The
    // reservations end with this function. A body also takes one of the
    // signer's places while it is read, so that small slow ones cannot hold
    // the listener's connections; an empty one has nothing to wait for and
    // takes none. The body is read through a request carrying the same
    // extensions, so the limit applies exactly as it would to the handler's
    // extractor.
    let (mut parts, body) = req.into_parts();
    let size = body
        .size_hint()
        .upper()
        .and_then(|upper| usize::try_from(upper).ok())
        .map_or(route.body_limit, |upper| upper.min(route.body_limit));
    let place = (size > 0)
        .then(|| {
            route.shares.try_place(signer.name()).ok_or(Refusal::Busy(
                "the signing key's agent has as many bodies being read as it may",
            ))
        })
        .transpose()?;
    let _share = route
        .shares
        .try_reserve(signer.name(), size)
        .ok_or(Refusal::Busy(
            "the signing key's agent uses its whole share",
        ))?;
    let _reservation = route
        .budget
        .try_reserve(size)
        .ok_or(Refusal::Busy("unverified bodies use the whole budget"))?;
    let body_timeout = state.config.body_read_timeout.for_limit(route.body_limit);
    let mut body_req = Request::new(body);
    body_req.extensions_mut().clone_from(&parts.extensions);
    let bytes = tokio::time::timeout(body_timeout, Bytes::from_request(body_req, &()))
        .await
        .map_err(|_| Refusal::BodyTimeout)?
        .map_err(|rejection| Refusal::Body(rejection.status()))?;
    // Read: what follows must not keep the agent's next body out.
    drop(place);

    // 5. The signature, over the request as received: the original target
    // (not one a nested router stripped), byte for byte.
    let uri = parts
        .extensions
        .get::<OriginalUri>()
        .map_or(&parts.uri, |original| &original.0);
    let Some(target) = uri.path_and_query() else {
        return Err(Refusal::Unauthorized("request has no path"));
    };
    let body_sha256: [u8; 32] = Sha256::digest(&bytes).into();
    let message = canonical_message(&SignedRequestParts {
        audience: &state.audience,
        agent: &agent,
        method: parts.method.as_str(),
        target: target.as_str(),
        timestamp,
        nonce: &nonce,
        body_sha256,
    })
    .map_err(|_| Refusal::Unauthorized("request cannot be signed"))?;
    check_signature(&key, &signature, NAMESPACE, message.as_bytes())?;
    if agent != *signer.name() {
        return Err(Refusal::Unauthorized(
            "Warden-Agent is not the signing key's agent or app",
        ));
    }

    // 6. The nonce, new for this name, which is of an agent or of an app and
    // never of both; recorded only now.
    match record_nonce(&state.pool, &agent, &nonce, now).await {
        Ok(true) => {}
        Ok(false) => return Err(Refusal::Unauthorized("nonce already used")),
        Err(e) => {
            tracing::error!(agent = %agent, error = %e, "recording a nonce failed");
            return Err(Refusal::Internal);
        }
    }

    leave_signer(&mut parts.extensions, signer, fingerprint);
    Ok(Request::from_parts(parts, Body::from(bytes)))
}

/// Leave whose signature was checked, by the key of this `fingerprint`: an
/// agent or an app, never both.
fn leave_signer(extensions: &mut Extensions, signer: Signer, fingerprint: &str) {
    match signer {
        Signer::Agent(name) => {
            extensions.insert(SignedAgent(name, fingerprint.to_owned()));
        }
        Signer::App { id, name, .. } => {
            extensions.insert(SignedApp { id, name });
        }
    }
}

/// The pure steps of [`verify`], for the fuzz targets in `fuzz/`: they need no
/// database, clock or server. On their own they skip the agent lookup, the
/// clock and the nonce, so they exist only behind the `fuzzing` feature, which
/// nothing that ships enables.
#[cfg(feature = "fuzzing")]
pub mod fuzzing {
    /// Canonical input, output or log frame accepted by the Nomad adapter.
    #[must_use]
    pub fn nomad_frame(kind: u8, bytes: &[u8]) -> Option<Vec<u8>> {
        crate::operation::nomad::fuzz_frame(kind, bytes)
    }

    /// The digest of what the Tailscale adapter says of the call `bytes`, and how many scopes a
    /// call that it knows needs. The first line has the method and the path, and the rest is the
    /// body. `None` if that is no request or the adapter refuses it.
    #[must_use]
    pub fn tailscale_classify(bytes: &[u8]) -> Option<(String, Option<usize>)> {
        let end = bytes.iter().position(|b| *b == b'\n')?;
        let (line, body) = bytes.split_at_checked(end)?;
        let (method, target) = std::str::from_utf8(line).ok()?.split_once(' ')?;
        let request = Request {
            transport: Transport::Http,
            method: &method.parse().ok()?,
            host: None,
            path_and_query: &target.parse().ok()?,
            headers: &[],
            body: body.get(1..)?,
        };
        request.validate().ok()?;
        let found = tailscale::classify(request, "example.ts.net").ok()?;
        let scopes = match found.needs {
            Needs::Known { scopes, .. } => Some(scopes.len()),
            Needs::Ceiling | Needs::Nothing => None,
        };
        Some((found.authority.to_string(), scopes))
    }

    /// The digest of what the AWS adapter says of the call `bytes`, and the session policy that
    /// it gives the call, or `None` for the whole role. The first line has the method, the host
    /// and the path, each line up to an empty one is a header, and the rest is the body. `None`
    /// if that is no request or the adapter refuses it.
    #[must_use]
    pub fn aws_classify(bytes: &[u8]) -> Option<(String, Option<String>)> {
        let end = bytes.windows(2).position(|pair| pair == b"\n\n")?;
        let (head, body) = bytes.split_at_checked(end)?;
        let mut lines = std::str::from_utf8(head).ok()?.split('\n');
        let mut first = lines.next()?.splitn(3, ' ');
        let (method, host, target) = (first.next()?, first.next()?, first.next()?);
        let headers = lines
            .map(|line| {
                let (name, value) = line.split_once(": ")?;
                Some((name.parse().ok()?, value.parse().ok()?))
            })
            .collect::<Option<Vec<(HeaderName, HeaderValue)>>>()?;
        let headers: Vec<_> = headers.iter().map(|(name, value)| (name, value)).collect();
        aws::fuzz_classify(Request {
            transport: Transport::Http,
            method: &method.parse().ok()?,
            host: Some(host),
            path_and_query: &target.parse().ok()?,
            headers: &headers,
            body: body.get(2..)?,
        })
    }

    use axum::http::{HeaderMap, HeaderName, HeaderValue};
    use ssh_key::PublicKey;
    use warden_broker_proto::AgentName;
    use warden_broker_proto::approver::DeviceKey;
    use warden_broker_proto::operation::{Request, Transport};
    use warden_broker_proto::signing::Nonce;

    use super::{NAMESPACE, SignatureHeaders, check_signature, decode_signature};
    use crate::approver::device_key::{CheckedDeviceKey, signature_in};
    use crate::operation::aws;
    use crate::operation::tailscale::{self, Needs};
    use crate::release_signing::check_manifest;

    /// Step 1: the agent, timestamp and nonce of well-formed headers, or
    /// `None` if they are refused.
    #[must_use]
    pub fn parse_headers(headers: &HeaderMap) -> Option<(AgentName, i64, Nonce)> {
        let parsed = SignatureHeaders::parse(headers).ok()?;
        Some((parsed.agent, parsed.timestamp, parsed.nonce))
    }

    /// Whether a release manifest passes the rules the broker signs under: the
    /// manifest `bytes` of release `version`, asked for under the file name `name`
    /// when the grant covers `expected_name`.
    #[must_use]
    pub fn manifest_accepted(expected_name: &str, version: &str, name: &str, bytes: &[u8]) -> bool {
        check_manifest(expected_name, version, name, bytes).is_ok()
    }

    /// Step 5 for a `Warden-Signature` value: whether it decodes and is a
    /// signature over `message` by exactly `key`.
    #[must_use]
    pub fn signature_accepted(value: &str, key: &PublicKey, message: &[u8]) -> bool {
        decode_signature(value)
            .and_then(|signature| check_signature(key, &signature, NAMESPACE, message))
            .is_ok()
    }

    /// The public half of an approver device that `text` is, written out again, or `None` if the
    /// broker would not enroll it.
    #[must_use]
    pub fn approver_point(text: &str) -> Option<String> {
        let point = CheckedDeviceKey::try_from(text.parse::<DeviceKey>().ok()?).ok()?;
        Some(point.wire().to_string())
    }

    /// Whether `signature`, as an approver device sends it, is that of `message` by the one whose
    /// public half is `public`.
    #[must_use]
    pub fn approver_signature_accepted(public: &str, message: &str, signature: &str) -> bool {
        let signer = public.parse::<DeviceKey>().ok();
        let signer = signer.and_then(|wire| CheckedDeviceKey::try_from(wire).ok());
        signer
            .zip(signature_in(signature))
            .is_some_and(|(signer, signature)| signer.verifies(message, &signature))
    }
}

/// Record that `agent` used `nonce` at `now`; `false` if it already had.
async fn record_nonce(
    pool: &PgPool,
    agent: &AgentName,
    nonce: &Nonce,
    now: i64,
) -> Result<bool, sqlx::Error> {
    let result = sqlx::query(
        "INSERT INTO agent_nonces (agent, nonce, expires_at) VALUES ($1, $2, $3) \
                 ON CONFLICT (agent, nonce) DO NOTHING",
    )
    .bind(agent.as_str())
    .bind(nonce.as_str())
    .bind(now.saturating_add(NONCE_RETENTION_SECS))
    .execute(pool)
    .await?;
    Ok(result.rows_affected() == 1)
}

/// Forget the nonces whose retention ended at or before `now`; returns how
/// many.
///
/// # Errors
/// Database failure.
pub async fn sweep_nonces(pool: &PgPool, now: i64) -> Result<u64, sqlx::Error> {
    let result = sqlx::query("DELETE FROM agent_nonces WHERE expires_at <= $1")
        .bind(now)
        .execute(pool)
        .await?;
    Ok(result.rows_affected())
}

#[cfg(test)]
#[expect(
    clippy::indexing_slicing,
    reason = "a test that reads past the end must fail"
)]
mod tests;
