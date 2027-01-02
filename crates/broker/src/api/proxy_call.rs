//! `POST /v1/grants/{id}/http`: a proxied call with an api grant, audited.

use axum::Json;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use url::Url;
use warden_broker_proto::{AgentName, ApiGrant, GrantAccess, Id, ProxyRequest, ProxyResponse};

use super::{
    ApiJson, Failure, POLICY_CHANGED, READ_POLICY_CHANGED, off_runtime, parse_id, status_of,
};
use crate::AppState;
use crate::audit::{AuditEvent, ProxyCall, ProxyCallStarted, bounded_text};
use crate::identity::AuthedAgent;
use crate::policy::{ApiScope, ApiTransport, PolicyError};
use crate::proxy::{self, CallEnd, CallInfo, CallSlot, GrantState, Needles};
use crate::requests::{DailyUse, RequestError};

/// Longest method name recorded in the audit log as sent.
const MAX_AUDIT_METHOD: usize = 32;

/// Longest URL (origin and path) recorded in the audit log as sent.
const MAX_AUDIT_URL: usize = 512;

/// `POST /v1/grants/{id}/http`: make the call in the body with the grant's
/// API secret and return the redacted response.
///
/// The grant must be the agent's (404 otherwise), unrevoked, unexpired and
/// for API access (409 otherwise). Everything after that runs on its own
/// task and is audited as a `proxy_call` before the agent gets an answer,
/// so a disconnecting agent can neither stop a call halfway nor keep it out
/// of the audit log.
pub(super) async fn proxy_call(
    State(state): State<AppState>,
    AuthedAgent(agent): AuthedAgent,
    axum::Extension(identity): axum::Extension<crate::identity::RuleIdentity>,
    Path(id): Path<String>,
    ApiJson(req): ApiJson<ProxyRequest>,
) -> Result<Json<ProxyResponse>, Failure> {
    let id = parse_id(&id)?;
    let grant = usable_api_grant(&state, &agent, &id).await?;
    let key = identity.0.as_str();
    if !state
        .requests
        .automatic_grant_key_matches(&id, &agent, key)
        .await?
    {
        return Err(Failure::Client(
            StatusCode::FORBIDDEN,
            "grant identity changed".to_owned(),
        ));
    }
    state
        .requests
        .background()
        .spawn(audited_call(state, agent, id, grant, req))
        .await
        // Nobody knows how far a task that died had come.
        .map_err(|_| {
            may_have_taken_effect(RequestError::Internal("proxy call task failed").into())
        })?
        .map(Json)
}

/// `failure` of a call that may have reached the upstream, saying so. The end of a
/// grant keeps its fixed message, which the client knows to mean the same. Anything
/// else the agent would be told is told, with what to do about the call.
fn may_have_taken_effect(failure: Failure) -> Failure {
    let status = match &failure {
        Failure::Ended(_) => return failure,
        Failure::Client(status, _) => *status,
        Failure::Request(e) => {
            tracing::error!(error = %e, "a proxied call failed after it was sent");
            status_of(e).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR)
        }
    };
    let message = failure.outcome();
    Failure::Client(
        status,
        format!("{message}; the call may have taken effect: find out before repeating it"),
    )
}

/// Why a grant of the agent's cannot be used for a call now.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Unusable {
    Revoked,
    Expired,
    NotApi,
}

impl Unusable {
    const fn message(self) -> &'static str {
        match self {
            Self::Revoked => "grant revoked",
            Self::Expired => "grant expired",
            Self::NotApi => "grant is not for API access",
        }
    }
}

/// The approved details of grant `id` if `agent` may use it now, or why
/// not. The outer error is a failed lookup (404 for another agent's grant).
async fn api_grant_status(
    state: &AppState,
    agent: &AgentName,
    id: &Id,
) -> Result<Result<ApiGrant, Unusable>, Failure> {
    let (view, revoked) = state.requests.agent_grant(agent, id).await?;
    Ok(if revoked {
        Err(Unusable::Revoked)
    } else if state.clock.now() >= view.not_after {
        Err(Unusable::Expired)
    } else {
        match view.access {
            GrantAccess::Api(grant) => Ok(grant),
            GrantAccess::Ssh(_)
            | GrantAccess::Relay(_)
            | GrantAccess::CommitSigning(_)
            | GrantAccess::GithubToken(_)
            | GrantAccess::Release(_) => Err(Unusable::NotApi),
        }
    })
}

/// The approved details of grant `id` if `agent` may use it now; 409 if it
/// is revoked, expired or not for API access.
async fn usable_api_grant(
    state: &AppState,
    agent: &AgentName,
    id: &Id,
) -> Result<ApiGrant, Failure> {
    api_grant_status(state, agent, id)
        .await?
        .map_err(|why| Failure::Client(StatusCode::CONFLICT, why.message().to_owned()))
}

/// What a `proxy_call` audit entry records about a call.
struct CallRecord {
    method: String,
    url: String,
    /// The path of `url`, as the owner's live view lists the call: bounded
    /// with `url`, and `invalid` whenever `url` is.
    path: String,
    status: Option<u16>,
    response_bytes: u64,
    redactions: u32,
    /// Why the upstream call was stopped before it finished, if it was.
    aborted: Option<CallEnd>,
    /// Whether `proxy_call_started` was written: the result is then written whatever
    /// the allowance for refused calls says, so that a start always has its end.
    started: bool,
}

impl CallRecord {
    /// The method and URL as the agent sent them, reduced to what may be
    /// recorded: a method token, and the URL's origin and path (never the
    /// userinfo, or the query and fragment, which may carry the agent's own
    /// data). Unparsable or overlong values are recorded as `invalid`; the
    /// path is a suffix of the URL, so it is never longer than
    /// [`MAX_AUDIT_URL`] either.
    fn new(req: &ProxyRequest) -> Self {
        let method = http::Method::from_bytes(req.method.as_bytes())
            .ok()
            .filter(|m| m.as_str().len() <= MAX_AUDIT_METHOD)
            .map_or_else(|| "invalid".to_owned(), |m| m.as_str().to_owned());
        let (url, path) = Url::parse(&req.url)
            .ok()
            .map(|u| {
                let origin = u.origin().ascii_serialization();
                (format!("{origin}{}", u.path()), u.path().to_owned())
            })
            .filter(|(url, _)| url.len() <= MAX_AUDIT_URL)
            .unwrap_or_else(|| ("invalid".to_owned(), "invalid".to_owned()));
        Self {
            method,
            url,
            path,
            status: None,
            response_bytes: 0,
            redactions: 0,
            aborted: None,
            started: false,
        }
    }
}

/// Make the call and record its result. A call that finds the agent or the
/// broker at its limit of calls in flight is refused (429) before anything
/// is sent, and recorded like any other refused call. If the result entry cannot be
/// written, the agent gets an internal error instead of the response; the end of a
/// call that was stopped has no response to hold back, and waits for the log. A
/// call whose pre-flight entry could not be written was never sent and gets
/// no result entry either. Every failure of a call that may have reached the
/// upstream says so, to the agent and in the log: this is the one place that adds it.
async fn audited_call(
    state: AppState,
    agent: AgentName,
    grant_id: Id,
    grant: ApiGrant,
    req: ProxyRequest,
) -> Result<ProxyResponse, Failure> {
    let mut record = CallRecord::new(&req);
    // The slot lives in this task, which runs to the end whether or not the
    // agent stays connected, and is released on every way out of it.
    // The call is listed with the method and path the audit records; a URL
    // that does not parse or is too long is listed as `invalid`, and one
    // that does not parse is refused by `call`.
    let info = CallInfo::new(
        grant_id.clone(),
        record.method.clone(),
        record.path.clone(),
        state.clock.now(),
    );
    let mut sent = false;
    let result = match state.requests.proxy_calls().try_acquire(&agent, info) {
        Ok(slot) => {
            let result = call(&state, &agent, &grant_id, &grant, &req, &slot, &mut record).await;
            sent = slot.progress().sent();
            if sent {
                result.map_err(may_have_taken_effect)
            } else {
                result
            }
        }
        Err(refused) => Err(Failure::Client(
            StatusCode::TOO_MANY_REQUESTS,
            refused.to_string(),
        )),
    };
    if let Err(Failure::Request(RequestError::Audit(_))) = &result {
        return result;
    }
    // A refusal can quote what the agent sent (a header name of up to 64 KiB), and
    // the agent gets the whole message; the log gets a bounded part of it.
    let outcome = bounded_text(match &result {
        Ok(_) => "ok".to_owned(),
        Err(failure) => failure.outcome(),
    });
    tracing::info!(agent = %agent, grant = %grant_id, url = %record.url, outcome = %outcome, "proxy call");
    let event = AuditEvent::ProxyCall(ProxyCall {
        grant_id: grant_id.clone(),
        method: record.method,
        url: record.url,
        status: record.status,
        response_bytes: record.response_bytes,
        redactions: record.redactions,
        outcome,
        aborted: record.aborted,
    });
    if record.aborted.is_some() {
        state.requests.record_stopped_call(event).await;
        return result;
    }
    if !record.started {
        // Refused before it started: nothing was sent, and the count of such
        // entries is bounded, so a failure to write it changes nothing.
        state.requests.record_proxy_refusal(&agent, event).await;
        return result;
    }
    if !state.audit.append_late(event).await {
        tracing::error!(grant = %grant_id, "the end of a proxy call is not on record yet; its answer is withheld");
        let failure =
            Failure::Request(RequestError::Internal("the end of a call is not on record"));
        return Err(if sent {
            may_have_taken_effect(failure)
        } else {
            failure
        });
    }
    result
}

/// Check `req` against the secret's current policy, which must still be
/// the approved one; record that the call starts (or refuse it if that
/// cannot be recorded); send it with the secret, stopping if the grant ends
/// while the call is out; and redact the answer, which is withheld if the grant
/// has ended by then. A stopped call drops what had arrived of the answer
/// unread: the agent gets only the fixed message.
async fn call(
    state: &AppState,
    agent: &AgentName,
    grant_id: &Id,
    grant: &ApiGrant,
    req: &ProxyRequest,
    slot: &CallSlot,
    record: &mut CallRecord,
) -> Result<ProxyResponse, Failure> {
    let (policy, transport, prepared) = prepare_call(state, agent, grant_id, grant, req).await?;
    let limits = state.limits.proxy;
    send_call(
        state,
        agent,
        grant_id,
        slot,
        record,
        async {
            let failure = |e: proxy::ProxyError| Failure::Client(e.status(), e.to_string());
            match transport {
                Ready::Header(secret) => {
                    let needles =
                        Needles::new(secret.expose(), &policy.format.render(secret.expose()));
                    let upstream =
                        proxy::forward(&policy, &secret, prepared, &limits, slot.progress())
                            .await
                            .map_err(failure)?;
                    drop(secret);
                    off_runtime(move || proxy::redact_response(&upstream, &needles)).await
                }
                Ready::NomadApi(target, rights) => {
                    let call = async {
                        let secret = crate::upstream::agent_login(state, agent, &target, &rights)
                            .await
                            .map_err(failure)?;
                        if usable_api_grant(state, agent, grant_id).await.is_err() {
                            return Err(Failure::Client(
                                StatusCode::FORBIDDEN,
                                "grant ended".into(),
                            ));
                        }
                        let needles = Needles::new(secret.expose(), secret.expose());
                        slot.progress().connected();
                        let upstream = proxy::client::forward_with_client(
                            &target.client,
                            &policy,
                            &secret,
                            prepared,
                            &limits,
                            slot.progress(),
                        )
                        .await
                        .map_err(failure)?;
                        drop(secret);
                        off_runtime(move || proxy::redact_response(&upstream, &needles)).await
                    };
                    tokio::time::timeout(limits.timeout, call)
                        .await
                        .map_err(|_| failure(proxy::ProxyError::Timeout))?
                }
                Ready::NomadHealth(target) => {
                    let live = async { usable_api_grant(state, agent, grant_id).await.is_ok() };
                    let call =
                        crate::upstream::read_health(state, agent, &target, slot.progress(), live);
                    tokio::time::timeout(limits.timeout, call)
                        .await
                        .map_err(|_| failure(proxy::ProxyError::Timeout))?
                        .map_err(failure)
                }
            }
        },
        grant,
    )
    .await
}

enum Ready {
    Header(crate::policy::SecretValue),
    NomadApi(Box<crate::policy::NomadTarget>, Vec<String>),
    NomadHealth(Box<crate::policy::NomadTarget>),
}

async fn prepare_call(
    state: &AppState,
    agent: &AgentName,
    grant_id: &Id,
    grant: &ApiGrant,
    req: &ProxyRequest,
) -> Result<(crate::policy::ApiSecretPolicy, Ready, proxy::Prepared), Failure> {
    let exact: bool = sqlx::query_scalar(
        "SELECT r.device_read = 1 FROM requests r JOIN grants g ON g.request_id=r.id
                 WHERE g.id=$1 AND g.agent=$2",
    )
    .bind(grant_id.as_str())
    .bind(agent.as_str())
    .fetch_one(&state.pool)
    .await
    .map_err(RequestError::Db)?;
    let invalid_get = || {
        req.method != "GET"
            || req.url != format!("{}{}", grant.origin, grant.path_prefix)
            || !req.headers.is_empty()
            || req.body_b64.is_some()
    };
    if exact && invalid_get() {
        return Err(Failure::Client(
            StatusCode::FORBIDDEN,
            "device GET requires the exact URL without headers or body".into(),
        ));
    }
    let (policy, transport) = state
        .backend
        .api_transport(&grant.secret)
        .await
        .map_err(|e| policy_failure(e, exact))?;
    // The grant's scope comes from the broker's own record; every rule of
    // the item then applies to the narrowed policy.
    let scope = ApiScope::try_from(grant).map_err(|e| {
        tracing::error!(grant = %grant_id, error = %e, "stored API grant is unusable");
        Failure::Request(RequestError::Internal("stored grant is unusable"))
    })?;
    // The digest does not tell an item without `methods` from one that lists only `GET`.
    if policy.destination_digest() != grant.digest
        || !scope.methods().iter().all(|m| policy.methods.allows(m))
    {
        return Err(policy_changed(exact));
    }
    // With the policy it was approved for, so that a method the owner left out stays out
    // when the grant or the record of that is damaged.
    state
        .requests
        .check_methods(grant_id, grant, &policy)
        .await?;
    let policy = policy.narrowed(&scope);
    let limits = state.limits.proxy;
    let mut prepared = proxy::check(&policy, req, limits.max_request_bytes)
        .map_err(|refusal| Failure::Client(StatusCode::BAD_REQUEST, refusal.to_string()))?;
    if matches!(transport, ApiTransport::NomadHealth(_)) && invalid_get() {
        return Err(Failure::Client(
            StatusCode::FORBIDDEN,
            "provider requires an exact, empty GET".into(),
        ));
    }
    let ready = match transport {
        ApiTransport::Header(value) => Ready::Header(value),
        ApiTransport::NomadHealth(target) => Ready::NomadHealth(target),
        ApiTransport::NomadApi(target) => {
            let denied = || Failure::Client(StatusCode::FORBIDDEN, "invalid Nomad scope".into());
            let (rights, path) =
                crate::policy::NomadTarget::route(&grant.path_prefix).ok_or_else(denied)?;
            if !target.agent_api
                || prepared.url.path() != grant.path_prefix
                || prepared
                    .url
                    .query_pairs()
                    .any(|(key, _)| key.eq_ignore_ascii_case("token"))
                || prepared.headers.contains_key("authorization")
            {
                return Err(denied());
            }
            prepared.url.set_path(path);
            if prepared.url.path() != path {
                return Err(denied());
            }
            Ready::NomadApi(target, rights)
        }
    };
    Ok((policy, ready, prepared))
}

async fn send_call(
    state: &AppState,
    agent: &AgentName,
    grant_id: &Id,
    slot: &CallSlot,
    record: &mut CallRecord,
    send: impl Future<Output = Result<ProxyResponse, Failure>>,
    grant: &ApiGrant,
) -> Result<ProxyResponse, Failure> {
    // The budget is taken once the call is known to be sendable, so refused calls
    // leave it whole, and just before the start is recorded.
    let kind = DailyUse::ProxyCall {
        secret: grant.secret.clone(),
    };
    if !state.requests.take_daily_use(grant_id, &kind).await? {
        state
            .requests
            .daily_limit_reached(agent, grant_id, &kind)
            .await;
        return Err(Failure::Client(
            StatusCode::TOO_MANY_REQUESTS,
            format!(
                "this grant made {} calls today, its limit; calls fail until 00:00 UTC, \
                 and the owner was told",
                state.requests.daily_limit(&kind)
            ),
        ));
    }
    let started = AuditEvent::ProxyCallStarted(ProxyCallStarted {
        grant_id: grant_id.clone(),
        method: record.method.clone(),
        url: record.url.clone(),
    });
    if let Err(e) = state.audit.append(started).await {
        tracing::error!(grant = %grant_id, error = %e, "could not audit a proxy call start; not sending it");
        return Err(Failure::Request(RequestError::Audit(e)));
    }
    record.started = true;
    // Writing the log can take long, and a revocation does not wait for it: the
    // grant may have ended meanwhile, and then nothing goes out.
    usable_api_grant(state, agent, grant_id).await?;
    // Whichever finishes first: the other is dropped, and dropping the call
    // closes its connection to the upstream. The end comes first so that a call
    // told to stop never goes on to use an answer that arrived at that moment.
    let forwarded = tokio::select! {
        biased;
        end = call_ended(state, agent, grant_id, slot) => Err(end),
        result = send => Ok(result),
    };
    // How far the answer came, whether it was used, refused, broken off or stopped.
    record.status = slot.progress().status();
    record.response_bytes = slot.progress().bytes();
    let response = match forwarded {
        Ok(result) => result?,
        Err(end) => {
            record.aborted = Some(end);
            // Stopped while it still connected, it never went out.
            let failure = if slot.progress().sent() {
                end.into()
            } else {
                Failure::Client(end.status(), end.message_unsent().to_owned())
            };
            tracing::warn!(grant = %grant_id, reason = %failure.outcome(), "proxied call stopped");
            return Err(failure);
        }
    };
    // Checked last, redaction included: a grant that has ended gets nothing.
    if let Some(end) = grant_end(state, agent, grant_id).await? {
        return Err(end.into());
    }
    record.redactions = response.redactions;
    Ok(response)
}

/// Whether grant `id` has ended, for a call already under way on it. A grant
/// that is gone counts as revoked.
async fn grant_end(
    state: &AppState,
    agent: &AgentName,
    id: &Id,
) -> Result<Option<CallEnd>, Failure> {
    match api_grant_status(state, agent, id).await {
        Ok(Ok(_)) => Ok(None),
        Ok(Err(Unusable::Expired)) => Ok(Some(CallEnd::Expired)),
        Ok(Err(Unusable::Revoked | Unusable::NotApi))
        | Err(Failure::Request(RequestError::NotFound)) => Ok(Some(CallEnd::Revoked)),
        Err(other) => Err(other),
    }
}

/// Resolves once a call on the grant must stop: at once when this broker
/// revokes the grant or its agent, and otherwise when a periodic check finds the
/// grant ended (revoked by another process, or past its window) or unreadable.
async fn call_ended(
    state: &AppState,
    agent: &AgentName,
    grant_id: &Id,
    slot: &CallSlot,
) -> CallEnd {
    let checked = proxy::until_grant_ends(state.limits.proxy.grant_checks, || async {
        match grant_end(state, agent, grant_id).await {
            Ok(None) => GrantState::Usable,
            Ok(Some(end)) => GrantState::Ended(end),
            Err(failure) => {
                tracing::warn!(grant = %grant_id, error = %failure.outcome(), "checking the grant of a call in flight failed");
                GrantState::Unreadable
            }
        }
    });
    tokio::select! {
        end = slot.ended() => end,
        end = checked => end,
    }
}

/// A failed policy or secret lookup at call time: an outage is a 503 with
/// the fixed message; a secret that is gone or no longer valid means the
/// approved policy no longer holds.
fn policy_failure(e: PolicyError, device_read: bool) -> Failure {
    match e {
        PolicyError::Unavailable(detail) => Failure::Request(RequestError::Unavailable(detail)),
        other => {
            tracing::warn!(error = %other, "API secret unusable at call time");
            policy_changed(device_read)
        }
    }
}

fn policy_changed(device_read: bool) -> Failure {
    let message = if device_read {
        READ_POLICY_CHANGED
    } else {
        POLICY_CHANGED
    };
    Failure::Client(StatusCode::CONFLICT, message.to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn record(url: &str) -> CallRecord {
        CallRecord::new(&ProxyRequest {
            method: "GET".to_owned(),
            url: url.to_owned(),
            headers: Vec::new(),
            body_b64: None,
        })
    }

    #[test]
    fn records_origin_and_path_without_userinfo_query_or_fragment() {
        let r = record("https://u:p@api.example.com/v1/x?token=secret#frag");
        assert_eq!(r.url, "https://api.example.com/v1/x");
        assert_eq!(r.path, "/v1/x");
        let r = record("not a url");
        assert_eq!((r.url.as_str(), r.path.as_str()), ("invalid", "invalid"));
    }

    #[test]
    fn overlong_url_is_recorded_and_listed_as_invalid() {
        let origin = "https://api.example.com";
        let fits = format!("/{}", "a".repeat(MAX_AUDIT_URL - origin.len() - 1));
        let r = record(&format!("{origin}{fits}"));
        assert_eq!(r.url.len(), MAX_AUDIT_URL);
        assert_eq!(r.path, fits);
        let r = record(&format!("{origin}{fits}a"));
        assert_eq!((r.url.as_str(), r.path.as_str()), ("invalid", "invalid"));
    }
}
