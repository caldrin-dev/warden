//! The page of a set: several permissions that an agent asked for at once. The owner chooses
//! for each, and one passkey approves exactly what was chosen and denies the rest.

use axum::Json;
use axum::extract::{Path, State};
use axum::http::{HeaderName, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use serde::{Deserialize, Serialize};
use warden_broker_proto::{AgentName, Fingerprint, Id, Window};
use webauthn_rs::prelude::PublicKeyCredential;

use super::automatic::rule_from_request;
use super::decision::{not_denied, told_denied};
use super::passkeys::SetBinding;
use super::refusal::over_since;
use super::{
    ApprovalState, CeremonyStarted, check_policy, clock_wrong_page, done, grant, internal_page,
    json_error, no_page, pages, passkey_error, permission, release, request_error,
};
use crate::AppState;
use crate::relay::RelayEndpoint;
use crate::requests::automatic::{REVIEWED_RULE_CHANGED, RulePlan};
use crate::requests::{
    Chosen, Destination, Extent, Gives, LinkHash, NotPending, PendingView, RequestError, Requests,
    SetEntry, SetReview, sha256_hex,
};

// The page loads itself again before it says one of these, so none of them asks for that.

/// One of the set, which the page names, ended while the page was open.
const ONE_ENDED: &str = "It ended or was decided meanwhile, so nothing was approved. This is what \
                         still waits.";

/// Several of the set, which the page names, ended while the page was open.
const SEVERAL_ENDED: &str = "They ended or were decided meanwhile, so nothing was approved. This \
                             is what still waits.";

/// Some of the set ended while the page was open, and it is not known which.
const SOME_ENDED: &str = "Some of these requests ended or were decided meanwhile, so nothing was \
                          approved. This is what still waits.";

/// A policy, a rule or something else that the page showed is not the same any more.
const SHOWN_CHANGED: &str = "What this page showed has changed, so nothing was approved. This is \
                             how it is now.";

/// The agent no longer holds the key that a rule was shown for.
const AGENT_CHANGED: &str = "The agent was revoked or its key changed, so nothing was approved.";

/// What the owner chose for one request of the set.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Entry {
    id: Id,
    /// The digest of the destination that the page showed; `None` if it could not show one.
    target: Option<String>,
    choice: EntryChoice,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
enum EntryChoice {
    /// Approve it for `window`.
    Approve { window: Window },
    /// Approve it for `window`, and save the rule with the digest `rule` that the page showed.
    /// It approves the same access again, each time for `window` at most.
    Always { window: Window, rule: String },
    /// Deny it.
    LeaveOut,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Begin {
    entries: Vec<Entry>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Finish {
    ceremony: Id,
    credential: PublicKeyCredential,
}

/// The rule that Always approve would save for one request of the set, and its digest; or why
/// there is none.
pub(super) type Offer = Result<(RulePlan, String), String>;

/// One request of the set that the owner chose to approve.
struct Approved {
    window: Window,
    view: PendingView,
    rule: Option<RulePlan>,
}

/// The header of a refusal that is about some requests of the set: their IDs, with commas
/// between them. The page numbers its cards once and keeps those that end, so only its script
/// can say which cards they are.
const ABOUT: HeaderName = HeaderName::from_static("warden-request");

/// `response`, which refuses the decision because of `requests`, if any.
fn about(requests: &[Id], mut response: Response) -> Response {
    if requests.is_empty() {
        return response;
    }
    let ids: Vec<&str> = requests.iter().map(Id::as_str).collect();
    match HeaderValue::from_str(&ids.join(",")) {
        Ok(ids) => drop(response.headers_mut().insert(ABOUT, ids)),
        Err(e) => tracing::error!(error = %e, "a request id is no header value"),
    }
    response
}

/// Why a decision does not apply.
struct Refused {
    /// The request it is about, unless it says something about all of the set.
    request: Option<Id>,
    error: RequestError,
}

impl From<RequestError> for Refused {
    fn from(error: RequestError) -> Self {
        Self {
            request: None,
            error,
        }
    }
}

impl Refused {
    /// `error`, met while `request` was checked.
    fn of(request: &Id, error: RequestError) -> Self {
        let of_one = matches!(
            error,
            RequestError::Rejected(_)
                | RequestError::ReplacedChanged
                | RequestError::UnreadableGrant(_)
        );
        Self {
            request: of_one.then(|| request.clone()),
            error,
        }
    }
}

/// What the owner decides, checked against the set as it is now.
struct Decision {
    set: Id,
    agent: AgentName,
    expires_at: i64,
    approved: Vec<Approved>,
    left_out: Vec<Id>,
    digest: String,
}

/// What the passkey commits to for one request. Changing any of it changes the digest.
#[derive(Serialize)]
struct Committed<'a> {
    id: &'a Id,
    /// `None` if it is damaged.
    fingerprint: Option<Fingerprint>,
    target: Option<&'a str>,
    choice: &'static str,
    window: Option<Window>,
    /// The digest of the whole plan, with the owner's limit.
    rule: Option<String>,
}

/// The duration that the page starts at: what was asked, within what the provider allows.
pub(super) fn offered_window(view: &PendingView) -> Window {
    view.provider_window().unwrap_or(view.request.window)
}

/// The rule that Always approve saves for `view`, for grants of the asked duration.
async fn plan_for(requests: &Requests, view: &PendingView) -> Result<RulePlan, RequestError> {
    if let Some(reason) = requests.rule_eligibility(view).await?.reason_in_set() {
        return Err(RequestError::Rejected(reason));
    }
    let input = rule_from_request(view, offered_window(view), None);
    requests.prepare_rule(&input, Some(view)).await
}

/// Whether `view` can be approved in a set: what its policy allows now. Never the call of a
/// trusted app, which has no set. Its own page is the one way to approve it.
pub(super) fn check(view: &PendingView, relay: Option<&RelayEndpoint>) -> Result<(), String> {
    if matches!(view.destination, Destination::Call(_)) {
        return Err("a launcher's call is approved on its own page".to_owned());
    }
    check_policy(view, relay)
}

/// What the page offers for `entry`. A rule that cannot be made does not keep the owner from
/// deciding the request.
async fn offer(requests: &Requests, entry: &SetEntry) -> Result<Offer, RequestError> {
    let Ok(view) = &entry.view else {
        return Ok(Err(String::new()));
    };
    if check(view, requests.relay()).is_err() {
        return Ok(Err(String::new()));
    }
    match plan_for(requests, view).await {
        Ok(plan) => {
            let digest = plan.digest()?;
            Ok(Ok((plan, digest)))
        }
        Err(e @ (RequestError::Db(_) | RequestError::Internal(_) | RequestError::Corrupt(_))) => {
            Err(e)
        }
        Err(e) => Ok(Err(e.to_string())),
    }
}

/// `GET /sets/{token}`.
pub(super) async fn page(State(state): State<AppState>, Path(token): Path<String>) -> Response {
    if let Some(wrong) = clock_wrong_page(&state) {
        return wrong;
    }
    // Many of a set can name the same target, secret or App.
    let requests = state.requests.reading_once();
    let set = match requests.set_for_token(&token).await {
        Ok(set) => set,
        Err(RequestError::NotFound) => {
            return match state.requests.why_set_over(&token).await {
                Ok(Some(NotPending::Ended(how))) => {
                    (StatusCode::NOT_FOUND, pages::ended(how)).into_response()
                }
                Ok(_) => (StatusCode::NOT_FOUND, pages::not_pending()).into_response(),
                Err(e) => internal_page("set page", &e),
            };
        }
        Err(e) => return no_page(&state, &token, e).await,
    };
    let mut offers = Vec::with_capacity(set.entries.len());
    for entry in &set.entries {
        match offer(&requests, entry).await {
            Ok(offer) => offers.push(offer),
            Err(e) => return internal_page("rules of a set", &e),
        }
    }
    let refusals: Vec<Option<String>> = set
        .entries
        .iter()
        .map(|entry| refusal(&state, entry))
        .collect();
    let hosts = state.requests.link_hosts();
    pages::sets::page(&set, &refusals, &offers, hosts, state.clock.now()).into_response()
}

/// Why `entry` can only be left out.
fn refusal(state: &AppState, entry: &SetEntry) -> Option<String> {
    match &entry.view {
        Ok(view) => check(view, state.requests.relay()).err(),
        Err(why) => Some(why.clone()),
    }
}

/// The answer when some of `shown` do not wait any more behind `token`, while others do.
async fn some_ended(state: &AppState, token: &str, shown: &[Id]) -> Response {
    let ended = match state.requests.ended_of_set(token, shown).await {
        Ok(ended) => ended,
        Err(e) => return request_error(&e),
    };
    let said = match ended.len() {
        0 => SOME_ENDED,
        1 => ONE_ENDED,
        _ => SEVERAL_ENDED,
    };
    about(&ended, json_error(StatusCode::CONFLICT, said))
}

/// The answer when a decision on `shown`, which the page of the set behind `token` had, did not
/// apply because of `refused`. The set expires at `expires_at`.
async fn not_applied(
    state: &AppState,
    token: &str,
    shown: &[Id],
    expires_at: Option<i64>,
    refused: Refused,
) -> Response {
    let response = match refused.error {
        RequestError::ReplacedChanged => json_error(StatusCode::CONFLICT, SHOWN_CHANGED),
        RequestError::Rejected(message) if message == REVIEWED_RULE_CHANGED => {
            json_error(StatusCode::CONFLICT, SHOWN_CHANGED)
        }
        RequestError::AgentRevoked => json_error(StatusCode::CONFLICT, AGENT_CHANGED),
        RequestError::NotFound | RequestError::AlreadyDecided => {
            match state.requests.why_set_over(token).await {
                Ok(None) => some_ended(state, token, shown).await,
                Ok(Some(why)) => {
                    // Without a ceremony, nothing tells an old link from an unknown one.
                    let expires_at = expires_at.unwrap_or(i64::MAX);
                    over_since(state, Ok(why), expires_at).into_response()
                }
                Err(e) => request_error(&e),
            }
        }
        // The owner's input was fine: what it applies to changed meanwhile.
        RequestError::Rejected(message) if expires_at.is_some() => {
            json_error(StatusCode::CONFLICT, message)
        }
        e => request_error(&e),
    };
    about(refused.request.as_slice(), response)
}

fn ids_of(entries: &[Entry]) -> Vec<Id> {
    entries.iter().map(|entry| entry.id.clone()).collect()
}

/// Whether `entries` are the requests of `set`, each once and in its order.
fn is_all_of(entries: &[Entry], set: &SetReview) -> bool {
    entries
        .iter()
        .map(|entry| &entry.id)
        .eq(set.entries.iter().map(|entry| &entry.id))
}

/// Refuse `window` if it is over the most that `view` can be approved for.
fn check_window(view: &PendingView, window: Window) -> Result<(), RequestError> {
    match view.provider_window() {
        Some(max) if window > max => Err(RequestError::Rejected(format!(
            "It can be approved for {max} at most. Choose a shorter duration for it."
        ))),
        _ => Ok(()),
    }
}

/// What `entries` decide of the set behind `token`, worked out from the set as it is now, and
/// the digest that commits to all of it. The response refuses it.
async fn decide(
    state: &AppState,
    token: &str,
    entries: &[Entry],
    expires_at: Option<i64>,
) -> Result<Decision, Box<Response>> {
    match work_out(state, token, entries).await {
        Ok(decision) => Ok(decision),
        Err(e) => {
            let refusal = not_applied(state, token, &ids_of(entries), expires_at, e).await;
            Err(Box::new(refusal))
        }
    }
}

/// What approving `entry` for `window` from `now` gives, with the rule that the page showed with
/// the digest `rule`, if one is saved.
async fn approve(
    requests: &Requests,
    now: i64,
    entry: SetEntry,
    window: Window,
    rule: Option<&str>,
) -> Result<Approved, RequestError> {
    let view = entry.view.map_err(RequestError::Rejected)?;
    check(&view, requests.relay()).map_err(RequestError::Rejected)?;
    check_window(&view, window)?;
    let plan;
    if let Some(shown) = rule {
        let current = plan_for(requests, &view).await?;
        if current.digest()? != shown {
            return Err(RequestError::ReplacedChanged);
        }
        plan = Some(current.with_cap(window));
    } else {
        plan = permission::plan(requests, now, &view, window, None).await?;
    }
    Ok(Approved {
        window,
        view,
        rule: plan,
    })
}

async fn work_out(state: &AppState, token: &str, entries: &[Entry]) -> Result<Decision, Refused> {
    let requests = state.requests.reading_once();
    let now = state.clock.now();
    let set = requests.set_for_token(token).await?;
    if !is_all_of(entries, &set) {
        return Err(RequestError::AlreadyDecided.into());
    }
    let (mut approved, mut left_out) = (Vec::new(), Vec::new());
    let mut committed = Vec::with_capacity(entries.len());
    for (chosen, entry) in entries.iter().zip(set.entries) {
        let shown = entry.view.as_ref().ok();
        if shown.map(PendingView::destination_digest) != chosen.target {
            return Err(Refused::of(&chosen.id, RequestError::ReplacedChanged));
        }
        let fingerprint = entry.fingerprint.clone();
        let (choice, window, rule) = match &chosen.choice {
            EntryChoice::Approve { window } => ("approve", Some(*window), None),
            EntryChoice::Always { window, rule } => ("always", Some(*window), Some(rule.as_str())),
            EntryChoice::LeaveOut => ("leave out", None, None),
        };
        let mut saved = None;
        if let Some(window) = window {
            let one = approve(&requests, now, entry, window, rule)
                .await
                .map_err(|error| Refused::of(&chosen.id, error))?;
            // The rule of a permission that is approved for a time ends at a later second each
            // time that this is worked out: `target` and `window` commit to it.
            let always = one.rule.as_ref().filter(|_| rule.is_some());
            saved = always.map(RulePlan::digest).transpose()?;
            approved.push(one);
        } else {
            left_out.push(entry.id);
        }
        committed.push(Committed {
            id: &chosen.id,
            fingerprint,
            target: chosen.target.as_deref(),
            choice,
            window,
            rule: saved,
        });
    }
    let committed = (&set.id, &set.agent, sha256_hex(token), &committed);
    let committed = serde_json::to_string(&committed).map_err(RequestError::from)?;
    Ok(Decision {
        set: set.id,
        agent: set.agent,
        expires_at: set.expires_at,
        approved,
        left_out,
        digest: sha256_hex(&committed),
    })
}

/// `POST /sets/{token}/begin`.
pub(super) async fn begin(
    State(state): State<ApprovalState>,
    Path(token): Path<String>,
    Json(body): Json<Begin>,
) -> Response {
    let decision = match decide(&state, &token, &body.entries, None).await {
        Ok(decision) => decision,
        Err(refusal) => return *refusal,
    };
    if decision.approved.is_empty() {
        return json_error(StatusCode::BAD_REQUEST, "nothing is chosen to approve");
    }
    let binding = SetBinding {
        set: decision.set,
        token_hash: sha256_hex(&token),
        entries: body.entries,
        digest: decision.digest,
        expires_at: decision.expires_at,
    };
    match state.passkeys.begin_set(binding).await {
        Ok((ceremony, options)) => Json(CeremonyStarted { ceremony, options }).into_response(),
        Err(e) => passkey_error(&e),
    }
}

/// `POST /sets/{token}/finish`. It takes the choices from the ceremony, never from the browser
/// again.
pub(super) async fn finish(
    State(state): State<ApprovalState>,
    Path(token): Path<String>,
    Json(body): Json<Finish>,
) -> Response {
    let ceremony = match state.passkeys.take_set(&body.ceremony) {
        Ok(ceremony) => ceremony,
        Err(e) => return passkey_error(&e),
    };
    let binding = &ceremony.binding;
    if binding.token_hash != sha256_hex(&token) {
        return json_error(
            StatusCode::BAD_REQUEST,
            "this passkey prompt belongs to another request",
        );
    }
    let expires_at = binding.expires_at;
    let shown = ids_of(&binding.entries);
    // As for one request, everything that would refuse this whatever the passkey says is
    // checked before the assertion.
    let decision = match decide(&state, &token, &binding.entries, Some(expires_at)).await {
        Ok(decision) => decision,
        Err(refusal) => return *refusal,
    };
    if decision.digest != binding.digest {
        return json_error(StatusCode::CONFLICT, SHOWN_CHANGED);
    }
    for one in &decision.approved {
        // A release is looked up on GitHub again.
        if let Some(refusal) = release::recheck(&state, &one.view).await {
            let refused = std::slice::from_ref(&one.view.id);
            return about(refused, refusal.into_response());
        }
    }
    let assertion = match state.passkeys.finish_set(ceremony, &body.credential).await {
        Ok(assertion) => assertion,
        Err(e) => return passkey_error(&e),
    };
    let now = state.clock.now();
    let (count, denied) = (decision.approved.len(), decision.left_out.len());
    let mut chosen = Vec::with_capacity(count);
    for Approved { window, view, rule } in decision.approved {
        if view.destination.saves_rule() {
            let Some(rule) = rule else {
                return request_error(&RequestError::Internal("a permission without its rule"));
            };
            let gives = Gives::Rule(Box::new(rule));
            chosen.push(Chosen { id: view.id, gives });
            continue;
        }
        let grant = match grant::build_grant(&state, &view, window, now).await {
            Ok(grant) => grant,
            Err(refusal) => {
                return about(std::slice::from_ref(&view.id), refusal.into_response());
            }
        };
        let gives = Gives::Grant {
            window,
            grant: Box::new(grant),
            replaces: view.github.as_ref().map_or_default(|github| {
                let ends = github.replaces.iter();
                ends.map(|grant| grant.grant_id.clone()).collect()
            }),
            extent: rule.map_or(Extent::Whole, |plan| Extent::WholeWithRules(Box::new(plan))),
        };
        chosen.push(Chosen { id: view.id, gives });
    }
    let link = LinkHash::of_token(&token);
    let decided = state
        .requests
        .decide_set(&link, decision.agent, chosen, decision.left_out, assertion)
        .await;
    if let Err(e) = decided {
        return not_applied(&state, &token, &shown, Some(expires_at), e.into()).await;
    }
    tracing::info!(set = %decision.set, approved = count, denied, "set decided");
    done(if denied == 0 {
        "Approved.".to_owned()
    } else {
        format!(
            "Approved {count} of {}. The rest is denied.",
            count + denied
        )
    })
}

/// `POST /sets/{token}/deny`: denies all that still waits.
pub(super) async fn deny(State(state): State<AppState>, Path(token): Path<String>) -> Response {
    match state.requests.deny_set(&token).await {
        Err(RequestError::AlreadyDecided) => {
            let why = state.requests.why_set_over(&token).await;
            not_denied(why.map(|why| why.unwrap_or(NotPending::Unknown)))
        }
        denied => told_denied(denied),
    }
}
