//! Owner-only review and passkey ceremony for automatic approval rules.

use std::sync::Arc;

use axum::Json;
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Redirect, Response};
use serde::{Deserialize, Serialize};
use warden_broker_proto::github_permissions::PermissionSet;
use warden_broker_proto::release::{ReleaseCount, RepoName};
use warden_broker_proto::{Access, AgentName, Id, Window};
use webauthn_rs::prelude::PublicKeyCredential;

use super::decision::call_ended;
use super::passkeys::{Assertion, PasskeyError};
use super::refusal::not_approved;
use super::{
    ApprovalState, CeremonyStarted, DESTINATION_CHANGED, check_policy, done, grant, internal_page,
    json_error, no_page, not_reviewable, pages, passkey_error, request_error,
};
use crate::AppState;
use crate::api::launch::AppCall;
use crate::launcher::words::{LEFT_SINCE, RULE_SAVED, SAVED_TOO};
use crate::requests::automatic::{
    Eligibility, REVIEWED_RULE_CHANGED, RULE_ALREADY_EXISTS, ReachKind, Rule, RuleInput, RuleList,
    RulePlan, SAVED_OPERATION,
};
use crate::requests::{
    AuditOutcome, Destination, Extent, LinkHash, PendingView, RequestError, is_unusable, sha256_hex,
};

#[derive(Deserialize, Default)]
pub(super) struct Settings {
    review: Option<usize>,
    edit: Option<Id>,
}

#[derive(Deserialize)]
pub(super) struct RuleForm {
    catalogue_revision: Option<String>,
    #[serde(default)]
    installation: Option<String>,
    #[serde(default)]
    scheduled: String,
    agent: AgentName,
    repositories: String,
    extras: String,
    cap: Window,
    expires_at: Option<i64>,
    replace: Option<Id>,
    /// The releases left from now on, for a rule for the next releases.
    releases: Option<ReleaseCount>,
}

#[derive(Deserialize)]
pub(super) struct RequestForm {
    window: Option<Window>,
    cap: Option<Window>,
    expires_at: Option<i64>,
    reach: Option<ReachKind>,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct RequestApproval {
    token: String,
    window: Window,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct ReviewInput {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    catalogue_revision: Option<String>,
    rule: RuleInput,
    approval: Option<RequestApproval>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Begin {
    input: ReviewInput,
    digest: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Finish {
    input: ReviewInput,
    ceremony: Id,
    credential: PublicKeyCredential,
}

struct Review {
    plan: RulePlan,
    pending: Option<PendingView>,
    digest: String,
}

/// Log the rules that cannot be read, without the parser's error, which can quote them.
pub(super) fn log_unreadable(rules: &RuleList) {
    for rule in &rules.unreadable {
        let rule = rule.id.as_ref().map(Id::as_str);
        tracing::warn!(rule, "a saved rule cannot be read");
    }
}

/// `GET /automatic`. What cannot be read must not keep the owner from ending the rules
/// that can, so the page then comes up with those and offers nothing that adds access.
pub(super) async fn page(State(state): State<AppState>, Query(form): Query<Settings>) -> Response {
    let entries = state.requests.github_entries().await;
    let rules = match state.requests.listed_rules().await {
        Ok(rules) => rules,
        Err(e) => return internal_page("automatic approvals", &e),
    };
    log_unreadable(&rules);
    // The file is not applied to a rule that cannot be read. Any other failure is an error.
    let entries = match entries {
        Ok(entries) => Some(entries),
        Err(_) if !rules.unreadable.is_empty() => None,
        Err(e) => return request_error(&e),
    };
    // By an unusable clock nothing can be enabled, so there is nothing to review or edit.
    let form = if state.clock.usable_now().is_some() {
        form
    } else {
        Settings::default()
    };
    if let (Some(index), Some(entries)) = (form.review, &entries) {
        let Some(entry) = entries.as_ref().and_then(|rows| rows.get(index)) else {
            return json_error(
                StatusCode::NOT_FOUND,
                "this entry is not in a readable GitHub file; reload the page",
            );
        };
        return render_review(
            &state,
            ReviewInput {
                catalogue_revision: None,
                rule: entry.input(),
                approval: None,
            },
        )
        .await;
    }
    let agents = crate::agents::list(&state.pool)
        .await
        .inspect_err(|e| tracing::error!(error = %e, "the agents cannot be read"))
        .ok();
    let now = state.clock.now();
    let stoppable = |damaged| {
        pages::automatic::stoppable(&rules.readable, &rules.unreadable, damaged, now)
            .into_response()
    };
    let (Some(entries), Some(agents), true) = (&entries, &agents, rules.unreadable.is_empty())
    else {
        return stoppable(true);
    };
    if is_unusable(now) {
        return stoppable(false);
    }
    let edit = form
        .edit
        .as_ref()
        .and_then(|id| rules.readable.iter().find(|rule| &rule.id == id));
    if form.edit.is_some() && edit.is_none() {
        return rule_gone();
    }
    if let Some(Err(e)) = edit.map(Rule::check_has_form) {
        return request_error(&e);
    }
    pages::automatic::page(&rules.readable, agents, edit, now, entries.as_deref()).into_response()
}

pub(super) async fn version(
    State(state): State<AppState>,
    Path((id, revision)): Path<(Id, i64)>,
) -> Response {
    match state.requests.automatic_version(&id, revision).await {
        Ok(version) => {
            pages::automatic::version(&id, revision, &version, state.clock.now()).into_response()
        }
        Err(RequestError::NotFound) => {
            json_error(StatusCode::NOT_FOUND, "this rule version does not exist")
        }
        Err(e) => request_error(&e),
    }
}

pub(super) async fn review(
    State(state): State<AppState>,
    Query(form): Query<RuleForm>,
) -> Response {
    if state.clock.usable_now().is_none() {
        // It says why, and lists the rules that can still be stopped.
        return page(State(state), Query(Settings::default())).await;
    }
    let input = match parse_form(form) {
        Ok(input) => input,
        Err(e) => return request_error(&e),
    };
    render_review(&state, input).await
}

fn parse_form(form: RuleForm) -> Result<ReviewInput, RequestError> {
    let repositories = form
        .repositories
        .split(|c: char| c.is_whitespace() || c == ',')
        .filter(|part| !part.is_empty())
        .map(str::parse::<RepoName>)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| RequestError::Rejected(e.to_string()))?;
    let extras = if form.extras.trim().is_empty() {
        None
    } else {
        Some(
            PermissionSet::parse(form.extras.trim())
                .map_err(|e| RequestError::Rejected(e.to_string()))?,
        )
    };
    if form.installation.is_some()
        && match form.scheduled.as_str() {
            "all" => !form.extras.trim().is_empty(),
            "selected" => extras.is_none(),
            _ => true,
        }
    {
        return Err(RequestError::Rejected(
            "Choose all or enter the selected permissions".to_owned(),
        ));
    }
    Ok(ReviewInput {
        catalogue_revision: form.catalogue_revision.filter(|r| !r.is_empty()),
        rule: RuleInput {
            installation: form.installation.clone(),
            scheduled: match form.scheduled.as_str() {
                "all" | "selected" if form.installation.is_some() => None,
                "" => None,
                "reviews" => Some(warden_broker_proto::github_token::ReadProfile::Reviews),
                "issues" => Some(warden_broker_proto::github_token::ReadProfile::Issues),
                _ => return Err(RequestError::Rejected("unknown GitHub access".to_owned())),
            },
            agent: form.agent,
            repositories,
            extras,
            cap: form.cap,
            expires_at: form.expires_at,
            replace: form.replace,
            reach: None,
            releases: form.releases,
        },
        approval: None,
    })
}

pub(super) async fn for_request(
    State(state): State<AppState>,
    Path(token): Path<String>,
    Query(form): Query<RequestForm>,
) -> Response {
    if let Some(wrong) = super::clock_wrong_page(&state) {
        return wrong;
    }
    let view = match state.requests.pending_for_token(&token).await {
        Ok(view) => view,
        // A tap on the page of the request leads here, maybe after the request ended.
        Err(e @ RequestError::NotFound) => return no_page(&state, &token, e).await,
        Err(e) => return request_error(&e),
    };
    // A hidden body has its own page regardless of passkey enrolment.
    // prepare checks the full eligibility, including the saved rules.
    if Eligibility::of(&view, true) == Eligibility::NotShown {
        let page = pages::call_rule::not_possible(&token);
        return (StatusCode::BAD_REQUEST, page).into_response();
    }
    let is_over = form.expires_at.is_some_and(|end| end <= state.clock.now());
    if is_over && matches!(view.destination, Destination::Call(_)) {
        let page = pages::call_rule::end_is_over(&token, form.reach);
        return (StatusCode::BAD_REQUEST, page).into_response();
    }
    let window = form.window.unwrap_or(view.request.window);
    let rule = RuleInput {
        reach: form.reach,
        ..rule_from_request(&view, form.cap.unwrap_or(Window::M15), form.expires_at)
    };
    let input = ReviewInput {
        catalogue_revision: None,
        rule,
        approval: Some(RequestApproval { token, window }),
    };
    let call = input.approval.as_ref().filter(|_| view.operation.is_some());
    match (prepare(&state, &input).await, call) {
        (Ok(reviewed), _) => render_prepared(&input, &reviewed),
        // The call can end between reading the link and preparing its review.
        (Err(e @ RequestError::NotFound), Some(approval)) => {
            no_page(&state, &approval.token, e).await
        }
        // Either eligibility or the later plan check found a duplicate. Let
        // the original page show the current choices, even if the rule changes again.
        (Err(RequestError::Rejected(why)), Some(approval))
            if matches!(why.as_str(), SAVED_OPERATION | RULE_ALREADY_EXISTS) =>
        {
            Redirect::to(&format!("/approve/{}", approval.token)).into_response()
        }
        (Err(e), _) => not_prepared(&state, &input, &e).await,
    }
}

pub(super) fn rule_from_request(
    view: &PendingView,
    cap: Window,
    expires_at: Option<i64>,
) -> RuleInput {
    let (repositories, extras) = match &view.request.access {
        Access::GithubToken(token) => (token.repositories.clone(), token.extra_permissions.clone()),
        _ => (Vec::new(), None),
    };
    RuleInput {
        installation: None,
        scheduled: None,
        agent: view.agent.clone(),
        repositories,
        extras,
        cap,
        expires_at,
        replace: None,
        reach: None,
        releases: None,
    }
}

/// The answer about a rule that was removed, or never existed.
fn rule_gone() -> Response {
    json_error(StatusCode::NOT_FOUND, "this rule no longer exists")
}

/// The answer to a passkey prompt for a review of the request `pending` that no longer holds.
fn review_changed(pending: Option<&PendingView>) -> Response {
    let changed = if pending.is_some_and(|view| view.is_left) {
        LEFT_SINCE
    } else {
        REVIEWED_RULE_CHANGED
    };
    json_error(StatusCode::CONFLICT, changed)
}

/// Whether `error`, from [`prepare`], says that the rule `input` edits is gone. An edit
/// never comes with a request to approve.
fn edits_missing_rule(input: &ReviewInput, error: &RequestError) -> bool {
    matches!(error, RequestError::NotFound)
        && input.approval.is_none()
        && input.rule.replace.is_some()
}

/// The answer to an owner who reviewed `input`, when it can no longer be prepared.
async fn reviewed_error(state: &AppState, input: &ReviewInput, error: &RequestError) -> Response {
    if edits_missing_rule(input, error) {
        json_error(StatusCode::CONFLICT, REVIEWED_RULE_CHANGED)
    } else {
        not_prepared(state, input, error).await
    }
}

/// The answer when [`prepare`] of `input` failed with `error`.
async fn not_prepared(state: &AppState, input: &ReviewInput, error: &RequestError) -> Response {
    match &input.approval {
        Some(approval) => not_reviewable(state, &LinkHash::of_token(&approval.token), error).await,
        None => request_error(error),
    }
}

async fn render_review(state: &AppState, input: ReviewInput) -> Response {
    let reviewed = match prepare(state, &input).await {
        Ok(reviewed) => reviewed,
        Err(e) if edits_missing_rule(&input, &e) => return rule_gone(),
        Err(e) => return not_prepared(state, &input, &e).await,
    };
    render_prepared(&input, &reviewed)
}

fn render_prepared(input: &ReviewInput, reviewed: &Review) -> Response {
    let json = match serde_json::to_string(input) {
        Ok(json) => json,
        Err(e) => return internal_page("automatic approval review", &e),
    };
    if let Some((approval, view)) = input.approval.as_ref().zip(reviewed.pending.as_ref())
        && let Some(of_call) = pages::call_rule::ForCall::of(&reviewed.plan, view)
    {
        let page = of_call.review(&approval.token, &reviewed.digest, &json);
        return page.into_response();
    }
    let approval = input
        .approval
        .as_ref()
        .zip(reviewed.pending.as_ref())
        .map(|(approval, view)| (approval.window, view, approval.token.as_str()));
    pages::automatic::review(&reviewed.plan, &reviewed.digest, &json, approval).into_response()
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct PermissionQuery {
    owner: String,
}

async fn discover(
    state: &AppState,
    owner: &str,
) -> Result<(String, crate::github_app::catalogue::Catalogue), RequestError> {
    let sample = format!("{owner}/example")
        .parse::<RepoName>()
        .map_err(|_| RequestError::Rejected("invalid GitHub account".into()))?;
    let app = state.backend.github_app(sample.owner()).await?;
    let catalogue = state
        .github
        .catalogue(&app, sample.owner(), state.clock.now())
        .await
        .map_err(|_| RequestError::GithubUnavailable)?;
    let revision = sha256_hex(&serde_json::to_string(&(
        app.policy().destination_digest(),
        &catalogue.permissions,
        catalogue.reference_complete,
    ))?);
    Ok((revision, catalogue))
}

pub(super) async fn permissions(
    State(state): State<AppState>,
    Query(query): Query<PermissionQuery>,
) -> Response {
    match discover(&state, &query.owner).await {
        Ok((revision, catalogue)) => {
            Json(serde_json::json!({"version":1,"revision":revision,"catalogue":catalogue}))
                .into_response()
        }
        Err(error) => request_error(&error),
    }
}

async fn prepare(state: &AppState, input: &ReviewInput) -> Result<Review, RequestError> {
    if let Some(expected) = &input.catalogue_revision {
        let owner = input
            .rule
            .installation
            .as_deref()
            .or_else(|| input.rule.repositories.first().map(RepoName::owner))
            .ok_or_else(|| RequestError::Rejected(DESTINATION_CHANGED.to_owned()))?;
        let (revision, catalogue) = discover(state, owner).await?;
        if &revision != expected
            || input
                .rule
                .extras
                .as_ref()
                .is_some_and(|set| !catalogue.accepts(set, input.rule.installation.is_none()))
        {
            return Err(RequestError::Rejected(
                "GitHub permissions changed. Refresh and review the rule again.".into(),
            ));
        }
    }
    let pending = if let Some(approval) = &input.approval {
        let view = state.requests.pending_for_token(&approval.token).await?;
        match state.requests.rule_eligibility(&view).await? {
            Eligibility::PasskeyOnly => return Err(RequestError::PasskeyEachTime),
            other => {
                if let Some(reason) = other.reason() {
                    return Err(RequestError::Rejected(reason));
                }
            }
        }
        let expected = RuleInput {
            reach: input.rule.reach,
            ..rule_from_request(&view, input.rule.cap, input.rule.expires_at)
        };
        if view
            .provider_window()
            .is_some_and(|max| approval.window > max.min(input.rule.cap))
        {
            return Err(RequestError::Rejected(
                "window exceeds provider approval".into(),
            ));
        }
        let is_call = view.operation.is_some() || matches!(view.destination, Destination::Call(_));
        if is_call && approval.window != view.request.window {
            return Err(RequestError::Rejected(
                "a call is approved once, not for a time".to_owned(),
            ));
        }
        if input.rule != expected {
            return Err(RequestError::Rejected(DESTINATION_CHANGED.to_owned()));
        }
        check_policy(&view, state.requests.relay()).map_err(RequestError::Rejected)?;
        Some(view)
    } else {
        None
    };
    let plan = match &pending {
        Some(view)
            if input.rule.reach.is_some() || matches!(view.destination, Destination::Call(_)) =>
        {
            let requests = &state.requests;
            requests.prepare_call_rule(state, &input.rule, view).await?
        }
        _ => {
            let requests = &state.requests;
            requests.prepare_rule(&input.rule, pending.as_ref()).await?
        }
    };
    let mut plan_digest = plan.digest()?;
    if let Some(revision) = &input.catalogue_revision {
        plan_digest = sha256_hex(&serde_json::to_string(&(plan_digest, revision))?);
    }
    let digest = if let Some((approval, view)) = input.approval.as_ref().zip(pending.as_ref()) {
        sha256_hex(&serde_json::to_string(&(
            plan_digest,
            view.id.as_str(),
            view.destination_digest(),
            view.fingerprint.as_str(),
            sha256_hex(&approval.token),
            approval.window,
        ))?)
    } else {
        plan_digest
    };
    Ok(Review {
        plan,
        pending,
        digest,
    })
}

pub(super) async fn begin(State(state): State<ApprovalState>, Json(body): Json<Begin>) -> Response {
    let reviewed = match prepare(&state, &body.input).await {
        Ok(reviewed) => reviewed,
        Err(e) => return reviewed_error(&state, &body.input, &e).await,
    };
    if reviewed.digest != body.digest {
        let changed = match &reviewed.pending {
            Some(view) if view.is_left => LEFT_SINCE,
            Some(_) => DESTINATION_CHANGED,
            None => REVIEWED_RULE_CHANGED,
        };
        return json_error(StatusCode::CONFLICT, changed);
    }
    if let Some(view) = &reviewed.pending
        && let Some(refusal) = call_ended(&state, view).await
    {
        return refusal.into_response();
    }
    match state.passkeys.begin_automatic_rule(reviewed.digest).await {
        Ok((ceremony, options)) => Json(CeremonyStarted { ceremony, options }).into_response(),
        Err(e) => passkey_error(&e),
    }
}

pub(super) async fn finish(
    State(state): State<ApprovalState>,
    Json(body): Json<Finish>,
) -> Response {
    let reviewed = match prepare(&state, &body.input).await {
        Ok(reviewed) => reviewed,
        Err(e) => return reviewed_error(&state, &body.input, &e).await,
    };
    if let Some(view) = &reviewed.pending {
        if let Some(refusal) = super::release::recheck(&state, view).await {
            return refusal.into_response();
        }
        if let Some(refusal) = call_ended(&state, view).await {
            return refusal.into_response();
        }
    }
    let assertion = match state
        .passkeys
        .finish_automatic_rule(&body.ceremony, &reviewed.digest, &body.credential)
        .await
    {
        Ok(assertion) => assertion,
        // The passkey prompt was for a review that no longer holds.
        Err(PasskeyError::WrongCeremony) => {
            return review_changed(reviewed.pending.as_ref());
        }
        Err(e) => return passkey_error(&e),
    };
    let result = if let Some((approval, view)) = body.input.approval.zip(reviewed.pending) {
        let link = LinkHash::of_token(&approval.token);
        if let Some(call) = view.operation {
            let rules = Some(reviewed.plan);
            let approved = state
                .requests
                .approve_operation(&state, &link, &view.id, call, assertion, rules)
                .await;
            return match approved {
                Ok(()) => done("Automatic approval enabled."),
                Err(e) => not_approved(&state, &link, view.expires_at, e)
                    .await
                    .into_response(),
            };
        }
        if let Destination::Call(held) = &view.destination {
            return approve_app_call(&state, (&link, &view), held, reviewed.plan, assertion).await;
        }
        if view.destination.saves_rule() {
            let approved = state
                .requests
                .approve_permission(&link, &view.id, reviewed.plan, assertion)
                .await;
            return match approved {
                Ok(_) => done("Automatic approval enabled."),
                Err(e) => not_approved(&state, &link, view.expires_at, e)
                    .await
                    .into_response(),
            };
        }
        let grant =
            match grant::build_grant(&state, &view, approval.window, state.clock.now()).await {
                Ok(grant) => grant,
                Err(refusal) => return refusal.into_response(),
            };
        let replaces: Vec<Id> = view.github.as_ref().map_or_else(Vec::new, |github| {
            github
                .replaces
                .iter()
                .map(|grant| grant.grant_id.clone())
                .collect()
        });
        let approved = state
            .requests
            .mark_approved_to(
                &link,
                approval.window,
                grant,
                assertion,
                &replaces,
                Extent::WholeWithRules(Box::new(reviewed.plan)),
            )
            .await;
        if let Err(e) = approved {
            return not_approved(&state, &link, view.expires_at, e)
                .await
                .into_response();
        }
        Ok(())
    } else {
        state
            .requests
            .enable_automatic_rules(reviewed.plan, assertion)
            .await
    };
    match result {
        Ok(()) => done("Automatic approval enabled."),
        // The owner's input was fine when reviewed: what it applies to changed since.
        Err(RequestError::Rejected(message)) => json_error(StatusCode::CONFLICT, message),
        Err(e) => request_error(&e),
    }
}

/// Approve `held`, the call that a trusted app asks for with the request in `view` behind `link`, and
/// save the rule of `plan` with that.
async fn approve_app_call(
    state: &AppState,
    (link, view): (&LinkHash, &PendingView),
    held: &Arc<AppCall>,
    plan: RulePlan,
    assertion: Assertion,
) -> Response {
    let Access::Call(access) = &view.request.access else {
        return request_error(&RequestError::Internal("a request for another kind"));
    };
    let (of, held, rules) = ((link, &view.id, view.is_left), held.clone(), Some(plan));
    let approved = state
        .requests
        .approve_call(state, of, held, access, assertion.into(), rules)
        .await;
    match approved {
        Ok(_) => done(if view.is_left { RULE_SAVED } else { SAVED_TOO }),
        Err(e) => not_approved(state, link, view.expires_at, e)
            .await
            .into_response(),
    }
}

pub(super) async fn pause(State(state): State<AppState>, Path(id): Path<Id>) -> Response {
    stop(&state, id, false).await
}

pub(super) async fn delete(State(state): State<AppState>, Path(id): Path<Id>) -> Response {
    stop(&state, id, true).await
}

async fn stop(state: &AppState, id: Id, deleted: bool) -> Response {
    // Only for the words: a rule that cannot be read is stopped all the same.
    let rule = state.requests.automatic_rule(&id).await.ok();
    let scope = rule.as_ref().map(|rule| &rule.scope);
    let message = pages::rule_ending::after(
        scope.map(|scope| &scope.target),
        scope.map_or("", |scope| &scope.key_fingerprint),
        deleted,
    );
    match state.requests.stop_automatic_rule(id, deleted).await {
        Ok(AuditOutcome::Recorded) => done(message),
        Ok(AuditOutcome::Missing) => done(format!(
            "{message} Audit entries are waiting to be written."
        )),
        Err(RequestError::NotFound) => rule_gone(),
        Err(e) => request_error(&e),
    }
}
