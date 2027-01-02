//! Authorizing and storing automatic decisions. Upstream verification is
//! outside the database transaction. The rule and grant are rechecked at commit.

use sqlx::{PgConnection, Row as _};
use warden_broker_proto::github_token::GrantScope;
use warden_broker_proto::{
    Access, AgentName, AutomaticApproval, CreateRequest, CreatedResponse, GithubTokenAccess,
    GrantAccess, GrantView, Id, Window, fingerprint,
};

use super::fit::{Fit, fit};
use super::releases::{Taken, left_after};
use super::{
    ExactDetails, GithubScope, Rule, RuleScope, RuleTarget, enrolled_key, require_installation,
};
use crate::approval::grant::checked_grant;
use crate::audit::{AuditEvent, AutomaticallyApproved};
use crate::github_app;
use crate::policy::SshMode;
use crate::requests::create::Checked;
use crate::requests::github_permissions::{self, StoredPermissions, full_set};
use crate::requests::github_scope::{Resolution, resolution_event, resolution_of};
use crate::requests::insert::check_key_unbound;
use crate::requests::renewal::{refuse_unapproved, refuse_unreadable};
use crate::requests::transition::detached;
use crate::requests::{
    Destination, PendingView, RequestError, Requests, begin_recorded, commit_recorded,
    github_extras_of, github_permissions_of, limits, stored_view,
};
use crate::ssh_ca;

struct Candidate {
    file_managed: bool,
    narrow: bool,
    rule: Rule,
    grant: GrantView,
    resolution: Option<Resolution>,
    /// What a new grant takes from a rule for several releases.
    taken: Option<Taken>,
}

struct Decision {
    response: CreatedResponse,
    grant: GrantView,
    window: Window,
}

impl Decision {
    fn reused(&self) -> bool {
        self.response.automatic == Some(AutomaticApproval::Reused)
    }
}

pub(super) fn wrong_kind() -> RequestError {
    RequestError::Corrupt("automatic rule has the wrong kind".to_owned())
}

/// What a rule finds beside the grant that it would give.
#[derive(PartialEq, Eq)]
pub(super) enum Live {
    /// Nothing that matters to it.
    Vacant,
    /// The same grant, which the rule hands out again.
    Equivalent(Box<GrantView>),
    /// Another grant for the same thing, which only the owner replaces, or a release that its rule
    /// cannot give.
    NeedsReview,
}

impl Requests {
    /// A permission-specific mint has no reason to acquire the owner's entire
    /// default set. Only a reviewed installation rule can issue this grant.
    pub(crate) async fn installation_mint(
        &self,
        agent: &AgentName,
        key: &str,
        repo: &warden_broker_proto::release::RepoName,
        wanted: &warden_broker_proto::github_permissions::PermissionSet,
    ) -> Result<bool, RequestError> {
        if wanted.is_only_metadata() || !self.has_installation_rule(agent).await? {
            return Ok(false);
        }
        // Finding the rule for this owner can read the App, so it counts whatever the
        // rule turns out to cover.
        let place = self.reserve_mint(agent).await?;
        let Some(rule) = self
            .installation_rule(agent, key, repo.owner(), wanted)
            .await?
        else {
            return Ok(false);
        };
        let RuleTarget::Installation { permissions, .. } = &rule.scope.target else {
            return Ok(false);
        };
        if !permissions.permits(wanted) {
            return Ok(false);
        }
        let access = GithubTokenAccess::new(vec![repo.clone()], None, Some(wanted.clone()))
            .map_err(|_| RequestError::Internal("invalid installation token request"))?;
        let mut checked = Self::narrow_token_check(agent, &access, wanted);
        checked.place = Some(place);
        let request = CreateRequest {
            goal: warden_broker_proto::Goal::try_from(format!("GitHub token for {repo}"))
                .map_err(|_| RequestError::Internal("invalid token goal"))?,
            access: Access::GithubToken(access),
            session: None,
            link: None,
            window: Window::M15,
        };
        Ok(self
            .issue_for_rule(agent, key, &request, &checked, rule)
            .await?
            .is_some())
    }

    /// The enabled rule for exactly `access` that can still give `agent` with `key` a grant.
    pub(super) async fn usable_rule(
        &self,
        agent: &AgentName,
        key: &str,
        access: &Access,
    ) -> Result<Option<Rule>, RequestError> {
        let rule = self.matching_rule(agent, access).await?;
        Ok(rule.filter(|rule| rule.scope.is_usable(key, self.clock.now())))
    }

    pub(in crate::requests) async fn automatic_request(
        &self,
        agent: &AgentName,
        key: &str,
        request: &CreateRequest,
        checked: &Checked,
    ) -> Result<Option<CreatedResponse>, RequestError> {
        // One that has ended does not stand in the way of a rule for the installation.
        let exact = self.usable_rule(agent, key, &request.access).await?;
        let rule = if let Access::Release { repository, .. } = &request.access {
            // Nor does one for exactly this release that no longer fits it.
            if let Some(rule) = exact
                && let Some(created) = self
                    .issue_for_rule(agent, key, request, checked, rule)
                    .await?
            {
                return Ok(Some(created));
            }
            let Some(rule) = self.releases_rule(agent, key, repository).await? else {
                return Ok(None);
            };
            rule
        } else if let Some(rule) = exact {
            rule
        } else if let (Access::GithubToken(access), Some(permissions)) =
            (&request.access, &checked.permissions)
        {
            let Some(rule) = self
                .installation_rule(
                    agent,
                    key,
                    crate::requests::github_scope::owner(&access.repositories)?,
                    &permissions.full,
                )
                .await?
            else {
                return Ok(None);
            };
            rule
        } else {
            return Ok(None);
        };
        self.issue_for_rule(agent, key, request, checked, rule)
            .await
    }

    pub(super) async fn issue_for_rule(
        &self,
        agent: &AgentName,
        key: &str,
        request: &CreateRequest,
        checked: &Checked,
        mut rule: Rule,
    ) -> Result<Option<CreatedResponse>, RequestError> {
        let snapshot = &rule.scope;
        if snapshot.key_fingerprint != key
            || self.pending_in_slot(&checked.dedupe_key).await?.is_some()
        {
            return Ok(None);
        }
        let now = self.clock.now();
        let Some(window) = snapshot.window_at(request.window, now) else {
            return Ok(None);
        };
        // A scheduled read has none yet: its rule is found without reading the App.
        let mut checked = checked.clone();
        if checked.place.is_none() {
            checked.place = Some(self.reserve_mint(agent).await?);
        }
        let installation = matches!(snapshot.target, RuleTarget::Installation { .. });
        let file_managed = matches!(
            snapshot.target,
            RuleTarget::Installation {
                file_owner: Some(_),
                ..
            }
        );
        let id = Id::random();
        let view = |destination| PendingView {
            is_left: false,
            id: id.clone(),
            agent: agent.clone(),
            request: request.clone(),
            fingerprint: fingerprint(agent, request),
            destination,
            release: checked.release.clone(),
            github: None,
            api: None,
            operation: None,
            expires_at: self.pending_until(now),
        };
        let mut taken = None;
        let (grant, resolution) = match (&snapshot.target, &request.access, &checked.permissions) {
            (
                target @ (RuleTarget::Github(_) | RuleTarget::Installation { .. }),
                Access::GithubToken(access),
                Some(permissions),
            ) => {
                let Some((grant, resolution, concrete)) = self
                    .verified_github_grant(target, access, permissions, window, now)
                    .await?
                else {
                    if !installation {
                        self.mark_rule_for_review(rule.id, rule.generation).await?;
                    }
                    return Ok(None);
                };
                rule.scope.target = RuleTarget::Github(concrete);
                (grant, Some(resolution))
            }
            (target @ (RuleTarget::Exact(_) | RuleTarget::Releases(_)), access, None) => {
                let destination = self.destination(agent, access).await?;
                let exact = match fit(target, access, &destination, &checked)? {
                    Fit::Covered(exact, release) => {
                        taken = release;
                        exact
                    }
                    Fit::Changed => {
                        self.mark_rule_for_review(rule.id, rule.generation).await?;
                        return Ok(None);
                    }
                    Fit::Outside => return Ok(None),
                };
                let grant = self.exact_grant(&view(destination), window, now).await?;
                rule.scope.target = RuleTarget::Exact(*exact);
                (grant, None)
            }
            _ => return Err(wrong_kind()),
        };
        let candidate = Candidate {
            file_managed,
            narrow: checked
                .dedupe_key
                .starts_with(&format!("{agent}|installation|")),
            rule,
            grant,
            resolution,
            taken,
        };
        let (this, request) = (self.clone(), request.clone());
        detached(&self.background, async move {
            this.issue_automatic(id, &request, &checked, &candidate)
                .await
        })
        .await
    }

    /// The grant for exactly what `view` asks for. A release is checked against GitHub again.
    async fn exact_grant(
        &self,
        view: &PendingView,
        window: Window,
        now: i64,
    ) -> Result<GrantView, RequestError> {
        if view.release.is_some() {
            self.recheck_release(view).await?;
        }
        let ca = if matches!(&view.destination, Destination::Ssh(target) if target.mode != SshMode::Relay)
        {
            Some(self.backend.ssh_ca().await?)
        } else {
            None
        };
        checked_grant(view, self.relay(), ca.as_ref(), window, now)
            .map_err(|(context, _)| RequestError::Internal(context))
    }

    async fn verified_github_grant(
        &self,
        target: &RuleTarget,
        access: &GithubTokenAccess,
        permissions: &StoredPermissions,
        window: Window,
        now: i64,
    ) -> Result<Option<(GrantView, Resolution, GithubScope)>, RequestError> {
        let app = self
            .backend
            .github_app(crate::requests::github_scope::owner(&access.repositories)?)
            .await?;
        let policy = app.policy();
        let digest = policy.destination_digest();
        match target {
            RuleTarget::Github(snapshot)
                if snapshot.app_digest == digest
                    && snapshot.permissions == permissions.full
                    && snapshot.extras == access.extra_permissions
                    && !checks_changed(snapshot, &app) => {}
            RuleTarget::Installation {
                app_digest,
                installation_id,
                ..
            } if *app_digest == digest
                && *installation_id == app.installation_id()
                && target.reaches(&permissions.full, app.permissions()) => {}
            _ => return Ok(None),
        }
        let resolution = resolution_of(
            github_app::resolve(&self.github, &app, &access.repositories, now).await,
            None,
        )?;
        let Some(scope) = resolution.scope() else {
            return Ok(None);
        };
        let snapshot = match target {
            RuleTarget::Github(snapshot) if same_repositories(&scope, snapshot) => snapshot.clone(),
            RuleTarget::Installation { .. } => GithubScope {
                scheduled: None,
                repositories: scope.list().to_vec(),
                app_digest: digest,
                permissions: permissions.full.clone(),
                extras: access.extra_permissions.clone(),
            },
            _ => return Ok(None),
        };
        if matches!(target, RuleTarget::Installation { .. })
            && !app.permissions().permits_all(&permissions.full)
        {
            return Ok(None);
        }
        match require_installation(self, &app, &permissions.full, now).await {
            Ok(()) => {}
            Err(RequestError::Rejected(_)) => return Ok(None),
            Err(other) => return Err(other),
        }
        let duration = i64::try_from(window.secs())
            .map_err(|_| RequestError::Internal("grant window out of range"))?;
        let mut grant = policy.grant(scope, snapshot.permissions.clone(), snapshot.extras.clone());
        grant.scheduled = snapshot.scheduled;
        Ok(Some((
            GrantView {
                grant_id: Id::random(),
                not_before: now,
                not_after: now
                    .checked_add(duration)
                    .ok_or(RequestError::Internal("grant end out of range"))?,
                access: GrantAccess::GithubToken(grant),
                withheld: None,
            },
            resolution,
            snapshot,
        )))
    }

    async fn eligible_grant(
        &self,
        candidate: &Candidate,
        requested: &CreateRequest,
        checked: &Checked,
        at: i64,
    ) -> Result<Live, RequestError> {
        if candidate.file_managed {
            self.sync_github_file().await?;
        }
        let mut conn = self.pool.acquire().await?;
        if !candidate.current(&mut conn, requested, checked, at).await? {
            return Ok(Live::NeedsReview);
        }
        candidate.live(&mut conn, at).await
    }

    async fn issue_automatic(
        &self,
        id: Id,
        requested: &CreateRequest,
        checked: &Checked,
        candidate: &Candidate,
    ) -> Result<Option<CreatedResponse>, RequestError> {
        let _change = self.recorded_change.lock().await;
        let at = self.clock.now();
        let live = self
            .eligible_grant(candidate, requested, checked, at)
            .await?;
        let snapshot = &candidate.rule.scope;
        let grant = match &live {
            Live::Equivalent(grant) => GrantView::clone(grant),
            Live::NeedsReview => return Ok(None),
            Live::Vacant => candidate.grant.clone(),
        };
        let reused = matches!(live, Live::Equivalent(_));
        let fp = fingerprint(&snapshot.agent, requested);
        let granted = grant_window(&grant)?;

        let events = approval_events(&id, requested, checked, candidate, &grant, reused)?;

        if candidate.file_managed {
            self.sync_github_file().await?;
        }
        let mut tx = begin_recorded(&self.audit, &self.pool, &events).await?;
        let now = self.clock.now();
        if !candidate.current(&mut tx, requested, checked, now).await?
            || now < at
            || grant.not_after <= now
            || candidate.live(&mut tx, now).await? != live
        {
            return Err(RequestError::Contended);
        }
        limits::check(
            &mut tx,
            &self.limits,
            &snapshot.agent,
            limits::Asker::Agent(checked.place),
            &checked.dedupe_key,
            now,
        )
        .await?;
        limits::give_up(&mut tx, &snapshot.agent, checked.place).await?;
        // Counted before this decision is stored. A release that the rule does not have is not
        // given: the owner would not be told of it.
        let left = match &candidate.taken {
            Some(taken) if !reused => Some(
                left_after(&mut tx, &candidate.rule.id, candidate.rule.revision, taken)
                    .await?
                    .ok_or(RequestError::Internal("the rule cannot give this release"))?,
            ),
            Some(_) | None => None,
        };
        let decision = Decision {
            response: CreatedResponse {
                id,
                fingerprint: fp,
                created: Some(!reused),
                automatic: Some(if reused {
                    AutomaticApproval::Reused
                } else {
                    AutomaticApproval::Granted
                }),
                expires_at: None,
                rule_note: None,
            },
            grant,
            window: granted,
        };
        store_decision(&mut tx, requested, checked, candidate, &decision, now).await?;
        if !reused && checked.release.is_some() {
            crate::requests::release_approval::insert_steps(&mut tx, &decision.grant.grant_id)
                .await?;
        }
        commit_recorded(&self.audit, tx, events).await?;
        if let (Some(left), GrantAccess::Release(release)) = (left, &decision.grant.access) {
            self.tell_owner_of_release(&decision.response.id, &snapshot.agent, release, left)
                .await;
        }

        Ok(Some(decision.response))
    }
}

/// The audit entries of the approval that gives `grant` to the request `id`.
fn approval_events(
    id: &Id,
    requested: &CreateRequest,
    checked: &Checked,
    candidate: &Candidate,
    grant: &GrantView,
    reused: bool,
) -> Result<Vec<AuditEvent>, RequestError> {
    let snapshot = &candidate.rule.scope;
    let mut events = vec![AuditEvent::RequestCreated {
        id: id.clone(),
        agent: snapshot.agent.clone(),
        app_id: None,
        fingerprint: fingerprint(&snapshot.agent, requested),
        summary: format!(
            "{} for {}: {}",
            checked.subject, requested.window, requested.goal
        ),
        session: requested.session.as_ref().map(ToString::to_string),
        by: None,
    }];
    if let Some(resolution) = &candidate.resolution {
        events.push(resolution_event(id, resolution));
    }
    events.push(AuditEvent::AutomaticallyApproved(AutomaticallyApproved {
        id: id.clone(),
        grant_id: grant.grant_id.clone(),
        rule_id: candidate.rule.id.clone(),
        revision: candidate.rule.revision,
        requested_secs: requested.window.secs(),
        granted_secs: grant_window(grant)?.secs(),
        permissions: match &grant.access {
            GrantAccess::GithubToken(token) => github_permissions_of(token)?.to_string(),
            _ => checked.subject.clone(),
        },
        reused,
    }));
    if matches!(grant.access, GrantAccess::Ssh(_)) {
        events.push(AuditEvent::CertIssued {
            key_id: ssh_ca::key_id(&snapshot.agent, &grant.grant_id),
            grant_id: grant.grant_id.clone(),
            not_after: grant.not_after,
        });
    }
    Ok(events)
}

fn grant_window(grant: &GrantView) -> Result<Window, RequestError> {
    grant
        .not_after
        .checked_sub(grant.not_before)
        .and_then(|secs| Window::from_secs(secs).ok())
        .ok_or_else(|| RequestError::Corrupt("automatic grant duration is invalid".to_owned()))
}

async fn store_decision(
    conn: &mut PgConnection,
    request: &CreateRequest,
    checked: &Checked,
    candidate: &Candidate,
    decision: &Decision,
    now: i64,
) -> Result<(), RequestError> {
    let id = &decision.response.id;
    let agent = &candidate.rule.scope.agent;
    let grant = &decision.grant;
    sqlx::query(
        "INSERT INTO requests (id, agent, fingerprint, dedupe_key, body, approval_token_hash,
                    status, created_at, expires_at, decided_at, counted_by_set)
                 VALUES ($1, $2, $3, $4, $5, $6, 'approved', $7, $8, $9, $10)",
    )
    .bind(id.as_str())
    .bind(agent.as_str())
    .bind(decision.response.fingerprint.as_str())
    .bind(&checked.dedupe_key)
    .bind(serde_json::to_string(request)?)
    .bind(format!("automatic:{}", id.as_str()))
    .bind(now)
    .bind(grant.not_after)
    .bind(now)
    .bind(limits::Place::counts_by_set(checked.place))
    .execute(&mut *conn)
    .await?;
    if let Some(resolution) = &candidate.resolution {
        sqlx::query("INSERT INTO github_repositories (request_id, resolution) VALUES ($1, $2)")
            .bind(id.as_str())
            .bind(serde_json::to_string(resolution)?)
            .execute(&mut *conn)
            .await?;
    }
    if let Some(permissions) = &checked.permissions {
        github_permissions::store(conn, id, permissions).await?;
    }
    if let Some(facts) = &checked.release {
        sqlx::query("INSERT INTO release_facts (request_id, facts) VALUES ($1, $2)")
            .bind(id.as_str())
            .bind(serde_json::to_string(facts)?)
            .execute(&mut *conn)
            .await?;
    }
    if !decision.reused() {
        let duration = i64::try_from(decision.window.secs())
            .map_err(|_| RequestError::Internal("grant window out of range"))?;
        sqlx::query(
            "INSERT INTO grants (id, request_id, agent, window_secs, not_before, not_after, view)
                         VALUES ($1, $2, $3, $4, $5, $6, $7)",
        )
        .bind(grant.grant_id.as_str())
        .bind(id.as_str())
        .bind(agent.as_str())
        .bind(duration)
        .bind(grant.not_before)
        .bind(grant.not_after)
        .bind(serde_json::to_string(grant)?)
        .execute(&mut *conn)
        .await?;
    }
    sqlx::query(
        "INSERT INTO automatic_decisions (request_id, rule_id, revision, grant_id, reused)
                 VALUES ($1, $2, $3, $4, $5)",
    )
    .bind(id.as_str())
    .bind(candidate.rule.id.as_str())
    .bind(candidate.rule.revision)
    .bind(grant.grant_id.as_str())
    .bind(i64::from(decision.reused()))
    .execute(conn)
    .await?;
    Ok(())
}

fn checks_changed(snapshot: &GithubScope, app: &crate::policy::GithubAppKey) -> bool {
    if let Some(profile) = snapshot.scheduled {
        return snapshot.extras.is_some()
            || profile.permissions().as_ref().ok() != Some(&snapshot.permissions)
            || !app.permissions().permits_all(&snapshot.permissions);
    }
    snapshot
        .extras
        .as_ref()
        .is_some_and(|set| github_permissions::check_extras(set, app.permissions()).is_err())
        || !full_set(&app.permissions().default, snapshot.extras.as_ref())
            .is_ok_and(|checked| checked.full == snapshot.permissions)
}

fn same_repositories(scope: &GrantScope, snapshot: &GithubScope) -> bool {
    scope.list().len() == snapshot.repositories.len()
        && snapshot.repositories.iter().all(|repo| {
            scope
                .covering(&repo.name)
                .is_some_and(|found| found.id == repo.id)
        })
}

impl Candidate {
    async fn current(
        &self,
        conn: &mut PgConnection,
        request: &CreateRequest,
        checked: &Checked,
        now: i64,
    ) -> Result<bool, RequestError> {
        let snapshot = &self.rule.scope;
        let still_enabled: bool = sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM automatic_rules WHERE id = $1 AND generation = $2 AND revision = $3 AND state = 'enabled')
                         AND NOT EXISTS(SELECT 1 FROM requests WHERE dedupe_key = $4 AND status = 'pending')",
        )
        .bind(self.rule.id.as_str())
        .bind(self.rule.generation)
        .bind(self.rule.revision)
        .bind(&checked.dedupe_key)
        .fetch_one(&mut *conn)
        .await?;
        if !still_enabled
            || now < self.grant.not_before
            || self.grant.not_after <= now
            || enrolled_key(conn, &snapshot.agent).await?.as_ref()
                != Some(&snapshot.key_fingerprint)
            || snapshot.window_at(request.window, now).is_none()
        {
            return Ok(false);
        }
        if let Access::Ssh {
            target, public_key, ..
        } = &request.access
        {
            check_key_unbound(conn, &snapshot.agent, target, public_key, now).await?;
        }
        Ok(true)
    }

    async fn live(&self, conn: &mut PgConnection, now: i64) -> Result<Live, RequestError> {
        let live = live_beside(conn, &self.rule.scope, self.narrow, now).await?;
        if live == Live::Vacant
            && let Some(taken) = &self.taken
            && left_after(conn, &self.rule.id, self.rule.revision, taken)
                .await?
                .is_none()
        {
            return Ok(Live::NeedsReview);
        }
        Ok(live)
    }
}

/// What the live grants of its agent mean for a new one that the rule with `scope` gives at
/// `now`. `narrow` says whether that is for the permissions of one call. A read.
///
/// # Errors
/// Storage failures, and a live grant that cannot be read.
pub(super) async fn live_beside(
    conn: &mut PgConnection,
    scope: &RuleScope,
    narrow: bool,
    now: i64,
) -> Result<Live, RequestError> {
    let agent = &scope.agent;
    let kind = match &scope.target {
        RuleTarget::Exact(exact) => match &exact.details {
            // These grants may coexist. SSH must always bind a fresh ephemeral key.
            ExactDetails::Api(_) | ExactDetails::Ssh { .. } => return Ok(Live::Vacant),
            ExactDetails::CommitSigning(_) => "commit_signing",
            ExactDetails::Release { .. } => "release",
        },
        RuleTarget::Github(_) => "github_token",
        RuleTarget::Installation { .. }
        | RuleTarget::Operation(_)
        | RuleTarget::Call(_)
        | RuleTarget::Releases(_) => return Err(wrong_kind()),
    };
    refuse_unreadable(conn, agent, now).await?;
    let rows = sqlx::query(concat!(github_permissions::snapshot!(),
        "id, view, (SELECT dedupe_key FROM requests WHERE id = grants.request_id) AS request_slot FROM grants WHERE agent = $1 AND revoked_at IS NULL AND not_after > $2
                     AND json_extract(view, '$.access.kind') = $3"
    ))
    .bind(agent.as_str())
    .bind(now)
    .bind(kind)
    .fetch_all(&mut *conn)
    .await?;
    let mut answer = Live::Vacant;
    for row in rows {
        let view: String = row.try_get("view")?;
        let view = stored_view(&view)?;
        match (&view.access, &scope.target) {
            (GrantAccess::GithubToken(grant), RuleTarget::Github(snapshot)) => {
                refuse_unapproved(&row, agent)?;
                if row
                    .try_get::<String, _>("request_slot")?
                    .starts_with(&format!("{agent}|installation|"))
                    != narrow
                {
                    continue;
                }
                let wanted = GrantScope::Repositories(snapshot.repositories.clone());
                if grant.scheduled != snapshot.scheduled || !grant.repositories.overlaps(&wanted) {
                    continue;
                }
                if grant.repositories.is_legacy() {
                    return Ok(Live::NeedsReview);
                }
                if github_extras_of(grant)? != snapshot.extras {
                    continue;
                }
                if !same_repositories(&grant.repositories, snapshot)
                    || github_permissions_of(grant)? != snapshot.permissions
                    || grant.digest != snapshot.app_digest
                {
                    return Ok(Live::NeedsReview);
                }
            }
            (held, RuleTarget::Exact(exact)) => {
                if let (
                    GrantAccess::Release(old),
                    Access::Release {
                        repository, tag, ..
                    },
                ) = (held, &exact.access)
                    && (!old.repository.matches(repository) || old.tag != *tag)
                {
                    continue;
                }
                if !exact.is_same_as(held) {
                    return Ok(Live::NeedsReview);
                }
            }
            _ => return Ok(Live::NeedsReview),
        }
        if answer != Live::Vacant {
            return Ok(Live::NeedsReview);
        }
        answer = Live::Equivalent(Box::new(view));
    }
    Ok(answer)
}
