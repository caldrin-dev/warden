//! Owner-authorized approval rules. The durable versions record what
//! the owner saw. Only the current enabled version may authorize a request.

use serde::{Deserialize, Serialize};
use sqlx::{Row as _, SqliteConnection};
use warden_broker_proto::github_permissions::PermissionSet;
use warden_broker_proto::github_token::{GrantRepository, MAX_REPOSITORIES};
use warden_broker_proto::release::RepoName;
use warden_broker_proto::{Access, AgentName, Id, Window};

use super::github_permissions::{check_extras, extras_slot, full_set, not_allowed_text};
use super::github_scope::{Resolution, resolution_of};
use super::grants::revoke_request_of;
use super::revocation::{StoredEntries, commit_with_entries};
use super::transition::detached;
use super::{
    AuditOutcome, PendingView, RequestError, Requests, begin, note_if_not_applied, over_by, parse,
    record, sha256_hex,
};
use crate::{audit::AuditEvent, github_app};

mod file;
mod issue;
pub(crate) use file::FileEntry;
mod listed;
mod scheduled;
mod scope;

pub(crate) use listed::{RuleList, UnreadableRule};
pub(crate) use scope::{
    ExactDetails, ExactScope, GithubScope, InstallationPermissions, RuleTarget,
};

/// What the owner is told when a rule they are saving is no longer what they reviewed:
/// edited, paused or removed since, or its access is no longer the same.
pub(crate) const REVIEWED_RULE_CHANGED: &str = "the rule or its access changed after you \
                                                reviewed it, so nothing was saved; reload and \
                                                review it again";

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct RuleInput {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub installation: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scheduled: Option<warden_broker_proto::github_token::ReadProfile>,
    pub agent: AgentName,
    pub repositories: Vec<RepoName>,
    pub extras: Option<PermissionSet>,
    pub cap: Window,
    pub expires_at: Option<i64>,
    pub replace: Option<Id>,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct RuleScope {
    pub agent: AgentName,
    pub key_fingerprint: String,
    pub target: RuleTarget,
    pub cap: Window,
    pub expires_at: Option<i64>,
}

impl RuleScope {
    fn window_at(&self, asked: Window, now: i64) -> Option<Window> {
        let requested = i64::try_from(asked.min(self.cap).secs()).ok()?;
        let remaining = self
            .expires_at
            .map_or(requested, |end| end.saturating_sub(now));
        Window::from_secs(requested.min(remaining) / 60 * 60).ok()
    }

    fn validate(&self, now: i64) -> Result<(), RequestError> {
        if self.cap > Window::H1 || self.window_at(self.cap, now).is_none() {
            return Err(refused(
                "choose a cap up to one hour and an end date in the future",
            ));
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(crate) struct RulePlan {
    pub scopes: Vec<RuleScope>,
    replacement: Option<Replacement>,
}

#[cfg(test)]
pub(crate) fn page_fixture() -> (Rule, RulePlan) {
    let scope = RuleScope {
        agent: "build-agent".parse().unwrap(),
        key_fingerprint: "SHA256:AAABBBCCCDDDEEEFFFGGGHHHIIIJJJKKKLLLMMMNNNOOO".to_owned(),
        target: RuleTarget::Github(GithubScope {
            scheduled: None,
            repositories: vec![GrantRepository {
                name: "example-owner/example-repo".parse().unwrap(),
                id: 1001,
            }],
            app_digest: "1".repeat(64),
            permissions: PermissionSet::parse("contents:write,pull_requests:write,checks:read")
                .unwrap(),
            extras: Some(PermissionSet::parse("checks:read").unwrap()),
        }),
        cap: Window::M15,
        expires_at: None,
    };
    let plan = RulePlan {
        scopes: vec![scope.clone()],
        replacement: None,
    };
    let rule = Rule {
        id: "3".repeat(32).parse().unwrap(),
        revision: 1,
        scope,
        state: "enabled".to_owned(),
        generation: 1,
    };
    (rule, plan)
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
struct Replacement {
    id: Id,
    generation: i64,
    revision: i64,
}

impl RulePlan {
    pub(crate) fn digest(&self) -> Result<String, RequestError> {
        Ok(sha256_hex(&serde_json::to_string(self)?))
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Rule {
    pub id: Id,
    pub revision: i64,
    pub scope: RuleScope,
    pub state: String,
    generation: i64,
}

impl Rule {
    fn from_row(row: &sqlx::sqlite::SqliteRow) -> Result<Self, RequestError> {
        let scope: String = row.try_get("scope")?;
        let mut scope = RuleScope::decode(&scope)?;
        file::apply_limit(&mut scope, row.try_get("file_limit")?)?;
        Ok(Self {
            id: parse(row, "id")?,
            revision: row.try_get("revision")?,
            scope,
            state: row.try_get("state")?,
            generation: row.try_get("generation")?,
        })
    }
}

fn refused(message: &str) -> RequestError {
    RequestError::Rejected(message.to_owned())
}

async fn enrolled_key(
    conn: &mut SqliteConnection,
    agent: &AgentName,
) -> Result<Option<String>, RequestError> {
    Ok(sqlx::query_scalar(
        "SELECT key_fingerprint FROM agent_identities
         WHERE name = ? AND auth_kind IN ('ssh-key','device') AND revoked_at IS NULL",
    )
    .bind(agent.as_str())
    .fetch_optional(conn)
    .await?)
}

impl Requests {
    /// Only an identity bound to a signing key or trusted device can own a rule.
    pub(crate) async fn can_remember(&self, agent: &AgentName) -> Result<bool, RequestError> {
        Ok(enrolled_key(&mut *self.pool.acquire().await?, agent)
            .await?
            .is_some())
    }

    pub(crate) async fn automatic_grant_key_matches(
        &self,
        grant: &Id,
        agent: &AgentName,
        presented: Option<&str>,
    ) -> Result<bool, RequestError> {
        let row = sqlx::query(
            "SELECT v.scope, a.key_fingerprint AS enrolled, g.revoked_at
             FROM automatic_decisions d JOIN grants g ON g.id = d.grant_id
             JOIN agent_identities a ON a.name = g.agent
             LEFT JOIN automatic_rule_versions v ON v.rule_id = d.rule_id AND v.revision = d.revision
             WHERE d.grant_id = ? AND d.reused = 0",
        )
        .bind(grant.as_str())
        .fetch_optional(&self.pool)
        .await?;
        let Some(row) = row else { return Ok(true) };
        let stored: String = row.try_get("scope")?;
        let scope = RuleScope::decode(&stored)?;
        let enrolled: Option<String> = row.try_get("enrolled")?;
        let revoked_at: Option<i64> = row.try_get("revoked_at")?;
        Ok(revoked_at.is_none()
            && scope.agent == *agent
            && presented == Some(scope.key_fingerprint.as_str())
            && enrolled.as_ref() == Some(&scope.key_fingerprint))
    }

    pub(crate) async fn automatic_rule(&self, id: &Id) -> Result<Rule, RequestError> {
        let row = sqlx::query(
            "SELECT * FROM current_automatic_rules WHERE id = ? AND state != 'deleted'",
        )
        .bind(id.as_str())
        .fetch_optional(&self.pool)
        .await?
        .ok_or(RequestError::NotFound)?;
        Rule::from_row(&row)
    }

    pub(crate) async fn automatic_version(
        &self,
        id: &Id,
        revision: i64,
    ) -> Result<RuleScope, RequestError> {
        let scope: String = sqlx::query_scalar(
            "SELECT scope FROM automatic_rule_versions WHERE rule_id = ? AND revision = ?",
        )
        .bind(id.as_str())
        .bind(revision)
        .fetch_optional(&self.pool)
        .await?
        .ok_or(RequestError::NotFound)?;
        RuleScope::decode(&scope)
    }

    pub(crate) async fn prepare_rule(
        &self,
        input: &RuleInput,
        pending: Option<&PendingView>,
    ) -> Result<RulePlan, RequestError> {
        let now = self.clock.now();
        let mut existing = if let Some(id) = &input.replace {
            if pending.is_some() || input.repositories.len() > 1 {
                return Err(refused("edit one rule at a time"));
            }
            Some(self.automatic_rule(id).await?)
        } else {
            None
        };
        let key_fingerprint = enrolled_key(&mut *self.pool.acquire().await?, &input.agent)
            .await?
            .ok_or_else(|| refused("choose an active key-signed agent or enrolled device"))?;
        if pending.is_some_and(|view| view.agent != input.agent) {
            return Err(refused("the requesting agent changed"));
        }
        if input.scheduled.is_some()
            && (input.extras.is_some()
                || pending.is_some()
                || existing.is_some()
                || input.repositories.is_empty())
        {
            return Err(refused(
                "scheduled reads require a separate repository rule without extras",
            ));
        }
        let targets = if let Some(owner) = &input.installation {
            if pending.is_some()
                || input.scheduled.is_some()
                || !input.repositories.is_empty()
                || existing.is_some()
            {
                return Err(refused("choose a separate installation rule"));
            }
            vec![
                self.installation_target(input, owner, &mut existing, now)
                    .await?,
            ]
        } else if !input.repositories.is_empty() {
            self.github_targets(input, pending, now).await?
        } else if input.extras.is_some() {
            return Err(refused("choose at least one GitHub repository"));
        } else if let Some(view) = pending {
            vec![RuleTarget::Exact(ExactScope::new(
                &view.request.access,
                &view.destination,
                view.release.as_ref(),
            )?)]
        } else if let Some(rule) = &existing {
            if matches!(
                rule.scope.target,
                RuleTarget::Installation {
                    file_owner: Some(_),
                    ..
                }
            ) || (self.github_rules.get().is_some()
                && matches!(rule.scope.target, RuleTarget::Installation { .. }))
            {
                return Err(refused("review the GitHub configuration file instead"));
            }
            // Limit-only edits preserve the exact destination. Issuance
            // still checks current policy and marks drift for review.
            if rule.scope.agent != input.agent {
                return Err(refused("the requesting agent changed"));
            }
            vec![rule.scope.target.clone()]
        } else {
            return Err(refused("choose one to ten GitHub repositories"));
        };
        let plan = RulePlan {
            scopes: targets
                .into_iter()
                .map(|target| RuleScope {
                    agent: input.agent.clone(),
                    key_fingerprint: key_fingerprint.clone(),
                    target,
                    cap: input.cap,
                    expires_at: input.expires_at,
                })
                .collect(),
            replacement: existing.map(|rule| Replacement {
                id: rule.id,
                generation: rule.generation,
                revision: rule.revision,
            }),
        };
        let mut conn = self.pool.acquire().await?;
        check_plan(&mut conn, &plan, now).await?;
        Ok(plan)
    }

    async fn github_targets(
        &self,
        input: &RuleInput,
        pending: Option<&PendingView>,
        now: i64,
    ) -> Result<Vec<RuleTarget>, RequestError> {
        if input.repositories.len() > MAX_REPOSITORIES {
            return Err(refused("choose one to ten GitHub repositories"));
        }
        let app = self
            .backend
            .github_app(super::github_scope::owner(&input.repositories)?)
            .await?;
        let extras = input.extras.clone().filter(|set| !set.is_only_metadata());
        if let Some(extras) = &extras {
            check_extras(extras, app.permissions())
                .map_err(|extra| refused(&not_allowed_text(&extra, app.permissions())))?;
        }
        let permissions = if let Some(profile) = input.scheduled {
            let reads = profile
                .permissions()
                .map_err(|_| refused("unknown scheduled permissions"))?;
            if !app
                .permissions()
                .default
                .union(&app.permissions().allowed_extras)
                .covers_all(&reads)
            {
                return Err(refused(
                    "GitHub policy does not cover these scheduled reads",
                ));
            }
            reads
        } else {
            full_set(&app.permissions().default, extras.as_ref())?.full
        };
        let app_digest = app.policy().destination_digest();
        let resolution = resolution_of(
            github_app::resolve(&self.github, &app, &input.repositories, now).await,
            None,
        )?;
        let Resolution::Resolved(repositories) = resolution else {
            return Err(refused(
                "the GitHub App cannot reach every repository selected",
            ));
        };
        let mut repositories = repositories
            .into_iter()
            .map(|repo| GrantRepository {
                id: repo.id,
                name: repo.name,
            })
            .collect::<Vec<_>>();
        if warden_broker_proto::github_token::GrantScope::repositories(repositories.clone())
            .is_none()
        {
            return Err(refused("select each repository once"));
        }
        require_installation(self, &app, &permissions, now).await?;
        let target = |repositories| {
            RuleTarget::Github(GithubScope {
                scheduled: input.scheduled,
                repositories,
                app_digest: app_digest.clone(),
                permissions: permissions.clone(),
                extras: extras.clone(),
            })
        };
        // A request for several repositories approves that exact set only.
        // The separate settings form creates one rule per repository as before.
        if let Some(view) = pending {
            let Some(github) = &view.github else {
                return Err(refused("the GitHub request changed"));
            };
            if !matches!(&view.request.access, Access::GithubToken(token)
                if token.repositories == input.repositories && token.extra_permissions == extras)
                || view.destination.digest() != app_digest
                || github.permissions.full != permissions
                || !github
                    .resolution
                    .scope()
                    .is_some_and(|scope| scope.list() == repositories)
            {
                return Err(refused("the GitHub request changed"));
            }
            repositories.sort_by_key(|repo| repo.name.as_str().to_ascii_lowercase());
            Ok(vec![target(repositories)])
        } else {
            Ok(repositories
                .into_iter()
                .map(|repo| target(vec![repo]))
                .collect())
        }
    }

    pub(crate) async fn enable_automatic_rules(
        &self,
        plan: RulePlan,
        passkey_id: String,
    ) -> Result<(), RequestError> {
        let this = self.clone();
        detached(&self.background, async move {
            this.enable_rules_now(&plan, &passkey_id).await
        })
        .await
    }

    async fn enable_rules_now(
        &self,
        plan: &RulePlan,
        passkey_id: &str,
    ) -> Result<(), RequestError> {
        let _change = self.recorded_change.lock().await;
        let prepared = PreparedRules::new(plan, passkey_id)?;
        let transition = "enabling automatic approval rules";
        record(&self.audit, prepared.events().collect(), transition).await?;
        let applied: Result<_, RequestError> = async {
            self.check_file_plan(plan).await?;
            let mut tx = begin(&self.pool).await?;
            let now = self.clock.now();
            check_plan(&mut tx, plan, now).await?;
            let mut revocations = Vec::new();
            let affected = match &plan.replacement {
                Some(previous) => {
                    end_rule_grants(&mut tx, &previous.id, now, &mut revocations).await?
                }
                None => Vec::new(),
            };
            prepared.store(&mut tx, now).await?;
            let entries = commit_with_entries(tx, revocations, now).await?;
            Ok((affected, entries))
        }
        .await;
        note_if_not_applied(&self.audit, &applied, transition).await;
        let (affected, entries) = applied?;
        self.end_rule_activity(affected);
        self.settle_entries(&entries).await;
        Ok(())
    }

    pub(crate) async fn stop_automatic_rule(
        &self,
        id: Id,
        deleted: bool,
    ) -> Result<AuditOutcome, RequestError> {
        let this = self.clone();
        let state = if deleted { "deleted" } else { "paused" };
        detached(&self.background, async move {
            this.stop_rule_now(&id, state, None).await
        })
        .await
    }

    async fn stop_rule_now(
        &self,
        id: &Id,
        state: &'static str,
        generation: Option<i64>,
    ) -> Result<AuditOutcome, RequestError> {
        let entries = self.stop_rule(id, state, generation).await?;
        let outcome = self.settle_entries(&entries).await;
        if outcome == AuditOutcome::Missing {
            self.tell_owner_unaudited(format!("Stopping automatic approval rule {id}"));
        }
        Ok(outcome)
    }

    /// Stop rule `id` and end its grants, without writing the log. Returns the stored
    /// audit entries.
    async fn stop_rule(
        &self,
        id: &Id,
        state: &'static str,
        generation: Option<i64>,
    ) -> Result<StoredEntries, RequestError> {
        let mut tx = begin(&self.pool).await?;
        let now = self.clock.now();
        // A damaged revision must not keep the rule from ending: it is recorded as 0,
        // which no rule has.
        let revision = sqlx::query_scalar(
            "UPDATE automatic_rules SET state = ?, generation = generation + 1
             WHERE id = ? AND state != 'deleted'
               AND (?3 IS NULL OR (generation = ?3 AND state = 'enabled'))
             RETURNING iif(typeof(revision) = 'integer', revision, 0)",
        )
        .bind(state)
        .bind(id.as_str())
        .bind(generation)
        .fetch_optional(&mut *tx)
        .await?
        .ok_or(RequestError::NotFound)?;
        let mut events = vec![AuditEvent::AutomaticRuleStopped {
            rule_id: id.clone(),
            revision,
            deleted: state == "deleted",
            needs_review: state == "needs_review",
        }];
        let affected = end_rule_grants(&mut tx, id, now, &mut events).await?;
        let entries = commit_with_entries(tx, events, now).await?;
        self.end_rule_activity(affected);
        Ok(entries)
    }

    // Signal running work immediately after commit, before waiting on audit.
    fn end_rule_activity(&self, affected: Vec<Revoked>) {
        for revoked in affected {
            self.sessions.revoke_grant(&revoked.grant);
            self.proxy_calls.revoke_grant(&revoked.grant);
            if let Some(request) = &revoked.request {
                self.bus.publish(request);
            }
        }
    }

    async fn mark_rule_for_review(&self, rule: Rule) -> Result<(), RequestError> {
        let this = self.clone();
        let applied = detached(&self.background, async move {
            this.stop_rule_now(&rule.id, "needs_review", Some(rule.generation))
                .await
        })
        .await;
        match applied {
            Ok(_) | Err(RequestError::NotFound) => Ok(()),
            Err(error) => Err(error),
        }
    }
}

async fn require_installation(
    requests: &Requests,
    app: &crate::policy::GithubAppKey,
    permissions: &PermissionSet,
    now: i64,
) -> Result<(), RequestError> {
    let held = requests
        .github
        .live_permissions(app, app.owner.as_deref(), now)
        .await
        .map_err(|_| RequestError::GithubUnavailable)?;
    if held
        .missing(permissions)
        .map_err(|_| RequestError::GithubUnavailable)?
        .is_empty()
    {
        Ok(())
    } else {
        Err(refused(
            "the GitHub App installation does not hold the permissions reviewed",
        ))
    }
}

async fn check_plan(
    conn: &mut SqliteConnection,
    plan: &RulePlan,
    now: i64,
) -> Result<(), RequestError> {
    if let Some(prior) = &plan.replacement {
        let exists: bool = sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM automatic_rules
             WHERE id = ? AND generation = ? AND state != 'deleted')",
        )
        .bind(prior.id.as_str())
        .bind(prior.generation)
        .fetch_one(&mut *conn)
        .await?;
        if !exists {
            return Err(refused(REVIEWED_RULE_CHANGED));
        }
    }
    for scope in &plan.scopes {
        scope.validate(now)?;
        if enrolled_key(conn, &scope.agent).await?.as_ref() != Some(&scope.key_fingerprint) {
            return Err(RequestError::AgentRevoked);
        }
        let (slot, extras) = scope.target.slot()?;
        let other: bool = sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM automatic_rules
             WHERE agent = ? AND repository = ? AND extras = ? AND state != 'deleted'
             AND id != ?)",
        )
        .bind(scope.agent.as_str())
        .bind(slot)
        .bind(extras)
        .bind(
            plan.replacement
                .as_ref()
                .map_or("", |prior| prior.id.as_str()),
        )
        .fetch_one(&mut *conn)
        .await?;
        if other {
            return Err(refused("a rule already covers that agent and access"));
        }
    }
    Ok(())
}

struct RuleWrite {
    event: AuditEvent,
    id: Id,
    revision: i64,
    scope: String,
}

pub(super) struct PreparedRules<'a> {
    plan: &'a RulePlan,
    writes: Vec<RuleWrite>,
    passkey_id: &'a str,
}

impl<'a> PreparedRules<'a> {
    pub(super) fn new(plan: &'a RulePlan, passkey_id: &'a str) -> Result<Self, RequestError> {
        Ok(Self {
            plan,
            writes: prepare_writes(plan, passkey_id)?,
            passkey_id,
        })
    }

    pub(super) async fn link_grant(
        &self,
        conn: &mut SqliteConnection,
        request_id: &Id,
        grant_id: &Id,
    ) -> Result<(), RequestError> {
        let [write] = self.writes.as_slice() else {
            return Err(RequestError::Internal(
                "approval requires one matching rule",
            ));
        };
        sqlx::query(
            "INSERT INTO automatic_decisions (request_id,rule_id,revision,grant_id,reused)
             VALUES (?, ?, ?, ?, 0)",
        )
        .bind(request_id.as_str())
        .bind(write.id.as_str())
        .bind(write.revision)
        .bind(grant_id.as_str())
        .execute(conn)
        .await?;
        Ok(())
    }

    pub(super) fn events(&self) -> impl Iterator<Item = AuditEvent> + '_ {
        self.writes.iter().map(|write| write.event.clone())
    }

    pub(super) async fn store(
        &self,
        conn: &mut SqliteConnection,
        now: i64,
    ) -> Result<(), RequestError> {
        check_plan(conn, self.plan, now).await?;
        store_versions(conn, self.plan, &self.writes, self.passkey_id, now).await
    }
}

fn prepare_writes(plan: &RulePlan, passkey_id: &str) -> Result<Vec<RuleWrite>, RequestError> {
    plan.scopes
        .iter()
        .map(|scope| {
            let (id, revision) = match &plan.replacement {
                Some(previous) => (
                    previous.id.clone(),
                    previous
                        .revision
                        .checked_add(1)
                        .ok_or(RequestError::Internal("automatic rule revision exhausted"))?,
                ),
                None => (Id::random(), 1),
            };
            let scope = serde_json::to_string(scope)?;
            let event = AuditEvent::AutomaticRuleEnabled {
                rule_id: id.clone(),
                revision,
                passkey_id: passkey_id.to_owned(),
                scope: scope.clone(),
            };
            Ok(RuleWrite {
                event,
                id,
                revision,
                scope,
            })
        })
        .collect()
}

async fn store_versions(
    conn: &mut SqliteConnection,
    plan: &RulePlan,
    prepared: &[RuleWrite],
    passkey_id: &str,
    now: i64,
) -> Result<(), RequestError> {
    for (scope, write) in plan.scopes.iter().zip(prepared) {
        let (slot, extras) = scope.target.slot()?;
        sqlx::query(
            "INSERT INTO automatic_rules (id, agent, repository, extras, revision, generation, state, file_limit)
             VALUES (?, ?, ?, ?, ?, 1, 'enabled', ?)
             ON CONFLICT(id) DO UPDATE SET agent = excluded.agent, repository = excluded.repository,
                extras = excluded.extras, revision = excluded.revision,
                file_limit = excluded.file_limit,
                generation = automatic_rules.generation + 1, state = 'enabled'",
        )
        .bind(write.id.as_str())
        .bind(scope.agent.as_str())
        .bind(slot)
        .bind(extras)
        .bind(write.revision)
        .bind(file::initial_limit(scope)?)
        .execute(&mut *conn)
        .await?;
        sqlx::query(
            "INSERT INTO automatic_rule_versions (rule_id, revision, scope, passkey_id, created_at)
             VALUES (?, ?, ?, ?, ?)",
        )
        .bind(write.id.as_str())
        .bind(write.revision)
        .bind(&write.scope)
        .bind(passkey_id)
        .bind(now)
        .execute(&mut *conn)
        .await?;
    }
    Ok(())
}

struct Revoked {
    grant: Id,
    /// `None` if the grant's record of it is damaged.
    request: Option<Id>,
}

async fn end_rule_grants(
    conn: &mut SqliteConnection,
    id: &Id,
    now: i64,
    events: &mut Vec<AuditEvent>,
) -> Result<Vec<Revoked>, RequestError> {
    const STOPPED: &str = "automatic approval rule stopped";
    // By its request too, which finds a grant whose own id is damaged.
    let rows = sqlx::query(
        "UPDATE grants SET revoked_at = ?1, revoked_by = ?4
         WHERE revoked_at IS NULL AND not_after > ?2
         AND (id IN (SELECT grant_id FROM automatic_decisions WHERE rule_id = ?3 AND reused = 0)
              OR request_id IN
                 (SELECT request_id FROM automatic_decisions WHERE rule_id = ?3 AND reused = 0))
         RETURNING id, request_id",
    )
    .bind(now)
    .bind(over_by(now))
    .bind(id.as_str())
    .bind(STOPPED)
    .fetch_all(&mut *conn)
    .await?;
    let mut affected = Vec::new();
    for row in rows {
        let request = revoke_request_of(&mut *conn, &row).await?;
        let whose = format!("automatic approval rule {id}");
        events.push(super::grants::revoked_entry(&row, STOPPED, &whose));
        // A session or call holds the id from before the damage: its next check ends it.
        if let Ok(grant) = parse(&row, "id") {
            affected.push(Revoked { grant, request });
        }
    }
    Ok(affected)
}
