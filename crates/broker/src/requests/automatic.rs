//! Owner-authorized approval rules. The durable versions record what
//! the owner saw. Only the current enabled version may authorize a request.
//! Here are a rule's types, reading it, storing it and stopping it.

use serde::{Deserialize, Serialize};
use sqlx::{PgConnection, Row as _};
use warden_broker_proto::github_permissions::PermissionSet;
#[cfg(test)]
use warden_broker_proto::github_token::GrantRepository;
use warden_broker_proto::release::RepoName;
use warden_broker_proto::{AgentName, Id, Window};

use super::github_permissions::extras_slot;
use super::grants::revoke_request_of;
use super::revocation::{StoredEntries, commit_ending, end_access};
use super::transition::detached;
use super::{
    AuditOutcome, RequestError, Requests, begin, commit_recorded, over_by, parse, sha256_hex,
};
use crate::agents::BEARER_IDENTITY_PREFIX;
use crate::approval::passkeys::{Assertion, Enrolled};
use crate::audit::AuditEvent;
use crate::audit::Log;
use crate::operation::stop_of_rule;

/// SQL for whether the request `r` asks for a permission: whether [`permission_slot`] made its
/// slot.
macro_rules! asks_permission {
    () => {
        "(starts_with(r.dedupe_key, r.agent || '|permission|') IS TRUE)"
    };
}
pub(super) use asks_permission;

/// The query for the rules that match a condition, with every column that
/// [`Rule::from_row`] and [`UnreadableRule`] read. `enrolled_key` is the identity that
/// the rule's agent has now, as [`enrolled_key`] gives it.
macro_rules! rules_where {
    ($condition:literal) => {
        concat!(
            "SELECT c.*,
                    EXISTS(SELECT 1 FROM agents a
                           WHERE a.name = c.agent AND a.revoked_at IS NOT NULL) AS agent_revoked,
                    (SELECT i.rule_identity FROM agent_identities i
                     WHERE i.name = c.agent AND i.revoked_at IS NULL) AS enrolled_key,
                    EXISTS(SELECT 1 FROM automatic_decisions d
                           JOIN requests r ON r.id = d.request_id
                           WHERE d.rule_id = c.id
                             AND d.grant_id IS NULL AND d.operation IS NULL
                             AND ",
            asks_permission!(),
            ") AS asked_ahead
             FROM current_automatic_rules c WHERE ",
            $condition
        )
    };
}

mod current;
mod eligible;
mod file;
mod issue;
pub(crate) use current::CurrentSettings;
pub(super) use eligible::PASSKEY_ONLY;
pub(crate) use eligible::{ENROLL_COMMAND, Eligibility};
pub(crate) use file::FileEntry;
mod listed;
mod operation;
mod permission;
mod prepare;
mod scheduled;
mod scope;
mod standing;

pub(super) use operation::store_decision;
pub(crate) use operation::{CallType, OperationScope, launcher_policy};
pub use permission::PermissionTerms;
pub(super) use permission::{NO_RULE, PreparedPermission, check_neither, permission_slot};

pub(crate) use listed::{RuleList, UnreadableRule};
pub(crate) use scope::{
    ExactDetails, ExactScope, GithubScope, InstallationPermissions, RuleTarget,
};

/// What the owner is told when a rule they are saving is no longer what they reviewed:
/// edited, paused or removed since, or its access is no longer the same.
pub(crate) const REVIEWED_RULE_CHANGED: &str = "the rule or its access changed after you \
                                                reviewed it, so nothing was saved; reload and \
                                                review it again";

/// What the owner is told of a rule that [`Rule::needs_new_request`].
pub(crate) const NEW_REQUEST_NEEDED: &str = "This rule is for one exact release, so there is \
                                             nothing to read again. Ask the agent for a new \
                                             request, then choose Always approve… on it.";

const ENABLED: &str = "enabled";
const NEEDS_REVIEW: &str = "needs_review";
const PAUSED: &str = "paused";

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
    /// The one identity of the agent that the rule works for, as [`enrolled_key`] gives it.
    pub key_fingerprint: String,
    pub target: RuleTarget,
    pub cap: Window,
    pub expires_at: Option<i64>,
}

impl RuleScope {
    /// Whether the agent proves who it is with a bearer key, which works for whoever
    /// copies it.
    pub(crate) fn uses_plain_token(&self) -> bool {
        self.key_fingerprint.starts_with(BEARER_IDENTITY_PREFIX)
    }

    /// The longest grant that the rule can give: a scheduled read has a limit of its own.
    pub(crate) fn longest_grant(&self) -> Window {
        match &self.target {
            RuleTarget::Github(github) if github.scheduled.is_some() => {
                self.cap.min(scheduled::LONGEST_READ)
            }
            _ => self.cap,
        }
    }

    /// Whether the rule can still give the agent with `key` a grant.
    fn is_usable(&self, key: &str, now: i64) -> bool {
        self.key_fingerprint == key && self.window_at(Window::M15, now).is_some()
    }

    fn window_at(&self, asked: Window, now: i64) -> Option<Window> {
        let requested = i64::try_from(asked.min(self.cap).secs()).ok()?;
        let remaining = self
            .expires_at
            .map_or(requested, |end| end.saturating_sub(now));
        Window::from_secs(requested.min(remaining) / 60 * 60).ok()
    }

    fn validate(&self, now: i64) -> Result<(), RequestError> {
        if let RuleTarget::Exact(scope) = &self.target
            && scope.provider_limit.is_some_and(|limit| self.cap > limit)
        {
            return Err(refused("grant cap exceeds the provider limit"));
        }
        let is_over = match &self.target {
            // It gives no grant, so there is no shortest one that has to fit.
            RuleTarget::Operation(_) => self.expires_at.is_some_and(|end| end <= now),
            _ => self.window_at(self.cap, now).is_none(),
        };
        if is_over {
            return Err(refused("choose an end date in the future"));
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(crate) struct RulePlan {
    pub scopes: Vec<RuleScope>,
    replacement: Option<Replacement>,
    /// What a replaced rule that needed review leads to now.
    current: Option<CurrentSettings>,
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
        current: None,
    };
    let rule = Rule {
        id: "3".repeat(32).parse().unwrap(),
        revision: 1,
        scope,
        state: "enabled".to_owned(),
        key: BoundKey::Live,
        asked_ahead: false,
        generation: 1,
    };
    (rule, plan)
}

/// The saved rule that a plan writes a new version of.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
struct Replacement {
    id: Id,
    generation: i64,
    revision: i64,
    /// What it covered, which the review compares with the new version. Part of the
    /// digest, as everything the owner is shown.
    scope: RuleScope,
}

impl From<Rule> for Replacement {
    fn from(rule: Rule) -> Self {
        Self {
            id: rule.id,
            generation: rule.generation,
            revision: rule.revision,
            scope: rule.scope,
        }
    }
}

impl RulePlan {
    /// This plan as a new version of `rule`, which leads to `current` now, for page
    /// fixtures.
    #[cfg(test)]
    pub(crate) fn replacing(self, rule: Rule, current: impl Into<Option<CurrentSettings>>) -> Self {
        Self {
            replacement: Some(rule.into()),
            current: current.into(),
            ..self
        }
    }

    /// What the replaced rule leads to now, if it needed review and that can be shown.
    pub(crate) fn current(&self) -> Option<&CurrentSettings> {
        self.current.as_ref()
    }

    /// What the rule that this plan replaces covered.
    pub(crate) fn replaced(&self) -> Option<&RuleScope> {
        self.replacement.as_ref().map(|rule| &rule.scope)
    }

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
    /// What became of the key that the owner approved.
    pub key: BoundKey,
    /// Whether an agent asked for a version of it before any call needed it.
    pub asked_ahead: bool,
    generation: i64,
}

/// What one saved version of a rule covered, for the page that shows it.
pub(crate) struct RuleVersion {
    pub scope: RuleScope,
    pub key: BoundKey,
    /// It is the rule's current version, and the rule is enabled.
    pub enabled: bool,
}

/// What became of the identity that a rule, or a version of one, is bound to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum BoundKey {
    /// The agent has it still. Only then can the rule give anything.
    Live,
    /// The agent has another key now.
    Replaced,
    /// The agent is revoked.
    Revoked,
}

impl BoundKey {
    /// `bound` beside the identity that its agent has now, as [`enrolled_key`] gives it.
    fn of(bound: &str, enrolled: Option<&str>) -> Self {
        match enrolled {
            Some(key) if key == bound => Self::Live,
            Some(_) => Self::Replaced,
            None => Self::Revoked,
        }
    }
}

impl Rule {
    fn from_row(row: &sqlx::postgres::PgRow) -> Result<Self, RequestError> {
        let scope: String = row.try_get("scope")?;
        let mut scope = RuleScope::decode(&scope)?;
        file::apply_limit(&mut scope, row.try_get("file_limit")?)?;
        let enrolled: Option<String> = row.try_get("enrolled_key")?;
        Ok(Self {
            key: BoundKey::of(&scope.key_fingerprint, enrolled.as_deref()),
            id: parse(row, "id")?,
            revision: row.try_get("revision")?,
            scope,
            state: row.try_get("state")?,
            asked_ahead: row.try_get("asked_ahead")?,
            generation: row.try_get("generation")?,
        })
    }

    /// Whether warden stopped the rule because what the owner reviewed changed.
    pub(crate) fn needs_review(&self) -> bool {
        self.state == NEEDS_REVIEW
    }

    /// Whether nothing stopped the rule. Its end may have passed.
    pub(crate) fn is_enabled(&self) -> bool {
        self.state == ENABLED
    }

    /// Whether only a new request can enable the rule again: a release rule is for the
    /// facts of one request. After a change of the agent's key, which alone stops a rule
    /// too, the owner can accept the new key for the same facts.
    pub(crate) fn needs_new_request(&self) -> bool {
        self.needs_review()
            && self.key == BoundKey::Live
            && matches!(
                &self.scope.target,
                RuleTarget::Exact(ExactScope {
                    details: ExactDetails::Release { .. },
                    ..
                })
            )
    }
}

fn refused(message: &str) -> RequestError {
    RequestError::Rejected(message.to_owned())
}

/// The identity that a rule of `agent` is bound to now: the fingerprint of its signing
/// key, the name of its trusted device, or a one-way fingerprint of its bearer key.
/// `None` once the agent is revoked.
async fn enrolled_key(
    conn: &mut PgConnection,
    agent: &AgentName,
) -> Result<Option<String>, RequestError> {
    Ok(sqlx::query_scalar(
        "SELECT rule_identity FROM agent_identities WHERE name = $1 AND revoked_at IS NULL",
    )
    .bind(agent.as_str())
    .fetch_optional(conn)
    .await?)
}

impl Requests {
    pub(crate) async fn automatic_grant_key_matches(
        &self,
        grant: &Id,
        agent: &AgentName,
        presented: &str,
    ) -> Result<bool, RequestError> {
        let row = sqlx::query(
            "SELECT v.scope, a.rule_identity AS enrolled, g.revoked_at, d.grant_id IS NULL AS lost
                         FROM grants g JOIN automatic_decisions d ON d.grant_id = g.id
                             OR (d.request_id = g.request_id AND d.grant_id IS NULL)
                         JOIN agent_identities a ON a.name = g.agent
                         LEFT JOIN automatic_rule_versions v ON v.rule_id = d.rule_id AND v.revision = d.revision
                         WHERE g.id = $1 AND d.reused = 0 ORDER BY lost DESC LIMIT 1",
        )
        .bind(grant.as_str())
        .fetch_optional(&self.pool)
        .await?;
        let Some(row) = row else { return Ok(true) };
        // The decision about its request does not name it, so what allowed it is not known.
        if row.try_get("lost")? {
            return Ok(false);
        }
        let stored: String = row.try_get("scope")?;
        let scope = RuleScope::decode(&stored)?;
        let enrolled: Option<String> = row.try_get("enrolled")?;
        let revoked_at: Option<i64> = row.try_get("revoked_at")?;
        Ok(revoked_at.is_none()
            && scope.agent == *agent
            && presented == scope.key_fingerprint
            && enrolled.as_ref() == Some(&scope.key_fingerprint))
    }

    pub(crate) async fn automatic_rule(&self, id: &Id) -> Result<Rule, RequestError> {
        let row = sqlx::query(rules_where!("id = $1 AND state != 'deleted'"))
            .bind(id.as_str())
            .fetch_optional(&self.pool)
            .await?
            .ok_or(RequestError::NotFound)?;
        Rule::from_row(&row)
    }

    /// Version `revision` of the rule `id`, which a later one may have replaced.
    pub(crate) async fn automatic_version(
        &self,
        id: &Id,
        revision: i64,
    ) -> Result<RuleVersion, RequestError> {
        let row = sqlx::query(
            "SELECT v.scope, EXISTS(SELECT 1 FROM automatic_rules r
                                    WHERE r.id = v.rule_id AND r.revision = v.revision
                                      AND r.state = 'enabled') AS enabled
             FROM automatic_rule_versions v WHERE v.rule_id = $1 AND v.revision = $2",
        )
        .bind(id.as_str())
        .bind(revision)
        .fetch_optional(&self.pool)
        .await?
        .ok_or(RequestError::NotFound)?;
        let scope: String = row.try_get("scope")?;
        let scope = RuleScope::decode(&scope)?;
        let enrolled = enrolled_key(&mut *self.pool.acquire().await?, &scope.agent).await?;
        Ok(RuleVersion {
            key: BoundKey::of(&scope.key_fingerprint, enrolled.as_deref()),
            scope,
            enabled: row.try_get("enabled")?,
        })
    }

    pub(crate) async fn enable_automatic_rules(
        &self,
        plan: RulePlan,
        assertion: Assertion,
    ) -> Result<(), RequestError> {
        let this = self.clone();
        detached(&self.background, async move {
            this.enable_rules_now(&plan, assertion).await
        })
        .await
    }

    async fn enable_rules_now(
        &self,
        plan: &RulePlan,
        assertion: Assertion,
    ) -> Result<(), RequestError> {
        let _change = self.recorded_change.lock().await;
        let prepared = PreparedRules::new(plan)?;

        // Reads the secret backend, so before the transaction, which checks the plan again.
        self.check_file_plan(plan).await?;
        let (mut tx, passkey, mut events) = assertion
            .begin_recorded(&self.audit, &self.pool, |id| prepared.events(id).collect())
            .await?;
        let affected = prepared
            .replace(&mut tx, &passkey, self.clock.now(), &mut events)
            .await?;
        commit_recorded(&self.audit, tx, events).await?;
        self.end_rule_activity(affected);
        Ok(())
    }

    pub(crate) async fn stop_automatic_rule(
        &self,
        id: Id,
        deleted: bool,
    ) -> Result<AuditOutcome, RequestError> {
        let this = self.clone();
        let state = if deleted { "deleted" } else { PAUSED };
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
        end_access(&self.audit, |log| {
            self.stop_rule_once(log, id, state, generation)
        })
        .await
    }

    async fn stop_rule_once(
        &self,
        log: Log,
        id: &Id,
        state: &'static str,
        generation: Option<i64>,
    ) -> Result<StoredEntries, RequestError> {
        let mut tx = begin(&self.pool).await?;
        let now = self.clock.now();
        // A damaged revision must not keep the rule from ending: it is recorded as 0,
        // which no rule has.
        let revision = sqlx::query_scalar(
            "UPDATE automatic_rules SET state = $1, generation = generation + 1
                             WHERE id = $2 AND state != 'deleted'
                               AND ($3 IS NULL OR (generation = $3 AND state = 'enabled'))
                             RETURNING revision",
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
            needs_review: state == NEEDS_REVIEW,
        }];
        let affected = end_rule_grants(&mut tx, id, now, &mut events).await?;
        let entries = commit_ending(&log, tx, events, now).await?;
        self.end_rule_activity(affected);
        Ok(entries)
    }

    // Signal running work immediately after commit, before waiting on audit.
    pub(super) fn end_rule_activity(&self, affected: Vec<Revoked>) {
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
            this.stop_rule_now(&rule.id, NEEDS_REVIEW, Some(rule.generation))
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
    conn: &mut PgConnection,
    plan: &RulePlan,
    now: i64,
) -> Result<(), RequestError> {
    if let Some(prior) = &plan.replacement {
        let exists: bool = sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM automatic_rules
                         WHERE id = $1 AND generation = $2 AND state != 'deleted')",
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
                         WHERE agent = $1 AND repository = $2 AND extras = $3 AND state != 'deleted'
                         AND id != $4)",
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
    id: Id,
    revision: i64,
    scope: String,
}

pub(super) struct PreparedRules<'a> {
    plan: &'a RulePlan,
    writes: Vec<RuleWrite>,
}

impl<'a> PreparedRules<'a> {
    pub(super) fn new(plan: &'a RulePlan) -> Result<Self, RequestError> {
        Ok(Self {
            plan,
            writes: prepare_writes(plan)?,
        })
    }

    pub(super) async fn link_grant(
        &self,
        conn: &mut PgConnection,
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
                         VALUES ($1, $2, $3, $4, 0)",
        )
        .bind(request_id.as_str())
        .bind(write.id.as_str())
        .bind(write.revision)
        .bind(grant_id.as_str())
        .execute(conn)
        .await?;
        Ok(())
    }

    /// The entries for enabling the rules with passkey `passkey_id`.
    pub(super) fn events(&self, passkey_id: &str) -> impl Iterator<Item = AuditEvent> {
        self.writes
            .iter()
            .map(move |write| AuditEvent::AutomaticRuleEnabled {
                rule_id: write.id.clone(),
                revision: write.revision,
                passkey_id: passkey_id.to_owned(),
                scope: write.scope.clone(),
            })
    }

    pub(super) async fn store(
        &self,
        conn: &mut PgConnection,
        passkey: &Enrolled,
        now: i64,
    ) -> Result<(), RequestError> {
        check_plan(conn, self.plan, now).await?;
        store_versions(conn, self.plan, &self.writes, passkey, now).await
    }

    /// As [`Self::store`], and end what the version that this replaces approved, with an entry
    /// in `events` for each. The caller passes what this returns to
    /// [`Requests::end_rule_activity`] once it committed.
    async fn replace(
        &self,
        conn: &mut PgConnection,
        passkey: &Enrolled,
        now: i64,
        events: &mut Vec<AuditEvent>,
    ) -> Result<Vec<Revoked>, RequestError> {
        check_plan(conn, self.plan, now).await?;
        let affected = match &self.plan.replacement {
            Some(previous) => end_rule_grants(conn, &previous.id, now, events).await?,
            None => Vec::new(),
        };
        store_versions(conn, self.plan, &self.writes, passkey, now).await?;
        Ok(affected)
    }
}

fn prepare_writes(plan: &RulePlan) -> Result<Vec<RuleWrite>, RequestError> {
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
            Ok(RuleWrite {
                id,
                revision,
                scope,
            })
        })
        .collect()
}

async fn store_versions(
    conn: &mut PgConnection,
    plan: &RulePlan,
    prepared: &[RuleWrite],
    passkey: &Enrolled,
    now: i64,
) -> Result<(), RequestError> {
    for (scope, write) in plan.scopes.iter().zip(prepared) {
        let (slot, extras) = scope.target.slot()?;
        sqlx::query(
            "INSERT INTO automatic_rules (id, agent, repository, extras, revision, generation, state, file_limit)
                         VALUES ($1, $2, $3, $4, $5, 1, 'enabled', $6)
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
                         VALUES ($1, $2, $3, $4, $5)",
        )
        .bind(write.id.as_str())
        .bind(write.revision)
        .bind(&write.scope)
        .bind(passkey.id())
        .bind(now)
        .execute(&mut *conn)
        .await?;
    }
    Ok(())
}

/// A grant that ended with its rule.
pub(super) struct Revoked {
    grant: Id,
    /// `None` if the grant's record of it is damaged.
    request: Option<Id>,
}

/// Revoke in `conn` what the rule `id` gave: its grants and the operations it approved.
/// Returns the grants. A running operation finds in the database that it ended.
async fn end_rule_grants(
    conn: &mut PgConnection,
    id: &Id,
    now: i64,
    events: &mut Vec<AuditEvent>,
) -> Result<Vec<Revoked>, RequestError> {
    const STOPPED: &str = "automatic approval rule stopped";
    // By its request too, which finds a grant whose own id is damaged.
    let rows = sqlx::query(
        "UPDATE grants SET revoked_at = $1, revoked_by = $4
                 WHERE revoked_at IS NULL AND not_after > $2
                 AND (id IN (SELECT grant_id FROM automatic_decisions WHERE rule_id = $3 AND reused = 0)
                      OR request_id IN
                         (SELECT request_id FROM automatic_decisions WHERE rule_id = $3 AND reused = 0))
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
    events.extend(stop_of_rule(conn, id, now).await?);
    Ok(affected)
}
