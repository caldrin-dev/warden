//! Owner-authorized approval rules. The durable versions record what
//! the owner saw. Only the current enabled version may authorize a request.
//! Here are a rule's types, reading it, storing it and stopping it.

use serde::{Deserialize, Serialize};
use sqlx::{PgConnection, Row as _};
use warden_broker_proto::github_permissions::PermissionSet;
#[cfg(test)]
use warden_broker_proto::github_token::GrantRepository;
use warden_broker_proto::release::{ReleaseCount, RepoName};
use warden_broker_proto::{AgentName, Id, Window};

use super::github_permissions::extras_slot;
use super::grants::revoke_request_of;
use super::revocation::{StoredEntries, commit_ending, end_access};
use super::transition::detached;
use super::{
    ActingApp, AuditOutcome, RequestError, Requests, begin, commit_recorded, over_by, parse,
    sha256_hex,
};
use crate::agents::BEARER_IDENTITY_PREFIX;
use crate::approval::passkeys::Assertion;
use crate::approver::Proof;
use crate::audit::AuditEvent;
use crate::audit::Log;
use crate::load::OwnPlace;
use crate::operation::stop_of_rule;

/// SQL for whether the request `r` asks for a permission: whether [`permission_slot`] made its
/// slot.
macro_rules! asks_permission {
    () => {
        "(starts_with(r.dedupe_key, r.agent || '|permission|') IS TRUE)"
    };
}
pub(super) use asks_permission;

// Before the query below, which its macro is part of.
#[macro_use]
mod releases;
#[cfg(test)]
pub(super) use releases::HAD_GRANT;
#[cfg(test)]
pub(crate) use releases::example as releases_example;

/// The query for the rules that match a condition, with every column that
/// [`Rule::from_row`] and [`UnreadableRule`] read. `enrolled_key` is the identity that
/// the rule's agent has now, as [`enrolled_key`] gives it.
macro_rules! rules_where {
    ($condition:literal) => {
        concat!(
            "SELECT c.*,
                    EXISTS(SELECT 1 FROM agents a
                           WHERE a.name = c.agent AND a.revoked_at IS NOT NULL)
                        OR EXISTS(SELECT 1 FROM trusted_apps app
                                  WHERE app.id = c.launcher_app AND app.removed_at IS NOT NULL)
                        AS agent_revoked,
                    (SELECT app.name FROM trusted_apps app WHERE app.id = c.launcher_app)
                        AS app_name,
                    CASE WHEN c.launcher_app IS NULL
                         THEN (SELECT i.rule_identity FROM agent_identities i
                               WHERE i.name = c.agent AND i.revoked_at IS NULL)
                         ELSE (SELECT app.key_fingerprint FROM trusted_apps app
                               WHERE app.id = c.launcher_app AND app.removed_at IS NULL)
                         END AS enrolled_key,
                    EXISTS(SELECT 1 FROM automatic_decisions d
                           JOIN requests r ON r.id = d.request_id
                           WHERE d.rule_id = c.id
                             AND d.grant_id IS NULL AND d.operation IS NULL
                             AND ",
            asks_permission!(),
            ") AS asked_ahead,
                    CASE WHEN c.repository LIKE 'releases:%' THEN ",
            // Only for those: a rule for calls can have a million decisions.
            releases_given!("c.id", "c.revision"),
            " ELSE 0 END AS releases_given
             FROM current_automatic_rules c WHERE ",
            $condition
        )
    };
}

mod aws;
mod by_device;
mod call;
mod current;
mod eligible;
mod file;
mod fit;
mod issue;
pub(crate) use by_device::REMOVING_LEAVES;
pub use by_device::{DeviceRule, rules_saved_by_device};
pub(crate) use call::{
    AskedCall, CallPermission, CallReach, CallScope, Purpose, ReachKind, offered,
};
pub(crate) use current::CurrentSettings;
pub(super) use eligible::PASSKEY_ONLY;
pub(crate) use eligible::{ENROLL_COMMAND, Eligibility, SAVED_OPERATION};
pub(crate) use file::FileEntry;
mod end;
mod listed;
mod lost;
mod on_offer;
mod operation;
mod overlap;
mod permission;
mod prepare;
mod prepared;
mod release_permission;
mod scheduled;
mod scope;
mod standing;

pub(super) use end::end_rule;
pub(super) use operation::store_decision;
pub(crate) use operation::{CallType, OperationScope, launcher_policy};
pub(super) use overlap::StoppedRules;
pub use permission::PermissionTerms;
pub(super) use permission::{
    NO_RULE, PreparedPermission, approved_calls, check_neither, permission_slot,
};
pub(super) use prepared::PreparedRules;
pub use release_permission::ReleasePermissionTerms;
pub(super) use release_permission::release_permission_slot;

pub(crate) use listed::{AppRule, RuleList, UnreadableRule};
pub(crate) use on_offer::{OnOffer, reach_of};
pub(crate) use releases::ReleasesScope;
pub(super) use releases::approved_count;
use releases::left_of;
pub(crate) use scope::{
    ExactDetails, ExactScope, GithubScope, InstallationPermissions, RuleTarget,
};

/// A rule occupied the same slot when the plan was checked.
pub(crate) const RULE_ALREADY_EXISTS: &str = "a rule already covers that agent and access";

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
    /// How far the rule for the call of a trusted app reaches.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reach: Option<ReachKind>,
    /// The releases left from now on, for a rule for the next releases.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub releases: Option<ReleaseCount>,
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
        is_plain_token(&self.key_fingerprint)
    }

    /// The longest grant that the rule can give: a scheduled read has a limit of its own.
    pub(crate) fn longest_grant(&self) -> Window {
        match &self.target {
            RuleTarget::Github(github) if github.scheduled.is_some() => {
                self.cap.min(scheduled::LONGEST_READ)
            }
            RuleTarget::Installation { .. }
            | RuleTarget::Github(_)
            | RuleTarget::Exact(_)
            | RuleTarget::Releases(_)
            | RuleTarget::Operation(_)
            | RuleTarget::Call(_) => self.cap,
        }
    }

    /// The releases that a version of the rule can still approve after `given` of them; `None` for
    /// another kind.
    fn releases_left(&self, given: i64) -> Option<u8> {
        match &self.target {
            RuleTarget::Releases(scope) => Some(left_of(scope.count, given)),
            RuleTarget::Installation { .. }
            | RuleTarget::Github(_)
            | RuleTarget::Exact(_)
            | RuleTarget::Operation(_)
            | RuleTarget::Call(_) => None,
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
        if matches!(self.target, RuleTarget::Releases(_)) && self.expires_at.is_none() {
            return Err(refused("a rule for releases needs an end date"));
        }
        let is_over = match &self.target {
            // It gives no grant, so there is no shortest one that has to fit.
            RuleTarget::Operation(_) | RuleTarget::Call(_) => {
                self.expires_at.is_some_and(|end| end <= now)
            }
            RuleTarget::Installation { .. }
            | RuleTarget::Github(_)
            | RuleTarget::Exact(_)
            | RuleTarget::Releases(_) => self.window_at(self.cap, now).is_none(),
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
        releases_given: 0,
        label: None,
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
    /// [`Rule::releases_given`] as the owner saw it. Saving counts again.
    releases_given: i64,
}

impl From<Rule> for Replacement {
    fn from(rule: Rule) -> Self {
        Self {
            id: rule.id,
            generation: rule.generation,
            revision: rule.revision,
            scope: rule.scope,
            releases_given: rule.releases_given,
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

    /// [`Rule::releases_left`] of the rule that this plan replaces.
    pub(crate) fn replaced_left(&self) -> Option<u8> {
        let rule = self.replacement.as_ref()?;
        rule.scope.releases_left(rule.releases_given)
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
    /// How many releases this version of a rule for releases approved, and 0 for another kind.
    pub releases_given: i64,
    /// What the launcher calls the session or the project that the rule is for, while a launch of
    /// that goes on. No rule stores it.
    pub label: Option<String>,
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
            releases_given: row.try_get("releases_given")?,
            label: None,
            generation: row.try_get("generation")?,
        })
    }

    /// The releases that this version of the rule can still approve; `None` for another kind.
    pub(crate) fn releases_left(&self) -> Option<u8> {
        self.scope.releases_left(self.releases_given)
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

/// Whether `identity`, which [`enrolled_key`] gave, is that of a bearer key.
fn is_plain_token(identity: &str) -> bool {
    identity.starts_with(BEARER_IDENTITY_PREFIX)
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
        let enrolled = scope.current_key(&mut *self.pool.acquire().await?).await?;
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
        let (mut tx, enrolled, mut events) = Proof::from(assertion)
            .begin_recorded((&self.audit, &self.pool), &*self.clock, |id| {
                prepared.events(id).collect()
            })
            .await?;
        let affected = prepared
            .replace(&mut tx, &enrolled, self.clock.now(), &mut events)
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
            this.stop_rule_now(&id, state, None, None).await
        })
        .await
    }

    /// Pause the rule `id` for the app `by`, or with `deleted` remove it, if it is a rule of
    /// that app and enabled. A pause leaves one that is stopped already as it is, so that it takes
    /// nothing from what the owner sees of why, and a removed one stays removed.
    ///
    /// It holds `place` until it is done, also if the app does not wait for that.
    ///
    /// # Errors
    /// [`RequestError::NotFound`] if the app has no such rule, and for a pause of a removed one,
    /// [`RequestError::OwnerRemoves`] for the removal of a stopped one, or a storage failure.
    pub(crate) async fn stop_app_rule(
        &self,
        id: Id,
        deleted: bool,
        by: ActingApp,
        place: OwnPlace,
    ) -> Result<(), RequestError> {
        let this = self.clone();
        let state = if deleted { "deleted" } else { PAUSED };
        detached(&self.background, async move {
            let _place = place;
            this.stop_rule_now(&id, state, None, Some(&by)).await
        })
        .await
        .map(drop)
    }

    async fn stop_rule_now(
        &self,
        id: &Id,
        state: &'static str,
        generation: Option<i64>,
        app: Option<&ActingApp>,
    ) -> Result<AuditOutcome, RequestError> {
        let entries = self.stop_rule(id, state, generation, app).await?;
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
        app: Option<&ActingApp>,
    ) -> Result<StoredEntries, RequestError> {
        end_access(&self.audit, |log| {
            self.stop_rule_once(log, id, state, generation, app)
        })
        .await
    }

    async fn stop_rule_once(
        &self,
        log: Log,
        id: &Id,
        state: &'static str,
        generation: Option<i64>,
        app: Option<&ActingApp>,
    ) -> Result<StoredEntries, RequestError> {
        let mut tx = begin(&self.pool).await?;
        let now = self.clock.now();
        let (events, affected) = end_rule(&mut tx, id, state, generation, app, now).await?;
        let by_app = app.filter(|_| !events.is_empty());
        let entries = commit_ending(&log, tx, events, now).await?;
        self.end_rule_activity(affected);
        if let Some(app) = by_app {
            tracing::info!(app = %app.name, rule = %id, state, "an app stopped a rule of its own");
        }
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

    /// Stop the rule `id` for review, if it is still enabled or paused and of `generation`.
    async fn mark_rule_for_review(&self, id: Id, generation: i64) -> Result<(), RequestError> {
        let this = self.clone();
        let applied = detached(&self.background, async move {
            this.stop_rule_now(&id, NEEDS_REVIEW, Some(generation), None)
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
