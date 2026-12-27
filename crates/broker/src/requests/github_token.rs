//! The GitHub token grant's own rules: its windows, the policy the App makes and
//! finding the agent's grant to mint with (the pick itself is in `github_pick`).
//!
//! An agent holds at most one grant per repository and set of extra permissions:
//! approving a new grant ends the ones it overlaps with the same extras (see
//! `github_overlap`), so that revoking a grant really does stop that agent's minting
//! under those extras.

use sqlx::Row as _;
use sqlx::postgres::PgRow;
use warden_broker_proto::github_permissions::PermissionSet;
use warden_broker_proto::github_token::GrantRepository;
use warden_broker_proto::release::RepoName;
use warden_broker_proto::{AgentName, GithubTokenGrant, GrantAccess, Id};

use super::github_pick::{Candidate, Pick, pick};
use super::trimmed::never_granted;
use super::{LimitRefusal, RequestError, Requests, parse};
use crate::audit::{AuditEvent, bounded_text};
use crate::per_agent::AgentPeriods;
use crate::policy::GithubTokenPolicy;

/// A usable GitHub token grant, with the repository of it that was asked for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActiveGithubToken {
    /// The grant.
    pub grant_id: Id,
    /// What was approved.
    pub grant: Box<GithubTokenGrant>,
    /// The repository asked for, as the grant stores it.
    pub repository: GrantRepository,
    /// How long the grant lasts, in seconds: the longest that its `window_secs`,
    /// `not_before` and `not_after` columns and its view say, so that a row changed
    /// since approval in any one of them cannot shorten it.
    pub window_secs: u64,
    /// What the grant's tokens may have, read strictly. A token gets all of it unless
    /// its call names less.
    pub permissions: PermissionSet,
    /// Whether its unused time is being counted, so that a use must start it again.
    pub(crate) is_counted_unused: bool,
}

/// What an agent's active grants say about one repository.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GithubLookup {
    /// No active grant covers it.
    None,
    /// The one to mint with.
    One(ActiveGithubToken),
    /// Two with the same extras do, so none can be chosen; holds the first one's id.
    Ambiguous(Id),
}

/// Tokens per agent per hour, unless a test says otherwise. The CLI caches a token for
/// most of its hour, so it mints about once an hour; this is far more, and small
/// enough that a looping agent cannot use up the App's rate limit at GitHub, which
/// every agent shares, or fill the audit log.
pub const MINTS_PER_HOUR: u32 = 60;

/// Token calls that the device cache may answer or that name no permissions, per agent in
/// [`CALL_PERIOD_SECS`]. Each reads the App's item, whether it gets a token or not, since
/// a token is given out only under the policy as it is then. On a trusted device every
/// `git` and `gh` command makes one, so this is ten a second for a whole minute: more than
/// several sessions that run `gh` in a loop make, as each command also waits for GitHub.
const TOKEN_CALLS: u32 = 600;

/// The period [`TOKEN_CALLS`] counts in, in seconds, and so the longest that limit can
/// hold an agent back.
const CALL_PERIOD_SECS: u32 = 60;

/// The counter for [`TOKEN_CALLS`].
pub(super) fn token_calls() -> AgentPeriods {
    AgentPeriods::new(TOKEN_CALLS, CALL_PERIOD_SECS)
}

/// An active GitHub token grant as its row says, for whatever repository.
pub(super) struct StoredGithubGrant {
    grant_id: Id,
    grant: GithubTokenGrant,
    /// See [`ActiveGithubToken::window_secs`].
    window_secs: u64,
    not_before: i64,
    not_after: i64,
    /// Whether an installation rule made it, for the permissions that one call named.
    is_narrow: bool,
    /// Whether the owner left a permission out of it or of a grant it renews.
    trimmed: bool,
    is_counted_unused: bool,
}

impl StoredGithubGrant {
    /// Read `row`, one of `agent`'s [`Requests::active_rows`], strictly.
    ///
    /// # Errors
    /// Any column that cannot be read.
    fn read(agent: &AgentName, row: &PgRow) -> Result<Self, RequestError> {
        let is_narrow = row
            .try_get::<String, _>("request_slot")?
            .starts_with(&format!("{agent}|installation|"));
        let view: String = row.try_get("view")?;
        let view = super::stored_view(&view)?;
        // The longest any of the stored bounds says: the row's window, its
        // `not_before` and `not_after` columns (which decide whether the grant
        // is active), and the view's, so that a row changed since approval in
        // any one of them cannot shorten what the recheck at mint measures.
        let window: i64 = row.try_get("window_secs")?;
        let not_before: i64 = row.try_get("not_before")?;
        let not_after: i64 = row.try_get("not_after")?;
        if not_before >= not_after || super::is_unusable(not_after) || window < 0 {
            return Err(RequestError::Corrupt(
                "invalid GitHub grant bounds".to_owned(),
            ));
        }
        let window_secs = [
            window,
            not_after.saturating_sub(not_before),
            view.not_after.saturating_sub(view.not_before),
            not_after.saturating_sub(view.not_before),
            view.not_after.saturating_sub(not_before),
        ]
        .into_iter()
        .max()
        .unwrap_or(0)
        .max(0)
        .unsigned_abs();
        let GrantAccess::GithubToken(grant) = view.access else {
            return Err(RequestError::Corrupt(
                "GitHub token grant changed kind".to_owned(),
            ));
        };
        Ok(Self {
            grant_id: parse(row, "id")?,
            grant,
            window_secs,
            not_before,
            not_after,
            is_narrow,
            trimmed: !never_granted(row)?.is_empty(),
            is_counted_unused: row.try_get("counted_unused")?,
        })
    }
}

impl Requests {
    /// Allow each agent `limit` GitHub tokens per hour, instead of
    /// [`MINTS_PER_HOUR`].
    #[must_use]
    pub const fn with_github_token_per_hour(mut self, limit: u32) -> Self {
        self.github_token_per_hour = limit;
        self
    }

    /// Take one of `agent`'s tokens for this hour, or say there are none left. In one
    /// statement, so that concurrent calls cannot pass the limit, and in the database,
    /// so that a restart does not reset it. Counted per agent, whatever grants it has
    /// held this hour.
    ///
    /// # Errors
    /// Storage failures: the caller refuses.
    pub(crate) async fn take_mint(&self, agent: &AgentName) -> Result<bool, RequestError> {
        let taken = sqlx::query(
            "INSERT INTO github_token_mints (agent, mint_hour, mint_count) VALUES ($1, $2, 1) \
                         ON CONFLICT(agent) DO UPDATE SET \
                         mint_count = CASE WHEN github_token_mints.mint_hour = excluded.mint_hour THEN github_token_mints.mint_count + 1 ELSE 1 END, \
                         mint_hour = excluded.mint_hour \
                         WHERE github_token_mints.mint_hour IS DISTINCT FROM excluded.mint_hour OR github_token_mints.mint_count < $3",
        )
        .bind(agent.as_str())
        .bind(self.clock.now().div_euclid(3600))
        .bind(i64::from(self.github_token_per_hour))
        .execute(&self.pool)
        .await?
        .rows_affected();
        Ok(taken > 0)
    }

    /// Count a token call of `agent` against [`TOKEN_CALLS`], before it reads the App's
    /// item, or refuse it.
    ///
    /// # Errors
    /// [`RequestError::Limited`], saying when to try again.
    pub(crate) fn take_token_call(&self, agent: &AgentName) -> Result<(), RequestError> {
        self.token_calls
            .take(agent, self.clock.now())
            .map_err(|retry_after_secs| {
                RequestError::Limited(LimitRefusal::TokenCalls {
                    max: TOKEN_CALLS,
                    period_secs: CALL_PERIOD_SECS,
                    retry_after_secs,
                })
            })
    }

    /// What a GitHub token grant would be bound to now: the App the broker holds.
    ///
    /// # Errors
    /// [`RequestError::Rejected`] if the broker holds no App,
    /// [`RequestError::Unavailable`] if it cannot be read.
    pub(super) async fn github_token_policy(
        &self,
        repositories: &[RepoName],
    ) -> Result<GithubTokenPolicy, RequestError> {
        Ok(self
            .backend
            .github_app(super::github_scope::owner(repositories)?)
            .await?
            .policy())
    }

    /// The GitHub token grant `agent` may mint with now for `repository`, matched
    /// by name in any case, for a request that names `wanted` (see `github_pick` for
    /// the rule). It reads storage only, for every mint, so that a revocation
    /// or the end of the window stops the next one. A grant stored before scoping
    /// covers nothing. A grant that holds the repository's id under another name is
    /// a candidate too. Two candidates approved with the same extras are
    /// [`GithubLookup::Ambiguous`]: approving replaces a grant with the same extras,
    /// so storage holds that only if something went wrong, and the mint refuses
    /// rather than pick one.
    ///
    /// # Errors
    /// Storage failures or an unreadable active grant of `agent`, whatever it covers (it
    /// refuses, rather than being passed over for another): the caller refuses.
    pub async fn active_github_token_for(
        &self,
        agent: &AgentName,
        repository: &RepoName,
        wanted: Option<&PermissionSet>,
    ) -> Result<GithubLookup, RequestError> {
        self.github_lookup(agent, repository, wanted, None).await
    }

    /// Every active GitHub token grant of `agent`, each read strictly. Both the lookup of a
    /// token call and the check for unused grants (see `unused`) go by this, so that they
    /// agree on whether the agent can get a token at all.
    ///
    /// # Errors
    /// Storage failures; any active grant that cannot be read, whichever is asked for.
    pub(super) async fn stored_github_grants(
        &self,
        agent: &AgentName,
    ) -> Result<Vec<StoredGithubGrant>, RequestError> {
        self.active_rows(agent, "github_token")
            .await?
            .iter()
            .map(|row| StoredGithubGrant::read(agent, row))
            .collect()
    }

    /// The grants of `agent` that cover `repository` and hold what a request with `extras`
    /// asks for, each with its end. One made for the permissions of one call, a scheduled
    /// read and one from which the owner left a permission out hold less.
    pub(super) async fn whole_github_grants(
        &self,
        agent: &AgentName,
        repository: &RepoName,
        extras: Option<&PermissionSet>,
    ) -> Result<Vec<(Id, i64)>, RequestError> {
        let mut whole = Vec::new();
        for held in self.stored_github_grants(agent).await? {
            if held.is_narrow
                || held.trimmed
                || held.grant.scheduled.is_some()
                || held.grant.repositories.covering(repository).is_none()
            {
                continue;
            }
            let permissions = super::github_permissions_of(&held.grant)?;
            if extras.is_none_or(|extras| permissions.covers_all(extras)) {
                whole.push((held.grant_id, held.not_after));
            }
        }
        Ok(whole)
    }

    pub(crate) async fn github_lookup(
        &self,
        agent: &AgentName,
        repository: &RepoName,
        wanted: Option<&PermissionSet>,
        scheduled: Option<warden_broker_proto::github_token::ReadProfile>,
    ) -> Result<GithubLookup, RequestError> {
        let mut grants = self.stored_github_grants(agent).await?;
        // An explicit narrow mint must never become the git helper's default.
        grants.retain(|held| {
            held.grant.scheduled == scheduled && (wanted.is_some() || !held.is_narrow)
        });
        let ids: Vec<u64> = grants
            .iter()
            .filter_map(|held| held.grant.repositories.covering(repository))
            .map(|found| found.id)
            .collect();
        let mut candidates = Vec::new();
        for held in grants {
            let repositories = &held.grant.repositories;
            let found = repositories.covering(repository).or_else(|| {
                repositories
                    .list()
                    .iter()
                    .find(|other| ids.contains(&other.id))
            });
            let Some(found) = found.cloned() else {
                continue;
            };
            let mut candidate = Candidate::new(
                held.grant_id,
                held.grant,
                found,
                held.window_secs,
                (held.not_before, held.not_after),
            )?;
            candidate.narrow = held.is_narrow;
            candidate.trimmed = held.trimmed;
            candidate.is_counted_unused = held.is_counted_unused;
            candidates.push(candidate);
        }
        let picked = match pick(&candidates, wanted) {
            Pick::None => return Ok(GithubLookup::None),
            Pick::Ambiguous(first) => return Ok(GithubLookup::Ambiguous(first)),
            Pick::One(picked) => picked,
        };
        Ok(GithubLookup::One(ActiveGithubToken {
            grant_id: picked.grant_id.clone(),
            grant: Box::new(picked.grant.clone()),
            repository: picked.repository.clone(),
            window_secs: picked.window_secs,
            permissions: picked.permissions.clone(),
            is_counted_unused: picked.is_counted_unused,
        }))
    }

    /// Record that `agent` was refused a GitHub token, for `reason` (a fixed phrase).
    /// Past a few a minute only a count is kept, written later as one entry.
    pub(crate) async fn record_github_token_refusal(
        &self,
        agent: &AgentName,
        grant_id: Option<Id>,
        reason: String,
    ) {
        let event = AuditEvent::GithubTokenRefused {
            request_id: None,
            agent: agent.clone(),
            grant_id,
            reason: bounded_text(reason),
        };
        self.github_refusals
            .record(&self.audit, agent, self.clock.now(), 1, event)
            .await;
    }
}
