//! What an agent would get if it asked now, for an agent that checks before it starts. It
//! goes by the functions that decide a real request and the use of a grant, and it only
//! reads the database: nobody is told, nothing is counted, and nothing is stored. The secret
//! backend is not read either, so what only that can tell, such as whether a target exists,
//! needs approval as far as this knows.

use sqlx::Row as _;
use warden_broker_proto::permissions::{Answer, Need, Needs};
use warden_broker_proto::release::{CommitId, ReleaseTag, RepoName};
use warden_broker_proto::{
    Access, AgentName, ApiGrant, CreateRequest, GithubTokenAccess, GrantAccess, GrantView, Id,
    under_prefix,
};

use super::create::{check_form, is_device};
use super::insert::check_key_unbound;
use super::release_steps::ReleaseStep;
use super::{DailyUse, RequestError, Requests, stored_view};
use crate::policy::check_path_prefix;

/// The most that a grant or a rule may end before the asked time is over, and still cover it.
const MAX_SHORTFALL_SECS: u32 = 300;

/// Until when a grant or a rule must last to cover a need for `secs` from `now`: a tenth of
/// the time may be missing, and no more than [`MAX_SHORTFALL_SECS`]. So a grant approved
/// moments ago for an hour covers an hour, and the owner is not asked for it twice.
pub(super) fn must_last_until(now: i64, secs: u32) -> i64 {
    now.saturating_add(i64::from(secs - (secs / 10).min(MAX_SHORTFALL_SECS)))
}

/// A live SSH or API grant, and what its request asked for.
struct Held {
    grant: GrantView,
    asked: Access,
}

impl Held {
    /// The daily budget that each use of the grant counts against, if it has one.
    fn budget(&self) -> Option<DailyUse> {
        match (&self.grant.access, &self.asked) {
            (GrantAccess::Relay(_), Access::Ssh { target, .. }) => Some(DailyUse::RelaySession {
                target: target.clone(),
            }),
            (GrantAccess::Api(grant), _) => Some(DailyUse::ProxyCall {
                secret: grant.secret.clone(),
            }),
            _ => None,
        }
    }

    /// Whether the grant gives all of `wanted`.
    fn gives(&self, wanted: &Access) -> bool {
        match (wanted, &self.asked, &self.grant.access) {
            (
                Access::Ssh {
                    target,
                    user,
                    public_key,
                },
                Access::Ssh {
                    target: held_target,
                    user: held_user,
                    public_key: held_key,
                },
                GrantAccess::Ssh(_) | GrantAccess::Relay(_),
            ) => {
                // Only the holder of the private key can use it.
                target == held_target && user == held_user && is_same_key(public_key, held_key)
            }
            (
                Access::Api {
                    secret,
                    methods,
                    path_prefix,
                },
                Access::Api {
                    methods: asked_methods,
                    path_prefix: asked_path,
                    ..
                },
                GrantAccess::Api(grant),
            ) if *secret == grant.secret => {
                // What the default is only the secret's item says, so a grant has it if it
                // was asked for in the same words and given whole.
                let is_default = asked_methods.is_none() && self.grant.withheld.is_none();
                let methods = methods
                    .as_ref()
                    .map_or(is_default, |wanted| allows_methods(grant, wanted));
                let path = path_prefix.as_ref().map_or(asked_path.is_none(), |wanted| {
                    check_path_prefix(wanted).is_ok() && under_prefix(wanted, &grant.path_prefix)
                });
                methods && path
            }
            _ => false,
        }
    }
}

fn allows_methods(grant: &ApiGrant, wanted: &[String]) -> bool {
    !wanted.is_empty() && wanted.iter().all(|method| grant.methods.contains(method))
}

/// Whether two keys in OpenSSH form are the same, whatever their comments.
pub(super) fn is_same_key(one: &str, other: &str) -> bool {
    let parse = |key| ssh_key::PublicKey::from_openssh(key).ok();
    parse(one)
        .zip(parse(other))
        .is_some_and(|(one, other)| one.key_data() == other.key_data())
}

impl Requests {
    /// What `agent` with `key` would get for each of `needs` now, in the same order.
    ///
    /// # Errors
    /// Storage failures, and a stored grant or rule that decides an answer and cannot be
    /// read.
    pub(crate) async fn check_needs(
        &self,
        agent: &AgentName,
        key: &str,
        needs: &Needs,
    ) -> Result<Vec<Answer>, RequestError> {
        let mut answers = Vec::with_capacity(needs.as_slice().len());
        for need in needs.as_slice() {
            let answer = match Box::pin(self.check_need(agent, key, need)).await {
                Err(
                    refusal @ (RequestError::Rejected(_)
                    | RequestError::KeyInUse
                    | RequestError::Limited(_)),
                ) => Answer::Impossible {
                    reason: refusal.to_string(),
                },
                answer => answer?,
            };
            answers.push(answer);
        }
        Ok(answers)
    }

    /// What `agent` with `key` would get for `need` now.
    ///
    /// # Errors
    /// As [`Self::check_needs`], and why warden cannot give it.
    pub(super) async fn check_need(
        &self,
        agent: &AgentName,
        key: &str,
        need: &Need,
    ) -> Result<Answer, RequestError> {
        let access = &need.access;
        let window = need
            .window()
            .map_err(|e| RequestError::Rejected(e.to_string()))?;
        let now = self.clock.now();
        let end = must_last_until(now, need.secs);
        if let Access::Permission(wanted) = access {
            return self.calls_ahead(agent, key, wanted, end).await;
        }
        check_form(access)?;
        let until = self.held_until(agent, key, access).await?;
        if until.is_some_and(|until| until >= end) {
            return Ok(Answer::Allowed { until });
        }
        let pending = self.pending_like(agent, access).await?;
        if let Some(pending) = pending.filter(|p| p.expires_at.is_some_and(|at| at > now)) {
            return Ok(Answer::Pending { id: pending.id });
        }
        if let Access::Ssh {
            target, public_key, ..
        } = access
        {
            let mut conn = self.pool.acquire().await?;
            let unbound = check_key_unbound(&mut conn, agent, target, public_key, now).await;
            drop(conn);
            match unbound {
                // The agent showed the key of a grant that ends too soon or has no use left
                // today. It asks for the next one with a new key.
                Err(RequestError::KeyInUse)
                    if self
                        .held_grants(agent)
                        .await?
                        .iter()
                        .any(|held| held.gives(access)) => {}
                unbound => unbound?,
            }
        }
        if is_device(agent, Some(key)) && self.is_enrolled_read(agent, access).await? {
            return Ok(Answer::Allowed { until: None });
        }
        let rule = self.rule_ahead(agent, key, access, window, end).await?;
        Ok(rule.unwrap_or(Answer::NeedsApproval))
    }

    /// When the last of the live grants that give `agent` with `key` all of `access` ends.
    async fn held_until(
        &self,
        agent: &AgentName,
        key: &str,
        access: &Access,
    ) -> Result<Option<i64>, RequestError> {
        match access {
            Access::Ssh { .. } | Access::Api { .. } => {
                let mut usable = Vec::new();
                for held in self.held_grants(agent).await? {
                    if !held.gives(access) {
                        continue;
                    }
                    if let Some(budget) = held.budget()
                        && !self.has_daily_use(&held.grant.grant_id, &budget).await?
                    {
                        continue;
                    }
                    usable.push((held.grant.grant_id, held.grant.not_after));
                }
                self.last_end(agent, key, usable).await
            }
            Access::CommitSigning {} => {
                let Some(active) = self.active_commit_signing(agent).await? else {
                    return Ok(None);
                };
                if !self.has_signature(&active.grant_id).await? {
                    return Ok(None);
                }
                self.end_of(agent, key, active.grant_id).await
            }
            Access::GithubToken(github) => self.github_held_until(agent, key, github).await,
            Access::Release {
                repository,
                tag,
                commit,
            } => {
                self.release_held_until(agent, key, (repository, tag, commit))
                    .await
            }
            Access::Operation(_) | Access::Permission(_) => Ok(None),
        }
    }

    /// The live grants of `agent` whose request says what they give. One that cannot be read
    /// gives nothing here.
    async fn held_grants(&self, agent: &AgentName) -> Result<Vec<Held>, RequestError> {
        let rows = sqlx::query(
            "SELECT g.id, g.view, r.body FROM grants g JOIN requests r ON r.id = g.request_id
             WHERE g.agent = $1 AND g.revoked_at IS NULL AND g.not_before <= $2
               AND g.not_after > $2",
        )
        .bind(agent.as_str())
        .bind(self.clock.now())
        .fetch_all(&self.pool)
        .await?;
        let mut held = Vec::new();
        for row in &rows {
            let grant = stored_view(row.try_get("view")?);
            let request = serde_json::from_str::<CreateRequest>(row.try_get("body")?);
            if let (Ok(grant), Ok(request)) = (grant, request) {
                held.push(Held {
                    grant,
                    asked: request.access,
                });
            } else {
                let grant: String = row.try_get("id")?;
                tracing::warn!(%grant, "a live grant cannot be read, so it answers no check");
            }
        }
        Ok(held)
    }

    /// The first of the repositories to be without a grant ends all of `wanted`.
    async fn github_held_until(
        &self,
        agent: &AgentName,
        key: &str,
        wanted: &GithubTokenAccess,
    ) -> Result<Option<i64>, RequestError> {
        let extras = wanted.extra_permissions.as_ref();
        let mut first = None;
        for repository in &wanted.repositories {
            let whole = self.whole_github_grants(agent, repository, extras).await?;
            let Some(until) = self.last_end(agent, key, whole).await? else {
                return Ok(None);
            };
            first = Some(first.map_or(until, |first: i64| first.min(until)));
        }
        Ok(first)
    }

    async fn release_held_until(
        &self,
        agent: &AgentName,
        key: &str,
        (repository, tag, commit): (&RepoName, &ReleaseTag, &CommitId),
    ) -> Result<Option<i64>, RequestError> {
        let Some(release) = self.active_release(agent, repository, tag).await? else {
            return Ok(None);
        };
        // Each step runs once, and publishing is the last.
        if release.grant().commit != *commit
            || self.step_claimed(&release, ReleaseStep::Publish).await?
        {
            return Ok(None);
        }
        self.end_of(agent, key, release.grant_id().clone()).await
    }

    async fn end_of(
        &self,
        agent: &AgentName,
        key: &str,
        grant: Id,
    ) -> Result<Option<i64>, RequestError> {
        let (view, _) = self.agent_grant(agent, &grant).await?;
        self.last_end(agent, key, vec![(grant, view.not_after)])
            .await
    }

    /// The latest end among `grants` of `agent` that work with `key`.
    async fn last_end(
        &self,
        agent: &AgentName,
        key: &str,
        grants: Vec<(Id, i64)>,
    ) -> Result<Option<i64>, RequestError> {
        let mut last = None;
        for (grant, not_after) in grants {
            if self.automatic_grant_key_matches(&grant, agent, key).await? {
                last = last.max(Some(not_after));
            }
        }
        Ok(last)
    }
}

#[cfg(test)]
mod tests {
    use super::must_last_until;

    #[test]
    fn a_tenth_of_the_time_may_be_missing_and_at_most_five_minutes() {
        for (secs, needed) in [
            (60, 54),
            (600, 540),
            (2990, 2691),
            (3000, 2700),
            (3600, 3300),
        ] {
            assert_eq!(must_last_until(100, secs), 100 + needed, "{secs} s");
        }
    }
}
