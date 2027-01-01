//! What an agent would get if it asked now, for an agent that checks before it starts. It
//! goes by the functions that decide a real request and the use of a grant, and it only
//! reads the database: nobody is told, nothing is counted, and nothing is stored. The secret
//! backend is read only for the target of calls to AWS, which decides what limits them. What only
//! the backend can tell of anything else, such as whether a target exists, needs approval as far as
//! this knows.

use sqlx::Row as _;
use warden_broker_proto::operation::Provider;
use warden_broker_proto::permissions::{Answer, CheckResponse, Need, Needs, Note};
use warden_broker_proto::release::{CommitId, ReleaseTag, RepoName};
use warden_broker_proto::{
    Access, AgentName, ApiGrant, CreateRequest, GithubTokenAccess, GrantAccess, GrantView, Id,
    under_prefix,
};

use super::create::{check_form, is_device};
use super::github_token::StoredGithubGrant;
use super::insert::check_key_unbound;
use super::{DailyUse, RequestError, Requests, stored_view};
use crate::operation::permission::Action;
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

/// The live grants that can cover the needs of one check, read once for all of them. Those
/// that end last come first.
pub(super) struct Grants {
    held: Vec<Held>,
    github: Vec<StoredGithubGrant>,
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
    ) -> Result<CheckResponse, RequestError> {
        let once = self.reading_once();
        let grants = self.live_grants(agent, needs).await?;
        let mut answers = Vec::with_capacity(needs.as_slice().len());
        let mut notes = Vec::new();
        for (at, need) in needs.as_slice().iter().enumerate() {
            let (need, found) = once.check_sent(agent, key, need, &grants).await;
            let answer = match found {
                Err(RequestError::Misnamed(reason)) => Answer::Impossible {
                    reason,
                    misnamed: true,
                },
                Err(
                    refusal @ (RequestError::Rejected(_)
                    | RequestError::KeyInUse
                    | RequestError::Limited(_)
                    // Of AWS, as no other target is read here.
                    | RequestError::TargetInvalid { .. }),
                ) => Answer::Impossible {
                    reason: refusal.to_string(),
                    misnamed: false,
                },
                // Here and not in `check_need`, which also spares a set its request: a release
                // that this rule approves takes one of its count, so the set must make it.
                Ok(Answer::NeedsApproval) => {
                    let end = must_last_until(self.clock.now(), need.secs);
                    let rule = self.releases_ahead(agent, key, &need.access, end);
                    rule.await?.unwrap_or(Answer::NeedsApproval)
                }
                answer => answer?,
            };
            // A refusal can be of an agent that may not launch there, for which nothing is read.
            if !matches!(answer, Answer::Impossible { .. })
                && let Some(text) = once.whole_role_note(&need.access).await?
            {
                notes.push(Note { need: at, text });
            }
            answers.push(answer);
        }
        Ok(CheckResponse { answers, notes })
    }

    /// [`Self::check_need`] for `need` as the agent sent it, and the need with what it left out.
    async fn check_sent(
        &self,
        agent: &AgentName,
        key: &str,
        need: &Need,
        grants: &Grants,
    ) -> (Need, Result<Answer, RequestError>) {
        let (access, secs) = (need.access.clone(), need.secs);
        match self.with_role(agent, Some(key), access).await {
            Ok(access) => {
                let need = Need { access, secs };
                let answer = Box::pin(self.check_need(agent, key, &need, grants)).await;
                (need, answer)
            }
            Err(error) => (need.clone(), Err(error)),
        }
    }

    /// What an agent should know of a permission for calls to AWS that nothing but the role of
    /// their target limits.
    async fn whole_role_note(&self, access: &Access) -> Result<Option<String>, RequestError> {
        let Access::Permission(wanted) = access else {
            return Ok(None);
        };
        if !matches!(wanted.provider, Provider::Aws { .. }) {
            return Ok(None);
        }
        let (permission, place, _) = self.asked_ahead(wanted).await?;
        Ok(match &permission.action {
            Action::Aws(call) => call.whole_role_note(&place),
            _ => None,
        })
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
        grants: &Grants,
    ) -> Result<Answer, RequestError> {
        let access = &need.access;
        let now = self.clock.now();
        let end = must_last_until(now, need.secs);
        check_form(access)?;
        if let Access::TrustedApp(asked) = access {
            self.check_trusted_app(asked).await?;
        }
        if let Access::Permission(wanted) = access {
            let answer = self.calls_ahead(agent, key, wanted, end).await?;
            if answer != Answer::NeedsApproval {
                return Ok(answer);
            }
        }
        if let Access::ReleasePermission { repository, count } = access {
            let answer = self.release_permission_ahead(agent, key, repository, *count, end);
            let answer = answer.await?;
            if answer != Answer::NeedsApproval {
                return Ok(answer);
            }
        }
        let until = self.held_until(agent, key, access, grants).await?;
        if until.is_some_and(|until| until >= end) {
            return Ok(Answer::Allowed { until });
        }
        let pending = self.pending_like(agent, access).await?;
        if let Some(pending) = pending.filter(|p| p.expires_at.is_some_and(|at| at > now)) {
            return Ok(Answer::Pending { id: pending.id });
        }
        // No rule can allow any other of them.
        if access.asks_ahead() || matches!(access, Access::TrustedApp(_)) {
            return Ok(Answer::NeedsApproval);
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
                    if grants.held.iter().any(|held| held.gives(access)) => {}
                unbound => unbound?,
            }
        }
        if is_device(agent, Some(key)) && self.is_enrolled_read(agent, access).await? {
            return Ok(Answer::Allowed { until: None });
        }
        let rule = self.rule_ahead(agent, key, access, end).await?;
        Ok(rule.unwrap_or(Answer::NeedsApproval))
    }

    /// The live grants that can cover one of `needs`.
    ///
    /// # Errors
    /// As [`Self::check_needs`].
    pub(super) async fn live_grants(
        &self,
        agent: &AgentName,
        needs: &Needs,
    ) -> Result<Grants, RequestError> {
        let needs = needs.as_slice().iter().map(|need| &need.access);
        let is_held = |access: &Access| matches!(access, Access::Ssh { .. } | Access::Api { .. });
        let mut grants = Grants {
            held: Vec::new(),
            github: Vec::new(),
        };
        if needs.clone().any(is_held) {
            grants.held = self.held_grants(agent).await?;
        }
        if needs.clone().any(|a| matches!(a, Access::GithubToken(_))) {
            grants.github = self.stored_github_grants(agent).await?;
        }
        Ok(grants)
    }

    /// When the last of the live grants that give `agent` with `key` all of `access` ends.
    async fn held_until(
        &self,
        agent: &AgentName,
        key: &str,
        access: &Access,
        grants: &Grants,
    ) -> Result<Option<i64>, RequestError> {
        match access {
            Access::Ssh { .. } | Access::Api { .. } => {
                for held in grants.held.iter().filter(|held| held.gives(access)) {
                    if let Some(budget) = held.budget()
                        && !self.has_daily_use(&held.grant.grant_id, &budget).await?
                    {
                        continue;
                    }
                    let grant = &held.grant;
                    if self
                        .automatic_grant_key_matches(&grant.grant_id, agent, key)
                        .await?
                    {
                        return Ok(Some(grant.not_after));
                    }
                }
                Ok(None)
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
            Access::GithubToken(github) => {
                self.github_held_until(agent, key, github, &grants.github)
                    .await
            }
            Access::Release {
                repository,
                tag,
                commit,
            } => {
                self.release_held_until(agent, key, (repository, tag, commit))
                    .await
            }
            Access::Operation(_)
            | Access::Call(_)
            | Access::Permission(_)
            | Access::ReleasePermission { .. }
            | Access::TrustedApp(_) => Ok(None),
        }
    }

    /// The live grants of `agent` whose request says what they give. One that cannot be read
    /// gives nothing here.
    async fn held_grants(&self, agent: &AgentName) -> Result<Vec<Held>, RequestError> {
        let rows = sqlx::query(
            "SELECT g.id, g.view, r.body FROM grants g JOIN requests r ON r.id = g.request_id
             WHERE g.agent = $1 AND g.revoked_at IS NULL AND g.not_before <= $2
               AND g.not_after > $2
             ORDER BY g.not_after DESC, g.id",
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
        grants: &[StoredGithubGrant],
    ) -> Result<Option<i64>, RequestError> {
        let extras = wanted.extra_permissions.as_ref();
        let mut first = None;
        for repository in &wanted.repositories {
            let mut last = None;
            for grant in grants {
                if let Some((id, until)) = grant.whole_for(repository, extras)?
                    && self.automatic_grant_key_matches(id, agent, key).await?
                {
                    last = Some(until);
                    break;
                }
            }
            let Some(until) = last else {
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
        // Each step runs once.
        if release.grant().commit != *commit || !self.has_step_left(&release).await? {
            return Ok(None);
        }
        self.end_of(agent, key, release.grant_id().clone()).await
    }

    /// When the live `grant` of `agent` ends, if it works with `key`.
    async fn end_of(
        &self,
        agent: &AgentName,
        key: &str,
        grant: Id,
    ) -> Result<Option<i64>, RequestError> {
        let (view, _) = self.agent_grant(agent, &grant).await?;
        let is_usable = self.automatic_grant_key_matches(&grant, agent, key);
        Ok(is_usable.await?.then_some(view.not_after))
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
