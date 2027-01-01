//! Turning what the owner filled in into the plan of the rules they review.

use warden_broker_proto::github_permissions::PermissionSet;
use warden_broker_proto::github_token::{GrantRepository, MAX_REPOSITORIES, ReadProfile};
use warden_broker_proto::release::{ReleaseCount, RepoName};
use warden_broker_proto::{Access, Window};

use super::prepared::check_plan;
use super::{
    CurrentSettings, ExactScope, GithubScope, NEW_REQUEST_NEEDED, ReleasesScope, Replacement, Rule,
    RuleInput, RulePlan, RuleScope, RuleTarget, refused, require_installation,
};
use crate::github_app;
use crate::launcher::words::SAVED_WITH_A_CALL;
use crate::policy::GithubTokenPolicy;
use crate::requests::github_permissions::{check_extras, full_set, not_allowed_text};
use crate::requests::github_scope::{self, Resolution, resolution_of};
use crate::requests::{Destination, PendingView, ReleaseSettings, RequestError, Requests};

impl RulePlan {
    /// This plan with `cap` as the longest grant each time, where its rule has one. Storing it
    /// checks that again.
    pub(crate) fn with_cap(mut self, cap: Window) -> Self {
        for scope in &mut self.scopes {
            scope.cap = cap_of(&scope.target, cap);
        }
        self
    }
}

/// The cap to store for a rule for `target`, of which the owner chose `chosen`.
const fn cap_of(target: &RuleTarget, chosen: Window) -> Window {
    match target {
        RuleTarget::Installation { .. } | RuleTarget::Github(_) | RuleTarget::Exact(_) => chosen,
        // A call gets no grant, so nothing of its rule depends on this.
        RuleTarget::Operation(_) | RuleTarget::Call(_) => Window::M15,
        // The request says how long its grant lasts, up to the end of the rule.
        RuleTarget::Releases(_) => Window::MAX,
    }
}

/// What a rule for the request of `view` covers, which is not for GitHub repositories. A rule for
/// releases gets `releases` of them, or the number asked for.
fn asked_target(
    view: &PendingView,
    releases: Option<ReleaseCount>,
) -> Result<RuleTarget, RequestError> {
    if let Some(call) = &view.operation {
        let scope = call.rule_scope();
        let scope = scope.ok_or_else(|| refused("this call cannot have a rule"))?;
        return Ok(RuleTarget::Operation(Box::new(scope)));
    }
    Ok(match &view.destination {
        Destination::Permission(terms) => RuleTarget::Operation(Box::new(terms.scope.clone())),
        Destination::ReleasePermission(terms) => RuleTarget::Releases(ReleasesScope {
            count: releases.unwrap_or(terms.scope.count),
            ..terms.scope.clone()
        }),
        Destination::Ssh(_)
        | Destination::Api(_)
        | Destination::CommitSigning(_)
        | Destination::GithubToken(_)
        | Destination::Release(_)
        | Destination::Operation(_)
        | Destination::Call(_)
        | Destination::TrustedApp(_) => RuleTarget::Exact(ExactScope::new(
            &view.request.access,
            &view.destination,
            view.release.as_ref(),
        )?),
    })
}

impl Requests {
    pub(crate) async fn prepare_rule(
        &self,
        input: &RuleInput,
        pending: Option<&PendingView>,
    ) -> Result<RulePlan, RequestError> {
        // Whoever asks for the rule, and whatever they checked before.
        if pending.is_some_and(|view| matches!(view.destination, Destination::TrustedApp(_))) {
            return Err(RequestError::PasskeyEachTime);
        }
        let now = self.clock.now();
        let mut existing = if let Some(id) = &input.replace {
            if pending.is_some() || input.repositories.len() > 1 {
                return Err(refused("edit one rule at a time"));
            }
            let rule = self.automatic_rule(id).await?;
            rule.check_has_form()?;
            Some(self.compared_with_aws(rule).await?)
        } else {
            None
        };
        let shown = pending.map(|view| &view.destination);
        let key_fingerprint = if let Some(Destination::ReleasePermission(terms)) = shown {
            // `check_plan` refuses it if the agent has another key by then.
            terms.agent_key.clone()
        } else {
            self.key_for(input).await?
        };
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
        let mut current = None;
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
            vec![asked_target(view, input.releases)?]
        } else if let Some(rule) = &existing {
            let (target, now_there) = self.edited_target(rule, input, now).await?;
            current = now_there;
            vec![target]
        } else {
            return Err(refused("choose one to ten GitHub repositories"));
        };
        let has_number = |target| matches!(target, &RuleTarget::Releases(_));
        if input.releases.is_some() && !targets.iter().all(has_number) {
            return Err(refused("only a rule for releases has a number of releases"));
        }
        // The owner reviews what this request asks for, so its rule can take the place of
        // the one that a change of the same access stopped.
        if let (Some(view), [target]) = (pending, targets.as_slice()) {
            existing = match &view.destination {
                // The page showed which rule this replaces, also one that still approves:
                // the agent asks ahead because that ends too soon.
                Destination::Permission(terms) => terms.replaces.clone(),
                Destination::ReleasePermission(terms) => terms.replaces.clone(),
                _ => self.rule_to_review(&input.agent, target).await?,
            };
            if existing.is_some() {
                current = CurrentSettings::of(&view.destination)?;
            }
        }
        let plan = RulePlan {
            scopes: targets
                .into_iter()
                .map(|target| RuleScope {
                    agent: input.agent.clone(),
                    key_fingerprint: key_fingerprint.clone(),
                    cap: cap_of(&target, input.cap),
                    target,
                    expires_at: input.expires_at,
                })
                .collect(),
            replacement: existing.map(Replacement::from),
            current,
        };
        let mut conn = self.pool.acquire().await?;
        check_plan(&mut conn, &plan, now).await?;
        Ok(plan)
    }

    /// What `rule` covers once `input` changed its limits, and for a rule in review the
    /// settings to show beside it. A rule that does not need review keeps its destination:
    /// issuance checks it and marks a change for review. An installation rule gets its full
    /// reach, as a rule cannot be saved again in another way: the review says so when it
    /// had less. A rule for releases gets the number of `input`, which counts from now on.
    async fn edited_target(
        &self,
        rule: &Rule,
        input: &RuleInput,
        now: i64,
    ) -> Result<(RuleTarget, Option<CurrentSettings>), RequestError> {
        let target = &rule.scope.target;
        if let RuleTarget::Installation { file_owner, .. } = target
            && (file_owner.is_some() || self.github_rules.get().is_some())
        {
            return Err(refused("review the GitHub configuration file instead"));
        }
        if rule.scope.agent != input.agent {
            return Err(refused("the requesting agent changed"));
        }
        if rule.needs_new_request() {
            return Err(refused(NEW_REQUEST_NEEDED));
        }
        let (mut edited, current) = if rule.needs_review() {
            self.current_target(&rule.scope, now).await?
        } else {
            (target.clone().reviewed(), None)
        };
        if let RuleTarget::Releases(releases) = &mut edited {
            releases.count = input
                .releases
                .ok_or_else(|| refused("choose how many releases are left"))?;
        }
        Ok((edited, current))
    }

    /// The target of `saved` as it is now: the same access, with its destination read again
    /// where the rule says enough to find it.
    async fn current_target(
        &self,
        saved: &RuleScope,
        now: i64,
    ) -> Result<(RuleTarget, Option<CurrentSettings>), RequestError> {
        let target = &saved.target;
        Ok(match target {
            RuleTarget::Operation(scope) => {
                let current = self.current_operation(saved, scope).await?;
                (RuleTarget::Operation(Box::new(current)), None)
            }
            // The caller refused one that did not stop with the agent's key. The facts
            // belong to the first request, and issuance compares them. The signing key and
            // the App can be read, so a change of those needs a new request here too.
            RuleTarget::Exact(exact) if matches!(exact.access, Access::Release { .. }) => {
                if self
                    .destination(&saved.agent, &exact.access)
                    .await?
                    .digest()
                    != exact.destination_digest
                {
                    return Err(refused(NEW_REQUEST_NEEDED));
                }
                (target.clone(), Some(CurrentSettings::NotRead))
            }
            RuleTarget::Exact(exact) => {
                let destination = self.destination(&saved.agent, &exact.access).await?;
                (
                    RuleTarget::Exact(ExactScope::new(&exact.access, &destination, None)?),
                    CurrentSettings::of(&destination)?,
                )
            }
            RuleTarget::Github(github) => {
                let names: Vec<RepoName> = github
                    .repositories
                    .iter()
                    .map(|repo| repo.name.clone())
                    .collect();
                let (current, app) = self
                    .github_scope(&names, github.extras.as_ref(), github.scheduled, now)
                    .await?;
                (
                    RuleTarget::Github(in_stored_order(current)),
                    Some(CurrentSettings::github_app(&app)),
                )
            }
            // Stopped by a new agent key, or by a permission file that has gone since. The
            // rule does not name the account that finds its App, so the App cannot be read
            // again. If another App replaced it, the rule matches no request.
            RuleTarget::Installation { .. } => {
                (target.clone().reviewed(), Some(CurrentSettings::NotRead))
            }
            RuleTarget::Call(_) => return Err(refused(SAVED_WITH_A_CALL)),
            RuleTarget::Releases(saved) => {
                let (key, app) = self.release_keys(&saved.repository).await?;
                (
                    RuleTarget::Releases(ReleasesScope::new(&key, &app, saved.count)),
                    Some(CurrentSettings::Release {
                        signing_key: key.fingerprint(),
                        settings: ReleaseSettings::of(&key, &app),
                    }),
                )
            }
        })
    }

    /// The access of a rule for `names`, as GitHub and the App's settings have it now.
    async fn github_scope(
        &self,
        names: &[RepoName],
        extras: Option<&PermissionSet>,
        scheduled: Option<ReadProfile>,
        now: i64,
    ) -> Result<(GithubScope, GithubTokenPolicy), RequestError> {
        if names.len() > MAX_REPOSITORIES {
            return Err(refused("choose one to ten GitHub repositories"));
        }
        let app = self.github_app_of(github_scope::owner(names)?).await?;
        let extras = extras.filter(|set| !set.is_only_metadata()).cloned();
        if let Some(extras) = &extras {
            check_extras(extras, app.permissions())
                .map_err(|extra| refused(&not_allowed_text(&extra, app.permissions())))?;
        }
        let permissions = if let Some(profile) = scheduled {
            let reads = profile
                .permissions()
                .map_err(|_| refused("unknown scheduled permissions"))?;
            if !app.permissions().permits_all(&reads) {
                return Err(refused(
                    "GitHub policy does not cover these scheduled reads",
                ));
            }
            reads
        } else {
            full_set(&app.permissions().default, extras.as_ref())?.full
        };
        let policy = app.policy();
        let app_digest = policy.destination_digest();
        let resolution = resolution_of(
            github_app::resolve(&self.github, &app, names, now).await,
            None,
        )?;
        let Resolution::Resolved(repositories) = resolution else {
            return Err(refused(
                "the GitHub App cannot reach every repository selected",
            ));
        };
        let repositories = repositories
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
        let scope = GithubScope {
            scheduled,
            repositories,
            app_digest,
            permissions,
            extras,
        };
        Ok((scope, policy))
    }

    async fn github_targets(
        &self,
        input: &RuleInput,
        pending: Option<&PendingView>,
        now: i64,
    ) -> Result<Vec<RuleTarget>, RequestError> {
        let (scope, _) = self
            .github_scope(
                &input.repositories,
                input.extras.as_ref(),
                input.scheduled,
                now,
            )
            .await?;
        // A request for several repositories approves that exact set only.
        // The separate settings form creates one rule per repository as before.
        if let Some(view) = pending {
            let Some(github) = &view.github else {
                return Err(refused("the GitHub request changed"));
            };
            if !matches!(&view.request.access, Access::GithubToken(token)
                if token.repositories == input.repositories && token.extra_permissions == scope.extras)
                || view.destination.digest() != scope.app_digest
                || github.permissions.full != scope.permissions
                || !github
                    .resolution
                    .scope()
                    .is_some_and(|approved| approved.list() == scope.repositories)
            {
                return Err(refused("the GitHub request changed"));
            }
            Ok(vec![RuleTarget::Github(in_stored_order(scope))])
        } else {
            Ok(scope
                .repositories
                .iter()
                .map(|repo| {
                    RuleTarget::Github(GithubScope {
                        repositories: vec![repo.clone()],
                        ..scope.clone()
                    })
                })
                .collect())
        }
    }
}

/// `scope` with its repositories in the order in which a rule stores them.
fn in_stored_order(mut scope: GithubScope) -> GithubScope {
    scope
        .repositories
        .sort_by_key(|repo| repo.name.as_str().to_ascii_lowercase());
    scope
}
